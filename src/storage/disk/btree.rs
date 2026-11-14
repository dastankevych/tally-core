use crate::error::{Result, TallyError};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

/// Page size (4096 bytes) for the custom on-disk B+Tree.
pub const PAGE_SIZE: usize = 4096;
const SUPERBLOCK_MAGIC: &[u8; 8] = b"TALLYBT1";
const PAGE_HEADER_SIZE: usize = 16;
const MAX_PAGE_BODY: usize = PAGE_SIZE - PAGE_HEADER_SIZE;
const MAX_INLINE_VAL: usize = 512;

const PAGE_LEAF: u8 = 1;
const PAGE_INTERNAL: u8 = 2;
const PAGE_OVERFLOW: u8 = 3;
const OVERFLOW_DATA_CAP: usize = PAGE_SIZE - 11; // type(1) + next_page(8) + len(2)

#[derive(Clone, Debug, Serialize, Deserialize)]
enum CellValue {
    Inline(Vec<u8>),
    Overflow { total_len: u32, first_page: u64 },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct LeafNode {
    next_leaf: u64, // 0 if none
    entries: Vec<(Vec<u8>, CellValue)>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct InternalNode {
    keys: Vec<Vec<u8>>,
    children: Vec<u64>,
}

enum DecodedNode {
    Leaf(LeafNode),
    Internal(InternalNode),
}

enum InsertResult {
    Done,
    Split { sep_key: Vec<u8>, right_page: u64 },
}

struct PageStoreInner {
    file: File,
    root_page: u64,
    num_pages: u64,
    first_leaf: u64,
    cache_cap: usize,
    cache: BTreeMap<u64, [u8; PAGE_SIZE]>,
    dirty: BTreeSet<u64>,
    lru: VecDeque<u64>,
}

impl PageStoreInner {
    fn read_page(&mut self, page_id: u64) -> Result<[u8; PAGE_SIZE]> {
        if let Some(buf) = self.cache.get(&page_id) {
            return Ok(*buf);
        }
        let mut buf = [0u8; PAGE_SIZE];
        self.file.seek(SeekFrom::Start(page_id * PAGE_SIZE as u64))?;
        self.file.read_exact(&mut buf)?;
        self.insert_cache(page_id, buf);
        Ok(buf)
    }

    fn write_page(&mut self, page_id: u64, buf: [u8; PAGE_SIZE]) {
        self.dirty.insert(page_id);
        self.insert_cache(page_id, buf);
    }

    fn alloc_page(&mut self) -> u64 {
        let id = self.num_pages;
        self.num_pages += 1;
        id
    }

    fn insert_cache(&mut self, page_id: u64, buf: [u8; PAGE_SIZE]) {
        self.cache.insert(page_id, buf);
        self.lru.push_back(page_id);
        while self.cache.len() > self.cache_cap {
            if let Some(evict_id) = self.lru.pop_front() {
                if !self.dirty.contains(&evict_id) && evict_id != page_id {
                    self.cache.remove(&evict_id);
                } else {
                    // Put dirty or active page back and break to avoid infinite spin
                    self.lru.push_back(evict_id);
                    break;
                }
            } else {
                break;
            }
        }
    }

    fn flush(&mut self, sync: bool) -> Result<()> {
        if self.dirty.is_empty() {
            return Ok(());
        }
        self.write_superblock_to_cache();
        let dirty_ids: Vec<u64> = self.dirty.iter().copied().collect();
        for pid in dirty_ids {
            if let Some(buf) = self.cache.get(&pid) {
                self.file.seek(SeekFrom::Start(pid * PAGE_SIZE as u64))?;
                self.file.write_all(buf)?;
            }
        }
        self.dirty.clear();
        self.file.flush()?;
        if sync {
            self.file.sync_all()?;
        }
        Ok(())
    }

    fn write_superblock_to_cache(&mut self) {
        let mut sb = [0u8; PAGE_SIZE];
        sb[0..8].copy_from_slice(SUPERBLOCK_MAGIC);
        sb[8..16].copy_from_slice(&self.root_page.to_le_bytes());
        sb[16..24].copy_from_slice(&self.num_pages.to_le_bytes());
        sb[24..32].copy_from_slice(&self.first_leaf.to_le_bytes());
        self.cache.insert(0, sb);
        self.dirty.insert(0);
    }

    fn decode_node(&mut self, page_id: u64) -> Result<DecodedNode> {
        let buf = self.read_page(page_id)?;
        let ptype = buf[0];
        let body_len = u32::from_le_bytes(buf[1..5].try_into().unwrap()) as usize;
        if body_len > MAX_PAGE_BODY {
            return Err(TallyError::Corruption(format!(
                "BTree page {} body_len {} exceeds max",
                page_id, body_len
            )));
        }
        let body = &buf[PAGE_HEADER_SIZE..PAGE_HEADER_SIZE + body_len];
        match ptype {
            PAGE_LEAF => {
                let leaf: LeafNode = bincode::deserialize(body)
                    .map_err(|e| TallyError::Corruption(e.to_string()))?;
                Ok(DecodedNode::Leaf(leaf))
            }
            PAGE_INTERNAL => {
                let internal: InternalNode = bincode::deserialize(body)
                    .map_err(|e| TallyError::Corruption(e.to_string()))?;
                Ok(DecodedNode::Internal(internal))
            }
            other => Err(TallyError::Corruption(format!(
                "unexpected BTree page type {} on page {}",
                other, page_id
            ))),
        }
    }

    fn encode_leaf(leaf: &LeafNode) -> Result<Option<[u8; PAGE_SIZE]>> {
        let body = bincode::serialize(leaf).map_err(|e| TallyError::Serialization(e.to_string()))?;
        if body.len() > MAX_PAGE_BODY {
            return Ok(None);
        }
        let mut buf = [0u8; PAGE_SIZE];
        buf[0] = PAGE_LEAF;
        buf[1..5].copy_from_slice(&(body.len() as u32).to_le_bytes());
        buf[PAGE_HEADER_SIZE..PAGE_HEADER_SIZE + body.len()].copy_from_slice(&body);
        Ok(Some(buf))
    }

    fn encode_internal(internal: &InternalNode) -> Result<Option<[u8; PAGE_SIZE]>> {
        let body =
            bincode::serialize(internal).map_err(|e| TallyError::Serialization(e.to_string()))?;
        if body.len() > MAX_PAGE_BODY {
            return Ok(None);
        }
        let mut buf = [0u8; PAGE_SIZE];
        buf[0] = PAGE_INTERNAL;
        buf[1..5].copy_from_slice(&(body.len() as u32).to_le_bytes());
        buf[PAGE_HEADER_SIZE..PAGE_HEADER_SIZE + body.len()].copy_from_slice(&body);
        Ok(Some(buf))
    }

    fn write_cell_value(&mut self, value: &[u8]) -> Result<CellValue> {
        if value.len() <= MAX_INLINE_VAL {
            return Ok(CellValue::Inline(value.to_vec()));
        }
        let total_len = value.len() as u32;
        let chunks: Vec<&[u8]> = value.chunks(OVERFLOW_DATA_CAP).collect();
        let mut next_page = 0u64;
        // Write overflow chain backwards so first_page points to head
        for chunk in chunks.into_iter().rev() {
            let pid = self.alloc_page();
            let mut buf = [0u8; PAGE_SIZE];
            buf[0] = PAGE_OVERFLOW;
            buf[1..9].copy_from_slice(&next_page.to_le_bytes());
            buf[9..11].copy_from_slice(&(chunk.len() as u16).to_le_bytes());
            buf[11..11 + chunk.len()].copy_from_slice(chunk);
            self.write_page(pid, buf);
            next_page = pid;
        }
        Ok(CellValue::Overflow {
            total_len,
            first_page: next_page,
        })
    }

    fn read_cell_value(&mut self, cell: &CellValue) -> Result<Vec<u8>> {
        match cell {
            CellValue::Inline(v) => Ok(v.clone()),
            CellValue::Overflow {
                total_len,
                first_page,
            } => {
                let mut out = Vec::with_capacity(*total_len as usize);
                let mut cur = *first_page;
                while cur != 0 {
                    let buf = self.read_page(cur)?;
                    if buf[0] != PAGE_OVERFLOW {
                        return Err(TallyError::Corruption(format!(
                            "expected overflow page at {}",
                            cur
                        )));
                    }
                    let next = u64::from_le_bytes(buf[1..9].try_into().unwrap());
                    let clen = u16::from_le_bytes(buf[9..11].try_into().unwrap()) as usize;
                    if clen > OVERFLOW_DATA_CAP {
                        return Err(TallyError::Corruption("invalid overflow chunk len".into()));
                    }
                    out.extend_from_slice(&buf[11..11 + clen]);
                    cur = next;
                }
                if out.len() != *total_len as usize {
                    return Err(TallyError::Corruption(
                        "overflow chain length mismatch".into(),
                    ));
                }
                Ok(out)
            }
        }
    }

    fn find_leaf_page(&mut self, key: &[u8]) -> Result<u64> {
        let mut cur = self.root_page;
        loop {
            match self.decode_node(cur)? {
                DecodedNode::Leaf(_) => return Ok(cur),
                DecodedNode::Internal(node) => {
                    let idx = match node.keys.binary_search_by(|k| k.as_slice().cmp(key)) {
                        Ok(i) => i + 1,
                        Err(i) => i,
                    };
                    cur = node.children[idx];
                }
            }
        }
    }

    fn insert_recursive(
        &mut self,
        page_id: u64,
        key: Vec<u8>,
        cell: CellValue,
    ) -> Result<InsertResult> {
        match self.decode_node(page_id)? {
            DecodedNode::Leaf(mut leaf) => {
                match leaf
                    .entries
                    .binary_search_by(|(k, _)| k.as_slice().cmp(key.as_slice()))
                {
                    Ok(idx) => leaf.entries[idx].1 = cell,
                    Err(idx) => leaf.entries.insert(idx, (key, cell)),
                }
                if let Some(buf) = Self::encode_leaf(&leaf)? {
                    self.write_page(page_id, buf);
                    return Ok(InsertResult::Done);
                }
                // Split leaf in half
                let mid = leaf.entries.len() / 2;
                let right_entries = leaf.entries.split_off(mid);
                let sep_key = right_entries[0].0.clone();
                let right_page = self.alloc_page();
                let right_leaf = LeafNode {
                    next_leaf: leaf.next_leaf,
                    entries: right_entries,
                };
                leaf.next_leaf = right_page;

                let left_buf = Self::encode_leaf(&leaf)?.ok_or_else(|| {
                    TallyError::Storage("BTree leaf entry exceeds page capacity".into())
                })?;
                let right_buf = Self::encode_leaf(&right_leaf)?.ok_or_else(|| {
                    TallyError::Storage("BTree right leaf exceeds page capacity".into())
                })?;
                self.write_page(page_id, left_buf);
                self.write_page(right_page, right_buf);

                Ok(InsertResult::Split {
                    sep_key,
                    right_page,
                })
            }
            DecodedNode::Internal(mut internal) => {
                let child_idx = match internal
                    .keys
                    .binary_search_by(|k| k.as_slice().cmp(key.as_slice()))
                {
                    Ok(i) => i + 1,
                    Err(i) => i,
                };
                let child_page = internal.children[child_idx];
                match self.insert_recursive(child_page, key, cell)? {
                    InsertResult::Done => Ok(InsertResult::Done),
                    InsertResult::Split {
                        sep_key,
                        right_page,
                    } => {
                        internal.keys.insert(child_idx, sep_key);
                        internal.children.insert(child_idx + 1, right_page);

                        if let Some(buf) = Self::encode_internal(&internal)? {
                            self.write_page(page_id, buf);
                            return Ok(InsertResult::Done);
                        }

                        // Split internal node around middle key
                        let mid = internal.keys.len() / 2;
                        let promoted = internal.keys[mid].clone();
                        let right_keys = internal.keys.split_off(mid + 1);
                        internal.keys.pop(); // remove promoted
                        let right_children = internal.children.split_off(mid + 1);

                        let new_right_page = self.alloc_page();
                        let right_node = InternalNode {
                            keys: right_keys,
                            children: right_children,
                        };
                        let left_buf = Self::encode_internal(&internal)?.ok_or_else(|| {
                            TallyError::Storage("BTree internal left exceeds page capacity".into())
                        })?;
                        let right_buf = Self::encode_internal(&right_node)?.ok_or_else(|| {
                            TallyError::Storage("BTree internal right exceeds page capacity".into())
                        })?;
                        self.write_page(page_id, left_buf);
                        self.write_page(new_right_page, right_buf);

                        Ok(InsertResult::Split {
                            sep_key: promoted,
                            right_page: new_right_page,
                        })
                    }
                }
            }
        }
    }
}

/// Custom on-disk B+Tree key-value engine for `StateStore` (`sys_meta.bt` and `proj_<stream>.bt`).
pub struct DiskBTree {
    inner: Mutex<PageStoreInner>,
}

impl DiskBTree {
    pub fn open(path: &Path, cache_capacity: usize) -> Result<Self> {
        let existed = path.exists() && std::fs::metadata(path)?.len() >= PAGE_SIZE as u64;
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(path)?;

        let mut inner = if existed {
            let mut sb = [0u8; PAGE_SIZE];
            file.seek(SeekFrom::Start(0))?;
            file.read_exact(&mut sb)?;
            if &sb[0..8] != SUPERBLOCK_MAGIC {
                return Err(TallyError::Corruption("invalid DiskBTree superblock magic".into()));
            }
            let root_page = u64::from_le_bytes(sb[8..16].try_into().unwrap());
            let num_pages = u64::from_le_bytes(sb[16..24].try_into().unwrap());
            let first_leaf = u64::from_le_bytes(sb[24..32].try_into().unwrap());
            PageStoreInner {
                file,
                root_page,
                num_pages,
                first_leaf,
                cache_cap: cache_capacity.max(16),
                cache: BTreeMap::new(),
                dirty: BTreeSet::new(),
                lru: VecDeque::new(),
            }
        } else {
            let mut inner = PageStoreInner {
                file,
                root_page: 1,
                num_pages: 2,
                first_leaf: 1,
                cache_cap: cache_capacity.max(16),
                cache: BTreeMap::new(),
                dirty: BTreeSet::new(),
                lru: VecDeque::new(),
            };
            let empty_leaf = LeafNode {
                next_leaf: 0,
                entries: Vec::new(),
            };
            let leaf_buf = PageStoreInner::encode_leaf(&empty_leaf)?.unwrap();
            inner.write_page(1, leaf_buf);
            inner.write_superblock_to_cache();
            inner.flush(true)?;
            inner
        };

        // Ensure superblock is cached
        if !inner.cache.contains_key(&0) {
            let _ = inner.read_page(0)?;
        }

        Ok(Self {
            inner: Mutex::new(inner),
        })
    }

    pub fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let mut inner = self.inner.lock();
        let leaf_pid = inner.find_leaf_page(key)?;
        if let DecodedNode::Leaf(leaf) = inner.decode_node(leaf_pid)? {
            if let Ok(idx) = leaf.entries.binary_search_by(|(k, _)| k.as_slice().cmp(key)) {
                let cell = leaf.entries[idx].1.clone();
                return Ok(Some(inner.read_cell_value(&cell)?));
            }
        }
        Ok(None)
    }

    pub fn put(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        let mut inner = self.inner.lock();
        let cell = inner.write_cell_value(value)?;
        let root = inner.root_page;
        if let InsertResult::Split {
            sep_key,
            right_page,
        } = inner.insert_recursive(root, key.to_vec(), cell)?
        {
            let new_root = inner.alloc_page();
            let root_node = InternalNode {
                keys: vec![sep_key],
                children: vec![root, right_page],
            };
            let root_buf = PageStoreInner::encode_internal(&root_node)?.unwrap();
            inner.write_page(new_root, root_buf);
            inner.root_page = new_root;
        }
        inner.write_superblock_to_cache();
        Ok(())
    }

    pub fn delete(&mut self, key: &[u8]) -> Result<bool> {
        let mut inner = self.inner.lock();
        let leaf_pid = inner.find_leaf_page(key)?;
        if let DecodedNode::Leaf(mut leaf) = inner.decode_node(leaf_pid)? {
            if let Ok(idx) = leaf.entries.binary_search_by(|(k, _)| k.as_slice().cmp(key)) {
                leaf.entries.remove(idx);
                let buf = PageStoreInner::encode_leaf(&leaf)?.unwrap();
                inner.write_page(leaf_pid, buf);
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub fn scan_prefix(&self, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let mut inner = self.inner.lock();
        let mut cur_pid = if prefix.is_empty() {
            inner.first_leaf
        } else {
            inner.find_leaf_page(prefix)?
        };
        let mut results = Vec::new();
        while cur_pid != 0 {
            let leaf = match inner.decode_node(cur_pid)? {
                DecodedNode::Leaf(l) => l,
                _ => break,
            };
            for (k, cell) in &leaf.entries {
                if k.as_slice() < prefix {
                    continue;
                }
                if !prefix.is_empty() && !k.starts_with(prefix) {
                    return Ok(results);
                }
                let val = inner.read_cell_value(cell)?;
                results.push((k.clone(), val));
            }
            cur_pid = leaf.next_leaf;
        }
        Ok(results)
    }

    pub fn flush(&mut self, sync: bool) -> Result<()> {
        self.inner.lock().flush(sync)
    }
}

impl Drop for DiskBTree {
    fn drop(&mut self) {
        let _ = self.inner.lock().flush(false);
    }
}
