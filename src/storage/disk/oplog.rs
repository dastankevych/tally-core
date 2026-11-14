use crate::error::{Result, TallyError};
use crate::types::{OpHeader, OpId, RawOp, StreamId, SubjectId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const FLAG_SCRUBBED: u8 = 0x01;
const RECORD_PREFIX_LEN: usize = 11; // CRC32 (4B) + HeaderLen (2B) + PayloadLen (4B) + Flags (1B)

#[derive(Clone, Debug, Serialize, Deserialize)]
struct IndexEntry {
    op_id: OpId,
    stream: StreamId,
    segment_id: u32,
    offset: u64,
    header_len: u16,
    payload_len: u32,
    scrubbed: bool,
    subject: Option<SubjectId>,
}

/// Segmented append-only operation log (`oplog/seg_XXXXXXXX.log` + `.idx`)
/// with CRC32 framing, header/payload separation, and in-place payload scrubbing.
pub struct SegmentedOpLog {
    dir: PathBuf,
    max_segment_bytes: u64,
    active_segment_id: u32,
    active_segment_size: u64,
    /// OpId -> IndexEntry
    by_id: BTreeMap<OpId, IndexEntry>,
    /// StreamId -> ordered OpIds
    by_stream: BTreeMap<StreamId, Vec<OpId>>,
    /// SubjectId -> OpIds holding sensitive payloads for that subject
    by_subject: BTreeMap<SubjectId, Vec<OpId>>,
    /// SegmentId -> OpIds residing in that segment (for compaction unlinking)
    by_segment: BTreeMap<u32, Vec<OpId>>,
}

impl SegmentedOpLog {
    pub fn open(dir: &Path, max_segment_bytes: u64) -> Result<Self> {
        fs::create_dir_all(dir)?;
        let mut segment_ids = Vec::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            if let Some(num_str) = name.strip_prefix("seg_").and_then(|s| s.strip_suffix(".log")) {
                if let Ok(seg_id) = num_str.parse::<u32>() {
                    segment_ids.push(seg_id);
                }
            }
        }
        segment_ids.sort_unstable();

        let mut oplog = Self {
            dir: dir.to_path_buf(),
            max_segment_bytes: max_segment_bytes.max(128),
            active_segment_id: *segment_ids.last().unwrap_or(&1),
            active_segment_size: 0,
            by_id: BTreeMap::new(),
            by_stream: BTreeMap::new(),
            by_subject: BTreeMap::new(),
            by_segment: BTreeMap::new(),
        };

        if segment_ids.is_empty() {
            oplog.ensure_segment_files(1)?;
        } else {
            for seg_id in &segment_ids {
                oplog.load_segment(*seg_id)?;
            }
            let active_log_path = oplog.log_path(oplog.active_segment_id);
            oplog.active_segment_size = fs::metadata(&active_log_path)?.len();
        }

        Ok(oplog)
    }

    fn log_path(&self, seg_id: u32) -> PathBuf {
        self.dir.join(format!("seg_{:08}.log", seg_id))
    }

    fn idx_path(&self, seg_id: u32) -> PathBuf {
        self.dir.join(format!("seg_{:08}.idx", seg_id))
    }

    fn ensure_segment_files(&self, seg_id: u32) -> Result<()> {
        let lp = self.log_path(seg_id);
        if !lp.exists() {
            File::create(&lp)?;
        }
        let ip = self.idx_path(seg_id);
        if !ip.exists() {
            File::create(&ip)?;
        }
        Ok(())
    }

    fn load_segment(&mut self, seg_id: u32) -> Result<()> {
        let lp = self.log_path(seg_id);
        let ip = self.idx_path(seg_id);
        if !ip.exists() {
            File::create(&ip)?;
        }

        // Scan and CRC32-verify all records in the segment log to build authoritative in-memory index.
        let data = fs::read(&lp)?;
        let mut offset = 0usize;
        let mut seg_entries = Vec::new();
        while offset < data.len() {
            if offset + RECORD_PREFIX_LEN > data.len() {
                return Err(TallyError::Corruption(format!(
                    "truncated record header in segment {}",
                    seg_id
                )));
            }
            let expected_crc = u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap());
            let header_len =
                u16::from_le_bytes(data[offset + 4..offset + 6].try_into().unwrap()) as usize;
            let payload_len =
                u32::from_le_bytes(data[offset + 6..offset + 10].try_into().unwrap()) as usize;
            let flags = data[offset + 10];

            let body_start = offset + RECORD_PREFIX_LEN;
            let total_body = header_len + payload_len;
            if body_start + total_body > data.len() {
                return Err(TallyError::Corruption(format!(
                    "truncated record body in segment {}",
                    seg_id
                )));
            }

            let crc = Self::compute_record_crc(
                header_len as u16,
                payload_len as u32,
                flags,
                &data[body_start..body_start + header_len],
                &data[body_start + header_len..body_start + total_body],
            );
            if crc != expected_crc {
                return Err(TallyError::Corruption(format!(
                    "CRC32 mismatch in segment {} at offset {}",
                    seg_id, offset
                )));
            }

            let header: OpHeader = bincode::deserialize(&data[body_start..body_start + header_len])
                .map_err(|e| TallyError::Corruption(e.to_string()))?;

            let entry = IndexEntry {
                op_id: header.id,
                stream: header.stream.clone(),
                segment_id: seg_id,
                offset: offset as u64,
                header_len: header_len as u16,
                payload_len: payload_len as u32,
                scrubbed: (flags & FLAG_SCRUBBED) != 0,
                subject: header.subject.clone(),
            };
            seg_entries.push(entry);
            offset += RECORD_PREFIX_LEN + total_body;
        }

        for entry in seg_entries {
            self.register_entry(entry);
        }
        Ok(())
    }

    fn compute_record_crc(
        header_len: u16,
        payload_len: u32,
        flags: u8,
        header_bytes: &[u8],
        payload_bytes: &[u8],
    ) -> u32 {
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(&header_len.to_le_bytes());
        hasher.update(&payload_len.to_le_bytes());
        hasher.update(&[flags]);
        hasher.update(header_bytes);
        hasher.update(payload_bytes);
        hasher.finalize()
    }

    fn register_entry(&mut self, entry: IndexEntry) {
        let op_id = entry.op_id;
        let stream = entry.stream.clone();
        let seg_id = entry.segment_id;
        if let Some(subj) = &entry.subject {
            self.by_subject.entry(subj.clone()).or_default().push(op_id);
        }
        self.by_stream.entry(stream).or_default().push(op_id);
        self.by_segment.entry(seg_id).or_default().push(op_id);
        self.by_id.insert(op_id, entry);
    }

    pub fn has_op(&self, op_id: &OpId) -> bool {
        self.by_id.contains_key(op_id)
    }

    pub fn append(&mut self, op: &RawOp, fsync: bool) -> Result<()> {
        if self.by_id.contains_key(&op.header.id) {
            return Ok(());
        }

        let header_bytes = bincode::serialize(&op.header)
            .map_err(|e| TallyError::Serialization(e.to_string()))?;
        let header_len: u16 = header_bytes
            .len()
            .try_into()
            .map_err(|_| TallyError::Serialization("OpHeader exceeds u16 max".into()))?;
        let payload_len: u32 = op
            .payload
            .len()
            .try_into()
            .map_err(|_| TallyError::Serialization("Payload exceeds u32 max".into()))?;
        let flags = if op.scrubbed { FLAG_SCRUBBED } else { 0 };
        let record_len = RECORD_PREFIX_LEN as u64 + header_len as u64 + payload_len as u64;

        // Rotate segment if current active segment is non-empty and exceeds max_segment_bytes
        if self.active_segment_size > 0
            && self.active_segment_size + record_len > self.max_segment_bytes
        {
            self.active_segment_id += 1;
            self.active_segment_size = 0;
            self.ensure_segment_files(self.active_segment_id)?;
        }

        let seg_id = self.active_segment_id;
        let offset = self.active_segment_size;
        let crc = Self::compute_record_crc(header_len, payload_len, flags, &header_bytes, &op.payload);

        let lp = self.log_path(seg_id);
        let mut log_file = OpenOptions::new().create(true).append(true).open(&lp)?;
        log_file.write_all(&crc.to_le_bytes())?;
        log_file.write_all(&header_len.to_le_bytes())?;
        log_file.write_all(&payload_len.to_le_bytes())?;
        log_file.write_all(&[flags])?;
        log_file.write_all(&header_bytes)?;
        log_file.write_all(&op.payload)?;
        log_file.flush()?;
        if fsync {
            log_file.sync_all()?;
        }

        self.active_segment_size += record_len;

        let entry = IndexEntry {
            op_id: op.header.id,
            stream: op.header.stream.clone(),
            segment_id: seg_id,
            offset,
            header_len,
            payload_len,
            scrubbed: op.scrubbed,
            subject: op.header.subject.clone(),
        };

        // Append compact entry to .idx file
        let idx_bytes =
            bincode::serialize(&entry).map_err(|e| TallyError::Serialization(e.to_string()))?;
        let mut idx_file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.idx_path(seg_id))?;
        idx_file.write_all(&(idx_bytes.len() as u32).to_le_bytes())?;
        idx_file.write_all(&idx_bytes)?;
        idx_file.flush()?;

        self.register_entry(entry);
        Ok(())
    }

    fn read_record_parts(&self, entry: &IndexEntry) -> Result<(OpHeader, Vec<u8>, bool)> {
        let lp = self.log_path(entry.segment_id);
        let mut f = File::open(&lp)?;
        f.seek(SeekFrom::Start(entry.offset))?;

        let mut prefix = [0u8; RECORD_PREFIX_LEN];
        f.read_exact(&mut prefix)?;
        let expected_crc = u32::from_le_bytes(prefix[0..4].try_into().unwrap());
        let header_len = u16::from_le_bytes(prefix[4..6].try_into().unwrap());
        let payload_len = u32::from_le_bytes(prefix[6..10].try_into().unwrap());
        let flags = prefix[10];

        let mut header_bytes = vec![0u8; header_len as usize];
        f.read_exact(&mut header_bytes)?;
        let mut payload_bytes = vec![0u8; payload_len as usize];
        f.read_exact(&mut payload_bytes)?;

        let crc =
            Self::compute_record_crc(header_len, payload_len, flags, &header_bytes, &payload_bytes);
        if crc != expected_crc {
            return Err(TallyError::Corruption(format!(
                "CRC32 mismatch reading op {} in segment {}",
                entry.op_id, entry.segment_id
            )));
        }

        let header: OpHeader = bincode::deserialize(&header_bytes)
            .map_err(|e| TallyError::Corruption(e.to_string()))?;
        Ok((header, payload_bytes, (flags & FLAG_SCRUBBED) != 0))
    }

    pub fn get_op(&self, op_id: &OpId) -> Result<Option<RawOp>> {
        let Some(entry) = self.by_id.get(op_id) else {
            return Ok(None);
        };
        let (header, payload, scrubbed) = self.read_record_parts(entry)?;
        Ok(Some(RawOp {
            header,
            payload,
            scrubbed,
        }))
    }

    pub fn get_header(&self, op_id: &OpId) -> Result<Option<OpHeader>> {
        let Some(entry) = self.by_id.get(op_id) else {
            return Ok(None);
        };
        // Header-only read: skips reading PayloadBytes when checking graph deps!
        let lp = self.log_path(entry.segment_id);
        let mut f = File::open(&lp)?;
        f.seek(SeekFrom::Start(entry.offset + RECORD_PREFIX_LEN as u64))?;
        let mut header_bytes = vec![0u8; entry.header_len as usize];
        f.read_exact(&mut header_bytes)?;
        let header: OpHeader = bincode::deserialize(&header_bytes)
            .map_err(|e| TallyError::Corruption(e.to_string()))?;
        Ok(Some(header))
    }

    pub fn scan_stream(&self, stream: &StreamId, after_seq: u64) -> Result<Vec<RawOp>> {
        let Some(ids) = self.by_stream.get(stream) else {
            return Ok(Vec::new());
        };
        let start = after_seq as usize;
        if start >= ids.len() {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(ids.len() - start);
        for id in &ids[start..] {
            if let Some(op) = self.get_op(id)? {
                out.push(op);
            }
        }
        Ok(out)
    }

    pub fn scan_stream_headers(&self, stream: &StreamId) -> Result<Vec<OpHeader>> {
        let Some(ids) = self.by_stream.get(stream) else {
            return Ok(Vec::new());
        };
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(h) = self.get_header(id)? {
                out.push(h);
            }
        }
        Ok(out)
    }

    /// Physically zeroes `PayloadBytes` on disk in-place for all operations tagged with `subject`,
    /// updating CRC32 and `FLAG_SCRUBBED` while leaving `OpHeader` (and `payload_hash` / `sig`) intact!
    pub fn scrub_subject(&mut self, subject: &SubjectId) -> Result<usize> {
        let Some(op_ids) = self.by_subject.get(subject).cloned() else {
            return Ok(0);
        };
        let mut scrubbed_count = 0usize;
        for op_id in op_ids {
            let Some(entry) = self.by_id.get(&op_id).cloned() else {
                continue;
            };
            if entry.scrubbed {
                continue;
            }
            let lp = self.log_path(entry.segment_id);
            let mut f = OpenOptions::new().read(true).write(true).open(&lp)?;
            f.seek(SeekFrom::Start(entry.offset + RECORD_PREFIX_LEN as u64))?;
            let mut header_bytes = vec![0u8; entry.header_len as usize];
            f.read_exact(&mut header_bytes)?;

            let zero_payload = vec![0u8; entry.payload_len as usize];
            let new_flags = FLAG_SCRUBBED;
            let new_crc = Self::compute_record_crc(
                entry.header_len,
                entry.payload_len,
                new_flags,
                &header_bytes,
                &zero_payload,
            );

            // Overwrite CRC32, Flags, and PayloadBytes in place
            f.seek(SeekFrom::Start(entry.offset))?;
            f.write_all(&new_crc.to_le_bytes())?;
            f.seek(SeekFrom::Start(entry.offset + 10))?;
            f.write_all(&[new_flags])?;
            f.seek(SeekFrom::Start(
                entry.offset + RECORD_PREFIX_LEN as u64 + entry.header_len as u64,
            ))?;
            f.write_all(&zero_payload)?;
            f.sync_all()?;

            if let Some(mut_entry) = self.by_id.get_mut(&op_id) {
                mut_entry.scrubbed = true;
            }
            scrubbed_count += 1;
        }
        Ok(scrubbed_count)
    }

    /// Unlinks sealed segment files whose operations belong strictly to `covered_ops`
    /// (never unlinks a segment containing ops from other streams or post-snapshot ops).
    /// Returns `(ops_removed_from_log, segments_unlinked)`.
    pub fn compact_and_unlink(
        &mut self,
        stream: &StreamId,
        covered_ops: &BTreeSet<OpId>,
    ) -> Result<usize> {
        let mut segments_to_unlink = Vec::new();
        for (&seg_id, op_ids) in &self.by_segment {
            if seg_id == self.active_segment_id {
                // Active segment rotation is handled explicitly below
                continue;
            }
            if !op_ids.is_empty() && op_ids.iter().all(|id| covered_ops.contains(id)) {
                segments_to_unlink.push(seg_id);
            }
        }

        // If active segment itself only contains covered ops and we want to reclaim disk space:
        if let Some(active_ops) = self.by_segment.get(&self.active_segment_id) {
            if !active_ops.is_empty() && active_ops.iter().all(|id| covered_ops.contains(id)) {
                let old_active = self.active_segment_id;
                if !segments_to_unlink.contains(&old_active) {
                    self.active_segment_id += 1;
                    self.active_segment_size = 0;
                    self.ensure_segment_files(self.active_segment_id)?;
                    segments_to_unlink.push(old_active);
                }
            }
        }

        let mut unlinked = 0usize;
        for seg_id in segments_to_unlink {
            if let Some(op_ids) = self.by_segment.remove(&seg_id) {
                for id in op_ids {
                    self.by_id.remove(&id);
                }
            }
            let lp = self.log_path(seg_id);
            if lp.exists() {
                fs::remove_file(&lp)?;
            }
            let ip = self.idx_path(seg_id);
            if ip.exists() {
                fs::remove_file(&ip)?;
            }
            unlinked += 1;
        }

        if let Some(order) = self.by_stream.get_mut(stream) {
            order.retain(|id| self.by_id.contains_key(id));
        }

        Ok(unlinked)
    }
}
