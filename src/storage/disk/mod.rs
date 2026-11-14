pub mod btree;
pub mod compactor;
pub mod fts;
pub mod lock;
pub mod oplog;
pub mod wal;

use crate::auth::UcanToken;
use crate::contract::{ContractDef, MutationPayload};
use crate::crdt::ProjectedRow;
use crate::error::{Result, TallyError};
use crate::lens::{LensRegistry, SchemaLens};
use crate::storage::disk::btree::DiskBTree;
use crate::storage::disk::compactor::Compactor;
use crate::storage::disk::fts::LocalFtsEngine;
use crate::storage::disk::lock::ProcessLock;
use crate::storage::disk::oplog::SegmentedOpLog;
use crate::storage::disk::wal::WriteAheadLog;
use crate::storage::projection::{
    canonical_dump_rows, extract_row_fts_text, fold_data_op_into_row, is_op_proof_revoked,
    scrub_row_sensitive,
};
use crate::storage::{SnapshotBundle, SnapshotMeta, StorageBackend, StorageWriteBatch};
use crate::types::{
    Cid, ContractRef, DidKey, Frontier, OpHeader, OpId, OpKind, RawOp, StreamId, SubjectId,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Configuration options for `DiskStorage`.
#[derive(Clone, Debug)]
pub struct DiskStorageConfig {
    /// Maximum size in bytes of a single OpLog segment before rotation (default: 16 MB).
    pub max_segment_bytes: u64,
    /// Whether to `fsync` WAL and segment writes on commit.
    pub fsync_on_commit: bool,
    /// Capacity of the in-memory page cache for on-disk B+Tree pages.
    pub page_cache_capacity: usize,
}

impl Default for DiskStorageConfig {
    fn default() -> Self {
        Self {
            max_segment_bytes: 16 * 1024 * 1024,
            fsync_on_commit: true,
            page_cache_capacity: 1024,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Manifest {
    format_version: u32,
    engine: String,
}

/// Custom on-disk storage engine implementing `StorageBackend` without SQLite or external DBMS.
pub struct DiskStorage {
    root: PathBuf,
    config: DiskStorageConfig,
    _lock: ProcessLock,
    wal: WriteAheadLog,
    oplog: SegmentedOpLog,
    sys_meta: DiskBTree,
    proj_trees: BTreeMap<StreamId, DiskBTree>,
    fts_engines: BTreeMap<StreamId, LocalFtsEngine>,
}

impl DiskStorage {
    /// Opens or initializes a `DiskStorage` directory with exclusive process lock, WAL recovery,
    /// segmented OpLog, B+Tree StateStore, and FTS index.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_with_config(path, DiskStorageConfig::default())
    }

    pub fn open_with_config(path: impl AsRef<Path>, config: DiskStorageConfig) -> Result<Self> {
        let root = path.as_ref().to_path_buf();
        fs::create_dir_all(&root)?;

        // Acquire exclusive advisory process lock (`LOCK`)
        let lock = ProcessLock::acquire(&root.join("LOCK"))?;

        // Ensure directory hierarchy exists
        let wal_dir = root.join("wal");
        let oplog_dir = root.join("oplog");
        let state_dir = root.join("state");
        let fts_dir = root.join("fts");
        let snapshots_dir = root.join("snapshots");

        fs::create_dir_all(&wal_dir)?;
        fs::create_dir_all(&oplog_dir)?;
        fs::create_dir_all(&state_dir)?;
        fs::create_dir_all(&fts_dir)?;
        fs::create_dir_all(&snapshots_dir)?;

        let manifest_path = root.join("MANIFEST");
        if !manifest_path.exists() {
            let manifest = Manifest {
                format_version: 1,
                engine: "tally-disk-v1".into(),
            };
            let bytes = serde_json::to_vec_pretty(&manifest)
                .map_err(|e| TallyError::Serialization(e.to_string()))?;
            fs::write(&manifest_path, bytes)?;
        }

        let wal_path = wal_dir.join("current.wal");
        let recovered_wal = WriteAheadLog::recover_if_present(&wal_path)?;
        let wal = WriteAheadLog::new(wal_path);

        let oplog = SegmentedOpLog::open(&oplog_dir, config.max_segment_bytes)?;
        let sys_meta = DiskBTree::open(&state_dir.join("sys_meta.bt"), config.page_cache_capacity)?;

        let mut storage = Self {
            root,
            config,
            _lock: lock,
            wal,
            oplog,
            sys_meta,
            proj_trees: BTreeMap::new(),
            fts_engines: BTreeMap::new(),
        };

        // Replay any valid complete WAL batches that were not yet cleared before crash
        if !recovered_wal.is_empty() {
            for raw_batch in recovered_wal {
                let batch: StorageWriteBatch = bincode::deserialize(&raw_batch)
                    .map_err(|e| TallyError::Corruption(e.to_string()))?;
                storage.apply_batch_internal(batch)?;
            }
            storage.wal.clear(storage.config.fsync_on_commit)?;
        }

        Ok(storage)
    }

    pub fn root_path(&self) -> &Path {
        &self.root
    }

    pub fn config(&self) -> &DiskStorageConfig {
        &self.config
    }

    fn proj_path(&self, stream: &StreamId) -> PathBuf {
        self.root
            .join("state")
            .join(format!("proj_{}.bt", Compactor::stream_sanitized(stream)))
    }

    fn fts_path(&self, stream: &StreamId) -> PathBuf {
        self.root
            .join("fts")
            .join(format!("fts_{}.inv", Compactor::stream_sanitized(stream)))
    }

    fn get_or_open_proj(&mut self, stream: &StreamId) -> Result<&mut DiskBTree> {
        if !self.proj_trees.contains_key(stream) {
            let path = self.proj_path(stream);
            let bt = DiskBTree::open(&path, self.config.page_cache_capacity)?;
            self.proj_trees.insert(stream.clone(), bt);
        }
        Ok(self.proj_trees.get_mut(stream).unwrap())
    }

    fn get_or_open_fts(&mut self, stream: &StreamId) -> Result<&mut LocalFtsEngine> {
        if !self.fts_engines.contains_key(stream) {
            let path = self.fts_path(stream);
            let fts = LocalFtsEngine::open(&path)?;
            self.fts_engines.insert(stream.clone(), fts);
        }
        Ok(self.fts_engines.get_mut(stream).unwrap())
    }

    fn row_key(table: &str, pk: &str) -> Vec<u8> {
        let mut k = Vec::with_capacity(4 + table.len() + 1 + pk.len());
        k.extend_from_slice(b"row:");
        k.extend_from_slice(table.as_bytes());
        k.push(0);
        k.extend_from_slice(pk.as_bytes());
        k
    }

    fn table_prefix(table: &str) -> Vec<u8> {
        let mut k = Vec::with_capacity(4 + table.len() + 1);
        k.extend_from_slice(b"row:");
        k.extend_from_slice(table.as_bytes());
        k.push(0);
        k
    }

    fn meta_heads_key(stream: &StreamId) -> Vec<u8> {
        format!("heads:{}", stream.as_str()).into_bytes()
    }

    fn meta_contract_key(cref: &ContractRef) -> Vec<u8> {
        format!("contract:{}@{}", cref.name, cref.version).into_bytes()
    }

    fn meta_active_contract_key(stream: &StreamId) -> Vec<u8> {
        format!("active_contract:{}", stream.as_str()).into_bytes()
    }

    fn meta_ucan_key(cid: &Cid) -> Vec<u8> {
        format!("ucan:{}", cid.to_hex()).into_bytes()
    }

    fn meta_revoked_key(cid: &Cid) -> Vec<u8> {
        format!("revoked:{}", cid.to_hex()).into_bytes()
    }

    fn meta_root_key(stream: &StreamId) -> Vec<u8> {
        format!("root:{}", stream.as_str()).into_bytes()
    }

    fn meta_lens_key(src: &ContractRef, dst: &ContractRef) -> Vec<u8> {
        format!("lens:{}->{}", src, dst).into_bytes()
    }

    fn meta_snap_covered_key(stream: &StreamId) -> Vec<u8> {
        format!("snap_covered:{}", stream.as_str()).into_bytes()
    }

    fn meta_subject_key(subject: &SubjectId) -> Vec<u8> {
        format!("subj_key:{}", subject.0.as_str()).into_bytes()
    }

    fn load_snap_covered(&self, stream: &StreamId) -> Result<BTreeSet<OpId>> {
        match self.sys_meta.get(&Self::meta_snap_covered_key(stream))? {
            Some(bytes) => bincode::deserialize(&bytes)
                .map_err(|e| TallyError::Corruption(e.to_string())),
            None => Ok(BTreeSet::new()),
        }
    }

    fn apply_batch_internal(&mut self, batch: StorageWriteBatch) -> Result<()> {
        let fsync = self.config.fsync_on_commit;

        for op in &batch.ops_to_append {
            self.oplog.append(op, fsync)?;
        }

        for (stream, heads) in &batch.new_heads {
            let bytes =
                bincode::serialize(heads).map_err(|e| TallyError::Serialization(e.to_string()))?;
            self.sys_meta.put(&Self::meta_heads_key(stream), &bytes)?;
        }

        for (stream, contract) in &batch.contracts_to_install {
            let cbytes = bincode::serialize(contract)
                .map_err(|e| TallyError::Serialization(e.to_string()))?;
            self.sys_meta
                .put(&Self::meta_contract_key(&contract.contract_ref), &cbytes)?;
            let ref_bytes = bincode::serialize(&contract.contract_ref)
                .map_err(|e| TallyError::Serialization(e.to_string()))?;
            self.sys_meta
                .put(&Self::meta_active_contract_key(stream), &ref_bytes)?;
        }

        for ucan in &batch.ucans_to_store {
            let bytes =
                bincode::serialize(ucan).map_err(|e| TallyError::Serialization(e.to_string()))?;
            self.sys_meta.put(&Self::meta_ucan_key(&ucan.cid), &bytes)?;
        }

        for cid in &batch.revocations_to_add {
            self.sys_meta.put(&Self::meta_revoked_key(cid), &[1u8])?;
        }

        for (stream, root) in &batch.stream_roots {
            let key = Self::meta_root_key(stream);
            if self.sys_meta.get(&key)?.is_none() {
                let bytes = bincode::serialize(root)
                    .map_err(|e| TallyError::Serialization(e.to_string()))?;
                self.sys_meta.put(&key, &bytes)?;
            }
        }

        for lens in &batch.lenses_to_store {
            let key = Self::meta_lens_key(&lens.source, &lens.target);
            let bytes =
                bincode::serialize(lens).map_err(|e| TallyError::Serialization(e.to_string()))?;
            self.sys_meta.put(&key, &bytes)?;
        }

        for (subject, key_bytes) in &batch.subject_keys_to_put {
            self.sys_meta
                .put(&Self::meta_subject_key(subject), key_bytes)?;
        }

        self.sys_meta.flush(fsync)?;

        let mut touched_streams = BTreeSet::new();
        for ((stream, table, pk), row) in &batch.row_updates {
            let key = Self::row_key(table, pk);
            let bytes =
                bincode::serialize(row).map_err(|e| TallyError::Serialization(e.to_string()))?;
            let bt = self.get_or_open_proj(stream)?;
            bt.put(&key, &bytes)?;
            touched_streams.insert(stream.clone());
        }
        for stream in &touched_streams {
            if let Some(bt) = self.proj_trees.get_mut(stream) {
                bt.flush(fsync)?;
            }
        }

        let mut touched_fts = BTreeSet::new();
        for ((stream, table, pk), text) in &batch.fts_updates {
            let fts = self.get_or_open_fts(stream)?;
            fts.index_document(table, pk, text)?;
            touched_fts.insert(stream.clone());
        }
        if fsync {
            for stream in &touched_fts {
                if let Some(fts) = self.fts_engines.get_mut(stream) {
                    fts.flush()?;
                }
            }
        }

        Ok(())
    }
}

impl StorageBackend for DiskStorage {
    fn has_op(&self, op_id: &OpId) -> Result<bool> {
        if self.oplog.has_op(op_id) {
            return Ok(true);
        }
        for (_, val) in self.sys_meta.scan_prefix(b"snap_covered:")? {
            let covered: BTreeSet<OpId> =
                bincode::deserialize(&val).map_err(|e| TallyError::Corruption(e.to_string()))?;
            if covered.contains(op_id) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn get_op(&self, op_id: &OpId) -> Result<Option<RawOp>> {
        self.oplog.get_op(op_id)
    }

    fn get_op_header(&self, op_id: &OpId) -> Result<Option<OpHeader>> {
        self.oplog.get_header(op_id)
    }

    fn scan_stream_ops(&self, stream: &StreamId, after_seq: u64) -> Result<Vec<RawOp>> {
        self.oplog.scan_stream(stream, after_seq)
    }

    fn scan_stream_headers(&self, stream: &StreamId) -> Result<Vec<OpHeader>> {
        self.oplog.scan_stream_headers(stream)
    }

    fn get_heads(&self, stream: &StreamId) -> Result<Frontier> {
        match self.sys_meta.get(&Self::meta_heads_key(stream))? {
            Some(bytes) => bincode::deserialize(&bytes)
                .map_err(|e| TallyError::Corruption(e.to_string())),
            None => Ok(BTreeSet::new()),
        }
    }

    fn is_revoked(&self, proof_cid: &Cid) -> Result<bool> {
        Ok(self.sys_meta.get(&Self::meta_revoked_key(proof_cid))?.is_some())
    }

    fn get_all_revocations(&self) -> Result<BTreeSet<Cid>> {
        let mut set = BTreeSet::new();
        for (k, _) in self.sys_meta.scan_prefix(b"revoked:")? {
            if let Ok(s) = std::str::from_utf8(&k) {
                if let Some(hex_str) = s.strip_prefix("revoked:") {
                    if let Ok(cid) = OpId::from_hex(hex_str) {
                        set.insert(cid);
                    }
                }
            }
        }
        Ok(set)
    }

    fn get_ucan(&self, cid: &Cid) -> Result<Option<UcanToken>> {
        match self.sys_meta.get(&Self::meta_ucan_key(cid))? {
            Some(bytes) => Ok(Some(
                bincode::deserialize(&bytes)
                    .map_err(|e| TallyError::Corruption(e.to_string()))?,
            )),
            None => Ok(None),
        }
    }

    fn get_stream_root(&self, stream: &StreamId) -> Result<Option<DidKey>> {
        match self.sys_meta.get(&Self::meta_root_key(stream))? {
            Some(bytes) => Ok(Some(
                bincode::deserialize(&bytes)
                    .map_err(|e| TallyError::Corruption(e.to_string()))?,
            )),
            None => Ok(None),
        }
    }

    fn get_contract(&self, contract_ref: &ContractRef) -> Result<Option<ContractDef>> {
        match self.sys_meta.get(&Self::meta_contract_key(contract_ref))? {
            Some(bytes) => Ok(Some(
                bincode::deserialize(&bytes)
                    .map_err(|e| TallyError::Corruption(e.to_string()))?,
            )),
            None => Ok(None),
        }
    }

    fn get_active_contract(&self, stream: &StreamId) -> Result<Option<ContractDef>> {
        match self
            .sys_meta
            .get(&Self::meta_active_contract_key(stream))?
        {
            Some(bytes) => {
                let cref: ContractRef = bincode::deserialize(&bytes)
                    .map_err(|e| TallyError::Corruption(e.to_string()))?;
                self.get_contract(&cref)
            }
            None => Ok(None),
        }
    }

    fn get_lenses(&self) -> Result<Vec<SchemaLens>> {
        let mut lenses = Vec::new();
        for (_, v) in self.sys_meta.scan_prefix(b"lens:")? {
            let l: SchemaLens =
                bincode::deserialize(&v).map_err(|e| TallyError::Corruption(e.to_string()))?;
            lenses.push(l);
        }
        Ok(lenses)
    }

    fn apply_batch(&mut self, batch: StorageWriteBatch) -> Result<()> {
        // Step 1: Durably write batch to WAL before modifying OpLog / B+Tree / FTS
        let wal_bytes =
            bincode::serialize(&batch).map_err(|e| TallyError::Serialization(e.to_string()))?;
        self.wal.append_entry(&wal_bytes, self.config.fsync_on_commit)?;

        // Step 2: Apply mutations to OpLog, StateStore (DiskBTree), and FTS
        self.apply_batch_internal(batch)?;

        // Step 3: Clear WAL after checkpoint
        self.wal.clear(self.config.fsync_on_commit)?;
        Ok(())
    }

    fn get_row(&self, stream: &StreamId, table: &str, pk: &[u8]) -> Result<Option<ProjectedRow>> {
        let path = self.proj_path(stream);
        if !path.exists() {
            return Ok(None);
        }
        let pk_str = String::from_utf8_lossy(pk);
        let key = Self::row_key(table, &pk_str);

        let raw_opt = if let Some(bt) = self.proj_trees.get(stream) {
            bt.get(&key)?
        } else {
            let bt = DiskBTree::open(&path, self.config.page_cache_capacity)?;
            bt.get(&key)?
        };

        match raw_opt {
            Some(bytes) => Ok(Some(
                bincode::deserialize(&bytes)
                    .map_err(|e| TallyError::Corruption(e.to_string()))?,
            )),
            None => Ok(None),
        }
    }

    fn scan_table(&self, stream: &StreamId, table: &str) -> Result<Vec<ProjectedRow>> {
        let path = self.proj_path(stream);
        if !path.exists() {
            return Ok(Vec::new());
        }
        let prefix = Self::table_prefix(table);
        let pairs = if let Some(bt) = self.proj_trees.get(stream) {
            bt.scan_prefix(&prefix)?
        } else {
            let bt = DiskBTree::open(&path, self.config.page_cache_capacity)?;
            bt.scan_prefix(&prefix)?
        };
        let mut out = Vec::with_capacity(pairs.len());
        for (_, v) in pairs {
            let row: ProjectedRow =
                bincode::deserialize(&v).map_err(|e| TallyError::Corruption(e.to_string()))?;
            out.push(row);
        }
        Ok(out)
    }

    fn search_fts(
        &self,
        stream: &StreamId,
        table: &str,
        query: &str,
        limit: usize,
    ) -> Result<Vec<ProjectedRow>> {
        let pks = if let Some(fts) = self.fts_engines.get(stream) {
            fts.search(table, query, limit)?
        } else {
            let fpath = self.fts_path(stream);
            if !fpath.exists() {
                return Ok(Vec::new());
            }
            let fts = LocalFtsEngine::open(&fpath)?;
            fts.search(table, query, limit)?
        };
        let mut out = Vec::with_capacity(pks.len());
        for pk in pks {
            if let Some(row) = self.get_row(stream, table, pk.as_bytes())? {
                out.push(row);
            }
        }
        Ok(out)
    }

    fn dump_projection_bytes(&self, stream: &StreamId) -> Result<Vec<u8>> {
        let path = self.proj_path(stream);
        if !path.exists() {
            return canonical_dump_rows(std::iter::empty());
        }
        let pairs = if let Some(bt) = self.proj_trees.get(stream) {
            bt.scan_prefix(b"row:")?
        } else {
            let bt = DiskBTree::open(&path, self.config.page_cache_capacity)?;
            bt.scan_prefix(b"row:")?
        };
        let mut rows = Vec::with_capacity(pairs.len());
        for (_, v) in pairs {
            let row: ProjectedRow =
                bincode::deserialize(&v).map_err(|e| TallyError::Corruption(e.to_string()))?;
            rows.push(row);
        }
        canonical_dump_rows(rows.iter())
    }

    fn rebuild_projections(&mut self, stream: &StreamId) -> Result<()> {
        // Drop cached handles and physically delete proj_<stream>.bt and fts_<stream>.inv
        self.proj_trees.remove(stream);
        self.fts_engines.remove(stream);

        let proj_file = self.proj_path(stream);
        if proj_file.exists() {
            fs::remove_file(&proj_file)?;
        }
        let fts_file = self.fts_path(stream);
        if fts_file.exists() {
            fs::remove_file(&fts_file)?;
        }

        // Open fresh projection & FTS files
        let _ = self.get_or_open_proj(stream)?;
        let _ = self.get_or_open_fts(stream)?;

        let active_contract = self.get_active_contract(stream)?;
        let mut lenses = LensRegistry::new();
        for l in self.get_lenses()? {
            lenses.register(l);
        }

        // Restore snapshot baseline if one exists on disk
        let mut covered_ops = BTreeSet::new();
        let mut rows_map: BTreeMap<(String, String), ProjectedRow> = BTreeMap::new();
        if let Some(bundle) = Compactor::load_latest_snapshot(&self.root.join("snapshots"), stream)? {
            for ((table, pk), row) in bundle.rows {
                rows_map.insert((table, pk), row);
            }
            covered_ops = bundle.covered_ops;
        }

        if let Some(contract) = active_contract {
            let ops = self.oplog.scan_stream(stream, 0)?;
            for op in ops {
                if covered_ops.contains(&op.header.id) {
                    continue;
                }
                if !matches!(op.header.kind, OpKind::Data(_)) {
                    continue;
                }
                if is_op_proof_revoked(
                    &op.header.proof,
                    |cid| self.get_ucan(cid),
                    |cid| self.is_revoked(cid),
                )? {
                    continue;
                }
                if op.scrubbed {
                    continue;
                }

                let raw_payload: MutationPayload = bincode::deserialize(&op.payload)
                    .map_err(|e| TallyError::Serialization(e.to_string()))?;
                let target_table = if op.header.contract != contract.contract_ref {
                    let (_, conv) = lenses.convert(
                        &op.header.contract,
                        &contract.contract_ref,
                        match &op.header.kind {
                            OpKind::Data(k) => k,
                            _ => "",
                        },
                        &raw_payload,
                    )?;
                    conv.table
                } else {
                    raw_payload.table.clone()
                };

                let row_key = (target_table, raw_payload.pk.clone());
                let existing = rows_map.get(&row_key).cloned();
                let updated = fold_data_op_into_row(
                    existing,
                    &op,
                    &contract,
                    &lenses,
                    |id| self.oplog.get_header(id),
                )?;
                rows_map.insert(row_key, updated);
            }

            // Write rebuilt rows to B+Tree and FTS index
            let fsync = self.config.fsync_on_commit;
            let mut fts_items = Vec::new();
            {
                let bt = self.get_or_open_proj(stream)?;
                for ((table, pk), row) in &rows_map {
                    let key = Self::row_key(table, pk);
                    let bytes = bincode::serialize(row)
                        .map_err(|e| TallyError::Serialization(e.to_string()))?;
                    bt.put(&key, &bytes)?;
                    let fts_text = extract_row_fts_text(row, &contract);
                    if !fts_text.is_empty() {
                        fts_items.push((table.clone(), pk.clone(), fts_text));
                    }
                }
                bt.flush(fsync)?;
            }
            let fts = self.get_or_open_fts(stream)?;
            for (table, pk, text) in fts_items {
                fts.index_document(&table, &pk, &text)?;
            }
            fts.flush()?;
        }

        Ok(())
    }

    fn scrub_subject_payloads(&mut self, subject: &SubjectId) -> Result<usize> {
        let scrubbed_count = self.oplog.scrub_subject(subject)?;

        // Find all projection streams and scrub sensitive fields for matching rows
        let mut streams_to_check = Vec::new();
        for (k, _) in self.sys_meta.scan_prefix(b"active_contract:")? {
            if let Ok(s) = std::str::from_utf8(&k) {
                if let Some(sname) = s.strip_prefix("active_contract:") {
                    streams_to_check.push(StreamId::new(sname));
                }
            }
        }

        let fsync = self.config.fsync_on_commit;
        for stream in streams_to_check {
            let Some(contract) = self.get_active_contract(&stream)? else {
                continue;
            };
            let proj_file = self.proj_path(&stream);
            if !proj_file.exists() {
                continue;
            }
            let bt = self.get_or_open_proj(&stream)?;
            let pairs = bt.scan_prefix(b"row:")?;
            let mut updates = Vec::new();
            for (k, v) in pairs {
                let mut row: ProjectedRow = bincode::deserialize(&v)
                    .map_err(|e| TallyError::Corruption(e.to_string()))?;
                if row.subject.as_ref() == Some(subject) {
                    scrub_row_sensitive(&mut row, &contract);
                    let encoded = bincode::serialize(&row)
                        .map_err(|e| TallyError::Serialization(e.to_string()))?;
                    updates.push((k, encoded));
                }
            }
            for (k, encoded) in updates {
                bt.put(&k, &encoded)?;
            }
            bt.flush(fsync)?;
        }

        let skey = Self::meta_subject_key(subject);
        if self.sys_meta.get(&skey)?.is_some() {
            self.sys_meta.put(&skey, &[0u8; 32])?;
            self.sys_meta.delete(&skey)?;
            self.sys_meta.flush(true)?;
        }

        Ok(scrubbed_count)
    }

    fn load_subject_keys(&self) -> Result<BTreeMap<SubjectId, [u8; 32]>> {
        let mut out = BTreeMap::new();
        for (k, v) in self.sys_meta.scan_prefix(b"subj_key:")? {
            if v.len() == 32 {
                if let Ok(s) = std::str::from_utf8(&k) {
                    if let Some(subj_str) = s.strip_prefix("subj_key:") {
                        let mut key = [0u8; 32];
                        key.copy_from_slice(&v);
                        out.insert(SubjectId::new(subj_str), key);
                    }
                }
            }
        }
        Ok(out)
    }

    fn compact_stream(
        &mut self,
        stream: &StreamId,
        stable_frontier: &Frontier,
    ) -> Result<SnapshotMeta> {
        let mut covered_ops = self.load_snap_covered(stream)?;
        let headers = self.oplog.scan_stream_headers(stream)?;
        for h in &headers {
            covered_ops.insert(h.id);
        }

        let mut rows_map = BTreeMap::new();
        for (k, v) in {
            let path = self.proj_path(stream);
            if path.exists() {
                let bt = self.get_or_open_proj(stream)?;
                bt.scan_prefix(b"row:")?
            } else {
                Vec::new()
            }
        } {
            let _ = k;
            let row: ProjectedRow =
                bincode::deserialize(&v).map_err(|e| TallyError::Corruption(e.to_string()))?;
            rows_map.insert((row.table.clone(), row.pk.clone()), row);
        }

        let proj_bytes = self.dump_projection_bytes(stream)?;
        let proj_hash = *blake3::hash(&proj_bytes).as_bytes();
        let snap_id = OpId(proj_hash);

        let mut contracts = Vec::new();
        for (_, v) in self.sys_meta.scan_prefix(b"contract:")? {
            let c: ContractDef =
                bincode::deserialize(&v).map_err(|e| TallyError::Corruption(e.to_string()))?;
            contracts.push(c);
        }
        let mut ucans = Vec::new();
        for (_, v) in self.sys_meta.scan_prefix(b"ucan:")? {
            let u: UcanToken =
                bincode::deserialize(&v).map_err(|e| TallyError::Corruption(e.to_string()))?;
            ucans.push(u);
        }
        let revocations = self.get_all_revocations()?;
        let lenses = self.get_lenses()?;
        let stream_root = self.get_stream_root(stream)?;

        // Unlink sealed segments from oplog
        let unlinked = self.oplog.compact_and_unlink(stream, &covered_ops)?;

        let meta = SnapshotMeta {
            snapshot_id: snap_id,
            stream: stream.clone(),
            frontier: stable_frontier.clone(),
            projection_hash: proj_hash,
            ops_covered: covered_ops.len(),
            segments_unlinked: unlinked,
        };

        let bundle = SnapshotBundle {
            meta: meta.clone(),
            stream_root,
            contracts,
            ucans,
            revocations,
            lenses,
            rows: rows_map,
            covered_ops: covered_ops.clone(),
        };

        Compactor::write_snapshot(&self.root.join("snapshots"), &bundle)?;

        // Persist updated covered_ops in sys_meta
        let cov_bytes = bincode::serialize(&covered_ops)
            .map_err(|e| TallyError::Serialization(e.to_string()))?;
        self.sys_meta
            .put(&Self::meta_snap_covered_key(stream), &cov_bytes)?;
        self.sys_meta.flush(self.config.fsync_on_commit)?;

        Ok(meta)
    }

    fn export_snapshot(&self, stream: &StreamId) -> Result<Option<SnapshotBundle>> {
        Compactor::load_latest_snapshot(&self.root.join("snapshots"), stream)
    }

    fn install_snapshot(&mut self, bundle: SnapshotBundle) -> Result<()> {
        let stream = bundle.meta.stream.clone();
        let fsync = self.config.fsync_on_commit;

        // Write snapshot file to disk
        Compactor::write_snapshot(&self.root.join("snapshots"), &bundle)?;

        // Persist metadata in sys_meta.bt
        if let Some(root) = &bundle.stream_root {
            let bytes =
                bincode::serialize(root).map_err(|e| TallyError::Serialization(e.to_string()))?;
            self.sys_meta.put(&Self::meta_root_key(&stream), &bytes)?;
        }
        for c in &bundle.contracts {
            let cbytes =
                bincode::serialize(c).map_err(|e| TallyError::Serialization(e.to_string()))?;
            self.sys_meta
                .put(&Self::meta_contract_key(&c.contract_ref), &cbytes)?;
            let rbytes = bincode::serialize(&c.contract_ref)
                .map_err(|e| TallyError::Serialization(e.to_string()))?;
            self.sys_meta
                .put(&Self::meta_active_contract_key(&stream), &rbytes)?;
        }
        for u in &bundle.ucans {
            let ubytes =
                bincode::serialize(u).map_err(|e| TallyError::Serialization(e.to_string()))?;
            self.sys_meta.put(&Self::meta_ucan_key(&u.cid), &ubytes)?;
        }
        for r in &bundle.revocations {
            self.sys_meta.put(&Self::meta_revoked_key(r), &[1u8])?;
        }
        for l in &bundle.lenses {
            let lbytes =
                bincode::serialize(l).map_err(|e| TallyError::Serialization(e.to_string()))?;
            self.sys_meta
                .put(&Self::meta_lens_key(&l.source, &l.target), &lbytes)?;
        }
        let hbytes = bincode::serialize(&bundle.meta.frontier)
            .map_err(|e| TallyError::Serialization(e.to_string()))?;
        self.sys_meta.put(&Self::meta_heads_key(&stream), &hbytes)?;
        let cov_bytes = bincode::serialize(&bundle.covered_ops)
            .map_err(|e| TallyError::Serialization(e.to_string()))?;
        self.sys_meta
            .put(&Self::meta_snap_covered_key(&stream), &cov_bytes)?;
        self.sys_meta.flush(fsync)?;

        // Reset projection BTree & FTS to match snapshot rows
        self.proj_trees.remove(&stream);
        self.fts_engines.remove(&stream);
        let proj_file = self.proj_path(&stream);
        if proj_file.exists() {
            fs::remove_file(&proj_file)?;
        }
        let fts_file = self.fts_path(&stream);
        if fts_file.exists() {
            fs::remove_file(&fts_file)?;
        }

        let active_contract = self.get_active_contract(&stream)?;
        let mut fts_items = Vec::new();
        {
            let bt = self.get_or_open_proj(&stream)?;
            for ((table, pk), row) in &bundle.rows {
                let key = Self::row_key(table, pk);
                let bytes = bincode::serialize(row)
                    .map_err(|e| TallyError::Serialization(e.to_string()))?;
                bt.put(&key, &bytes)?;
                if let Some(contract) = &active_contract {
                    let text = extract_row_fts_text(row, contract);
                    if !text.is_empty() {
                        fts_items.push((table.clone(), pk.clone(), text));
                    }
                }
            }
            bt.flush(fsync)?;
        }
        let fts = self.get_or_open_fts(&stream)?;
        for (table, pk, text) in fts_items {
            fts.index_document(&table, &pk, &text)?;
        }
        fts.flush()?;

        Ok(())
    }
}
