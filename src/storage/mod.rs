pub mod disk;
pub mod mem;
pub mod projection;

use crate::auth::UcanToken;
use crate::contract::ContractDef;
use crate::crdt::ProjectedRow;
use crate::error::Result;
use crate::lens::SchemaLens;
use crate::types::{
    Cid, ContractRef, DidKey, Frontier, OpHeader, OpId, RawOp, SnapshotId, StreamId, SubjectId,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Metadata about a created projection snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotMeta {
    pub snapshot_id: SnapshotId,
    pub stream: StreamId,
    pub frontier: Frontier,
    pub projection_hash: [u8; 32],
    pub ops_covered: usize,
    pub segments_unlinked: usize,
}

/// Portable snapshot bundle allowing a fresh replica to catch up from a snapshot point.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotBundle {
    pub meta: SnapshotMeta,
    pub stream_root: Option<DidKey>,
    pub contracts: Vec<ContractDef>,
    pub ucans: Vec<UcanToken>,
    pub revocations: BTreeSet<Cid>,
    pub lenses: Vec<SchemaLens>,
    /// Canonical projection rows keyed by `(table, pk)`.
    pub rows: BTreeMap<(String, String), ProjectedRow>,
    /// OpIds covered by the snapshot so `missing` / `ingest` won't treat them as absent.
    pub covered_ops: BTreeSet<OpId>,
}

/// Atomic write batch applied via WAL to keep OpLog, metadata, projections, and FTS consistent.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct StorageWriteBatch {
    pub ops_to_append: Vec<RawOp>,
    pub new_heads: BTreeMap<StreamId, Frontier>,
    pub contracts_to_install: Vec<(StreamId, ContractDef)>,
    pub ucans_to_store: Vec<UcanToken>,
    pub revocations_to_add: Vec<Cid>,
    pub stream_roots: BTreeMap<StreamId, DidKey>,
    pub lenses_to_store: Vec<SchemaLens>,
    /// Updated or inserted projection rows: `(stream, table, pk) -> ProjectedRow`.
    pub row_updates: BTreeMap<(StreamId, String, String), ProjectedRow>,
    /// Text tokens indexed per `(stream, table, pk) -> full searchable text`.
    pub fts_updates: BTreeMap<(StreamId, String, String), String>,
    /// Local subject encryption keys persisted atomically with encrypted sensitive writes.
    pub subject_keys_to_put: BTreeMap<SubjectId, [u8; 32]>,
}

/// Storage Engine Abstraction separating protocol/CRDT/UCAN logic from physical persistence.
pub trait StorageBackend: Send + Sync {
    // --- Operation Log (OpLog) ---
    fn has_op(&self, op_id: &OpId) -> Result<bool>;
    fn get_op(&self, op_id: &OpId) -> Result<Option<RawOp>>;
    fn get_op_header(&self, op_id: &OpId) -> Result<Option<OpHeader>>;
    fn scan_stream_ops(&self, stream: &StreamId, after_seq: u64) -> Result<Vec<RawOp>>;
    fn scan_stream_headers(&self, stream: &StreamId) -> Result<Vec<OpHeader>>;

    // --- Causal Frontier & System Tables ---
    fn get_heads(&self, stream: &StreamId) -> Result<Frontier>;
    fn is_revoked(&self, proof_cid: &Cid) -> Result<bool>;
    fn get_all_revocations(&self) -> Result<BTreeSet<Cid>>;
    fn get_ucan(&self, cid: &Cid) -> Result<Option<UcanToken>>;
    fn get_stream_root(&self, stream: &StreamId) -> Result<Option<DidKey>>;
    fn get_contract(&self, contract_ref: &ContractRef) -> Result<Option<ContractDef>>;
    fn get_active_contract(&self, stream: &StreamId) -> Result<Option<ContractDef>>;
    fn get_lenses(&self) -> Result<Vec<SchemaLens>>;

    // --- Atomic Write Batch ---
    fn apply_batch(&mut self, batch: StorageWriteBatch) -> Result<()>;

    // --- Projections & FTS Queries ---
    fn get_row(&self, stream: &StreamId, table: &str, pk: &[u8]) -> Result<Option<ProjectedRow>>;
    fn scan_table(&self, stream: &StreamId, table: &str) -> Result<Vec<ProjectedRow>>;
    fn search_fts(
        &self,
        stream: &StreamId,
        table: &str,
        query: &str,
        limit: usize,
    ) -> Result<Vec<ProjectedRow>>;

    // --- Determinism, Cryptographic Erasure, and Compaction ---
    fn dump_projection_bytes(&self, stream: &StreamId) -> Result<Vec<u8>>;
    fn rebuild_projections(&mut self, stream: &StreamId) -> Result<()>;
    fn scrub_subject_payloads(&mut self, subject: &SubjectId) -> Result<usize>;
    fn load_subject_keys(&self) -> Result<BTreeMap<SubjectId, [u8; 32]>>;
    fn compact_stream(
        &mut self,
        stream: &StreamId,
        stable_frontier: &Frontier,
    ) -> Result<SnapshotMeta>;

    // --- Snapshot Export/Install for Fresh Replicas ---
    fn export_snapshot(&self, stream: &StreamId) -> Result<Option<SnapshotBundle>>;
    fn install_snapshot(&mut self, bundle: SnapshotBundle) -> Result<()>;
}
