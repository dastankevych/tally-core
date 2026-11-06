# Storage Engine Specification (Custom Storage Engine — Coursework Project)

This document specifies **Layer 1 and Layer 2** of `tally-core`, which constitute the core of the database coursework project.

---

## 1. Why a Custom Engine Instead of SQLite?

The initial proof-of-concept concept contemplated storing `ops`, `heads`, `keys`, `revocations`, and projection tables within a single SQLite database file. For the database design coursework, SQLite is replaced with **`TallyStorage`, a specialized custom storage engine written in Rust**, tailored specifically for the Event-Sourcing + CRDT workload:

1. **Zero SQL Parser & Relational Overhead:** The system does not need an AST parser for arbitrary SQL or an ad-hoc query planner for cross-table joins. It strictly requires four high-throughput primitives:
   - A sequential append-only operation log (`OpLog`);
   - An indexed Key-Value / tabular state store for system metadata (`heads`, `keys`, `revocations`) and CRDT projection tables (`StateStore`);
   - A local inverted full-text search index (`FtsIndex`);
   - A deterministic snapshot and compaction manager (`Compactor`).
2. **Mitigating Write Amplification in the Log:** Inserting immutable events keyed by random 32-byte cryptographic hashes (`OpId`) into a standard SQLite B-Tree causes continuous page splits and random I/O. Our engine writes operations strictly sequentially to the tail of a pre-allocated segmented log file.
3. **Guaranteed Byte-for-Byte Deterministic Projections:** The specification requires that *dropping a projection, replaying the log, and comparing bytes yields an exact match*. Off-the-shelf SQLite violates this guarantee due to internal page freelists, fragmentation, and tree rebalancing history. Our engine guarantees canonical, deterministic serialization of projection states.

---

## 2. On-Disk Physical Storage Layout

The database directory (`<db_path>/`) is structured as follows:

```text
<db_path>/
├── LOCK                      # Process file lock (flock)
├── MANIFEST                  # Active segment registry, snapshot pointers, format version
├── wal/
│   └── current.wal           # Write-Ahead Log (WriteBatch) for atomic commit (OpLog + StateStore)
├── oplog/
│   ├── seg_00000001.log      # Immutable sealed log segments (16–64 MB each)
│   ├── seg_00000001.idx      # Compact segment index (OpId -> offset, (stream, author, seq) -> offset)
│   └── seg_00000002.log      # Active append-only write segment
├── state/
│   ├── sys_meta.bt           # System metadata tables: heads, keys, revocations, contracts
│   └── proj_<stream>.bt      # Materialized projection tables and CRDT metadata (HLCs, field versions)
├── fts/
│   └── fts_<stream>.inv      # Inverted full-text index (term -> compressed DocId posting list)
└── snapshots/
    └── snap_<stream>_<id>.ek # Signed canonical projection snapshots produced by db.compact()
```

---

## 3. Storage Engine Components (The Four Pillars of the Coursework)

### 3.1. Segmented Operation Log (`SegmentedOpLog`)
Stores raw, signed operations:
- **Record Layout in `.log`:**
  ```text
  | CRC32 (4B) | HeaderLen (2B) | PayloadLen (4B) | FixedHeader (OpId, StreamId, Author, Seq, HLC, Sig) | DepsArray | PayloadBytes |
  ```
- **Rationale for Header / Payload Separation:**
  1. Enables lightning-fast traversals of the causal dependency graph (`deps`, `seq`, `hlc`) during `missing` reconciliation without reading or deserializing bulky operation payloads.
  2. Enables cryptographic erasure and payload scrubbing (`db.forget`): the `PayloadBytes` range can be securely overwritten with zeroes (`0x00`) in-place while retaining the signed `PayloadHash` inside the header. The digital signature and `deps` chain remain cryptographically valid.
- **Indexing (`.idx`):**
  - Hash / Sorted Index: `OpId -> (SegmentId, FileOffset)` for $O(1)$ / $O(\log N)$ random reads.
  - Composite Index: `(StreamId, Seq) -> OpId` for fast linear stream iteration.

### 3.2. Materialized Projections & Metadata Store (`StateStore`)
Houses the "Storefront" (the current materialized state of records) and system tables (`heads`, `keys`, `revocations`):
- **Data Structure:** Key-ordered tree (a slotted-page B+ Tree with a `4096 B` fixed-size page cache or an LSM-tree with MemTable + immutable SSTables).
- **Inline CRDT Metadata:** Every row in a projection table stores not only current values, but also a compact CRDT merge vector:
  - For `lww`: `(current_value, max_hlc, winning_op_id)`;
  - For `counter`: `i64` (or per-author PN map);
  - For `set`: element set with causal add/remove tags;
  - For `mv`: active conflicting values list `Vec<(Hlc, OpId, Value)>`.
- **Canonical Serialization (`canonical_bytes`):** Serializing or dumping a projection to disk always traverses keys in strict lexicographical order with compact padding, guaranteeing 100% byte-for-byte reproducibility across all replicas.

### 3.3. Inverted Full-Text Index (`LocalFtsEngine`)
Local search engine over textual projection columns:
- **Tokenization & Normalization:** Word segmentation, Unicode case folding, stop-word filtering.
- **Inverted Index:** Mapping `Term -> PostingList` (sorted list of `RowId`s containing the term, with frequency and offset data for BM25/TF-IDF ranking).
- **Incremental Index Maintenance:** When a row is modified in the projection, the engine computes delta terms and updates posting lists within the same atomic write batch.

### 3.4. Snapshots & Compaction (`Compactor`)
Mitigates unbounded disk consumption from append-only logs:
1. When `db.compact(stream)` is called, the engine identifies a **Causally Stable Frontier (`StableFrontier`)** — operations verified as acknowledged by all known active peers.
2. The current materialized state of the projection at that frontier is serialized into a canonical snapshot file `snap_<stream>_<id>.ek` and cryptographically attested.
3. Sealed log segments (`seg_*.log`) whose operations are strictly prior to the snapshot frontier are unlinked (`unlink`) from disk, reclaiming storage.
4. When a new replica joins, it bootstraps directly from the canonical snapshot and ingests only operations committed after the snapshot frontier.

---

## 4. Integration Boundary: The `StorageBackend` Trait

To allow the storage engine (Student 1) and protocol / UCAN / replication layers (Students 2 & 3) to be developed in parallel from day one, all interactions are mediated through a unified Rust trait:

```rust
pub trait StorageBackend: Send + Sync {
    // --- Operation Log (OpLog) ---
    fn has_op(&self, op_id: &OpId) -> Result<bool>;
    fn get_op(&self, op_id: &OpId) -> Result<Option<RawOp>>;
    fn get_op_header(&self, op_id: &OpId) -> Result<Option<OpHeader>>;
    fn scan_stream_ops(&self, stream: &StreamId, after_seq: u64) -> Result<Vec<RawOp>>;

    // --- Causal Frontier & System Tables ---
    fn get_heads(&self, stream: &StreamId) -> Result<Frontier>;
    fn is_revoked(&self, proof_cid: &Cid) -> Result<bool>;
    fn get_contract(&self, contract_ref: &ContractRef) -> Result<Option<ContractDef>>;

    // --- Atomic Write Batch (WriteBatch) ---
    /// Atomically appends operations to the log, updates heads, projection tables, and FTS indexes.
    fn apply_batch(&mut self, batch: StorageWriteBatch) -> Result<()>;

    // --- Projection Queries & FTS ---
    fn get_row(&self, stream: &StreamId, table: &str, pk: &[u8]) -> Result<Option<ProjectedRow>>;
    fn scan_table(&self, stream: &StreamId, table: &str) -> Result<Vec<ProjectedRow>>;
    fn search_fts(&self, stream: &StreamId, table: &str, query: &str, limit: usize) -> Result<Vec<ProjectedRow>>;

    // --- Determinism, Erasure, and Compaction ---
    /// Returns a canonical dump of the projection (and its BLAKE3 hash) to verify byte-for-byte convergence.
    fn dump_projection_bytes(&self, stream: &StreamId) -> Result<Vec<u8>>;
    /// Rebuilds projections and FTS indexes from scratch from the raw log (and active snapshot).
    fn rebuild_projections(&mut self, stream: &StreamId) -> Result<()>;
    /// Overwrites payloads associated with the given subject, preserving headers and hashes.
    fn scrub_subject_payloads(&mut self, subject: &SubjectId) -> Result<usize>;
    /// Creates a state snapshot at the stable frontier and truncates obsolete log segments.
    fn compact_stream(&mut self, stream: &StreamId, stable_frontier: &Frontier) -> Result<SnapshotMeta>;
}
```
