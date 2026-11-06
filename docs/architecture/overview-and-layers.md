# System Architecture, Data Model, and Layers

## 1. Data Model

The system operates on four fundamental primitives:

### 1.1. Stream
The unit of replication, access control, export, and compaction. Every operation belongs to exactly one stream (`StreamId`).

### 1.2. Operation (`Op`)
An immutable, cryptographically signed record of intent in the stream's history. An operation comprises:
- `id`: `OpId` — Cryptographic hash of the operation contents (BLAKE3 / SHA-256).
- `stream`: `StreamId` — The stream identifier.
- `author`: `DidKey` (`did:key`) — The public key of the operation's author.
- `seq`: `u64` — A monotonically increasing sequence counter per author within the stream.
- `deps`: `Vec<OpId>` — Causal dependencies (the graph heads observed by the author when creating the op), forming a directed acyclic graph (DAG).
- `hlc`: `HlcTimestamp` — Hybrid Logical Clock (physical time + logical counter + node id) for causal ordering and tie-breaking.
- `contract`: `ContractRef` (`name@version`) — Identifier and version of the contract governing this operation.
- `kind`: `OpKind` — Operation type (system: contract installation, capability delegation/revocation, snapshot; or user-defined contract action).
- `payload`: `Bytes` — Serialized payload data (can include encrypted `sensitive` fields).
- `proof`: `Cid / OpId` — Reference to the UCAN delegation token granting append authorization.
- `sig`: `Signature` — Cryptographic signature (Ed25519) of the author over the operation header.

### 1.3. Contract
Installed as an operation in the stream (`db.install_contract`) and declaratively specifies:
- Permitted operation types (`kind`) and schemas of projection tables;
- Field-level conflict-free replicated data type (CRDT) merge policies:
  - `lww` (Last-Write-Wins based on HLC);
  - `counter` (Commutative PN / G-Counter);
  - `set` (Add-Wins Observed-Remove Set);
  - `mv` (Multi-Value Register preserving concurrent conflicting values);
- Fields marked `sensitive` (subject-keyed encryption for subsequent cryptographic erasure via `forget`);
- Required consistency levels (`local`, `eventual`, `claimed`);
- Bidirectional **Lenses (`Lens`)** for seamless conversions between contract schema versions (`v1 <-> v2`).

### 1.4. Projection
A deterministic fold of an operation stream into materialized queryable tables. Secondary indexes and full-text search (FTS) indexes are built strictly locally by each node over these projections.

---

## 2. Public Rust API

```rust
// 1. Schema Management
db.install_contract(contract) -> Result<OpId> // Contracts are recorded as operations in the stream

// 2. Read and Write
db.append(stream, kind, payload, proof) -> Result<OpId> // Auth verification, signing, write to log, projection update
db.query(named_query, params) -> Result<(Rows, Frontier)> // Result from projection/FTS + causal frontier (dependencies)

// 3. Replica Synchronization
db.heads(stream) -> Result<Frontier> // Current DAG heads for the stream
db.missing(stream, remote_heads) -> Result<Vec<Op>> // Compute missing operations for a remote peer
db.ingest(ops) -> Result<IngestReport> // Ingest remote ops: validation, lens conversion, log write, projection fold

// 4. Access Control & Coordination
db.delegate(ucan) -> Result<OpId> // Delegate capabilities as an operation
db.revoke(cid) -> Result<OpId> // Revoke capabilities as an operation
db.claim(stream, key) -> Result<ClaimStatus> // Granted | Taken via the designated stream authority node

// 5. Lifecycle & Pruning
db.forget(subject) -> Result<()> // Cryptographic erasure of subject-sensitive payload
db.compact(stream) -> Result<SnapshotId> // State snapshot at stable frontier and log truncation
```

---

## 3. Six System Layers

```mermaid
flowchart TD
    API["Public Rust API (db.append, db.query, db.ingest, db.compact)"]
    L6["Layer 6: Authority for claimed (linearizable single-node claim per stream)"]
    L5["Layer 5: Replication & Sync (heads / missing / ingest, blind HTTP relay)"]
    L3["Layer 3: Ingress Validation (Signature -> UCAN -> Revocations -> Schema -> Lens v1/v2)"]
    L4["Layer 4: Projections & CRDT Folding (lww, counter, set, mv)"]
    L2["Layer 2: Causal Log (DAG deps, per-author seq, HLC, deduplication, orphan buffer)"]
    L1["Layer 1: Custom Storage Engine (Segmented OpLog + B+Tree/LSM Tables + FTS + Snapshots)"]

    API --> L6
    API --> L5
    API --> L3
    L5 --> L3
    L3 --> L2
    L2 --> L4
    L2 --> L1
    L4 --> L1
```

1. **Layer 1 — Storage Engine (Coursework Scope / Student 1):** Custom disk storage engine in Rust (replacing SQLite) that stores the raw operation log (`ops`), metadata tables (`heads`, `keys`, `revocations`), projection tables, local FTS index, and checkpoints/snapshots.
2. **Layer 2 — Causal Journal (Student 1):** Content hashing, causal order management (per-author monotonic `seq`, `deps` DAG, `HLC` timestamps), handling out-of-order operations via an orphan buffer, and idempotent deduplication.
3. **Layer 3 — Ingress Validation (Students 2 & 3):** Validation pipeline: Ed25519 signature verification $\to$ UCAN delegation chain validation $\to$ revocation checks $\to$ schema validation $\to$ bidirectional lens transformation to local schema.
4. **Layer 4 — Projections (Students 1 & 3):** Applying validated operations to projection tables according to CRDT rules (`lww`, `counter`, `set`, `mv`). Operations arriving out-of-order or in the causal past are processed in $O(1)$ due to commutativity.
5. **Layer 5 — Replication & Sync (Student 2):** Transport-agnostic `heads` / `missing` / `ingest` protocol. For the PoC, includes a lightweight blind HTTP relay that buffers and routes signed operations without decrypting them.
6. **Layer 6 — Authority for `claimed` Keys (Student 2):** A single assigned authority node per stream executing linearizable `claim(stream, key) -> Granted | Taken`. All other operations proceed coordinator-free.

---

## 4. Team Role Division (8-Week Roadmap)

| Team Member | Area of Responsibility | Key Deliverables |
|---|---|---|
| **Student 1 (Coursework Author)** | **Custom Storage Engine**, causal log, materialized projections, local FTS index, deterministic convergence, compaction, and snapshots | `storage` crate/module, segmented log, indexed tree, FTS engine, `compact()` |
| **Student 2** | Ingress validation pipeline, `did:key` crypto, UCAN chains, revocations (`revoke`), network sync & blind HTTP relay, `claim` authority | `auth`, `sync`, `relay`, `claim` modules |
| **Student 3** | Declarative contracts, bidirectional lenses (`v1 <-> v2`), cryptographic erasure (`forget`), reference `notes` contract, benchmark harness | `contract`, `lens`, `crypto_erasure`, `benches` modules |
