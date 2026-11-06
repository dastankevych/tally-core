# System Guarantees, Testing Matrix, Benchmarks, and Roadmap

## 1. Verifiable Guarantees Matrix (Mandatory Acceptance Tests)

Every property listed below must be mathematically proven via automated test suites (`cargo test`), which must pass completely prior to project completion:

| No. | System Property | Verification Method | Responsible |
|---|---|---|---|
| 1 | **Convergence:** Replicas ingesting the same set of operations produce identical projections | Property-based testing (`proptest`): generate random DAGs of operations, ingest across $N$ replicas in randomized permutations and with duplicate deliveries $\rightarrow$ byte-for-byte projection equality | Student 1 |
| 2 | **Determinism (Projection = Fold):** Projections are pure folds over the operation log | Delete projection and FTS files on disk, execute `rebuild_projections()`, compare binary state dump before and after | Student 1 |
| 3 | **Sync Resilience:** Network failure recovery at any phase | Inject simulated network disconnects at every step of `missing` / `ingest` $\rightarrow$ subsequent sync attempts converge to the expected state without duplicate side-effects | Students 2 & 1 |
| 4 | **Offline Capability Checks (UCAN & Revocations):** Serverless cryptographic authorization | Test delegation chains: valid, expired (rejected), unauthorized permission widening (rejected), revoked (rejected). Under concurrent grant and revocation, all nodes converge identically, **revocation strictly prevails** | Student 2 |
| 5 | **Bidirectional Lenses:** Non-disruptive schema evolution | Property tests verifying round-trip laws for `v1 <-> v2`; an un-migrated replica on `v1` and a migrated replica on `v2` exchange operations and reach equivalent states | Student 3 |
| 6 | **Linearizable Acquisition (`claimed`):** Globally unique key allocation | $N$ concurrent `db.claim(stream, key)` requests targeting the same key $\rightarrow$ exactly one participant receives `Granted`, all others receive `Taken` | Student 2 |
| 7 | **Cryptographic Erasure (`forget`):** Right to be forgotten without breaking history | After `db.forget(subject)`, the hash chain and signatures across the stream remain cryptographically valid, while subject-sensitive data cannot be reconstructed from projections or raw logs | Students 3 & 1 |
| 8 | **Compaction & Snapshots (`compact`):** Storage reclamation while preserving catch-up sync | After executing `db.compact(stream)` and unlinking historical log segments, a fresh replica bootstraps from the snapshot + post-snapshot log tail to produce an identical projection | Student 1 |

---

## 2. Target Performance Benchmarks

Benchmarks are executed against the reference `notes` contract and compiled into the final report:

1. **Storage Footprint:**
   - On-disk size of the operation log (`oplog`), projection tables (`state`), and indexes at **$10^5$ (100,000)** and **$10^6$ (1,000,000)** operations;
   - Space amplification factor before and after executing `db.compact(stream)`.
2. **Write Throughput:**
   - Local append throughput via `db.append` (ops/sec, p50 and p99 latency);
   - Batch remote ingestion throughput via `db.ingest` (ops/sec).
3. **Cold Rebuild Latency:**
   - Time required to perform a full projection and FTS index rebuild from scratch at $10^5$ and $10^6$ operations.
4. **Replication Efficiency:**
   - Network payload transferred during state reconciliation (`heads` / `missing` / `ingest`) between two peers simulating **one week of offline divergence**.
5. **Coursework Comparative Analysis:**
   - Head-to-head performance comparison between the custom disk engine (`DiskStorage`) and an in-memory/reference baseline on the same workloads.

---

## 3. 8-Week Development Roadmap

### Weeks 1–2: Protocol Core & Interface Stabilization
- Finalize binary/logical operation schema (`Op`) and declarative contract format (`Contract`).
- Specify the Rust `StorageBackend` trait and foundational types (`OpId`, `StreamId`, `HlcTimestamp`, `Frontier`).
- Implement an in-memory reference engine (`MemStorage`) to unblock parallel development for Students 2 & 3.
- Design physical file layouts for `SegmentedOpLog` and `StateStore` (Student 1).

### Weeks 3–4: Core Storage Engine, Cryptography & Contracts
- **Student 1 (Coursework):** Implement `SegmentedOpLog` (CRC32-checked sequential writes, reads by `OpId` and `(stream, seq)`, WAL).
- **Student 2:** Implement `did:key` signature verification, UCAN chain parser and validator, and revocation table (`revocations`).
- **Student 3:** Implement contract engine, CRDT merge rules (`lww`, `counter`, `set`, `mv`), and the `notes@v1` contract.

### Weeks 5–6: Disk Projections, FTS, Lenses & Sync
- **Student 1 (Coursework):** Implement disk projection store (`StateStore`), canonical serialization, and inverted full-text search engine (`LocalFtsEngine`).
- **Student 2:** Implement `heads` / `missing` / `ingest` sync protocol, blind HTTP relay, and the single-node `claim` authority.
- **Student 3:** Implement bidirectional schema migration lenses (`notes@v1 <-> notes@v2`) and cryptographic erasure (`db.forget(subject)`).

### Weeks 7–8: Compaction, Integration Property Tests & Benchmarks
- **Student 1 (Coursework):** Implement snapshot creation and log segment pruning (`db.compact(stream)`), verify deterministic rebuild property tests.
- **Full Team:** Execute all 8 guarantee test suites, profile and run benchmarks at $10^5$ and $10^6$ operations, and compile the final report and presentation for defense.
