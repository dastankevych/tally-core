# tally-core

**tally-core** is an embedded distributed local-first database in Rust based on a **"causal log of signed operations + deterministic local projections"** architecture with a specialized custom storage engine.

The project merges two goals:
1. **Coursework Project in Databases (Storage Engine / Role 1):** Designing a custom disk storage engine in Rust (instead of off-the-shelf SQLite) featuring a segmented append-only log, indexes, a materialized CRDT projection store, an inverted full-text search (FTS) index, and snapshotting/compaction.
2. **Decentralized Database Product PoC (Roles 2 & 3):** A causal event graph (DAG + HLC), serverless cryptographic capability delegation (UCAN, `did:key`, revocations), bidirectional schema migration lenses (`v1 <-> v2`), cryptographic erasure (`forget`), and P2P/blind-relay synchronization.

---

## Documentation Navigation

The repository is structured for agentic and collaborative development. All specifications are organized into dedicated directories:

- [`AGENTS.md`](./AGENTS.md) — Rules, invariants, and guidelines for AI agents working on this codebase.
- **Product Context (`docs/product/`)**
  - [`vision-and-use-cases.md`](./docs/product/vision-and-use-cases.md) — Local-first DB vision, user personas & scenarios, coordinatorless invariants, and the reference `notes` contract (`v1` and `v2`).
- **Architecture & Technical Specifications (`docs/architecture/`)**
  - [`overview-and-layers.md`](./docs/architecture/overview-and-layers.md) — Data model (Stream, Operation, Contract, Projection), the 6 system layers, public Rust API, and team role division.
  - [`storage-engine-spec.md`](./docs/architecture/storage-engine-spec.md) — **Coursework Spec**: Internal design of the custom storage engine (`StorageBackend`), on-disk file formats, indexes, FTS, and compaction.
  - [`adr-tradeoffs.md`](./docs/architecture/adr-tradeoffs.md) — **Architecture Decision Records (ADR)**: Rationale and trade-offs behind key engineering choices (for coursework defense).
- **Testing, Benchmarks & Roadmap (`docs/testing/`)**
  - [`guarantees-and-benchmarks.md`](./docs/testing/guarantees-and-benchmarks.md) — Verifiable guarantees matrix (property-based tests), target benchmarks at $10^5$–$10^6$ ops, and an 8-week roadmap.
