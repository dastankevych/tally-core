# AGENTS.md — AI Agent Guidelines

This file defines the core architectural boundaries, invariants, and development rules for `tally-core`. Every AI agent must consult this document and the specifications in `docs/` before generating code or modifying the architecture.

## 1. Core Architectural Principle

`tally-core` is built on a strict separation between the **Storage Engine (`StorageBackend`)** and **Replication / Contracts / UCAN logic**:

1. **No SQLite as the primary engine:** The objective of the coursework project is implementing a custom disk storage engine in Rust from scratch (segmented operation log, disk-backed indexes, materialized projection tables, inverted FTS index, and compaction).
2. **Trait isolation:** Interactions between protocol layers (signature verification, UCAN, lenses, CRDT folding) and the physical disk occur strictly via the Rust trait `StorageBackend` (see [`docs/architecture/storage-engine-spec.md`](./docs/architecture/storage-engine-spec.md)).
3. **In-Memory / Reference backend for parallel development:** A reference in-memory implementation (`MemStorage`) is permitted for fast property-based protocol testing and comparative benchmarks. However, the target production engine (`DiskStorage`) must be written from scratch without external DBMS dependencies.

## 2. Inviolable System Invariants

When writing or refactoring any module, agents must uphold the following guarantees:

- **Immutable Journal (Append-Only OpLog):** Operations are never mutated in place. Each operation is addressed by its cryptographic hash (`OpId`) and references its causal predecessors (`deps`).
- **Deterministic Projections (Byte-for-Byte Reproducibility):** Dropping all projection tables and replaying the same set of operations (in any valid causal or commutative order) must produce **byte-for-byte identical** serialized projection states. Never use structures with non-deterministic iteration order for disk serialization (e.g., standard `HashMap` with randomized SipHash seeds — use `BTreeMap` or canonical key sorting).
- **Atomic Local Writes:** Appending an operation to the log and updating projection tables/indexes must occur atomically (via WriteBatch / WAL) so power loss never desynchronizes the log from materialized views.
- **Safe Deletion (`forget` and `compact`):**
  - `forget(subject)` (cryptographic erasure) physically zeroes out the sensitive `payload` (or destroys the decryption key) while **preserving the operation header and payload hash** to avoid breaking the cryptographic signature and `deps` causal chain.
  - `compact(stream)` collapses history up to a causally stable frontier into a signed projection snapshot and unlinks older log segments, allowing new replicas to catch up directly from snapshot points.

## 3. Deliberate Trade-offs (What NOT to build)

Every technical decision must be defensible. Agents are strictly forbidden from introducing unwanted complexity that has been consciously rejected (see [`docs/architecture/adr-tradeoffs.md`](./docs/architecture/adr-tradeoffs.md)):
- **Do not write an SQL parser or JOIN query planner:** We provide a strongly-typed Rust API (`append`, `query` over named indexes/projections).
- **Do not implement distributed 2PC / Paxos / Raft for normal operations:** Global coordination is restricted solely to a narrow class of `claimed` keys via a designated stream authority node; all other data converges locally through CRDT rules (`lww`, `counter`, `set`, `mv`).
- **Do not exceed PoC scope:** Group encryption keys (MLS), federated cross-stream queries, and the Negentropy set-reconciliation protocol are out of scope for this stage.

## 4. Documentation Structure

Read the relevant document before implementing any subsystem:
- Product context and reference `notes` contract: [`docs/product/vision-and-use-cases.md`](./docs/product/vision-and-use-cases.md)
- Data model, API, and the 6 system layers: [`docs/architecture/overview-and-layers.md`](./docs/architecture/overview-and-layers.md)
- Disk storage engine specification (Coursework): [`docs/architecture/storage-engine-spec.md`](./docs/architecture/storage-engine-spec.md)
- Architectural Decision Records & Trade-offs (ADRs): [`docs/architecture/adr-tradeoffs.md`](./docs/architecture/adr-tradeoffs.md)
- Testing guarantees and benchmark matrix: [`docs/testing/guarantees-and-benchmarks.md`](./docs/testing/guarantees-and-benchmarks.md)
