# Architectural Decision Records & Trade-offs (ADR)

The coursework grading criteria explicitly focus on: **"Why did you choose this design decision, and what did you trade off?"**  
This document details each major architectural decision, contrasting the concrete benefits against the accepted trade-offs.

---

## ADR-001: NoSQL with Typed Rust API instead of an SQL String Parser

- **Decision:** Omit an arbitrary text SQL parser (`SELECT ... JOIN ... WHERE`) in favor of an embedded, strongly-typed Rust API (`db.append`, `db.query(named_query, params)`).
- **Rationale:**
  1. In an event-sourced CRDT database, applications must **never** perform arbitrary in-place `UPDATE` or `DELETE` mutations on tables directly. Every modification must be captured as a signed append-only operation evaluated against contract merge rules.
  2. Writing a lexical scanner, AST parser, and cost-based query optimizer shifts engineering effort toward compiler construction rather than core storage engine primitives.
- **Trade-off Accepted:** Absence of ad-hoc interactive SQL shells and arbitrary cross-table joins on unindexed fields. All queries target pre-declared indexes and projection schemas specified by contracts.

---

## ADR-002: Tiered Storage Architecture (Segmented Append-Only Log + Indexed State Store)

- **Decision:** Decouple physical on-disk storage into two distinct data structures: a sequential segmented log (`SegmentedOpLog`) for operations, and a key-ordered tree (`StateStore` — B+Tree / LSM) for materialized projection tables.
- **Rationale:**
  1. The operation log and projection storefront have orthogonal access patterns. The log requires high-throughput sequential appends and batch chunk scans during replica sync (`missing` / `ingest`). The projection requires random reads and in-place row updates by primary key.
  2. Appending immutable operations indexed by 32-byte cryptographic hashes (`OpId`) into a single general-purpose B-Tree (as SQLite does) induces continuous page splits, fragmentation, and high write amplification.
- **Trade-off Accepted:** Space amplification. Data exists twice on disk (raw operation in the log + materialized row in the projection). This space overhead is reclaimed through scheduled log compaction (`db.compact`), which unlinks obsolete log segments once folded into a state snapshot.

---

## ADR-003: Local WriteBatch (WAL) instead of Heavyweight MVCC and Distributed 2PC

- **Decision:** Utilize an atomic `WriteBatch` backed by a write-ahead log (WAL) under a *Single-Writer / Multiple-Readers* concurrency model, foregoing complex row-locking Multi-Version Concurrency Control (MVCC) and Two-Phase Commit (2PC).
- **Rationale:**
  1. Conflict resolution across distributed peers is handled mathematically via commutative CRDTs (`lww`, `counter`, `set`, `mv`), not by holding distributed row locks.
  2. For an embedded, local-first database, a dedicated write pipeline with fast group commits (batch ingestion) provides minimal latency and a simple crash-recovery path (replaying the WAL).
- **Trade-off Accepted:** Inability to run long-running concurrent write transactions from dozens of operating system threads simultaneously within the same process (writes are queued and batched sequentially).

---

## ADR-004: Decoupled Operation Header and Payload in On-Disk Record Format

- **Decision:** Store fixed-size operation metadata (`id`, `stream`, `author`, `seq`, `hlc`, `sig`, `payload_hash`, `deps`) distinct from the variable-length `payload` region in the log segment format.
- **Rationale:**
  1. **Fast Causal Graph Traversals:** When evaluating `db.missing(stream, remote_heads)`, the engine navigates causal dependency graphs across tens of thousands of operations. Traversing dense headers without touching or deserializing payload bytes accelerates graph reconciliation by an order of magnitude.
  2. **Support for Cryptographic Erasure (`db.forget`):** Because author signatures commit to the `payload_hash` rather than raw payload bytes directly, the engine can overwrite the sensitive payload on disk with zeroes (or shred decryption keys) without breaking signature verification or disconnecting the causal `deps` chain for other peers.
- **Trade-off Accepted:** Minor framing complexity in the binary record layout and calculating a 32-byte `payload_hash` per operation.

---

## ADR-005: Canonical Projection Serialization (Byte-for-Byte Determinism)

- **Decision:** Store and dump projection table states in a strictly key-ordered, canonical binary format (with deterministic internal ordering for `set` and `mv` entries), free of random memory layouts, deleted slot remnants, or freelist artifacts.
- **Rationale:**
  1. A primary correctness invariant of serverless, distributed replication is that two replicas receiving the same set of operations in different orders must converge to a **byte-for-byte identical** projection state.
  2. Enables $O(1)$ verification of replica consistency by comparing the root BLAKE3 hash of the projection dump, and simplifies testing that `rebuild_projections()` from a raw log reproduces the exact same bytes.
- **Trade-off Accepted:** Marginal sorting overhead during snapshot generation and canonical binary serialization.

---

## ADR-006: Hybrid Consistency Model (Eventual CRDT by default + Targeted Authority for `claimed` Keys)

- **Decision:** 99% of operations operate coordinator-free under Causal + Eventual Consistency (via CRDTs). For non-monotonic invariants (e.g., claiming a globally unique handle or key), a dedicated `claimed` consistency level is delegated to a designated single authority node per stream.
- **Rationale:** By the CAP theorem and the CALM principle (Consistency As Logical Monotonicity), monotonic operations (set additions, counters, LWW registers) require no coordination, whereas absolute uniqueness checks cannot be guaranteed without a serialization point.
- **Trade-off Accepted:** `db.claim(stream, key)` requires network reachability to the stream's designated authority node (cannot be claimed while offline, although all local reads and regular CRDT writes continue uninterrupted).
