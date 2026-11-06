# Product Vision & Use Cases

## 1. Core Idea

Storing large databases exclusively on the centralized service side is no longer a strict necessity. Modern edge and personal devices (laptops, smartphones, workstations) are powerful enough to:
- retain their own data on local storage;
- build local secondary and full-text search indexes independently;
- answer queries instantaneously with zero network latency.

**A central coordinator remains necessary only for non-monotonic invariants** — such as global uniqueness (e.g., claiming a globally unique username), hard limits/quotas, and financial balances. Therefore, the system is designed from a fundamental question: **which invariants can be maintained entirely without a coordinator?**

### Key Paradigm Shifts
1. **Causal Log as the Single Source of Truth (inspired by Datomic & Event Sourcing):** The core of the database is a causal journal of cryptographically signed events. Tables, graphs, vectors, and documents are not primary storage engines; they are deterministic local derived views (projections) over this journal.
2. **Multi-model without engine sprawl:** Only the compact log of operations is replicated over the wire. Tabular and full-text (FTS) indexes are constructed locally by each node.
3. **Cryptographic Capabilities instead of an Authorization Server:** Access permissions are issued as **UCAN** delegation chains and encryption keys (`did:key`). Any node can independently verify an author's right to append operations fully offline, without pinging a central auth server.
4. **Minimal Network Overhead:** The networking layer is reduced to peer discovery, blind relaying of encrypted/signed operations for currently offline peers, and causal event graph reconciliation (`heads` / `missing` / `ingest`).

---

## 2. Target Use Cases

1. **Personal Multi-Device Sync (Offline-first):**
   A user edits notes, tasks, or a personal knowledge base across phone and laptop during a flight without connectivity. Once connected, devices exchange missing operations directly (or via a blind relay) and automatically converge to an identical state without manual merge conflict dialogs.
2. **Small Teams without a Trusted Cloud:**
   Collaborative workspaces over shared streams of data (documents, task boards), where read/write capabilities and their revocations (`revoke`) are represented as operations within the stream itself and verified cryptographically by each participant.
3. **AI Agents with Granular & Revocable Capabilities:**
   A user deploys a local or cloud AI agent and grants it a UCAN token permitting writes exclusively to a single stream (or a specific operation kind) for 1 hour. If the agent misbehaves or finishes its task, the token is revoked with a single `db.revoke(cid)` operation.
4. **Right to Be Forgotten & Sensitive Data Erasure (`forget`):**
   Sensitive fields (such as personal author metadata or private content) are encrypted with subject-bound keys. Calling `db.forget(subject)` renders the data permanently unrecoverable (cryptographic erasure / payload purging) while preserving the cryptographic integrity of the historical graph and operation signatures.

---

## 3. Reference Product Contract for PoC (`notes`)

To rigorously validate all database guarantees in the PoC, an exemplary application contract `notes` is defined across two versions:

### Version `notes@v1`
Defines a note entity with the following field-level CRDT merge rules:
- `title` (`lww` — Last-Write-Wins based on Hybrid Logical Clocks, HLC): on concurrent edits, the operation with the highest HLC wins (with deterministic tie-breaking by operation hash).
- `tags` (`set` — Add-Wins Observed-Remove Set): concurrently appended tags are merged without loss.
- `view_count` (`counter` — PN-Counter / G-Counter): concurrent increments are summed commutatively.
- `author_secret` / `author_info` (`sensitive` field): protected to demonstrate cryptographic erasure (`db.forget`).
- Full-text search (FTS) is built locally across note titles and content.

### Version `notes@v2` (Schema Evolution via Lenses)
Alters field structures (e.g., splitting/renaming metadata or changing status format) to prove bidirectional schema migrations via **Lenses (`v1 <-> v2`)**:
- A legacy replica running `notes@v1` and an updated replica on `notes@v2` continue exchanging operations seamlessly.
- During ingestion (`ingest`), operations pass through the lens to conform to the local contract version without data corruption (round-trip law).

---

## 4. Consciously Excluded Scope

To deliver within an 8-week timeline and concentrate on the core database storage engine and replication guarantees, the following are explicitly out of scope:
- Group encryption key management (MLS);
- Federated cross-stream distributed queries;
- Monadic projections;
- Large-scale stream set reconciliation via Negentropy (we use the standard `heads` / `missing` / `ingest` protocol);
- `wasm` builds for Beacon and external runtime integrations.
