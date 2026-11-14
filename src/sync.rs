use crate::types::{Frontier, OpId, RawOp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Report returned by `db.ingest(ops)`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestReport {
    /// Number of operations newly applied to the log and projections.
    pub applied: usize,
    /// Number of duplicate operations safely ignored (idempotent).
    pub duplicates: usize,
    /// Number of out-of-order operations queued in the causal orphan buffer awaiting dependencies.
    pub buffered_orphans: usize,
    /// Number of operations rejected due to invalid signatures, UCAN failures, or schema errors.
    pub rejected: usize,
    /// OpIds rejected along with failure reasons.
    pub errors: Vec<(OpId, String)>,
}

/// Transport-agnostic replication helper computing operations in `ops`
/// that are not yet known by a peer at `remote_heads`.
pub fn compute_missing_ops(ops: &[RawOp], remote_heads: &Frontier) -> Vec<RawOp> {
    if remote_heads.is_empty() {
        return ops.to_vec();
    }

    let by_id: BTreeMap<OpId, &RawOp> = ops.iter().map(|o| (o.header.id, o)).collect();
    let mut remote_known = BTreeSet::new();
    let mut queue: VecDeque<OpId> = remote_heads.iter().copied().collect();

    while let Some(id) = queue.pop_front() {
        if !remote_known.insert(id) {
            continue;
        }
        if let Some(op) = by_id.get(&id) {
            for dep in &op.header.deps {
                if !remote_known.contains(dep) {
                    queue.push_back(*dep);
                }
            }
        }
    }

    ops.iter()
        .filter(|op| !remote_known.contains(&op.header.id))
        .cloned()
        .collect()
}
