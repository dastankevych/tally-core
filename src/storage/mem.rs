use crate::auth::UcanToken;
use crate::contract::{ContractDef, MutationPayload};
use crate::crdt::ProjectedRow;
use crate::error::{Result, TallyError};
use crate::lens::{LensRegistry, SchemaLens};
use crate::storage::projection::{
    canonical_dump_rows, extract_row_fts_text, fold_data_op_into_row, is_op_proof_revoked,
    scrub_row_sensitive, tokenize_fts,
};
use crate::storage::{SnapshotBundle, SnapshotMeta, StorageBackend, StorageWriteBatch};
use crate::types::{
    Cid, ContractRef, DidKey, Frontier, OpHeader, OpId, OpKind, RawOp, StreamId, SubjectId,
};
use std::collections::{BTreeMap, BTreeSet};

/// Reference in-memory implementation using `BTreeMap` / `BTreeSet` for fast property testing and comparative benchmarks.
#[derive(Default)]
pub struct MemStorage {
    ops: BTreeMap<OpId, RawOp>,
    stream_order: BTreeMap<StreamId, Vec<OpId>>,
    heads: BTreeMap<StreamId, Frontier>,
    contracts: BTreeMap<ContractRef, ContractDef>,
    active_contracts: BTreeMap<StreamId, ContractRef>,
    ucans: BTreeMap<Cid, UcanToken>,
    revocations: BTreeSet<Cid>,
    stream_roots: BTreeMap<StreamId, DidKey>,
    lenses: LensRegistry,
    rows: BTreeMap<(StreamId, String, String), ProjectedRow>,
    fts_docs: BTreeMap<(StreamId, String, String), String>,
    snapshots: BTreeMap<StreamId, SnapshotBundle>,
    subject_keys: BTreeMap<SubjectId, [u8; 32]>,
}

impl MemStorage {
    pub fn new() -> Self {
        Self::default()
    }
}

impl StorageBackend for MemStorage {
    fn has_op(&self, op_id: &OpId) -> Result<bool> {
        if self.ops.contains_key(op_id) {
            return Ok(true);
        }
        for bundle in self.snapshots.values() {
            if bundle.covered_ops.contains(op_id) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn get_op(&self, op_id: &OpId) -> Result<Option<RawOp>> {
        Ok(self.ops.get(op_id).cloned())
    }

    fn get_op_header(&self, op_id: &OpId) -> Result<Option<OpHeader>> {
        Ok(self.ops.get(op_id).map(|o| o.header.clone()))
    }

    fn scan_stream_ops(&self, stream: &StreamId, after_seq: u64) -> Result<Vec<RawOp>> {
        let Some(ids) = self.stream_order.get(stream) else {
            return Ok(Vec::new());
        };
        let start = after_seq as usize;
        if start >= ids.len() {
            return Ok(Vec::new());
        }
        Ok(ids[start..]
            .iter()
            .filter_map(|id| self.ops.get(id).cloned())
            .collect())
    }

    fn scan_stream_headers(&self, stream: &StreamId) -> Result<Vec<OpHeader>> {
        let Some(ids) = self.stream_order.get(stream) else {
            return Ok(Vec::new());
        };
        Ok(ids
            .iter()
            .filter_map(|id| self.ops.get(id).map(|o| o.header.clone()))
            .collect())
    }

    fn get_heads(&self, stream: &StreamId) -> Result<Frontier> {
        Ok(self.heads.get(stream).cloned().unwrap_or_default())
    }

    fn is_revoked(&self, proof_cid: &Cid) -> Result<bool> {
        Ok(self.revocations.contains(proof_cid))
    }

    fn get_all_revocations(&self) -> Result<BTreeSet<Cid>> {
        Ok(self.revocations.clone())
    }

    fn get_ucan(&self, cid: &Cid) -> Result<Option<UcanToken>> {
        Ok(self.ucans.get(cid).cloned())
    }

    fn get_stream_root(&self, stream: &StreamId) -> Result<Option<DidKey>> {
        Ok(self.stream_roots.get(stream).cloned())
    }

    fn get_contract(&self, contract_ref: &ContractRef) -> Result<Option<ContractDef>> {
        Ok(self.contracts.get(contract_ref).cloned())
    }

    fn get_active_contract(&self, stream: &StreamId) -> Result<Option<ContractDef>> {
        Ok(self
            .active_contracts
            .get(stream)
            .and_then(|cref| self.contracts.get(cref).cloned()))
    }

    fn get_lenses(&self) -> Result<Vec<SchemaLens>> {
        Ok(self.lenses.all_lenses())
    }

    fn apply_batch(&mut self, batch: StorageWriteBatch) -> Result<()> {
        for op in batch.ops_to_append {
            let id = op.header.id;
            let stream = op.header.stream.clone();
            if !self.ops.contains_key(&id) {
                self.ops.insert(id, op);
                self.stream_order.entry(stream).or_default().push(id);
            }
        }
        for (stream, heads) in batch.new_heads {
            self.heads.insert(stream, heads);
        }
        for (stream, contract) in batch.contracts_to_install {
            let cref = contract.contract_ref.clone();
            self.contracts.insert(cref.clone(), contract);
            self.active_contracts.insert(stream, cref);
        }
        for ucan in batch.ucans_to_store {
            self.ucans.insert(ucan.cid, ucan);
        }
        for cid in batch.revocations_to_add {
            self.revocations.insert(cid);
        }
        for (stream, root) in batch.stream_roots {
            self.stream_roots.entry(stream).or_insert(root);
        }
        for lens in batch.lenses_to_store {
            self.lenses.register(lens);
        }
        for ((stream, table, pk), row) in batch.row_updates {
            self.rows.insert((stream, table, pk), row);
        }
        for ((stream, table, pk), text) in batch.fts_updates {
            self.fts_docs.insert((stream, table, pk), text);
        }
        for (subject, key) in batch.subject_keys_to_put {
            self.subject_keys.insert(subject, key);
        }
        Ok(())
    }

    fn get_row(&self, stream: &StreamId, table: &str, pk: &[u8]) -> Result<Option<ProjectedRow>> {
        let pk_str = String::from_utf8_lossy(pk).into_owned();
        Ok(self
            .rows
            .get(&(stream.clone(), table.to_string(), pk_str))
            .cloned())
    }

    fn scan_table(&self, stream: &StreamId, table: &str) -> Result<Vec<ProjectedRow>> {
        Ok(self
            .rows
            .iter()
            .filter(|((s, t, _), _)| s == stream && t == table)
            .map(|(_, r)| r.clone())
            .collect())
    }

    fn search_fts(
        &self,
        stream: &StreamId,
        table: &str,
        query: &str,
        limit: usize,
    ) -> Result<Vec<ProjectedRow>> {
        let q_tokens: BTreeSet<String> = tokenize_fts(query).into_iter().collect();
        if q_tokens.is_empty() || limit == 0 {
            return Ok(Vec::new());
        }
        let mut scored: Vec<(usize, String, ProjectedRow)> = Vec::new();
        for ((s, t, pk), text) in &self.fts_docs {
            if s != stream || t != table {
                continue;
            }
            let doc_tokens = tokenize_fts(text);
            let hits = doc_tokens.iter().filter(|tok| q_tokens.contains(*tok)).count();
            if hits > 0 {
                if let Some(row) = self.rows.get(&(s.clone(), t.clone(), pk.clone())) {
                    scored.push((hits, pk.clone(), row.clone()));
                }
            }
        }
        scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        scored.truncate(limit);
        Ok(scored.into_iter().map(|(_, _, r)| r).collect())
    }

    fn dump_projection_bytes(&self, stream: &StreamId) -> Result<Vec<u8>> {
        let iter = self
            .rows
            .iter()
            .filter(|((s, _, _), _)| s == stream)
            .map(|(_, row)| row);
        canonical_dump_rows(iter)
    }

    fn rebuild_projections(&mut self, stream: &StreamId) -> Result<()> {
        // Clear existing projection rows and FTS docs for this stream.
        self.rows.retain(|(s, _, _), _| s != stream);
        self.fts_docs.retain(|(s, _, _), _| s != stream);

        // Restore base rows from snapshot if present.
        let mut covered = BTreeSet::new();
        if let Some(bundle) = self.snapshots.get(stream) {
            for ((table, pk), row) in &bundle.rows {
                self.rows
                    .insert((stream.clone(), table.clone(), pk.clone()), row.clone());
                if let Some(contract) = self.get_active_contract(stream)? {
                    let fts_text = extract_row_fts_text(row, &contract);
                    if !fts_text.is_empty() {
                        self.fts_docs
                            .insert((stream.clone(), table.clone(), pk.clone()), fts_text);
                    }
                }
            }
            covered = bundle.covered_ops.clone();
        }

        let Some(active_contract) = self.get_active_contract(stream)? else {
            return Ok(());
        };

        let op_ids = self.stream_order.get(stream).cloned().unwrap_or_default();
        for op_id in op_ids {
            if covered.contains(&op_id) {
                continue;
            }
            let Some(op) = self.ops.get(&op_id).cloned() else {
                continue;
            };
            if !matches!(op.header.kind, OpKind::Data(_)) {
                continue;
            }
            if is_op_proof_revoked(
                &op.header.proof,
                |cid| Ok(self.ucans.get(cid).cloned()),
                |cid| Ok(self.revocations.contains(cid)),
            )? {
                continue;
            }
            if op.scrubbed {
                continue;
            }
            let raw_payload: MutationPayload = bincode::deserialize(&op.payload)
                .map_err(|e| TallyError::Serialization(e.to_string()))?;
            let target_table = if op.header.contract != active_contract.contract_ref {
                let (_, conv) = self.lenses.convert(
                    &op.header.contract,
                    &active_contract.contract_ref,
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

            let key = (stream.clone(), target_table, raw_payload.pk.clone());
            let existing = self.rows.get(&key).cloned();
            let updated = fold_data_op_into_row(
                existing,
                &op,
                &active_contract,
                &self.lenses,
                |id| Ok(self.ops.get(id).map(|o| o.header.clone())),
            )?;
            let fts_text = extract_row_fts_text(&updated, &active_contract);
            self.fts_docs.insert(key.clone(), fts_text);
            self.rows.insert(key, updated);
        }

        Ok(())
    }

    fn scrub_subject_payloads(&mut self, subject: &SubjectId) -> Result<usize> {
        let mut count = 0usize;
        for op in self.ops.values_mut() {
            if op.header.subject.as_ref() == Some(subject) && !op.scrubbed {
                for b in &mut op.payload {
                    *b = 0;
                }
                op.scrubbed = true;
                count += 1;
            }
        }
        let stream_contracts: BTreeMap<StreamId, ContractDef> = self
            .active_contracts
            .iter()
            .filter_map(|(s, cref)| self.contracts.get(cref).map(|c| (s.clone(), c.clone())))
            .collect();

        for ((stream, _, _), row) in self.rows.iter_mut() {
            if row.subject.as_ref() == Some(subject) {
                if let Some(contract) = stream_contracts.get(stream) {
                    scrub_row_sensitive(row, contract);
                } else {
                    row.sensitive_scrubbed = true;
                }
            }
        }
        if let Some(mut old_key) = self.subject_keys.remove(subject) {
            for b in &mut old_key {
                unsafe { std::ptr::write_volatile(b, 0) };
            }
        }
        Ok(count)
    }

    fn load_subject_keys(&self) -> Result<BTreeMap<SubjectId, [u8; 32]>> {
        Ok(self.subject_keys.clone())
    }

    fn compact_stream(
        &mut self,
        stream: &StreamId,
        stable_frontier: &Frontier,
    ) -> Result<SnapshotMeta> {
        let mut covered_ops = BTreeSet::new();
        if let Some(existing) = self.snapshots.get(stream) {
            covered_ops.extend(existing.covered_ops.iter().copied());
        }
        let ids = self.stream_order.get(stream).cloned().unwrap_or_default();
        for id in &ids {
            covered_ops.insert(*id);
        }

        let mut rows_map = BTreeMap::new();
        for ((s, table, pk), row) in &self.rows {
            if s == stream {
                rows_map.insert((table.clone(), pk.clone()), row.clone());
            }
        }

        let proj_bytes = self.dump_projection_bytes(stream)?;
        let proj_hash = *blake3::hash(&proj_bytes).as_bytes();
        let snap_id = OpId(proj_hash);

        let meta = SnapshotMeta {
            snapshot_id: snap_id,
            stream: stream.clone(),
            frontier: stable_frontier.clone(),
            projection_hash: proj_hash,
            ops_covered: covered_ops.len(),
            segments_unlinked: 0,
        };

        let bundle = SnapshotBundle {
            meta: meta.clone(),
            stream_root: self.stream_roots.get(stream).cloned(),
            contracts: self.contracts.values().cloned().collect(),
            ucans: self.ucans.values().cloned().collect(),
            revocations: self.revocations.clone(),
            lenses: self.lenses.all_lenses(),
            rows: rows_map,
            covered_ops: covered_ops.clone(),
        };

        // Remove covered ops from active in-memory OpLog
        for id in &ids {
            self.ops.remove(id);
        }
        if let Some(order) = self.stream_order.get_mut(stream) {
            order.clear();
        }
        self.snapshots.insert(stream.clone(), bundle);
        Ok(meta)
    }

    fn export_snapshot(&self, stream: &StreamId) -> Result<Option<SnapshotBundle>> {
        Ok(self.snapshots.get(stream).cloned())
    }

    fn install_snapshot(&mut self, bundle: SnapshotBundle) -> Result<()> {
        let stream = bundle.meta.stream.clone();
        if let Some(root) = &bundle.stream_root {
            self.stream_roots.insert(stream.clone(), root.clone());
        }
        for c in &bundle.contracts {
            self.contracts.insert(c.contract_ref.clone(), c.clone());
            self.active_contracts
                .insert(stream.clone(), c.contract_ref.clone());
        }
        for u in &bundle.ucans {
            self.ucans.insert(u.cid, u.clone());
        }
        for r in &bundle.revocations {
            self.revocations.insert(*r);
        }
        for l in &bundle.lenses {
            self.lenses.register(l.clone());
        }
        self.rows.retain(|(s, _, _), _| s != &stream);
        self.fts_docs.retain(|(s, _, _), _| s != &stream);
        for ((table, pk), row) in &bundle.rows {
            self.rows
                .insert((stream.clone(), table.clone(), pk.clone()), row.clone());
            if let Some(contract) = self.get_active_contract(&stream)? {
                let text = extract_row_fts_text(row, &contract);
                if !text.is_empty() {
                    self.fts_docs
                        .insert((stream.clone(), table.clone(), pk.clone()), text);
                }
            }
        }
        self.heads
            .insert(stream.clone(), bundle.meta.frontier.clone());
        self.snapshots.insert(stream, bundle);
        Ok(())
    }
}
