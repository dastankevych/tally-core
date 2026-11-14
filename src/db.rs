use crate::auth::{verify_ucan_chain, KeyPair, UcanToken};
use crate::claim::{ClaimAuthority, ClaimStatus};
use crate::contract::{
    ConsistencyLevel, ContractDef, MutationPayload, NamedQueryDef, QueryParams,
};
use crate::crdt::FieldMutation;
use crate::crypto_erasure::SubjectKeyStore;
use crate::error::{Result, TallyError};
use crate::lens::{LensRegistry, SchemaLens};
use crate::storage::projection::{
    extract_row_fts_text, fold_data_op_into_row, scrub_row_sensitive,
};
use crate::storage::{SnapshotBundle, SnapshotMeta, StorageBackend, StorageWriteBatch};
use crate::sync::IngestReport;
use crate::types::{
    Cid, DidKey, Frontier, HlcClock, OpHeader, OpId, OpKind, RawOp, Row, StreamId, SubjectId,
    Value,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// Main embedded database handle combining all 6 layers over any `StorageBackend`.
pub struct TallyDb<S: StorageBackend> {
    storage: S,
    identity: KeyPair,
    clock: HlcClock,
    lenses: LensRegistry,
    keystore: Arc<SubjectKeyStore>,
    authority: Option<Arc<ClaimAuthority>>,
    orphan_buffer: BTreeMap<StreamId, Vec<RawOp>>,
    author_seqs: BTreeMap<(StreamId, DidKey), u64>,
    pinned_contracts: BTreeMap<StreamId, crate::types::ContractRef>,
    now_ms_override: Option<u64>,
}

impl<S: StorageBackend> TallyDb<S> {
    pub fn new(storage: S, identity: KeyPair) -> Self {
        let mut node_hash = [0u8; 8];
        let id_bytes = blake3::hash(identity.did().as_str().as_bytes());
        node_hash.copy_from_slice(&id_bytes.as_bytes()[..8]);
        let node_id = u64::from_le_bytes(node_hash);

        let mut lenses = LensRegistry::new();
        if let Ok(stored_lenses) = storage.get_lenses() {
            for l in stored_lenses {
                lenses.register(l);
            }
        }

        let keystore = match storage.load_subject_keys() {
            Ok(keys) => Arc::new(SubjectKeyStore::from_map(keys)),
            Err(_) => Arc::new(SubjectKeyStore::new()),
        };

        Self {
            storage,
            identity,
            clock: HlcClock::new(node_id),
            lenses,
            keystore,
            authority: None,
            orphan_buffer: BTreeMap::new(),
            author_seqs: BTreeMap::new(),
            pinned_contracts: BTreeMap::new(),
            now_ms_override: None,
        }
    }

    /// Pins this replica's local projection schema to a specific contract version
    /// (e.g., an older `v1` client that keeps projecting into `v1` via lenses even when `v2` is installed in the stream).
    pub fn pin_contract(&mut self, stream: &StreamId, contract_ref: crate::types::ContractRef) {
        self.pinned_contracts.insert(stream.clone(), contract_ref);
    }

    pub fn with_claim_authority(mut self, authority: Arc<ClaimAuthority>) -> Self {
        self.authority = Some(authority);
        self
    }

    pub fn with_keystore(mut self, keystore: Arc<SubjectKeyStore>) -> Self {
        if let Ok(stored) = self.storage.load_subject_keys() {
            keystore.merge_from(stored);
        }
        self.keystore = keystore;
        self
    }

    pub fn set_time_ms(&mut self, now_ms: u64) {
        self.now_ms_override = Some(now_ms);
    }

    fn current_time_ms(&self) -> u64 {
        if let Some(t) = self.now_ms_override {
            return t;
        }
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    pub fn did(&self) -> &DidKey {
        self.identity.did()
    }

    pub fn storage(&self) -> &S {
        &self.storage
    }

    pub fn storage_mut(&mut self) -> &mut S {
        &mut self.storage
    }

    fn enforce_claim_holder(
        &self,
        stream: &StreamId,
        pk: &str,
        author: &DidKey,
        require_authority: bool,
    ) -> Result<()> {
        let Some(auth) = &self.authority else {
            if require_authority {
                return Err(TallyError::ClaimError(
                    "claimed consistency requires a configured ClaimAuthority".into(),
                ));
            }
            return Ok(());
        };
        match auth.holder(stream, pk) {
            Some(ref holder) if holder == author => Ok(()),
            Some(holder) => Err(TallyError::ClaimError(format!(
                "key '{}' in stream '{}' is claimed by {}",
                pk, stream, holder
            ))),
            None => Err(TallyError::ClaimError(format!(
                "key '{}' in stream '{}' must be claimed via db.claim() before writing",
                pk, stream
            ))),
        }
    }

    pub fn register_lens(&mut self, lens: SchemaLens) -> Result<()> {
        self.lenses.register(lens.clone());
        let mut batch = StorageWriteBatch::default();
        batch.lenses_to_store.push(lens);
        self.storage.apply_batch(batch)
    }

    fn next_seq_for_self(&mut self, stream: &StreamId) -> Result<u64> {
        let key = (stream.clone(), self.identity.did().clone());
        if let Some(&last) = self.author_seqs.get(&key) {
            let next = last + 1;
            self.author_seqs.insert(key, next);
            return Ok(next);
        }
        let headers = self.storage.scan_stream_headers(stream)?;
        let max_existing = headers
            .into_iter()
            .filter(|h| &h.author == self.identity.did())
            .map(|h| h.seq)
            .max()
            .unwrap_or(0);
        let next = max_existing + 1;
        self.author_seqs.insert(key, next);
        Ok(next)
    }

    fn build_and_sign_op(
        &mut self,
        stream: &StreamId,
        contract: crate::types::ContractRef,
        kind: OpKind,
        payload: Vec<u8>,
        proof: Option<Cid>,
        subject: Option<SubjectId>,
    ) -> Result<(RawOp, Frontier)> {
        let current_heads = self.storage.get_heads(stream)?;
        let mut deps: Vec<OpId> = current_heads.iter().copied().collect();
        deps.sort();
        let seq = self.next_seq_for_self(stream)?;
        let hlc = self.clock.tick(self.current_time_ms());
        let payload_hash = *blake3::hash(&payload).as_bytes();

        let sign_bytes = OpHeader::canonical_signing_bytes(
            stream,
            self.identity.did(),
            seq,
            &deps,
            &hlc,
            &contract,
            &kind,
            &payload_hash,
            &proof,
            &subject,
        );
        let id = OpId(*blake3::hash(&sign_bytes).as_bytes());
        let sig = self.identity.sign(&sign_bytes);

        let mut next_heads = current_heads;
        for d in &deps {
            next_heads.remove(d);
        }
        next_heads.insert(id);

        let op = RawOp {
            header: OpHeader {
                id,
                stream: stream.clone(),
                author: self.identity.did().clone(),
                seq,
                deps,
                hlc,
                contract,
                kind,
                payload_hash,
                proof,
                subject,
                sig,
            },
            payload,
            scrubbed: false,
        };
        Ok((op, next_heads))
    }

    fn verify_delegation_token(&self, token: &UcanToken, now_ms: u64) -> Result<()> {
        token.verify_self()?;
        if now_ms >= token.expires_at_ms {
            return Err(TallyError::ExpiredCapability);
        }
        if self.storage.is_revoked(&token.cid)? {
            return Err(TallyError::RevokedCapability(token.cid.to_string()));
        }

        let root_owner = self.storage.get_stream_root(&token.stream)?;
        match token.proof {
            None => {
                if let Some(root) = &root_owner {
                    if &token.issuer != root {
                        return Err(TallyError::Unauthorized(
                            "root UCAN token must be issued by stream root".into(),
                        ));
                    }
                }
                Ok(())
            }
            Some(parent_cid) => {
                // Verify parent chain completely (including no widening & expiry bounds)
                verify_ucan_chain(
                    &token.issuer,
                    &token.stream,
                    &OpKind::Delegate,
                    &Some(parent_cid),
                    root_owner.as_ref(),
                    now_ms,
                    |cid| self.storage.get_ucan(cid),
                    |cid| self.storage.is_revoked(cid),
                )?;
                let parent = self
                    .storage
                    .get_ucan(&parent_cid)?
                    .ok_or_else(|| TallyError::Unauthorized("missing parent UCAN".into()))?;
                if token.expires_at_ms > parent.expires_at_ms {
                    return Err(TallyError::Unauthorized(
                        "delegated token cannot outlive parent".into(),
                    ));
                }
                for child_cap in &token.capabilities {
                    let covered = parent.capabilities.iter().any(|p| p.allows(child_cap));
                    if !covered {
                        return Err(TallyError::Unauthorized(format!(
                            "privilege widening rejected for {:?}",
                            child_cap
                        )));
                    }
                }
                Ok(())
            }
        }
    }

    // --- Public API from docs/architecture/overview-and-layers.md ---

    /// Installs or upgrades a declarative contract as an operation in the stream.
    pub fn install_contract(
        &mut self,
        stream: &StreamId,
        contract: ContractDef,
        proof: Option<Cid>,
    ) -> Result<OpId> {
        let now_ms = self.current_time_ms();
        let root_owner = self.storage.get_stream_root(stream)?;
        verify_ucan_chain(
            self.did(),
            stream,
            &OpKind::InstallContract,
            &proof,
            root_owner.as_ref(),
            now_ms,
            |cid| self.storage.get_ucan(cid),
            |cid| self.storage.is_revoked(cid),
        )?;

        let payload = bincode::serialize(&contract)
            .map_err(|e| TallyError::Serialization(e.to_string()))?;
        let (op, next_heads) = self.build_and_sign_op(
            stream,
            contract.contract_ref.clone(),
            OpKind::InstallContract,
            payload,
            proof,
            None,
        )?;
        let id = op.header.id;

        let mut batch = StorageWriteBatch::default();
        batch.ops_to_append.push(op);
        batch.new_heads.insert(stream.clone(), next_heads);
        batch
            .contracts_to_install
            .push((stream.clone(), contract));
        if root_owner.is_none() {
            batch
                .stream_roots
                .insert(stream.clone(), self.did().clone());
        }
        self.storage.apply_batch(batch)?;
        // Re-fold any existing historical operations under the newly active contract (using lenses if upgraded)
        self.storage.rebuild_projections(stream)?;
        Ok(id)
    }

    /// Appends a signed data operation to the stream and updates local projections & FTS.
    pub fn append(
        &mut self,
        stream: &StreamId,
        kind: &str,
        mut payload: MutationPayload,
        proof: Option<Cid>,
    ) -> Result<OpId> {
        let now_ms = self.current_time_ms();
        let root_owner = self.storage.get_stream_root(stream)?;
        let op_kind = OpKind::Data(kind.to_string());

        verify_ucan_chain(
            self.did(),
            stream,
            &op_kind,
            &proof,
            root_owner.as_ref(),
            now_ms,
            |cid| self.storage.get_ucan(cid),
            |cid| self.storage.is_revoked(cid),
        )?;

        let active_contract = self
            .storage
            .get_active_contract(stream)?
            .ok_or_else(|| TallyError::UnknownContract(stream.to_string()))?;
        active_contract.validate_mutation(kind, &payload)?;
        if active_contract.consistency == ConsistencyLevel::Claimed {
            self.enforce_claim_holder(stream, &payload.pk, self.did(), true)?;
        }

        // Encrypt any `sensitive: true` fields with the subject's AES-256-GCM key
        let mut encrypted_subject_key = None;
        if let Some(subj) = &payload.subject {
            if let Some(table_schema) = active_contract.tables.get(&payload.table) {
                for (fname, mutation) in payload.ops.iter_mut() {
                    if let Some(fdef) = table_schema.fields.get(fname) {
                        if fdef.sensitive {
                            if let FieldMutation::Set(plain_val) = mutation {
                                let (nonce, ciphertext) =
                                    self.keystore.encrypt_value(subj, plain_val)?;
                                *mutation = FieldMutation::EncryptedSensitive { nonce, ciphertext };
                                if let Some(key_bytes) = self.keystore.get_key(subj) {
                                    encrypted_subject_key = Some((subj.clone(), key_bytes));
                                }
                            }
                        }
                    }
                }
            }
        }

        let subject = payload.subject.clone();
        let raw_payload =
            bincode::serialize(&payload).map_err(|e| TallyError::Serialization(e.to_string()))?;

        let (op, next_heads) = self.build_and_sign_op(
            stream,
            active_contract.contract_ref.clone(),
            op_kind,
            raw_payload,
            proof,
            subject,
        )?;
        let id = op.header.id;

        let existing_row = self
            .storage
            .get_row(stream, &payload.table, payload.pk.as_bytes())?;
        let updated_row = fold_data_op_into_row(
            existing_row,
            &op,
            &active_contract,
            &self.lenses,
            |hdr_id| self.storage.get_op_header(hdr_id),
        )?;
        let fts_text = extract_row_fts_text(&updated_row, &active_contract);

        let mut batch = StorageWriteBatch::default();
        batch.ops_to_append.push(op);
        batch.new_heads.insert(stream.clone(), next_heads);
        batch
            .row_updates
            .insert((stream.clone(), payload.table.clone(), payload.pk.clone()), updated_row);
        batch
            .fts_updates
            .insert((stream.clone(), payload.table, payload.pk), fts_text);
        if let Some((subj, key_bytes)) = encrypted_subject_key {
            batch.subject_keys_to_put.insert(subj, key_bytes);
        }

        self.storage.apply_batch(batch)?;
        Ok(id)
    }

    /// Executes a declarative named query against materialized projections / FTS,
    /// returning `(rows, frontier)`.
    pub fn query(
        &self,
        stream: &StreamId,
        named_query: &str,
        params: QueryParams,
    ) -> Result<(Vec<Row>, Frontier)> {
        let contract = self
            .storage
            .get_active_contract(stream)?
            .ok_or_else(|| TallyError::UnknownContract(stream.to_string()))?;
        let qdef = contract.named_queries.get(named_query).ok_or_else(|| {
            TallyError::InvalidQuery(format!(
                "unknown named query '{}' in contract {}",
                named_query, contract.contract_ref
            ))
        })?;

        let proj_rows = match (qdef, params) {
            (NamedQueryDef::ScanAll { table }, QueryParams::None) => {
                self.storage.scan_table(stream, table)?
            }
            (NamedQueryDef::ByPk { table }, QueryParams::Pk(pk)) => self
                .storage
                .get_row(stream, table, pk.as_bytes())?
                .into_iter()
                .collect(),
            (
                NamedQueryDef::FtsSearch {
                    table,
                    default_limit,
                },
                QueryParams::Fts { text, limit },
            ) => self
                .storage
                .search_fts(stream, table, &text, limit.unwrap_or(*default_limit))?,
            (NamedQueryDef::ByFieldEq { table, field }, QueryParams::FieldValue(expected)) => {
                self.storage
                    .scan_table(stream, table)?
                    .into_iter()
                    .filter(|r| r.get_value(field).as_ref() == Some(&expected))
                    .collect()
            }
            _ => {
                return Err(TallyError::InvalidQuery(format!(
                    "mismatched parameters for query '{}'",
                    named_query
                )))
            }
        };

        let mut rows = Vec::with_capacity(proj_rows.len());
        for prow in proj_rows {
            let mut row = prow.to_row();
            if let Some(table_schema) = contract.tables.get(&prow.table) {
                for (fname, fdef) in &table_schema.fields {
                    if fdef.sensitive {
                        if prow.sensitive_scrubbed {
                            row.fields.insert(fname.clone(), Value::Null);
                        } else if let Some(Value::Bytes(packed)) = row.fields.get(fname) {
                            if packed.len() >= 12 {
                                if let Some(subj) = &prow.subject {
                                    let mut nonce = [0u8; 12];
                                    nonce.copy_from_slice(&packed[..12]);
                                    match self.keystore.decrypt_value(subj, &nonce, &packed[12..]) {
                                        Ok(plain) => {
                                            row.fields.insert(fname.clone(), plain);
                                        }
                                        Err(_) => {
                                            row.fields.insert(fname.clone(), Value::Null);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            rows.push(row);
        }

        let frontier = self.storage.get_heads(stream)?;
        Ok((rows, frontier))
    }

    /// Returns the current causal DAG heads for `stream`.
    pub fn heads(&self, stream: &StreamId) -> Result<Frontier> {
        self.storage.get_heads(stream)
    }

    /// Builds a compact (~O(log N) hashes) causal ancestor locator containing current `heads`
    /// plus exponentially backed-off historical operation IDs so offline-divergent peers avoid
    /// re-sending shared prefixes in `missing()`.
    pub fn sync_locator(&self, stream: &StreamId) -> Result<Frontier> {
        let mut locator = self.storage.get_heads(stream)?;
        let headers = self.storage.scan_stream_headers(stream)?;
        if headers.is_empty() {
            return Ok(locator);
        }
        let len = headers.len();
        let mut step = 1usize;
        let mut offset = 0usize;
        while offset < len {
            let idx = len - 1 - offset;
            locator.insert(headers[idx].id);
            if offset < 8 {
                offset += 1;
            } else {
                offset = offset.saturating_add(step);
                step = step.saturating_mul(2);
            }
        }
        locator.insert(headers[0].id);
        Ok(locator)
    }

    /// Computes operations in `stream` missing from `remote_heads`.
    pub fn missing(&self, stream: &StreamId, remote_heads: &Frontier) -> Result<Vec<RawOp>> {
        if let Some(active) = self.storage.get_active_contract(stream)? {
            if active.consistency == ConsistencyLevel::Local {
                return Ok(Vec::new());
            }
        }
        let all_ops = self.storage.scan_stream_ops(stream, 0)?;
        if remote_heads.is_empty() {
            return Ok(all_ops);
        }

        let by_id: BTreeMap<OpId, &RawOp> = all_ops.iter().map(|o| (o.header.id, o)).collect();
        let mut remote_known = BTreeSet::new();
        let mut queue: std::collections::VecDeque<OpId> = remote_heads.iter().copied().collect();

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
            } else if let Ok(Some(hdr)) = self.storage.get_op_header(&id) {
                for dep in hdr.deps {
                    if !remote_known.contains(&dep) {
                        queue.push_back(dep);
                    }
                }
            }
        }

        Ok(all_ops
            .into_iter()
            .filter(|op| !remote_known.contains(&op.header.id))
            .collect())
    }

    /// Ingests remote operations: verifies signatures, UCAN chain, revocations, schema/lens,
    /// manages orphan buffering, writes to OpLog, and folds projections.
    pub fn ingest(&mut self, ops: Vec<RawOp>) -> Result<IngestReport> {
        let mut report = IngestReport::default();
        if ops.is_empty() {
            return Ok(report);
        }

        let input_ids: BTreeSet<OpId> = ops.iter().map(|o| o.header.id).collect();
        let mut touched_streams = BTreeSet::new();
        let mut pending: Vec<RawOp> = Vec::new();

        for op in ops {
            if self.storage.has_op(&op.header.id)? {
                report.duplicates += 1;
                continue;
            }
            touched_streams.insert(op.header.stream.clone());
            pending.push(op);
        }

        // Include previously buffered orphans for any touched streams
        for stream in &touched_streams {
            if let Some(orphans) = self.orphan_buffer.remove(stream) {
                for o in orphans {
                    if !self.storage.has_op(&o.header.id)? && !pending.iter().any(|p| p.header.id == o.header.id) {
                        pending.push(o);
                    }
                }
            }
        }

        // Fixed-point topological processing loop
        loop {
            let mut progressed = false;
            let mut next_pending = Vec::new();

            for op in pending {
                if self.storage.has_op(&op.header.id)? {
                    if input_ids.contains(&op.header.id) {
                        report.duplicates += 1;
                    }
                    continue;
                }

                // Check causal dependencies
                let mut missing_dep = false;
                for dep in &op.header.deps {
                    if !self.storage.has_op(dep)? {
                        missing_dep = true;
                        break;
                    }
                }
                if missing_dep {
                    next_pending.push(op);
                    continue;
                }

                // All causal dependencies satisfied -> validate and apply!
                match self.validate_and_apply_remote_op(op.clone()) {
                    Ok(()) => {
                        report.applied += 1;
                        progressed = true;
                    }
                    Err(e) => {
                        report.rejected += 1;
                        report.errors.push((op.header.id, e.to_string()));
                    }
                }
            }

            pending = next_pending;
            if !progressed || pending.is_empty() {
                break;
            }
        }

        // Re-queue unresolved ops in orphan_buffer
        for op in pending {
            if input_ids.contains(&op.header.id) {
                report.buffered_orphans += 1;
            }
            self.orphan_buffer
                .entry(op.header.stream.clone())
                .or_default()
                .push(op);
        }

        Ok(report)
    }

    fn validate_and_apply_remote_op(&mut self, op: RawOp) -> Result<()> {
        let now_ms = self.current_time_ms();
        let hdr = &op.header;

        // 1. Verify OpId hash & payload hash (if un-scrubbed) & Ed25519 signature
        let sign_bytes = OpHeader::canonical_signing_bytes(
            &hdr.stream,
            &hdr.author,
            hdr.seq,
            &hdr.deps,
            &hdr.hlc,
            &hdr.contract,
            &hdr.kind,
            &hdr.payload_hash,
            &hdr.proof,
            &hdr.subject,
        );
        let expected_id = OpId(*blake3::hash(&sign_bytes).as_bytes());
        if expected_id != hdr.id {
            return Err(TallyError::InvalidHash);
        }
        if !op.scrubbed {
            let actual_ph = *blake3::hash(&op.payload).as_bytes();
            if actual_ph != hdr.payload_hash {
                return Err(TallyError::InvalidHash);
            }
        }
        KeyPair::verify_with_did(&hdr.author, &sign_bytes, &hdr.sig)?;

        // Advance local HLC
        self.clock.observe(hdr.hlc, now_ms);

        // 2. Verify UCAN authorization & revocations
        let root_owner = self.storage.get_stream_root(&hdr.stream)?;
        verify_ucan_chain(
            &hdr.author,
            &hdr.stream,
            &hdr.kind,
            &hdr.proof,
            root_owner.as_ref(),
            now_ms,
            |cid| self.storage.get_ucan(cid),
            |cid| self.storage.is_revoked(cid),
        )?;

        // 3. Process by OpKind and construct atomic StorageWriteBatch
        let mut batch = StorageWriteBatch::default();
        let mut next_heads = self.storage.get_heads(&hdr.stream)?;
        for dep in &hdr.deps {
            next_heads.remove(dep);
        }
        next_heads.insert(hdr.id);
        batch.new_heads.insert(hdr.stream.clone(), next_heads);

        let mut needs_rebuild = false;
        let pinned_ref = self.pinned_contracts.get(&hdr.stream).cloned();

        match &hdr.kind {
            OpKind::InstallContract => {
                let contract: ContractDef = bincode::deserialize(&op.payload)
                    .map_err(|e| TallyError::Serialization(e.to_string()))?;
                if let Some(pinned) = pinned_ref {
                    // Keep the pinned local contract active if this replica stays on an older version
                    if let Some(pinned_def) = self.storage.get_contract(&pinned)? {
                        batch
                            .contracts_to_install
                            .push((hdr.stream.clone(), contract));
                        batch
                            .contracts_to_install
                            .push((hdr.stream.clone(), pinned_def));
                    } else {
                        batch
                            .contracts_to_install
                            .push((hdr.stream.clone(), contract));
                        needs_rebuild = true;
                    }
                } else {
                    batch
                        .contracts_to_install
                        .push((hdr.stream.clone(), contract));
                    needs_rebuild = true;
                }
                if root_owner.is_none() {
                    batch
                        .stream_roots
                        .insert(hdr.stream.clone(), hdr.author.clone());
                }
            }
            OpKind::Delegate => {
                let token: UcanToken = bincode::deserialize(&op.payload)
                    .map_err(|e| TallyError::Serialization(e.to_string()))?;
                // Validate historical delegation against its causal creation time (`hdr.hlc.wall_ms`)
                // so expired tokens are still recorded in the causal log, while *exercising* them fails.
                self.verify_delegation_token(&token, hdr.hlc.wall_ms)?;
                batch.ucans_to_store.push(token);
            }
            OpKind::Revoke => {
                let revoked_cid: Cid = bincode::deserialize(&op.payload)
                    .map_err(|e| TallyError::Serialization(e.to_string()))?;
                batch.revocations_to_add.push(revoked_cid);
                needs_rebuild = true;
            }
            OpKind::Snapshot => {}
            OpKind::Data(kind_name) => {
                let active_contract = self
                    .storage
                    .get_active_contract(&hdr.stream)?
                    .ok_or_else(|| TallyError::UnknownContract(hdr.stream.to_string()))?;

                if active_contract.consistency == ConsistencyLevel::Local && &hdr.author != self.did()
                {
                    return Err(TallyError::Unauthorized(
                        "cannot ingest remote data ops for a Local-consistency contract".into(),
                    ));
                }

                if !op.scrubbed {
                    let raw_payload: MutationPayload = bincode::deserialize(&op.payload)
                        .map_err(|e| TallyError::Serialization(e.to_string()))?;
                    let (_, eff_payload) = if hdr.contract != active_contract.contract_ref {
                        self.lenses.convert(
                            &hdr.contract,
                            &active_contract.contract_ref,
                            kind_name,
                            &raw_payload,
                        )?
                    } else {
                        (kind_name.clone(), raw_payload)
                    };
                    if active_contract.consistency == ConsistencyLevel::Claimed {
                        self.enforce_claim_holder(
                            &hdr.stream,
                            &eff_payload.pk,
                            &hdr.author,
                            false,
                        )?;
                    }

                    let existing_row = self.storage.get_row(
                        &hdr.stream,
                        &eff_payload.table,
                        eff_payload.pk.as_bytes(),
                    )?;
                    let updated_row = fold_data_op_into_row(
                        existing_row,
                        &op,
                        &active_contract,
                        &self.lenses,
                        |id| self.storage.get_op_header(id),
                    )?;
                    let fts_text = extract_row_fts_text(&updated_row, &active_contract);
                    batch.row_updates.insert(
                        (hdr.stream.clone(), eff_payload.table.clone(), eff_payload.pk.clone()),
                        updated_row,
                    );
                    batch.fts_updates.insert(
                        (hdr.stream.clone(), eff_payload.table, eff_payload.pk),
                        fts_text,
                    );
                } else {
                    let mut stub = fold_data_op_into_row(
                        None,
                        &op,
                        &active_contract,
                        &self.lenses,
                        |id| self.storage.get_op_header(id),
                    )?;
                    scrub_row_sensitive(&mut stub, &active_contract);
                    batch.row_updates.insert(
                        (hdr.stream.clone(), stub.table.clone(), stub.pk.clone()),
                        stub,
                    );
                }
            }
        }

        let stream_for_rebuild = hdr.stream.clone();
        batch.ops_to_append.push(op);
        self.storage.apply_batch(batch)?;

        if needs_rebuild {
            self.storage.rebuild_projections(&stream_for_rebuild)?;
        }

        Ok(())
    }

    /// Issues and records a UCAN capability delegation as an operation in the stream.
    pub fn delegate(&mut self, ucan: UcanToken, proof: Option<Cid>) -> Result<OpId> {
        let now_ms = self.current_time_ms();
        self.verify_delegation_token(&ucan, now_ms)?;

        let root_owner = self.storage.get_stream_root(&ucan.stream)?;
        // Author recording the delegation in the stream must have Delegate (or Root) permission,
        // or be the issuer holding the parent capability.
        if let Some(root) = &root_owner {
            if self.did() != root {
                verify_ucan_chain(
                    self.did(),
                    &ucan.stream,
                    &OpKind::Delegate,
                    &proof,
                    root_owner.as_ref(),
                    now_ms,
                    |cid| self.storage.get_ucan(cid),
                    |cid| self.storage.is_revoked(cid),
                )?;
            }
        }

        let stream = ucan.stream.clone();
        let contract = self
            .storage
            .get_active_contract(&stream)?
            .map(|c| c.contract_ref)
            .unwrap_or_else(|| crate::types::ContractRef::new("system", 1));
        let payload =
            bincode::serialize(&ucan).map_err(|e| TallyError::Serialization(e.to_string()))?;

        let (op, next_heads) =
            self.build_and_sign_op(&stream, contract, OpKind::Delegate, payload, proof, None)?;
        let id = op.header.id;

        let mut batch = StorageWriteBatch::default();
        batch.ops_to_append.push(op);
        batch.new_heads.insert(stream, next_heads);
        batch.ucans_to_store.push(ucan);
        self.storage.apply_batch(batch)?;
        Ok(id)
    }

    /// Revokes a UCAN capability token (`cid`) via a signed operation in the stream.
    pub fn revoke(&mut self, stream: &StreamId, cid: Cid, proof: Option<Cid>) -> Result<OpId> {
        let now_ms = self.current_time_ms();
        let root_owner = self.storage.get_stream_root(stream)?;
        verify_ucan_chain(
            self.did(),
            stream,
            &OpKind::Revoke,
            &proof,
            root_owner.as_ref(),
            now_ms,
            |c| self.storage.get_ucan(c),
            |c| self.storage.is_revoked(c),
        )?;

        let contract = self
            .storage
            .get_active_contract(stream)?
            .map(|c| c.contract_ref)
            .unwrap_or_else(|| crate::types::ContractRef::new("system", 1));
        let payload =
            bincode::serialize(&cid).map_err(|e| TallyError::Serialization(e.to_string()))?;

        let (op, next_heads) =
            self.build_and_sign_op(stream, contract, OpKind::Revoke, payload, proof, None)?;
        let id = op.header.id;

        let mut batch = StorageWriteBatch::default();
        batch.ops_to_append.push(op);
        batch.new_heads.insert(stream.clone(), next_heads);
        batch.revocations_to_add.push(cid);
        self.storage.apply_batch(batch)?;

        // Rebuild projections so revocation strictly prevails over any prior concurrent ops
        self.storage.rebuild_projections(stream)?;
        Ok(id)
    }

    /// Executes a linearizable claim for `(stream, key)` against the stream's authority node.
    pub fn claim(&self, stream: &StreamId, key: &str) -> Result<ClaimStatus> {
        let auth = self.authority.as_ref().ok_or_else(|| {
            TallyError::ClaimError("no ClaimAuthority configured for this node".into())
        })?;
        auth.claim(stream, key, self.did())
    }

    /// Cryptographically erases all sensitive data belonging to `subject` (`db.forget`).
    /// Preserves operation headers, payload hashes, signatures, and causal `deps`.
    pub fn forget(&mut self, subject: &SubjectId) -> Result<usize> {
        self.keystore.shred_key(subject);
        self.storage.scrub_subject_payloads(subject)
    }

    /// Compacts the stream up to its current heads into a snapshot
    /// and unlinks obsolete log segments from disk.
    pub fn compact(&mut self, stream: &StreamId) -> Result<SnapshotMeta> {
        let heads = self.storage.get_heads(stream)?;
        self.compact_at(stream, &heads)
    }

    pub fn compact_at(
        &mut self,
        stream: &StreamId,
        stable_frontier: &Frontier,
    ) -> Result<SnapshotMeta> {
        self.storage.compact_stream(stream, stable_frontier)
    }

    // --- Integrity, Rebuild & Snapshot Helpers ---

    pub fn dump_projection_bytes(&self, stream: &StreamId) -> Result<Vec<u8>> {
        self.storage.dump_projection_bytes(stream)
    }

    pub fn rebuild_projections(&mut self, stream: &StreamId) -> Result<()> {
        self.storage.rebuild_projections(stream)
    }

    pub fn export_snapshot(&self, stream: &StreamId) -> Result<Option<SnapshotBundle>> {
        self.storage.export_snapshot(stream)
    }

    pub fn install_snapshot(&mut self, bundle: SnapshotBundle) -> Result<()> {
        for l in &bundle.lenses {
            self.lenses.register(l.clone());
        }
        self.storage.install_snapshot(bundle)
    }

    /// Verifies cryptographic hash and Ed25519 signature integrity of all operations in `stream`
    /// (must succeed even after `db.forget` has scrubbed sensitive payloads).
    pub fn verify_stream_integrity(&self, stream: &StreamId) -> Result<usize> {
        let ops = self.storage.scan_stream_ops(stream, 0)?;
        let mut count = 0usize;
        for op in &ops {
            let hdr = &op.header;
            let sign_bytes = OpHeader::canonical_signing_bytes(
                &hdr.stream,
                &hdr.author,
                hdr.seq,
                &hdr.deps,
                &hdr.hlc,
                &hdr.contract,
                &hdr.kind,
                &hdr.payload_hash,
                &hdr.proof,
                &hdr.subject,
            );
            let expected_id = OpId(*blake3::hash(&sign_bytes).as_bytes());
            if expected_id != hdr.id {
                return Err(TallyError::InvalidHash);
            }
            if !op.scrubbed {
                let actual_ph = *blake3::hash(&op.payload).as_bytes();
                if actual_ph != hdr.payload_hash {
                    return Err(TallyError::InvalidHash);
                }
            }
            KeyPair::verify_with_did(&hdr.author, &sign_bytes, &hdr.sig)?;
            count += 1;
        }
        Ok(count)
    }
}
