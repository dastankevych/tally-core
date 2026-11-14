use crate::auth::UcanToken;
use crate::contract::{ContractDef, MutationPayload};
use crate::crdt::{apply_field_mutation, CrdtFieldState, FieldMutation, MergeRule, ProjectedRow};
use crate::error::{Result, TallyError};
use crate::lens::LensRegistry;
use crate::types::{Cid, HlcTimestamp, OpHeader, OpId, OpKind, RawOp, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Tokenizes text into normalized lowercase search terms for the local FTS index.
pub fn tokenize_fts(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    for ch in text.chars() {
        if ch.is_alphanumeric() || ch == '_' {
            for lc in ch.to_lowercase() {
                current.push(lc);
            }
        } else if !current.is_empty() {
            if current.len() >= 2 && !is_stopword(&current) {
                tokens.push(std::mem::take(&mut current));
            } else {
                current.clear();
            }
        }
    }
    if !current.is_empty() && current.len() >= 2 && !is_stopword(&current) {
        tokens.push(current);
    }
    tokens
}

fn is_stopword(word: &str) -> bool {
    matches!(word, "the" | "an" | "of" | "to" | "in" | "is" | "it" | "on")
}

/// Extracts all FTS-indexed text for a `ProjectedRow` given its `ContractDef`.
pub fn extract_row_fts_text(row: &ProjectedRow, contract: &ContractDef) -> String {
    let Some(schema) = contract.tables.get(&row.table) else {
        return String::new();
    };
    let mut parts = Vec::new();
    for (field_name, field_def) in &schema.fields {
        if field_def.fts_indexed && !field_def.sensitive {
            if let Some(state) = row.fields.get(field_name) {
                if let Value::Text(t) = state.resolve() {
                    parts.push(t);
                }
            }
        }
    }
    parts.join(" ")
}

/// Serializes projection rows deterministically in canonical `(table, pk)` lexicographical order.
pub fn canonical_dump_rows<'a>(
    rows: impl Iterator<Item = &'a ProjectedRow>,
) -> Result<Vec<u8>> {
    let mut ordered: BTreeMap<(&str, &str), &ProjectedRow> = BTreeMap::new();
    for r in rows {
        ordered.insert((r.table.as_str(), r.pk.as_str()), r);
    }
    let vec_rows: Vec<&ProjectedRow> = ordered.into_values().collect();
    bincode::serialize(&vec_rows).map_err(|e| TallyError::Serialization(e.to_string()))
}

/// Checks whether any UCAN token in the operation's `proof` delegation chain has been revoked.
pub fn is_op_proof_revoked<F, R>(
    proof_cid: &Option<Cid>,
    lookup_ucan: F,
    is_revoked: R,
) -> Result<bool>
where
    F: Fn(&Cid) -> Result<Option<UcanToken>>,
    R: Fn(&Cid) -> Result<bool>,
{
    let Some(mut cur) = *proof_cid else {
        return Ok(false);
    };
    let mut visited = BTreeSet::new();
    loop {
        if !visited.insert(cur) {
            return Ok(true);
        }
        if is_revoked(&cur)? {
            return Ok(true);
        }
        match lookup_ucan(&cur)? {
            Some(tok) => match tok.proof {
                Some(parent) => cur = parent,
                None => return Ok(false),
            },
            None => return Ok(false),
        }
    }
}

/// Collects causal ancestors of `op` whose `hlc >= min_hlc` for Multi-Value dominance checks.
pub fn collect_mv_superseded<F>(
    deps: &[OpId],
    min_hlc: HlcTimestamp,
    lookup_header: F,
) -> Result<Vec<OpId>>
where
    F: Fn(&OpId) -> Result<Option<OpHeader>>,
{
    let mut superseded = Vec::new();
    let mut seen = BTreeSet::new();
    let mut queue: VecDeque<OpId> = deps.iter().copied().collect();

    while let Some(id) = queue.pop_front() {
        if !seen.insert(id) {
            continue;
        }
        superseded.push(id);
        if let Some(hdr) = lookup_header(&id)? {
            if hdr.hlc >= min_hlc {
                for parent in &hdr.deps {
                    if !seen.contains(parent) {
                        queue.push_back(*parent);
                    }
                }
            }
        }
    }
    Ok(superseded)
}

/// Folds a single validated `Data` operation into a `ProjectedRow` using `contract` and optional `lenses`.
pub fn fold_data_op_into_row<F>(
    existing_row: Option<ProjectedRow>,
    op: &RawOp,
    active_contract: &ContractDef,
    lenses: &LensRegistry,
    lookup_header: F,
) -> Result<ProjectedRow>
where
    F: Fn(&OpId) -> Result<Option<OpHeader>>,
{
    let OpKind::Data(raw_kind) = &op.header.kind else {
        return Err(TallyError::Contract("expected Data operation kind".into()));
    };

    if op.scrubbed {
        // Scrubbed operations have erased payloads; keep existing row (or create empty stub without sensitive data).
        return Ok(existing_row.unwrap_or_else(|| {
            let mut r = ProjectedRow::new(
                active_contract
                    .tables
                    .keys()
                    .next()
                    .cloned()
                    .unwrap_or_else(|| "notes".into()),
                format!("scrubbed_{}", op.header.id.to_hex()),
            );
            r.subject = op.header.subject.clone();
            r.sensitive_scrubbed = true;
            r
        }));
    }

    let raw_payload: MutationPayload = bincode::deserialize(&op.payload)
        .map_err(|e| TallyError::Serialization(e.to_string()))?;

    let (eff_kind, eff_payload) = if op.header.contract != active_contract.contract_ref {
        lenses.convert(
            &op.header.contract,
            &active_contract.contract_ref,
            raw_kind,
            &raw_payload,
        )?
    } else {
        (raw_kind.clone(), raw_payload)
    };

    active_contract.validate_mutation(&eff_kind, &eff_payload)?;

    let table_schema = active_contract
        .tables
        .get(&eff_payload.table)
        .ok_or_else(|| TallyError::Contract("missing table schema".into()))?;

    let mut row =
        existing_row.unwrap_or_else(|| ProjectedRow::new(&eff_payload.table, &eff_payload.pk));
    if let Some(subj) = &op.header.subject {
        row.subject = Some(subj.clone());
    }

    for (field_name, mutation) in &eff_payload.ops {
        let field_def = table_schema
            .fields
            .get(field_name)
            .ok_or_else(|| TallyError::Contract(format!("unknown field {}", field_name)))?;

        let existing_field = row.fields.get(field_name).cloned();
        let superseded = if field_def.merge_rule == MergeRule::Mv {
            let min_hlc = match &existing_field {
                Some(CrdtFieldState::Mv { entries, .. }) => entries
                    .values()
                    .map(|(h, _)| *h)
                    .min()
                    .unwrap_or_default(),
                _ => HlcTimestamp::default(),
            };
            collect_mv_superseded(&op.header.deps, min_hlc, &lookup_header)?
        } else {
            Vec::new()
        };

        let next_state = apply_field_mutation(
            existing_field,
            field_def.merge_rule,
            mutation,
            op.header.hlc,
            op.header.id,
            &superseded,
        )?;
        row.fields.insert(field_name.clone(), next_state);
    }

    Ok(row)
}

/// Scrubs all `sensitive` fields from a `ProjectedRow` in-place when `db.forget(subject)` is called.
pub fn scrub_row_sensitive(row: &mut ProjectedRow, contract: &ContractDef) {
    if let Some(schema) = contract.tables.get(&row.table) {
        for (field_name, field_def) in &schema.fields {
            if field_def.sensitive {
                row.fields.remove(field_name);
            }
        }
    }
    row.sensitive_scrubbed = true;
}

/// Scrubs sensitive mutations out of a `MutationPayload` if needed, or tests if a payload has sensitive fields.
pub fn payload_has_only_scrubbed_sentinel(mut_val: &FieldMutation) -> bool {
    matches!(mut_val, FieldMutation::EncryptedSensitive { .. })
}
