use crate::error::{Result, TallyError};
use crate::types::{HlcTimestamp, OpId, SubjectId, Value};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Supported CRDT merge rules per contract field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum MergeRule {
    /// Last-Write-Wins ordered by (HlcTimestamp, OpId).
    Lww,
    /// Commutative integer counter (sum of deltas across unique operations).
    Counter,
    /// Add-Wins Observed-Remove / LWW-Element Set.
    Set,
    /// Multi-Value Register preserving concurrent non-dominated writes.
    Mv,
}

/// Entry metadata inside a CRDT Set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetEntryMeta {
    pub value: Value,
    pub add_clock: Option<(HlcTimestamp, OpId)>,
    pub remove_clock: Option<(HlcTimestamp, OpId)>,
}

impl SetEntryMeta {
    pub fn is_present(&self) -> bool {
        match (self.add_clock, self.remove_clock) {
            (Some(a), Some(r)) => a >= r, // Add-Wins on equal timestamp
            (Some(_), None) => true,
            _ => false,
        }
    }
}

/// Per-field materialized CRDT state stored inside a `ProjectedRow`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CrdtFieldState {
    Lww {
        value: Value,
        hlc: HlcTimestamp,
        op_id: OpId,
    },
    Counter {
        value: i64,
    },
    Set {
        /// Canonical key bytes -> entry metadata, deterministically ordered by BTreeMap.
        entries: BTreeMap<Vec<u8>, SetEntryMeta>,
    },
    Mv {
        /// Active concurrent values keyed by OpId.
        entries: BTreeMap<OpId, (HlcTimestamp, Value)>,
        /// Operation IDs superseded by causal descendants (`deps`).
        superseded: BTreeSet<OpId>,
    },
}

impl CrdtFieldState {
    /// Materializes the current query-facing `Value` from CRDT metadata.
    pub fn resolve(&self) -> Value {
        match self {
            CrdtFieldState::Lww { value, .. } => value.clone(),
            CrdtFieldState::Counter { value } => Value::Int(*value),
            CrdtFieldState::Set { entries } => {
                let list: Vec<Value> = entries
                    .values()
                    .filter(|e| e.is_present())
                    .map(|e| e.value.clone())
                    .collect();
                Value::List(list)
            }
            CrdtFieldState::Mv { entries, .. } => {
                let list: Vec<Value> = entries.values().map(|(_, v)| v.clone()).collect();
                Value::List(list)
            }
        }
    }

    /// Deterministically merges another CRDT field state of the same variant.
    pub fn merge(&mut self, other: &CrdtFieldState) -> Result<()> {
        match (self, other) {
            (
                CrdtFieldState::Lww {
                    value: v1,
                    hlc: h1,
                    op_id: id1,
                },
                CrdtFieldState::Lww {
                    value: v2,
                    hlc: h2,
                    op_id: id2,
                },
            ) => {
                if (*h2, *id2) > (*h1, *id1) {
                    *v1 = v2.clone();
                    *h1 = *h2;
                    *id1 = *id2;
                }
                Ok(())
            }
            (CrdtFieldState::Counter { value: c1 }, CrdtFieldState::Counter { value: c2 }) => {
                *c1 = c1.saturating_add(*c2);
                Ok(())
            }
            (
                CrdtFieldState::Set { entries: e1 },
                CrdtFieldState::Set { entries: e2 },
            ) => {
                for (k, meta2) in e2 {
                    e1.entry(k.clone())
                        .and_modify(|meta1| {
                            if meta2.add_clock > meta1.add_clock {
                                meta1.add_clock = meta2.add_clock;
                            }
                            if meta2.remove_clock > meta1.remove_clock {
                                meta1.remove_clock = meta2.remove_clock;
                            }
                        })
                        .or_insert_with(|| meta2.clone());
                }
                Ok(())
            }
            (
                CrdtFieldState::Mv {
                    entries: e1,
                    superseded: s1,
                },
                CrdtFieldState::Mv {
                    entries: e2,
                    superseded: s2,
                },
            ) => {
                for s in s2 {
                    s1.insert(*s);
                }
                for (id, val) in e2 {
                    if !s1.contains(id) {
                        e1.insert(*id, val.clone());
                    }
                }
                for s in s1.iter() {
                    e1.remove(s);
                }
                Ok(())
            }
            _ => Err(TallyError::Contract("CRDT merge rule mismatch".into())),
        }
    }
}

/// A single mutation applied to a field in a `MutationPayload`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FieldMutation {
    Set(Value),
    CounterAdd(i64),
    SetAdd(Vec<Value>),
    SetRemove(Vec<Value>),
    /// Encrypted sensitive field ciphertext bound to a SubjectId.
    EncryptedSensitive {
        nonce: [u8; 12],
        ciphertext: Vec<u8>,
    },
}

/// A materialized row in a projection table containing CRDT states for every field.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectedRow {
    pub table: String,
    pub pk: String,
    pub fields: BTreeMap<String, CrdtFieldState>,
    pub subject: Option<SubjectId>,
    pub sensitive_scrubbed: bool,
}

impl ProjectedRow {
    pub fn new(table: impl Into<String>, pk: impl Into<String>) -> Self {
        Self {
            table: table.into(),
            pk: pk.into(),
            fields: BTreeMap::new(),
            subject: None,
            sensitive_scrubbed: false,
        }
    }

    pub fn get_value(&self, field: &str) -> Option<Value> {
        self.fields.get(field).map(|f| f.resolve())
    }

    pub fn to_row(&self) -> crate::types::Row {
        let mut fields = BTreeMap::new();
        for (k, v) in &self.fields {
            fields.insert(k.clone(), v.resolve());
        }
        crate::types::Row {
            pk: self.pk.clone(),
            fields,
        }
    }
}

/// Applies a field mutation to an optional existing CRDT state using the given rule.
pub fn apply_field_mutation(
    existing: Option<CrdtFieldState>,
    rule: MergeRule,
    mutation: &FieldMutation,
    hlc: HlcTimestamp,
    op_id: OpId,
    causal_superseded: &[OpId],
) -> Result<CrdtFieldState> {
    match (rule, mutation) {
        (MergeRule::Lww, FieldMutation::Set(val)) => {
            let mut state = existing.unwrap_or(CrdtFieldState::Lww {
                value: val.clone(),
                hlc,
                op_id,
            });
            if let CrdtFieldState::Lww {
                value: cur_val,
                hlc: cur_hlc,
                op_id: cur_id,
            } = &mut state
            {
                if (hlc, op_id) > (*cur_hlc, *cur_id) {
                    *cur_val = val.clone();
                    *cur_hlc = hlc;
                    *cur_id = op_id;
                }
                Ok(state)
            } else {
                Err(TallyError::Contract("existing field state is not Lww".into()))
            }
        }
        (
            MergeRule::Lww,
            FieldMutation::EncryptedSensitive { nonce, ciphertext },
        ) => {
            let mut packed = Vec::with_capacity(12 + ciphertext.len());
            packed.extend_from_slice(nonce);
            packed.extend_from_slice(ciphertext);
            let val = Value::Bytes(packed);
            let mut state = existing.unwrap_or(CrdtFieldState::Lww {
                value: val.clone(),
                hlc,
                op_id,
            });
            if let CrdtFieldState::Lww {
                value: cur_val,
                hlc: cur_hlc,
                op_id: cur_id,
            } = &mut state
            {
                if (hlc, op_id) > (*cur_hlc, *cur_id) {
                    *cur_val = val;
                    *cur_hlc = hlc;
                    *cur_id = op_id;
                }
                Ok(state)
            } else {
                Err(TallyError::Contract("existing field state is not Lww".into()))
            }
        }
        (MergeRule::Counter, FieldMutation::CounterAdd(delta)) => {
            let current = match existing {
                Some(CrdtFieldState::Counter { value }) => value,
                None => 0,
                _ => {
                    return Err(TallyError::Contract(
                        "existing field state is not Counter".into(),
                    ))
                }
            };
            Ok(CrdtFieldState::Counter {
                value: current.saturating_add(*delta),
            })
        }
        (MergeRule::Set, FieldMutation::SetAdd(items)) => {
            let mut entries = match existing {
                Some(CrdtFieldState::Set { entries }) => entries,
                None => BTreeMap::new(),
                _ => return Err(TallyError::Contract("existing field state is not Set".into())),
            };
            let clock = (hlc, op_id);
            for item in items {
                let key = bincode::serialize(item)
                    .map_err(|e| TallyError::Serialization(e.to_string()))?;
                entries
                    .entry(key)
                    .and_modify(|meta| {
                        if meta.add_clock.map_or(true, |prev| clock > prev) {
                            meta.add_clock = Some(clock);
                        }
                    })
                    .or_insert_with(|| SetEntryMeta {
                        value: item.clone(),
                        add_clock: Some(clock),
                        remove_clock: None,
                    });
            }
            Ok(CrdtFieldState::Set { entries })
        }
        (MergeRule::Set, FieldMutation::SetRemove(items)) => {
            let mut entries = match existing {
                Some(CrdtFieldState::Set { entries }) => entries,
                None => BTreeMap::new(),
                _ => return Err(TallyError::Contract("existing field state is not Set".into())),
            };
            let clock = (hlc, op_id);
            for item in items {
                let key = bincode::serialize(item)
                    .map_err(|e| TallyError::Serialization(e.to_string()))?;
                entries
                    .entry(key)
                    .and_modify(|meta| {
                        if meta.remove_clock.map_or(true, |prev| clock > prev) {
                            meta.remove_clock = Some(clock);
                        }
                    })
                    .or_insert_with(|| SetEntryMeta {
                        value: item.clone(),
                        add_clock: None,
                        remove_clock: Some(clock),
                    });
            }
            Ok(CrdtFieldState::Set { entries })
        }
        (MergeRule::Mv, FieldMutation::Set(val)) => {
            let (mut entries, mut superseded) = match existing {
                Some(CrdtFieldState::Mv {
                    entries,
                    superseded,
                }) => (entries, superseded),
                None => (BTreeMap::new(), BTreeSet::new()),
                _ => return Err(TallyError::Contract("existing field state is not Mv".into())),
            };
            for dep in causal_superseded {
                superseded.insert(*dep);
                entries.remove(dep);
            }
            if !superseded.contains(&op_id) {
                entries.insert(op_id, (hlc, val.clone()));
            }
            Ok(CrdtFieldState::Mv {
                entries,
                superseded,
            })
        }
        _ => Err(TallyError::Contract(format!(
            "incompatible mutation {:?} for merge rule {:?}",
            mutation, rule
        ))),
    }
}
