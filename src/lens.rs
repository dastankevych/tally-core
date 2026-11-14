use crate::contract::MutationPayload;
use crate::crdt::FieldMutation;
use crate::error::{Result, TallyError};
use crate::types::ContractRef;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Declarative reversible schema transformation step for bidirectional lenses.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LensStep {
    /// Renames a field inside `MutationPayload.ops` (`from <-> to`).
    RenameField { from: String, to: String },
    /// Renames a projection table (`from <-> to`).
    RenameTable { from: String, to: String },
    /// Adds a constant default field when migrating forward (`v1 -> v2`),
    /// and strips it when migrating backward (`v2 -> v1`) if equal to default.
    AddFieldWithDefault {
        field: String,
        default_value: crate::types::Value,
    },
    /// Renames an operation kind (`from <-> to`).
    RenameKind { from: String, to: String },
}

/// Bidirectional schema lens converting payloads between `source` (`v1`) and `target` (`v2`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaLens {
    pub source: ContractRef,
    pub target: ContractRef,
    pub steps: Vec<LensStep>,
}

impl SchemaLens {
    pub fn new(source: ContractRef, target: ContractRef, steps: Vec<LensStep>) -> Self {
        Self {
            source,
            target,
            steps,
        }
    }

    /// Transforms `(kind, payload)` forward from `source` schema to `target` schema (`v1 -> v2`).
    pub fn forward(&self, kind: &str, payload: &MutationPayload) -> Result<(String, MutationPayload)> {
        let mut out_kind = kind.to_string();
        let mut out_payload = payload.clone();

        for step in &self.steps {
            match step {
                LensStep::RenameField { from, to } => {
                    if let Some(val) = out_payload.ops.remove(from) {
                        out_payload.ops.insert(to.clone(), val);
                    }
                }
                LensStep::RenameTable { from, to } => {
                    if &out_payload.table == from {
                        out_payload.table = to.clone();
                    }
                }
                LensStep::AddFieldWithDefault {
                    field,
                    default_value,
                } => {
                    out_payload
                        .ops
                        .entry(field.clone())
                        .or_insert_with(|| FieldMutation::Set(default_value.clone()));
                }
                LensStep::RenameKind { from, to } => {
                    if &out_kind == from {
                        out_kind = to.clone();
                    }
                }
            }
        }
        Ok((out_kind, out_payload))
    }

    /// Transforms `(kind, payload)` backward from `target` schema to `source` schema (`v2 -> v1`).
    pub fn backward(&self, kind: &str, payload: &MutationPayload) -> Result<(String, MutationPayload)> {
        let mut out_kind = kind.to_string();
        let mut out_payload = payload.clone();

        for step in self.steps.iter().rev() {
            match step {
                LensStep::RenameField { from, to } => {
                    if let Some(val) = out_payload.ops.remove(to) {
                        out_payload.ops.insert(from.clone(), val);
                    }
                }
                LensStep::RenameTable { from, to } => {
                    if &out_payload.table == to {
                        out_payload.table = from.clone();
                    }
                }
                LensStep::AddFieldWithDefault {
                    field,
                    default_value,
                } => {
                    if let Some(FieldMutation::Set(v)) = out_payload.ops.get(field) {
                        if v == default_value {
                            out_payload.ops.remove(field);
                        }
                    }
                }
                LensStep::RenameKind { from, to } => {
                    if &out_kind == to {
                        out_kind = from.clone();
                    }
                }
            }
        }
        Ok((out_kind, out_payload))
    }
}

/// Registry of bidirectional lenses keyed by `(source, target)`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LensRegistry {
    lenses: BTreeMap<(ContractRef, ContractRef), SchemaLens>,
}

impl LensRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, lens: SchemaLens) {
        let key = (lens.source.clone(), lens.target.clone());
        self.lenses.insert(key, lens);
    }

    pub fn all_lenses(&self) -> Vec<SchemaLens> {
        self.lenses.values().cloned().collect()
    }

    /// Converts `(kind, payload)` from `from` contract version to `to` contract version.
    /// Supports both direct forward (`v1 -> v2`) and inverse (`v2 -> v1`) paths.
    pub fn convert(
        &self,
        from: &ContractRef,
        to: &ContractRef,
        kind: &str,
        payload: &MutationPayload,
    ) -> Result<(String, MutationPayload)> {
        if from == to {
            return Ok((kind.to_string(), payload.clone()));
        }
        if let Some(lens) = self.lenses.get(&(from.clone(), to.clone())) {
            return lens.forward(kind, payload);
        }
        if let Some(lens) = self.lenses.get(&(to.clone(), from.clone())) {
            return lens.backward(kind, payload);
        }
        Err(TallyError::Lens(format!(
            "no lens registered between {} and {}",
            from, to
        )))
    }
}

/// Reference bidirectional lens `notes@1 <-> notes@2`.
pub fn notes_v1_to_v2_lens() -> SchemaLens {
    SchemaLens::new(
        ContractRef::new("notes", 1),
        ContractRef::new("notes", 2),
        vec![
            LensStep::RenameKind {
                from: "upsert_note".into(),
                to: "save_note".into(),
            },
            LensStep::RenameField {
                from: "title".into(),
                to: "heading".into(),
            },
        ],
    )
}
