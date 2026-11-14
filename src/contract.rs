use crate::crdt::{FieldMutation, MergeRule};
use crate::types::{ContractRef, SubjectId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Consistency guarantee required by a contract or operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ConsistencyLevel {
    Local,
    Eventual,
    Claimed,
}

/// Field declaration in a projection table schema.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldDef {
    pub name: String,
    pub merge_rule: MergeRule,
    pub sensitive: bool,
    pub fts_indexed: bool,
}

impl FieldDef {
    pub fn new(name: impl Into<String>, merge_rule: MergeRule) -> Self {
        Self {
            name: name.into(),
            merge_rule,
            sensitive: false,
            fts_indexed: false,
        }
    }

    pub fn sensitive(mut self) -> Self {
        self.sensitive = true;
        self
    }

    pub fn fts(mut self) -> Self {
        self.fts_indexed = true;
        self
    }
}

/// Schema of a projection table inside a contract.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableSchema {
    pub name: String,
    pub primary_key: String,
    pub fields: BTreeMap<String, FieldDef>,
}

impl TableSchema {
    pub fn new(name: impl Into<String>, primary_key: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            primary_key: primary_key.into(),
            fields: BTreeMap::new(),
        }
    }

    pub fn with_field(mut self, field: FieldDef) -> Self {
        self.fields.insert(field.name.clone(), field);
        self
    }
}

/// Declarative named query supported by `db.query`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NamedQueryDef {
    ScanAll { table: String },
    ByPk { table: String },
    FtsSearch { table: String, default_limit: usize },
    ByFieldEq { table: String, field: String },
}

/// Parameters passed to `db.query(named_query, params)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum QueryParams {
    None,
    Pk(String),
    Fts { text: String, limit: Option<usize> },
    FieldValue(crate::types::Value),
}

/// Declarative contract installed via `db.install_contract`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractDef {
    pub contract_ref: ContractRef,
    pub tables: BTreeMap<String, TableSchema>,
    pub allowed_kinds: BTreeSet<String>,
    pub consistency: ConsistencyLevel,
    pub named_queries: BTreeMap<String, NamedQueryDef>,
}

impl ContractDef {
    pub fn new(name: impl Into<String>, version: u32, consistency: ConsistencyLevel) -> Self {
        Self {
            contract_ref: ContractRef::new(name, version),
            tables: BTreeMap::new(),
            allowed_kinds: BTreeSet::new(),
            consistency,
            named_queries: BTreeMap::new(),
        }
    }

    pub fn with_table(mut self, table: TableSchema) -> Self {
        self.tables.insert(table.name.clone(), table);
        self
    }

    pub fn with_kind(mut self, kind: impl Into<String>) -> Self {
        self.allowed_kinds.insert(kind.into());
        self
    }

    pub fn with_query(mut self, name: impl Into<String>, def: NamedQueryDef) -> Self {
        self.named_queries.insert(name.into(), def);
        self
    }

    /// Validates an application `MutationPayload` against this contract schema.
    pub fn validate_mutation(
        &self,
        kind: &str,
        payload: &MutationPayload,
    ) -> crate::error::Result<()> {
        if !self.allowed_kinds.is_empty() && !self.allowed_kinds.contains(kind) {
            return Err(crate::error::TallyError::Contract(format!(
                "operation kind '{}' is not allowed by contract {}",
                kind, self.contract_ref
            )));
        }
        let table = self.tables.get(&payload.table).ok_or_else(|| {
            crate::error::TallyError::Contract(format!(
                "unknown table '{}' in contract {}",
                payload.table, self.contract_ref
            ))
        })?;
        for (field_name, mutation) in &payload.ops {
            let field_def = table.fields.get(field_name).ok_or_else(|| {
                crate::error::TallyError::Contract(format!(
                    "unknown field '{}.{}' in contract {}",
                    payload.table, field_name, self.contract_ref
                ))
            })?;
            let valid = match (field_def.merge_rule, mutation) {
                (MergeRule::Lww, FieldMutation::Set(_)) => true,
                (MergeRule::Lww, FieldMutation::EncryptedSensitive { .. }) => field_def.sensitive,
                (MergeRule::Counter, FieldMutation::CounterAdd(_)) => true,
                (MergeRule::Set, FieldMutation::SetAdd(_)) => true,
                (MergeRule::Set, FieldMutation::SetRemove(_)) => true,
                (MergeRule::Mv, FieldMutation::Set(_)) => true,
                _ => false,
            };
            if !valid {
                return Err(crate::error::TallyError::Contract(format!(
                    "invalid mutation for field '{}' with merge rule {:?}",
                    field_name, field_def.merge_rule
                )));
            }
        }
        Ok(())
    }
}

/// Structured mutation payload passed to `db.append` for data operations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutationPayload {
    pub table: String,
    pub pk: String,
    pub ops: BTreeMap<String, FieldMutation>,
    pub subject: Option<SubjectId>,
}

impl MutationPayload {
    pub fn new(table: impl Into<String>, pk: impl Into<String>) -> Self {
        Self {
            table: table.into(),
            pk: pk.into(),
            ops: BTreeMap::new(),
            subject: None,
        }
    }

    pub fn with_op(mut self, field: impl Into<String>, mutation: FieldMutation) -> Self {
        self.ops.insert(field.into(), mutation);
        self
    }

    pub fn with_subject(mut self, subject: impl Into<SubjectId>) -> Self {
        self.subject = Some(subject.into());
        self
    }
}

/// Reference contract `notes@1` from `docs/product/vision-and-use-cases.md`.
pub fn notes_contract_v1() -> ContractDef {
    ContractDef::new("notes", 1, ConsistencyLevel::Eventual)
        .with_kind("upsert_note")
        .with_kind("update_note")
        .with_table(
            TableSchema::new("notes", "id")
                .with_field(FieldDef::new("title", MergeRule::Lww).fts())
                .with_field(FieldDef::new("body", MergeRule::Lww).fts())
                .with_field(FieldDef::new("tags", MergeRule::Set))
                .with_field(FieldDef::new("view_count", MergeRule::Counter))
                .with_field(FieldDef::new("author_info", MergeRule::Lww).sensitive()),
        )
        .with_query("all_notes", NamedQueryDef::ScanAll { table: "notes".into() })
        .with_query("note_by_id", NamedQueryDef::ByPk { table: "notes".into() })
        .with_query(
            "search_notes",
            NamedQueryDef::FtsSearch {
                table: "notes".into(),
                default_limit: 20,
            },
        )
}

/// Reference contract `notes@2` (evolved schema for bidirectional lens testing).
/// Renames `title` -> `heading`, `upsert_note` -> `save_note`.
pub fn notes_contract_v2() -> ContractDef {
    ContractDef::new("notes", 2, ConsistencyLevel::Eventual)
        .with_kind("save_note")
        .with_kind("update_note")
        .with_table(
            TableSchema::new("notes", "id")
                .with_field(FieldDef::new("heading", MergeRule::Lww).fts())
                .with_field(FieldDef::new("body", MergeRule::Lww).fts())
                .with_field(FieldDef::new("tags", MergeRule::Set))
                .with_field(FieldDef::new("view_count", MergeRule::Counter))
                .with_field(FieldDef::new("author_info", MergeRule::Lww).sensitive()),
        )
        .with_query("all_notes", NamedQueryDef::ScanAll { table: "notes".into() })
        .with_query("note_by_id", NamedQueryDef::ByPk { table: "notes".into() })
        .with_query(
            "search_notes",
            NamedQueryDef::FtsSearch {
                table: "notes".into(),
                default_limit: 20,
            },
        )
}
