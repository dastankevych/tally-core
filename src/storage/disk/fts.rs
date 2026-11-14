use crate::error::{Result, TallyError};
use crate::storage::projection::tokenize_fts;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct FtsPersistedState {
    /// `(table, term) -> BTreeMap<pk, term_freq>`
    inverted: BTreeMap<(String, String), BTreeMap<String, usize>>,
    /// `(table, pk) -> unique terms in that document` (for incremental updates/deletes)
    forward: BTreeMap<(String, String), Vec<String>>,
}

/// Local inverted full-text search index (`fts/fts_<stream>.inv`).
pub struct LocalFtsEngine {
    path: PathBuf,
    state: FtsPersistedState,
    dirty: bool,
}

impl LocalFtsEngine {
    pub fn open(path: &Path) -> Result<Self> {
        let state = if path.exists() && fs::metadata(path)?.len() > 0 {
            let bytes = fs::read(path)?;
            bincode::deserialize(&bytes).map_err(|e| TallyError::Corruption(e.to_string()))?
        } else {
            FtsPersistedState::default()
        };
        Ok(Self {
            path: path.to_path_buf(),
            state,
            dirty: false,
        })
    }

    pub fn index_document(&mut self, table: &str, pk: &str, text: &str) -> Result<()> {
        self.remove_document(table, pk)?;

        let tokens = tokenize_fts(text);
        if tokens.is_empty() {
            return Ok(());
        }

        let mut tf_map: BTreeMap<String, usize> = BTreeMap::new();
        for tok in tokens {
            *tf_map.entry(tok).or_insert(0) += 1;
        }

        let mut unique_terms = Vec::with_capacity(tf_map.len());
        for (term, tf) in tf_map {
            unique_terms.push(term.clone());
            self.state
                .inverted
                .entry((table.to_string(), term))
                .or_default()
                .insert(pk.to_string(), tf);
        }
        self.state
            .forward
            .insert((table.to_string(), pk.to_string()), unique_terms);
        self.dirty = true;
        Ok(())
    }

    pub fn remove_document(&mut self, table: &str, pk: &str) -> Result<()> {
        let doc_key = (table.to_string(), pk.to_string());
        if let Some(old_terms) = self.state.forward.remove(&doc_key) {
            for term in old_terms {
                let inv_key = (table.to_string(), term);
                if let Some(postings) = self.state.inverted.get_mut(&inv_key) {
                    postings.remove(pk);
                    if postings.is_empty() {
                        self.state.inverted.remove(&inv_key);
                    }
                }
            }
            self.dirty = true;
        }
        Ok(())
    }

    pub fn search(&self, table: &str, query: &str, limit: usize) -> Result<Vec<String>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let q_terms: BTreeSet<String> = tokenize_fts(query).into_iter().collect();
        if q_terms.is_empty() {
            return Ok(Vec::new());
        }

        let total_docs = self
            .state
            .forward
            .keys()
            .filter(|(t, _)| t == table)
            .count()
            .max(1) as f64;

        let mut scores: BTreeMap<String, f64> = BTreeMap::new();
        for term in q_terms {
            if let Some(postings) = self.state.inverted.get(&(table.to_string(), term)) {
                let df = postings.len() as f64;
                let idf = ((total_docs - df + 0.5) / (df + 0.5) + 1.0).ln().max(0.1);
                for (pk, &tf) in postings {
                    let score = (tf as f64) * idf;
                    *scores.entry(pk.clone()).or_insert(0.0) += score;
                }
            }
        }

        let mut ranked: Vec<(f64, String)> = scores.into_iter().map(|(pk, s)| (s, pk)).collect();
        ranked.sort_by(|a, b| {
            b.0.partial_cmp(&a.0)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.1.cmp(&b.1))
        });
        ranked.truncate(limit);
        Ok(ranked.into_iter().map(|(_, pk)| pk).collect())
    }

    pub fn flush(&mut self) -> Result<()> {
        if !self.dirty {
            return Ok(());
        }
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let bytes = bincode::serialize(&self.state)
            .map_err(|e| TallyError::Serialization(e.to_string()))?;
        let tmp_path = self.path.with_extension("inv.tmp");
        fs::write(&tmp_path, &bytes)?;
        fs::rename(&tmp_path, &self.path)?;
        self.dirty = false;
        Ok(())
    }
}

impl Drop for LocalFtsEngine {
    fn drop(&mut self) {
        if self.dirty {
            let _ = self.flush();
        }
    }
}
