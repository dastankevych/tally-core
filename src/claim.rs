use crate::error::Result;
use crate::types::{DidKey, StreamId};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Result of a linearizable claim attempt on a unique key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClaimStatus {
    Granted,
    Taken { holder: DidKey },
}

/// Designated per-stream authority node executing linearizable `claim(stream, key)`.
#[derive(Default)]
pub struct ClaimAuthority {
    claims: Mutex<BTreeMap<(StreamId, String), DidKey>>,
}

impl ClaimAuthority {
    pub fn new() -> Self {
        Self::default()
    }

    /// Linearizably claims `(stream, key)` on behalf of `requester`.
    /// Returns `Granted` for the first requester (or idempotently if already held by same requester),
    /// and `Taken` for all competing requesters.
    pub fn claim(&self, stream: &StreamId, key: &str, requester: &DidKey) -> Result<ClaimStatus> {
        let mut guard = self.claims.lock();
        let map_key = (stream.clone(), key.to_string());
        match guard.get(&map_key) {
            Some(holder) if holder == requester => Ok(ClaimStatus::Granted),
            Some(holder) => Ok(ClaimStatus::Taken {
                holder: holder.clone(),
            }),
            None => {
                guard.insert(map_key, requester.clone());
                Ok(ClaimStatus::Granted)
            }
        }
    }

    /// Inspects current holder of `(stream, key)` if any.
    pub fn holder(&self, stream: &StreamId, key: &str) -> Option<DidKey> {
        self.claims
            .lock()
            .get(&(stream.clone(), key.to_string()))
            .cloned()
    }
}
