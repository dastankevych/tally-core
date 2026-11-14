use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// 32-byte cryptographic BLAKE3 hash identifying an operation or capability.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct OpId(pub [u8; 32]);

impl OpId {
    pub const ZERO: OpId = OpId([0u8; 32]);

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn from_hex(s: &str) -> crate::error::Result<Self> {
        let bytes = hex::decode(s).map_err(|e| crate::error::TallyError::Serialization(e.to_string()))?;
        if bytes.len() != 32 {
            return Err(crate::error::TallyError::Serialization(
                "OpId hex must be 32 bytes".into(),
            ));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(OpId(arr))
    }
}

impl fmt::Debug for OpId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OpId({}..)", &self.to_hex()[..8])
    }
}

impl fmt::Display for OpId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

pub type Cid = OpId;
pub type SnapshotId = OpId;

/// 64-byte Ed25519 signature wrapper with clean serde support.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Signature(pub [u8; 64]);

impl Signature {
    pub const ZERO: Signature = Signature([0u8; 64]);
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sig({}..)", hex::encode(&self.0[..6]))
    }
}

impl Serialize for Signature {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for Signature {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SigVisitor;
        impl<'de> serde::de::Visitor<'de> for SigVisitor {
            type Value = Signature;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("64 bytes")
            }
            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                if v.len() != 64 {
                    return Err(E::invalid_length(v.len(), &self));
                }
                let mut arr = [0u8; 64];
                arr.copy_from_slice(v);
                Ok(Signature(arr))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut arr = [0u8; 64];
                for (i, slot) in arr.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| serde::de::Error::invalid_length(i, &self))?;
                }
                Ok(Signature(arr))
            }
        }
        deserializer.deserialize_bytes(SigVisitor)
    }
}

/// Stream identifier — unit of sync, access control, export, and compaction.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct StreamId(pub String);

impl StreamId {
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<&str> for StreamId {
    fn from(s: &str) -> Self {
        Self(s.to_string())
    }
}

impl From<String> for StreamId {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl fmt::Display for StreamId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Decentralized identifier derived from an Ed25519 verifying key.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DidKey(pub String);

impl DidKey {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DidKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Identifier of a data subject for cryptographic erasure (`db.forget`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SubjectId(pub String);

impl SubjectId {
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }
}

impl From<&str> for SubjectId {
    fn from(s: &str) -> Self {
        Self(s.to_string())
    }
}

impl fmt::Display for SubjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Hybrid Logical Clock timestamp for causal ordering and deterministic tie-breaking.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
pub struct HlcTimestamp {
    pub wall_ms: u64,
    pub logical: u32,
    pub node_id: u64,
}

impl HlcTimestamp {
    pub fn new(wall_ms: u64, logical: u32, node_id: u64) -> Self {
        Self {
            wall_ms,
            logical,
            node_id,
        }
    }
}

/// Local Hybrid Logical Clock generator.
#[derive(Clone, Debug)]
pub struct HlcClock {
    node_id: u64,
    last: HlcTimestamp,
}

impl HlcClock {
    pub fn new(node_id: u64) -> Self {
        Self {
            node_id,
            last: HlcTimestamp::new(0, 0, node_id),
        }
    }

    /// Advances local HLC based on wall clock.
    pub fn tick(&mut self, physical_now_ms: u64) -> HlcTimestamp {
        if physical_now_ms > self.last.wall_ms {
            self.last = HlcTimestamp::new(physical_now_ms, 0, self.node_id);
        } else {
            self.last.logical = self.last.logical.saturating_add(1);
        }
        self.last
    }

    /// Updates local HLC upon observing a remote timestamp.
    pub fn observe(&mut self, remote: HlcTimestamp, physical_now_ms: u64) -> HlcTimestamp {
        let max_wall = physical_now_ms.max(self.last.wall_ms).max(remote.wall_ms);
        if max_wall == self.last.wall_ms && max_wall == remote.wall_ms {
            self.last.logical = self.last.logical.max(remote.logical).saturating_add(1);
        } else if max_wall == self.last.wall_ms {
            self.last.logical = self.last.logical.saturating_add(1);
        } else if max_wall == remote.wall_ms {
            self.last.wall_ms = max_wall;
            self.last.logical = remote.logical.saturating_add(1);
        } else {
            self.last.wall_ms = max_wall;
            self.last.logical = 0;
        }
        self.last
    }

    pub fn current(&self) -> HlcTimestamp {
        self.last
    }
}

/// Versioned reference to a declarative contract.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ContractRef {
    pub name: String,
    pub version: u32,
}

impl ContractRef {
    pub fn new(name: impl Into<String>, version: u32) -> Self {
        Self {
            name: name.into(),
            version,
        }
    }
}

impl fmt::Display for ContractRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", self.name, self.version)
    }
}

/// Causal frontier: canonical sorted set of head operation IDs in a stream DAG.
pub type Frontier = BTreeSet<OpId>;

/// Kind of operation inside a stream.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum OpKind {
    InstallContract,
    Delegate,
    Revoke,
    Snapshot,
    Data(String),
}

/// Fixed/metadata header of an operation, separated from variable-length payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpHeader {
    pub id: OpId,
    pub stream: StreamId,
    pub author: DidKey,
    pub seq: u64,
    pub deps: Vec<OpId>,
    pub hlc: HlcTimestamp,
    pub contract: ContractRef,
    pub kind: OpKind,
    pub payload_hash: [u8; 32],
    pub proof: Option<Cid>,
    pub subject: Option<SubjectId>,
    pub sig: Signature,
}

impl OpHeader {
    /// Computes the canonical unsigned bytes that are hashed for `id` and signed for `sig`.
    pub fn canonical_signing_bytes(
        stream: &StreamId,
        author: &DidKey,
        seq: u64,
        deps: &[OpId],
        hlc: &HlcTimestamp,
        contract: &ContractRef,
        kind: &OpKind,
        payload_hash: &[u8; 32],
        proof: &Option<Cid>,
        subject: &Option<SubjectId>,
    ) -> Vec<u8> {
        let mut sorted_deps = deps.to_vec();
        sorted_deps.sort();
        sorted_deps.dedup();

        #[derive(Serialize)]
        struct CanonicalHeaderRef<'a> {
            stream: &'a StreamId,
            author: &'a DidKey,
            seq: u64,
            deps: &'a [OpId],
            hlc: &'a HlcTimestamp,
            contract: &'a ContractRef,
            kind: &'a OpKind,
            payload_hash: &'a [u8; 32],
            proof: &'a Option<Cid>,
            subject: &'a Option<SubjectId>,
        }

        let r = CanonicalHeaderRef {
            stream,
            author,
            seq,
            deps: &sorted_deps,
            hlc,
            contract,
            kind,
            payload_hash,
            proof,
            subject,
        };
        bincode::serialize(&r).expect("canonical header serialization cannot fail")
    }

    pub fn compute_id(&self) -> OpId {
        let bytes = Self::canonical_signing_bytes(
            &self.stream,
            &self.author,
            self.seq,
            &self.deps,
            &self.hlc,
            &self.contract,
            &self.kind,
            &self.payload_hash,
            &self.proof,
            &self.subject,
        );
        OpId(*blake3::hash(&bytes).as_bytes())
    }
}

/// Complete operation (header + payload).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawOp {
    pub header: OpHeader,
    pub payload: Vec<u8>,
    /// True when the payload has been cryptographically scrubbed via `db.forget`.
    pub scrubbed: bool,
}

pub type Op = RawOp;

/// Canonical value type used in projections, mutations, and queries.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Text(String),
    Bytes(Vec<u8>),
    List(Vec<Value>),
    Map(BTreeMap<String, Value>),
}

impl Value {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Text(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Int(i) => Some(*i),
            _ => None,
        }
    }

    pub fn as_list(&self) -> Option<&[Value]> {
        match self {
            Value::List(l) => Some(l),
            _ => None,
        }
    }
}

/// Result row returned by `db.query`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Row {
    pub pk: String,
    pub fields: BTreeMap<String, Value>,
}
