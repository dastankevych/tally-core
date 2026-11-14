use thiserror::Error;

#[derive(Debug, Error)]
pub enum TallyError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Serialization error: {0}")]
    Serialization(String),

    #[error("Storage corruption or checksum mismatch: {0}")]
    Corruption(String),

    #[error("Database is locked by another process")]
    Locked,

    #[error("Invalid cryptographic signature")]
    InvalidSignature,

    #[error("Invalid hash or operation ID mismatch")]
    InvalidHash,

    #[error("Unauthorized operation: {0}")]
    Unauthorized(String),

    #[error("Capability token has expired")]
    ExpiredCapability,

    #[error("Capability token has been revoked: {0}")]
    RevokedCapability(String),

    #[error("Contract validation error: {0}")]
    Contract(String),

    #[error("Unknown contract: {0}")]
    UnknownContract(String),

    #[error("Schema lens error: {0}")]
    Lens(String),

    #[error("Missing causal dependencies")]
    MissingDeps,

    #[error("Invalid sequence number for author {author}: expected {expected}, got {actual}")]
    InvalidSeq {
        author: String,
        expected: u64,
        actual: u64,
    },

    #[error("Claim authority error: {0}")]
    ClaimError(String),

    #[error("Query error: {0}")]
    InvalidQuery(String),

    #[error("Compaction error: {0}")]
    Compaction(String),

    #[error("Storage engine error: {0}")]
    Storage(String),
}

pub type Result<T> = std::result::Result<T, TallyError>;
