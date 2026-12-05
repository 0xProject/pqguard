use alloy_primitives::Address;
use thiserror::Error;

use crate::params::{Root, MAX_CHAIN_ID_EXCLUSIVE, SIG_LEN};

#[derive(Debug, Error)]
pub enum SignerError {
    #[error("chain_id {0} exceeds OMNI-BGS-127 maximum (< {MAX_CHAIN_ID_EXCLUSIVE})")]
    InvalidChainId(u64),

    #[error("epoch must be >= 1 for an active root (got 0)")]
    InvalidEpoch,

    #[error("invalid signature length: expected {expected} bytes, got {actual}")]
    InvalidSignatureLength { expected: usize, actual: usize },

    #[error("signature verification failed")]
    InvalidSignature,

    #[error("counter search exhausted all 2^32 counters without a qualifying block")]
    CounterExhausted,

    #[error("self-check failed after signing: generated signature did not verify")]
    SelfCheckFailed,

    #[error("recomputed bucket {bucket} root does not match cached bucket root")]
    BucketRootMismatch { bucket: u16 },

    #[error(
        "computed root 0x{} does not match expected root 0x{}",
        hex::encode(actual),
        hex::encode(expected)
    )]
    RootMismatch { expected: Root, actual: Root },

    #[error("master seed does not match cached bucket 0 for expected root")]
    SeedRootMismatch,

    #[error("invalid bucket cache: {0}")]
    InvalidCache(String),

    #[error("duplicate Safe owner address {0} in PQ signature list")]
    DuplicateOwner(Address),

    #[error("invalid hex input for {field}: {message}")]
    InvalidHex {
        field: &'static str,
        message: String,
    },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl SignerError {
    pub fn invalid_sig_len(actual: usize) -> Self {
        Self::InvalidSignatureLength {
            expected: SIG_LEN,
            actual,
        }
    }
}
