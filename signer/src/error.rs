use alloy_primitives::Address;
use thiserror::Error;

use crate::params::{Root, SIGNATURE_LEN};

#[derive(Debug, Error)]
pub enum SignerError {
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

    #[error(
        "recomputed coordinate {coord} bucket {bucket} root does not match cached bucket root"
    )]
    BucketRootMismatch { coord: u8, bucket: u16 },

    #[error(
        "computed root 0x{} does not match expected root 0x{}",
        hex::encode(actual),
        hex::encode(expected)
    )]
    RootMismatch { expected: Root, actual: Root },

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
    pub(crate) fn invalid_signature_length(actual: usize) -> Self {
        Self::InvalidSignatureLength {
            expected: SIGNATURE_LEN,
            actual,
        }
    }
}
