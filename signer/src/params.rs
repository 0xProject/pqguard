use std::fmt;

use crate::error::SignerError;

/// Normative OMNI-BGS-127 profile identifier baked into `K_master`.
pub const PROFILE_ID: u8 = 0x01;

/// Truncated hash value width in bytes (128 bits).
pub const N: usize = 16;

/// Outer bucket tree height (`2^10 = 1,024` buckets).
pub const B: usize = 10;
pub const NUM_BUCKETS: usize = 1 << B;

/// Initial owner tree height at layer 0 (`2^2 = 4` initial owners).
pub const U: usize = 2;
pub const NUM_INIT_OWNERS: usize = 1 << U;

/// Owner tree height (`2^6 = 64` leaves per owner, `64` owners for layers `1..9`).
pub const L: usize = 6;
pub const NUM_LEAVES: usize = 1 << L;
pub const NUM_OWNERS: usize = 1 << L;

/// Number of guarded DAG layers (`ell = 0..9`).
pub const R_DAG: usize = 10;

/// Chain capacities `c = [c_0, c_1, c_2, c_3, c_4, c_5, c_6]`.
/// `c_0 = 0` keeps the top internal edge unchained to limit cross-leaf splicing.
pub const CHAIN_CAPACITIES: [u8; L + 1] = [0, 1, 1, 1, 1, 1, 2];

/// Fixed sum `E = sum(e_j)` enforced on every layer codeword.
pub const FIXED_SUM_E: u8 = 3;

/// Number of valid constant-sum codewords for `c = [0, 1, 1, 1, 1, 1, 2]` and `E = 3`.
pub const N_CW: usize = 25;

/// `N_CW^R_DAG = 25^10`: upper bound for uniform base-25 rejection sampling.
pub const CW_POW: u64 = 95_367_431_640_625;

/// Bit width of the encoder's codeword integer `e_val` (`2^47 > 25^10`).
pub const E_BITS: u32 = 47;

/// Upper bound on the encoder's 32-bit rejection prefix `W >> 224`.
pub const DELTA: u32 = 49_798;

/// Fixed wire length of an OMNI-BGS-127 signature:
/// `4 (ctr) + 16 (R) + 10 * 7 * 16 (layers) + 2 * 16 (u) + 10 * 16 (b)`.
pub const SIG_LEN: usize = 1332;

/// Exclusive upper bound on chain IDs (`bgs_sk_pos` packs `chain_id` into 53 bits).
pub const MAX_CHAIN_ID_EXCLUSIVE: u64 = 1u64 << 53;

pub type Value = [u8; N];
pub type Root = [u8; N];
pub type PubSeed = [u8; 11];
pub type ChainSeed = [u8; 11];

/// Programmatically generated lexicographic codeword table for `CW_TABLE`.
/// Entry `cw` packs `e_6 | (e_5 << 2) | (e_4 << 3) | (e_3 << 4) | (e_2 << 5) | (e_1 << 6)`.
pub const CW_TABLE_BYTES: [u8; N_CW] = build_cw_table();

/// Big-endian 256-bit representation matching the Solidity `CW_TABLE` constant
/// (index `0` occupies byte `31`, the least significant byte).
pub const CW_TABLE_U256_BE: [u8; 32] = build_cw_table_u256_be();

pub const fn build_cw_table() -> [u8; N_CW] {
    let mut table = [0u8; N_CW];
    let mut idx = 0usize;
    let mut e1 = 0u8;
    while e1 <= CHAIN_CAPACITIES[1] {
        let mut e2 = 0u8;
        while e2 <= CHAIN_CAPACITIES[2] {
            let mut e3 = 0u8;
            while e3 <= CHAIN_CAPACITIES[3] {
                let mut e4 = 0u8;
                while e4 <= CHAIN_CAPACITIES[4] {
                    let mut e5 = 0u8;
                    while e5 <= CHAIN_CAPACITIES[5] {
                        let mut e6 = 0u8;
                        while e6 <= CHAIN_CAPACITIES[6] {
                            if e1 + e2 + e3 + e4 + e5 + e6 == FIXED_SUM_E {
                                table[idx] =
                                    e6 | (e5 << 2) | (e4 << 3) | (e3 << 4) | (e2 << 5) | (e1 << 6);
                                idx += 1;
                            }
                            e6 += 1;
                        }
                        e5 += 1;
                    }
                    e4 += 1;
                }
                e3 += 1;
            }
            e2 += 1;
        }
        e1 += 1;
    }
    assert!(idx == N_CW);
    table
}

pub const fn build_cw_table_u256_be() -> [u8; 32] {
    let table = build_cw_table();
    let mut word = [0u8; 32];
    let mut i = 0usize;
    while i < N_CW {
        word[31 - i] = table[i];
        i += 1;
    }
    word
}

/// Fixed-length `1,332`-byte OMNI-BGS-127 signature.
#[derive(Clone, PartialEq, Eq)]
pub struct Signature([u8; SIG_LEN]);

impl Signature {
    pub fn from_bytes(bytes: [u8; SIG_LEN]) -> Self {
        Self(bytes)
    }

    pub fn from_slice(slice: &[u8]) -> Result<Self, SignerError> {
        if slice.len() != SIG_LEN {
            return Err(SignerError::invalid_sig_len(slice.len()));
        }
        let mut bytes = [0u8; SIG_LEN];
        bytes.copy_from_slice(slice);
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; SIG_LEN] {
        &self.0
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn into_bytes(self) -> [u8; SIG_LEN] {
        self.0
    }
}

impl AsRef<[u8]> for Signature {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signature(0x{}..)", hex::encode(&self.0[..8]))
    }
}
