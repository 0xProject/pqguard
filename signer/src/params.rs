//! Parameters and value types of BGS-CC-127. `src/BgsCc127Verifier.sol` defines the scheme, and
//! `hash.rs` has the byte layout of each hash input.

use std::fmt;

use crate::error::SignerError;

/// Bytes in a tree value: the leftmost 16 bytes of a Keccak-256 output.
pub(crate) const VALUE_LEN: usize = 16;
/// Bytes in the public seed that enters every hash of one key.
pub(crate) const PUBLIC_SEED_LEN: usize = 11;

pub(crate) const COORDINATE_COUNT: usize = 2;
pub(crate) const BUCKET_TREE_HEIGHT: usize = 11;
/// Buckets in one coordinate.
pub(crate) const BUCKET_COUNT: usize = 1 << BUCKET_TREE_HEIGHT;
/// Buckets across both coordinates.
pub(crate) const TOTAL_BUCKET_COUNT: usize = COORDINATE_COUNT * BUCKET_COUNT;
pub(crate) const INITIAL_OWNER_TREE_HEIGHT: usize = 6;
/// Owner trees in layer 0 of a bucket.
pub(crate) const INITIAL_OWNER_COUNT: usize = 1 << INITIAL_OWNER_TREE_HEIGHT;
pub(crate) const OWNER_TREE_HEIGHT: usize = 5;
/// Leaves of one owner tree. Leaf `i` links to owner tree `i` of the next layer, so this is also
/// the number of owner trees in each layer after layer 0.
pub(crate) const LEAF_COUNT: usize = 1 << OWNER_TREE_HEIGHT;
pub(crate) const LAYER_COUNT: usize = 6;

/// Steps in the guard chain of a leaf.
pub(crate) const GUARD_CHAIN_STEPS: u8 = 2;
/// Chain steps that the verifier performs in one layer, summed over the five chains of a codeword.
pub(crate) const CODEWORD_STEP_SUM: u8 = 2;
pub(crate) const CODEWORD_COUNT: usize = 11;
/// `CODEWORD_COUNT ^ (COORDINATE_COUNT * LAYER_COUNT)`, the exclusive upper bound of the codeword
/// integer.
pub(crate) const CODEWORD_SPACE: u64 = 3_138_428_376_721;
/// Bit width of the codeword integer in the encoder word.
pub(crate) const CODEWORD_INTEGER_BITS: u32 = 42;
/// Exclusive upper bound (`2^16`) of the 32-bit rejection field of the encoder word.
pub(crate) const REJECTION_THRESHOLD: u32 = 1 << 16;

/// Wire length of a signature: a 4-byte counter, the salt, and for each of the two coordinates,
/// 6 values for each layer plus one sibling for each level of the initial owner tree and of the
/// bucket tree.
pub const SIGNATURE_LEN: usize = 4 + VALUE_LEN
    * (1 + COORDINATE_COUNT
        * (LAYER_COUNT * (1 + OWNER_TREE_HEIGHT) + INITIAL_OWNER_TREE_HEIGHT + BUCKET_TREE_HEIGHT));

const _: () = {
    assert!(CODEWORD_SPACE == (CODEWORD_COUNT as u64).pow((COORDINATE_COUNT * LAYER_COUNT) as u32));
    assert!(CODEWORD_SPACE < 1 << CODEWORD_INTEGER_BITS);
    assert!(REJECTION_THRESHOLD == 65_536);
    assert!(SIGNATURE_LEN == 1716);
};

pub(crate) type Value = [u8; VALUE_LEN];
pub(crate) type PublicSeed = [u8; PUBLIC_SEED_LEN];
/// The 16-byte public key of one signer in one epoch, as the guard stores it.
pub type Root = [u8; VALUE_LEN];

/// Chain steps that the verifier performs in one layer, packed as one byte of `CODEWORD_TABLE`
/// in `src/BgsCc127Verifier.sol`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Codeword(u8);

impl Codeword {
    /// Steps that the verifier performs on the revealed guard value.
    pub(crate) fn guard_steps(self) -> u8 {
        self.0 & 3
    }

    /// Whether the verifier performs the node chain step on the revealed sibling at `depth`.
    /// Depth 0 has no node chain.
    pub(crate) fn sibling_step(self, depth: usize) -> bool {
        debug_assert!((1..OWNER_TREE_HEIGHT).contains(&depth));
        (self.0 >> (OWNER_TREE_HEIGHT + 1 - depth)) & 1 == 1
    }
}

/// The 11 codewords in lexicographic order of the sibling steps at depths 1 to 4 followed by the
/// guard steps.
pub(crate) const CODEWORD_TABLE: [Codeword; CODEWORD_COUNT] = build_codeword_table();

const fn build_codeword_table() -> [Codeword; CODEWORD_COUNT] {
    let mut table = [Codeword(0); CODEWORD_COUNT];
    let mut count = 0;
    // Bit 3 of `sibling_steps` is depth 1 and bit 0 is depth 4, so ascending order of
    // `sibling_steps` is the lexicographic order.
    let mut sibling_steps = 0u8;
    while sibling_steps < 1 << (OWNER_TREE_HEIGHT - 1) {
        let mut guard_steps = 0u8;
        while guard_steps <= GUARD_CHAIN_STEPS {
            if sibling_steps.count_ones() as u8 + guard_steps == CODEWORD_STEP_SUM {
                table[count] = Codeword((sibling_steps << 2) | guard_steps);
                count += 1;
            }
            guard_steps += 1;
        }
        sibling_steps += 1;
    }
    assert!(count == CODEWORD_COUNT);
    table
}

/// A 1,716-byte BGS-CC-127 signature.
#[derive(Clone, PartialEq, Eq)]
pub struct Signature([u8; SIGNATURE_LEN]);

impl Signature {
    pub(crate) fn from_bytes(bytes: [u8; SIGNATURE_LEN]) -> Self {
        Self(bytes)
    }

    pub fn from_slice(slice: &[u8]) -> Result<Self, SignerError> {
        slice
            .try_into()
            .map(Self)
            .map_err(|_| SignerError::invalid_signature_length(slice.len()))
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signature(0x{}..)", hex::encode(&self.0[..8]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codeword_table_equals_the_verifier_constant() {
        // `CODEWORD_TABLE` of `src/BgsCc127Verifier.sol`; codeword 0 is the last byte.
        let verifier_constant =
            hex::decode("000000000000000000000000000000000000000000302824211814110c090502")
                .unwrap();
        for (index, codeword) in CODEWORD_TABLE.iter().enumerate() {
            assert_eq!(codeword.0, verifier_constant[31 - index]);

            let sibling_steps = (1..OWNER_TREE_HEIGHT)
                .filter(|&depth| codeword.sibling_step(depth))
                .count() as u8;
            assert!(codeword.guard_steps() <= GUARD_CHAIN_STEPS);
            assert_eq!(sibling_steps + codeword.guard_steps(), CODEWORD_STEP_SUM);
        }
    }
}
