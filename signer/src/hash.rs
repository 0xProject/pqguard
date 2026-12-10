//! Byte layout of every hash input of BGS-CC-127.
//!
//! `src/BgsCc127Verifier.sol` defines the four layouts that the on-chain verifier computes (chain
//! step, node combine, message compression, encoder). The functions here must produce the same
//! bytes. The guard secret and salt layouts exist only in the signer.
//!
//! Every input starts with a role tag. A position is a 32-bit big-endian word that is different
//! for each hash of one role under one key.

use alloy_primitives::{keccak256, Keccak256, B256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::params::{
    PublicSeed, Root, Value, BUCKET_COUNT, COORDINATE_COUNT, GUARD_CHAIN_STEPS,
    INITIAL_OWNER_COUNT, LAYER_COUNT, LEAF_COUNT, PUBLIC_SEED_LEN, VALUE_LEN,
};

const TAG_GUARD_SECRET: u8 = 0x01;
const TAG_CHAIN_STEP: u8 = 0x02;
const TAG_NODE_COMBINE: u8 = 0x03;
const TAG_SALT: u8 = 0x04;
const TAG_MESSAGE_COMPRESSION: u8 = 0x05;
const TAG_ENCODER: u8 = 0x06;

/// The public seed follows the tag in every layout.
const PUBLIC_SEED_END: usize = 1 + PUBLIC_SEED_LEN;

/// Writes the Keccak-256 hash of `input` to `output`. The caller owns `output` and can wipe it;
/// a hash returned by value would pass through a temporary that the caller cannot wipe.
pub(crate) fn keccak256_into(input: &[u8], output: &mut [u8; 32]) {
    let mut hasher = Keccak256::new();
    hasher.update(input);
    hasher.finalize_into(output);
}

/// `coord (1) || bucket (11) || layer (3) || owner (6)`, the leading 21 bits of every position
/// inside one owner tree.
fn owner_tree_bits(coord: u8, bucket: u16, layer: u8, owner: u8) -> u32 {
    debug_assert!((coord as usize) < COORDINATE_COUNT);
    debug_assert!((bucket as usize) < BUCKET_COUNT);
    debug_assert!((layer as usize) < LAYER_COUNT);
    debug_assert!(
        (owner as usize)
            < if layer == 0 {
                INITIAL_OWNER_COUNT
            } else {
                LEAF_COUNT
            }
    );
    (coord as u32) << 20 | (bucket as u32) << 9 | (layer as u32) << 6 | owner as u32
}

/// Position of the hash that derives the guard chain starts of the leaves `2 * leaf_pair` and
/// `2 * leaf_pair + 1`: `coord (1) || bucket (11) || layer (3) || owner (6) || leaf_pair (4)
/// || zero (7)`.
pub(crate) fn guard_secret_position(
    coord: u8,
    bucket: u16,
    layer: u8,
    owner: u8,
    leaf_pair: u8,
) -> u32 {
    debug_assert!((leaf_pair as usize) < LEAF_COUNT / 2);
    owner_tree_bits(coord, bucket, layer, owner) << 11 | (leaf_pair as u32) << 7
}

/// Position of the chain step that produces state `step` of the guard chain of `leaf`.
pub(crate) fn guard_chain_position(
    coord: u8,
    bucket: u16,
    layer: u8,
    owner: u8,
    leaf: u8,
    step: u8,
) -> u32 {
    debug_assert!((leaf as usize) < LEAF_COUNT);
    debug_assert!((1..=GUARD_CHAIN_STEPS).contains(&step));
    owner_tree_bits(coord, bucket, layer, owner) << 11 | (leaf as u32) << 4 | (step as u32) << 2
}

/// Position of the node chain step of the owner tree node with heap index `heap_index`, which
/// is `2^(depth + 1) + index` for the node at `index` of `depth` (1 to 4).
pub(crate) fn node_chain_position(
    coord: u8,
    bucket: u16,
    layer: u8,
    owner: u8,
    heap_index: u8,
) -> u32 {
    debug_assert!((4..2 * LEAF_COUNT as u8).contains(&heap_index));
    owner_tree_bits(coord, bucket, layer, owner) << 11 | 1 << 10 | (heap_index as u32) << 4 | 1 << 2
}

/// Position of the node combine that produces `leaf` of an owner tree from its guard chain end
/// and the root of owner tree `leaf` in the next layer.
pub(crate) fn owner_leaf_position(coord: u8, bucket: u16, layer: u8, owner: u8, leaf: u8) -> u32 {
    debug_assert!((leaf as usize) < LEAF_COUNT);
    owner_tree_bits(coord, bucket, layer, owner) << 8 | (leaf as u32) << 3
}

/// Position of the node combine that produces the inner owner tree node with heap index
/// `parent` (1 is the root).
pub(crate) fn owner_node_position(coord: u8, bucket: u16, layer: u8, owner: u8, parent: u8) -> u32 {
    debug_assert!((1..LEAF_COUNT as u8).contains(&parent));
    1 << 29 | owner_tree_bits(coord, bucket, layer, owner) << 8 | (parent as u32) << 3
}

/// Position of the node combine that produces the initial owner tree node with heap index
/// `parent` (1 is the bucket root).
pub(crate) fn initial_owner_node_position(coord: u8, bucket: u16, parent: u8) -> u32 {
    debug_assert!((coord as usize) < COORDINATE_COUNT);
    debug_assert!((bucket as usize) < BUCKET_COUNT);
    debug_assert!((1..INITIAL_OWNER_COUNT as u8).contains(&parent));
    2 << 29 | (coord as u32) << 28 | (bucket as u32) << 17 | (parent as u32) << 11
}

/// Position of the node combine that produces the bucket tree node of coordinate `coord` with
/// heap index `parent` (1 is the coordinate root).
pub(crate) fn bucket_node_position(coord: u8, parent: u16) -> u32 {
    debug_assert!((coord as usize) < COORDINATE_COUNT);
    debug_assert!((1..BUCKET_COUNT as u16).contains(&parent));
    3 << 29 | (coord as u32) << 28 | (parent as u32) << 17
}

/// Position of the node combine that produces the key root from coordinate 0 (left) and
/// coordinate 1 (right).
pub(crate) fn key_root_position() -> u32 {
    4 << 29
}

/// Input and output buffers of the chain step and node combine hashes of one key.
///
/// A tree value below a bucket root is secret until a signature reveals it. The buffers are
/// therefore reused for every hash and wiped on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct TreeHasher {
    /// `tag 0x02 || public_seed (11) || position (4) || value (16)`
    chain_step_input: [u8; 32],
    /// `tag 0x03 || public_seed (11) || position (4) || left (16) || right (16)`
    node_combine_input: [u8; 48],
    output: [u8; 32],
}

impl TreeHasher {
    pub(crate) fn new(public_seed: &PublicSeed) -> Self {
        let mut chain_step_input = [0u8; 32];
        chain_step_input[0] = TAG_CHAIN_STEP;
        chain_step_input[1..PUBLIC_SEED_END].copy_from_slice(public_seed);

        let mut node_combine_input = [0u8; 48];
        node_combine_input[0] = TAG_NODE_COMBINE;
        node_combine_input[1..PUBLIC_SEED_END].copy_from_slice(public_seed);

        Self {
            chain_step_input,
            node_combine_input,
            output: [0u8; 32],
        }
    }

    /// Replaces `value` with the next state of the chain at `position`.
    pub(crate) fn chain_step(&mut self, position: u32, value: &mut Value) {
        self.chain_step_input[PUBLIC_SEED_END..16].copy_from_slice(&position.to_be_bytes());
        self.chain_step_input[16..].copy_from_slice(value);
        keccak256_into(&self.chain_step_input, &mut self.output);
        value.copy_from_slice(&self.output[..VALUE_LEN]);
    }

    /// Returns the parent of `left` and `right` at `position`. The result stays in this
    /// hasher's output buffer until the next hash.
    pub(crate) fn combine(&mut self, position: u32, left: &Value, right: &Value) -> &Value {
        self.node_combine_input[PUBLIC_SEED_END..16].copy_from_slice(&position.to_be_bytes());
        self.node_combine_input[16..32].copy_from_slice(left);
        self.node_combine_input[32..].copy_from_slice(right);
        keccak256_into(&self.node_combine_input, &mut self.output);
        self.output[..VALUE_LEN]
            .try_into()
            .expect("a value is the first half of a hash")
    }
}

/// Derives the guard chain starts, the per-leaf secrets of a key.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct GuardSecretHasher {
    /// `tag 0x01 || public_seed (11) || position (4) || zero (16) || guard_secret_seed (32)`
    input: [u8; 64],
    output: [u8; 32],
}

impl GuardSecretHasher {
    /// Returns a hasher without a seed. `load_seed` copies the seed into the hasher where the
    /// hasher then is, so a hasher that holds a seed is never moved by value.
    pub(crate) fn new(public_seed: &PublicSeed) -> Self {
        let mut input = [0u8; 64];
        input[0] = TAG_GUARD_SECRET;
        input[1..PUBLIC_SEED_END].copy_from_slice(public_seed);
        Self {
            input,
            output: [0u8; 32],
        }
    }

    pub(crate) fn load_seed(&mut self, guard_secret_seed: &[u8; 32]) {
        self.input[32..].copy_from_slice(guard_secret_seed);
    }

    /// Returns the guard chain starts of the two leaves of the pair at `position`: the first
    /// half belongs to the even leaf and the second half to the odd leaf.
    pub(crate) fn guard_chain_starts(&mut self, position: u32) -> &[u8; 2 * VALUE_LEN] {
        self.input[PUBLIC_SEED_END..16].copy_from_slice(&position.to_be_bytes());
        keccak256_into(&self.input, &mut self.output);
        &self.output
    }
}

/// Returns the salt of the signature of `digest` under `root`: the leftmost 16 bytes of
/// `keccak256(tag 0x04 || public_seed (11) || salt_secret_key (32) || root (16) || digest (32))`.
///
/// Two signatures of one digest under one root are equal and reveal nothing new.
///
/// The salt covers `root` because `compress_message` does. The values that a signature reveals
/// depend on the salt, the root, and the digest. If the salt did not depend on the root, the
/// salt of a published signature would let anyone compute which values the signer reveals for
/// the same digest under another root.
pub(crate) fn message_salt(
    public_seed: &PublicSeed,
    salt_secret_key: &[u8; 32],
    root: &Root,
    digest: &B256,
) -> Value {
    let mut input = Zeroizing::new([0u8; 92]);
    input[0] = TAG_SALT;
    input[1..PUBLIC_SEED_END].copy_from_slice(public_seed);
    input[PUBLIC_SEED_END..44].copy_from_slice(salt_secret_key);
    input[44..60].copy_from_slice(root);
    input[60..].copy_from_slice(digest.as_slice());

    let mut output = Zeroizing::new([0u8; 32]);
    keccak256_into(input.as_slice(), &mut output);
    output[..VALUE_LEN]
        .try_into()
        .expect("a value is the first half of a hash")
}

/// `keccak256(tag 0x05 || public_seed (11) || salt (16) || zero (4) || root (16) || epoch (4)
/// || zero (12) || digest (32))`
pub(crate) fn compress_message(
    public_seed: &PublicSeed,
    salt: &Value,
    root: &Root,
    epoch: u32,
    digest: &B256,
) -> [u8; 32] {
    let mut input = [0u8; 96];
    input[0] = TAG_MESSAGE_COMPRESSION;
    input[1..PUBLIC_SEED_END].copy_from_slice(public_seed);
    input[PUBLIC_SEED_END..28].copy_from_slice(salt);
    input[32..48].copy_from_slice(root);
    input[48..52].copy_from_slice(&epoch.to_be_bytes());
    input[64..].copy_from_slice(digest.as_slice());
    keccak256(input).0
}

/// Computes encoder words of one compressed message for many counters.
pub(crate) struct EncoderHasher {
    /// `tag 0x06 || public_seed (11) || zero (16) || counter (4) || compressed_message (32)`
    input: [u8; 64],
}

impl EncoderHasher {
    pub(crate) fn new(public_seed: &PublicSeed, compressed_message: &[u8; 32]) -> Self {
        let mut input = [0u8; 64];
        input[0] = TAG_ENCODER;
        input[1..PUBLIC_SEED_END].copy_from_slice(public_seed);
        input[32..].copy_from_slice(compressed_message);
        Self { input }
    }

    pub(crate) fn encoder_word(&mut self, counter: u32) -> [u8; 32] {
        self.input[28..32].copy_from_slice(&counter.to_be_bytes());
        keccak256(self.input).0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PUBLIC_SEED: PublicSeed = [0x11; PUBLIC_SEED_LEN];

    /// Fails if the `zeroize` feature of `keccak-asm` is off (see `Cargo.toml`): without it a
    /// hasher has no destructor.
    #[test]
    fn a_hasher_wipes_its_state_when_dropped() {
        assert!(std::mem::needs_drop::<Keccak256>());
    }

    #[test]
    fn keccak256_into_is_ethereum_keccak() {
        let mut output = [0u8; 32];
        keccak256_into(b"", &mut output);
        assert_eq!(
            hex::encode(output),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
    }

    #[test]
    fn positions_place_each_field_at_its_bits() {
        // coord (1) || bucket (11) || layer (3) || owner (6) || leaf_pair (4) || zero (7)
        let position = guard_secret_position(1, 2047, 0, 63, 15);
        assert_eq!(position >> 31, 1);
        assert_eq!((position >> 20) & 0x7ff, 2047);
        assert_eq!((position >> 17) & 0x7, 0);
        assert_eq!((position >> 11) & 0x3f, 63);
        assert_eq!((position >> 7) & 0xf, 15);
        assert_eq!(position & 0x7f, 0);

        // coord (1) || bucket (11) || layer (3) || owner (6) || chain (1) || node (6)
        // || step (2) || zero (2)
        let position = guard_chain_position(1, 2047, 5, 31, 31, 2);
        assert_eq!(position >> 31, 1);
        assert_eq!((position >> 20) & 0x7ff, 2047);
        assert_eq!((position >> 17) & 0x7, 5);
        assert_eq!((position >> 11) & 0x3f, 31);
        assert_eq!((position >> 10) & 1, 0);
        assert_eq!((position >> 4) & 0x3f, 31);
        assert_eq!((position >> 2) & 3, 2);
        assert_eq!(position & 3, 0);

        let position = node_chain_position(1, 2047, 0, 63, 63);
        assert_eq!(position >> 11, 1 << 20 | 2047 << 9 | 63);
        assert_eq!((position >> 10) & 1, 1);
        assert_eq!((position >> 4) & 0x3f, 63);
        assert_eq!((position >> 2) & 3, 1);
        assert_eq!(position & 3, 0);

        // tree (3) || coord (1) || bucket (11) || layer (3) || owner (6) || leaf or parent (5)
        // || zero (3)
        for (position, tree) in [
            (owner_leaf_position(1, 2047, 5, 31, 31), 0),
            (owner_node_position(1, 2047, 5, 31, 31), 1),
        ] {
            assert_eq!(position >> 29, tree);
            assert_eq!((position >> 28) & 1, 1);
            assert_eq!((position >> 17) & 0x7ff, 2047);
            assert_eq!((position >> 14) & 0x7, 5);
            assert_eq!((position >> 8) & 0x3f, 31);
            assert_eq!((position >> 3) & 0x1f, 31);
            assert_eq!(position & 0x7, 0);
        }

        // tree (3) || coord (1) || bucket (11) || parent (6) || zero (11)
        let position = initial_owner_node_position(1, 2047, 63);
        assert_eq!(position >> 29, 2);
        assert_eq!((position >> 28) & 1, 1);
        assert_eq!((position >> 17) & 0x7ff, 2047);
        assert_eq!((position >> 11) & 0x3f, 63);
        assert_eq!(position & 0x7ff, 0);

        // tree (3) || coord (1) || parent (11) || zero (17)
        let position = bucket_node_position(1, 2047);
        assert_eq!(position >> 29, 3);
        assert_eq!((position >> 28) & 1, 1);
        assert_eq!((position >> 17) & 0x7ff, 2047);
        assert_eq!(position & 0x1ffff, 0);

        // tree (3) || zero (29)
        assert_eq!(key_root_position(), 0x8000_0000);
    }

    #[test]
    fn tree_hasher_hashes_the_documented_inputs() {
        let mut hasher = TreeHasher::new(&PUBLIC_SEED);
        let left = [0x55u8; VALUE_LEN];
        let right = [0x66u8; VALUE_LEN];

        let mut expected_input = [0u8; 48];
        expected_input[0] = 0x02;
        expected_input[1..12].copy_from_slice(&PUBLIC_SEED);
        expected_input[12..16].copy_from_slice(&0xdead_beef_u32.to_be_bytes());
        expected_input[16..32].copy_from_slice(&left);
        let mut value = left;
        hasher.chain_step(0xdead_beef, &mut value);
        assert_eq!(value, keccak256(&expected_input[..32])[..VALUE_LEN]);

        expected_input[0] = 0x03;
        expected_input[32..].copy_from_slice(&right);
        assert_eq!(
            hasher.combine(0xdead_beef, &left, &right),
            &keccak256(expected_input)[..VALUE_LEN]
        );
    }

    #[test]
    fn secret_and_message_hashes_hash_the_documented_inputs() {
        let secret = [0x33u8; 32];
        let digest = B256::from([0x88u8; 32]);
        let root = [0x77u8; VALUE_LEN];

        let mut guard_input = [0u8; 64];
        guard_input[0] = 0x01;
        guard_input[1..12].copy_from_slice(&PUBLIC_SEED);
        guard_input[12..16].copy_from_slice(&0x0102_0304_u32.to_be_bytes());
        guard_input[32..].copy_from_slice(&secret);
        let mut guard_hasher = GuardSecretHasher::new(&PUBLIC_SEED);
        guard_hasher.load_seed(&secret);
        assert_eq!(
            guard_hasher.guard_chain_starts(0x0102_0304),
            &keccak256(guard_input).0
        );

        let mut salt_input = [0u8; 92];
        salt_input[0] = 0x04;
        salt_input[1..12].copy_from_slice(&PUBLIC_SEED);
        salt_input[12..44].copy_from_slice(&secret);
        salt_input[44..60].copy_from_slice(&root);
        salt_input[60..].copy_from_slice(digest.as_slice());
        let salt = message_salt(&PUBLIC_SEED, &secret, &root, &digest);
        assert_eq!(salt, keccak256(salt_input)[..VALUE_LEN]);

        let mut compression_input = [0u8; 96];
        compression_input[0] = 0x05;
        compression_input[1..12].copy_from_slice(&PUBLIC_SEED);
        compression_input[12..28].copy_from_slice(&salt);
        compression_input[32..48].copy_from_slice(&root);
        compression_input[48..52].copy_from_slice(&42u32.to_be_bytes());
        compression_input[64..].copy_from_slice(digest.as_slice());
        let compressed_message = compress_message(&PUBLIC_SEED, &salt, &root, 42, &digest);
        assert_eq!(compressed_message, keccak256(compression_input).0);

        let mut encoder_input = [0u8; 64];
        encoder_input[0] = 0x06;
        encoder_input[1..12].copy_from_slice(&PUBLIC_SEED);
        encoder_input[28..32].copy_from_slice(&123_456u32.to_be_bytes());
        encoder_input[32..].copy_from_slice(&compressed_message);
        assert_eq!(
            EncoderHasher::new(&PUBLIC_SEED, &compressed_message).encoder_word(123_456),
            keccak256(encoder_input).0
        );
    }
}
