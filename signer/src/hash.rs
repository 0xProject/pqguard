use alloy_primitives::{keccak256, B256};
use zeroize::Zeroizing;

use crate::params::{
    ChainSeed, PubSeed, Root, Value, MAX_CHAIN_ID_EXCLUSIVE, N, NUM_BUCKETS, NUM_LEAVES,
    NUM_OWNERS, R_DAG,
};

pub const TAG_GUARD_SK: u8 = 0x01;
pub const TAG_CHAIN_STEP: u8 = 0x02;
pub const TAG_COMBINE: u8 = 0x03;
pub const TAG_SALT_R: u8 = 0x04;
pub const TAG_MSG_COMPRESS: u8 = 0x05;
pub const TAG_ENCODER: u8 = 0x06;
pub const TAG_K_MASTER: u8 = 0x0C;
pub const TAG_CHAIN_SEED: u8 = 0x0E;

#[inline]
pub fn trunc_16(digest: &[u8; 32]) -> Value {
    let mut out = [0u8; N];
    out.copy_from_slice(&digest[0..N]);
    out
}

/// Encodes the 12-byte big-endian `bgs_sk_pos` for pairwise guard derivation (tag `0x01`).
#[inline]
pub fn encode_bgs_sk_pos(bk: u16, ell: u8, owner: u8, pair_idx: u8, chain_id: u64) -> [u8; 12] {
    debug_assert!((bk as usize) < NUM_BUCKETS);
    debug_assert!((ell as usize) < R_DAG);
    debug_assert!((owner as usize) < NUM_OWNERS);
    debug_assert!((pair_idx as usize) < NUM_LEAVES / 2);
    debug_assert!(chain_id < MAX_CHAIN_ID_EXCLUSIVE);

    let packed: u128 = ((bk as u128) << 86)
        | ((ell as u128) << 82)
        | ((owner as u128) << 76)
        | ((pair_idx as u128) << 70)
        | (chain_id as u128);
    let full = packed.to_be_bytes();
    let mut out = [0u8; 12];
    out.copy_from_slice(&full[4..16]);
    out
}

/// Encodes the 32-bit `local_pos_chain` for single-value chain steps (tag `0x02`).
#[inline]
pub fn encode_local_pos_chain(bk: u16, ell: u8, owner: u8, kind: u8, node: u8, step: u8) -> u32 {
    debug_assert!((bk as usize) < NUM_BUCKETS);
    debug_assert!((ell as usize) < R_DAG);
    debug_assert!((owner as usize) < NUM_OWNERS);
    debug_assert!(kind <= 1);
    debug_assert!(node < 128);
    debug_assert!(step == 1 || (kind == 0 && step == 2));

    ((bk as u32) << 22)
        | ((ell as u32) << 18)
        | ((owner as u32) << 12)
        | ((kind as u32) << 11)
        | ((node as u32) << 4)
        | ((step as u32) << 2)
}

/// `subrole = 0` (`H_link`) in `local_pos_comb` (tag `0x03`).
#[inline]
pub fn encode_pos_link(bk: u16, ell: u8, owner: u8, leaf_idx: u8) -> u32 {
    debug_assert!((bk as usize) < NUM_BUCKETS);
    debug_assert!((ell as usize) < R_DAG);
    debug_assert!((owner as usize) < NUM_OWNERS);
    debug_assert!((leaf_idx as usize) < NUM_LEAVES);

    ((bk as u32) << 20) | ((ell as u32) << 16) | ((owner as u32) << 10) | ((leaf_idx as u32) << 4)
}

/// `subrole = 1` (owner `H_node`) in `local_pos_comb` (tag `0x03`).
#[inline]
pub fn encode_pos_owner_node(bk: u16, ell: u8, owner: u8, parent_1idx: u8) -> u32 {
    debug_assert!((bk as usize) < NUM_BUCKETS);
    debug_assert!((ell as usize) < R_DAG);
    debug_assert!((owner as usize) < NUM_OWNERS);
    debug_assert!((1..=63).contains(&parent_1idx));

    (1u32 << 30)
        | ((bk as u32) << 20)
        | ((ell as u32) << 16)
        | ((owner as u32) << 10)
        | ((parent_1idx as u32) << 4)
}

/// `subrole = 2` (initial owner tree `u = 2`) in `local_pos_comb` (tag `0x03`).
#[inline]
pub fn encode_pos_init_tree(bk: u16, parent_1idx: u8) -> u32 {
    debug_assert!((bk as usize) < NUM_BUCKETS);
    debug_assert!((1..=3).contains(&parent_1idx));

    (2u32 << 30) | ((bk as u32) << 20) | ((parent_1idx as u32) << 18)
}

/// `subrole = 3` (outer bucket tree `b = 10`) in `local_pos_comb` (tag `0x03`).
#[inline]
pub fn encode_pos_outer_tree(parent_1idx: u16) -> u32 {
    debug_assert!((1..=1023).contains(&parent_1idx));

    (3u32 << 30) | ((parent_1idx as u32) << 20)
}

/// Pre-initializes a reusable zeroizing buffer for Layout `K` (tag `0x01`, 64 bytes).
#[inline]
pub fn init_guard_sk_buf(pub_seed: &PubSeed, fts_sk_seed: &[u8; 32]) -> Zeroizing<[u8; 64]> {
    let mut buf = Zeroizing::new([0u8; 64]);
    buf[0] = TAG_GUARD_SK;
    buf[1..12].copy_from_slice(pub_seed);
    buf[32..64].copy_from_slice(fts_sk_seed);
    buf
}

/// Derives a pair of leaf guard starts `(g_{2*pair_idx, 0}, g_{2*pair_idx + 1, 0})` via Layout `K`.
#[inline]
pub fn derive_guard_pair(
    k_buf: &mut Zeroizing<[u8; 64]>,
    bk: u16,
    ell: u8,
    owner: u8,
    pair_idx: u8,
    chain_id: u64,
) -> (Zeroizing<Value>, Zeroizing<Value>) {
    let pos = encode_bgs_sk_pos(bk, ell, owner, pair_idx, chain_id);
    k_buf[12..24].copy_from_slice(&pos);

    let out = Zeroizing::new(keccak256(&**k_buf).0);
    let mut g_even = Zeroizing::new([0u8; N]);
    let mut g_odd = Zeroizing::new([0u8; N]);
    g_even.copy_from_slice(&out[0..N]);
    g_odd.copy_from_slice(&out[N..2 * N]);
    (g_even, g_odd)
}

/// Pre-initializes a reusable zeroizing buffer for Layout `S1` (tag `0x02`, 32 bytes).
#[inline]
pub fn init_s1_secret_buf(chain_seed: &ChainSeed) -> Zeroizing<[u8; 32]> {
    let mut buf = Zeroizing::new([0u8; 32]);
    buf[0] = TAG_CHAIN_STEP;
    buf[1..12].copy_from_slice(chain_seed);
    buf
}

/// Layout `S1` chain step on secret-derived guard inputs, wiping intermediate buffers.
#[inline]
pub fn hash_s1_secret(
    s1_buf: &mut Zeroizing<[u8; 32]>,
    local_pos: u32,
    a: &Value,
) -> Zeroizing<Value> {
    s1_buf[12..16].copy_from_slice(&local_pos.to_be_bytes());
    s1_buf[16..32].copy_from_slice(a);

    let out = Zeroizing::new(keccak256(&**s1_buf).0);
    let mut val = Zeroizing::new([0u8; N]);
    val.copy_from_slice(&out[0..N]);
    val
}

/// Layout `S1` chain step (tag `0x02`, 32 bytes) on public tree/verification values.
#[inline]
pub fn hash_s1(chain_seed: &ChainSeed, local_pos: u32, a: &Value) -> Value {
    let mut buf = [0u8; 32];
    buf[0] = TAG_CHAIN_STEP;
    buf[1..12].copy_from_slice(chain_seed);
    buf[12..16].copy_from_slice(&local_pos.to_be_bytes());
    buf[16..32].copy_from_slice(a);
    trunc_16(&keccak256(buf).0)
}

/// Layout `T16` two-value combine (tag `0x03`, 48 bytes).
#[inline]
pub fn hash_t16(chain_seed: &ChainSeed, local_pos: u32, a: &Value, b: &Value) -> Value {
    let mut buf = [0u8; 48];
    buf[0] = TAG_COMBINE;
    buf[1..12].copy_from_slice(chain_seed);
    buf[12..16].copy_from_slice(&local_pos.to_be_bytes());
    buf[16..32].copy_from_slice(a);
    buf[32..48].copy_from_slice(b);
    trunc_16(&keccak256(buf).0)
}

/// Layout `R` deterministic salt derivation (tag `0x04`, 76 bytes).
pub fn derive_salt_r(pub_seed: &PubSeed, fts_sk_prf: &[u8; 32], digest: &B256) -> Value {
    let mut buf = Zeroizing::new([0u8; 76]);
    buf[0] = TAG_SALT_R;
    buf[1..12].copy_from_slice(pub_seed);
    buf[12..44].copy_from_slice(fts_sk_prf);
    buf[44..76].copy_from_slice(digest.as_slice());

    let out = Zeroizing::new(keccak256(&*buf).0);
    trunc_16(&out)
}

/// Layout `M` message compression (tag `0x05`, 96 bytes), binding `(root, epoch, digest)`.
pub fn hash_message_compress(
    pub_seed: &PubSeed,
    salt_r: &Value,
    root: &Root,
    epoch: u32,
    digest: &B256,
) -> B256 {
    let mut buf = [0u8; 96];
    buf[0] = TAG_MSG_COMPRESS;
    buf[1..12].copy_from_slice(pub_seed);
    buf[12..28].copy_from_slice(salt_r);
    buf[32..48].copy_from_slice(root);
    buf[48..52].copy_from_slice(&epoch.to_be_bytes());
    buf[64..96].copy_from_slice(digest.as_slice());
    keccak256(buf)
}

/// Layout `B` single-block encoder (tag `0x06`, 64 bytes).
#[inline]
pub fn hash_encoder_block(pub_seed: &PubSeed, m_prime: &B256, ctr: u32) -> [u8; 32] {
    let mut buf = [0u8; 64];
    buf[0] = TAG_ENCODER;
    buf[1..12].copy_from_slice(pub_seed);
    buf[28..32].copy_from_slice(&ctr.to_be_bytes());
    buf[32..64].copy_from_slice(m_prime.as_slice());
    keccak256(buf).0
}
