use std::sync::atomic::{AtomicU64, Ordering};

use alloy_primitives::{keccak256, B256, U256};
use rayon::prelude::*;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::context::{LocalSecrets, SigningContext};
use crate::error::SignerError;
use crate::hash::{
    derive_salt_r, encode_bgs_sk_pos, encode_local_pos_chain, encode_pos_init_tree,
    encode_pos_link, encode_pos_outer_tree, encode_pos_owner_node, hash_encoder_block,
    hash_message_compress, hash_s1, hash_t16, trunc_16, TAG_CHAIN_STEP, TAG_COMBINE, TAG_ENCODER,
    TAG_GUARD_SK,
};
use crate::params::{
    ChainSeed, PubSeed, Root, Signature, Value, B, CW_POW, CW_TABLE_BYTES, DELTA, E_BITS, L, N,
    NUM_BUCKETS, NUM_INIT_OWNERS, NUM_LEAVES, NUM_OWNERS, N_CW, R_DAG, SIG_LEN, U,
};

const SEARCH_BLOCK_SIZE: u64 = 65_536;
const SEARCH_TOTAL_BLOCKS: u64 = (1u64 << 32) / SEARCH_BLOCK_SIZE;
const EARLY_ABORT_POLL_MASK: u64 = 0xfff;

/// Decoded single-block encoder output for a qualifying counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedBlock {
    pub bk: u16,
    pub init_o: u8,
    pub idx: [u8; R_DAG],
    pub cw: [u8; R_DAG],
}

#[derive(Clone, Copy)]
struct OwnerWitness {
    guard: Value,
    sibs: [Value; L],
}

struct BucketWitness {
    layers: [OwnerWitness; R_DAG],
    init_sibs: [Value; U],
}

/// Selects `g_{target_step}` among `(g0, g1, g2)` in constant time without secret-dependent branches.
pub fn ct_select_guard(g0: &Value, g1: &Value, g2: &Value, target_step: u8) -> Value {
    debug_assert!(target_step <= 2);
    let is_0 = target_step.ct_eq(&0u8);
    let is_1 = target_step.ct_eq(&1u8);
    let is_2 = target_step.ct_eq(&2u8);

    let mut selected = [0u8; N];
    for i in 0..N {
        let mut byte = 0u8;
        byte.conditional_assign(&g0[i], is_0);
        byte.conditional_assign(&g1[i], is_1);
        byte.conditional_assign(&g2[i], is_2);
        selected[i] = byte;
    }
    selected
}

#[inline]
fn ct_select_value(if_false: &Value, if_true: &Value, choice: Choice) -> Value {
    let mut out = [0u8; N];
    for i in 0..N {
        out[i] = u8::conditional_select(&if_false[i], &if_true[i], choice);
    }
    out
}

/// Decodes a 32-byte Layout `B` encoder digest, returning `None` if either rejection check fails.
pub fn decode_encoder_output(hash_be: &[u8; 32]) -> Option<DecodedBlock> {
    let rej = u32::from_be_bytes([hash_be[0], hash_be[1], hash_be[2], hash_be[3]]);
    if rej >= DELTA {
        return None;
    }

    let w = U256::from_be_bytes(*hash_be);
    let e_mask = U256::from((1u64 << E_BITS) - 1);
    let mut e_val = ((w >> 105usize) & e_mask).to::<u64>();
    if e_val >= CW_POW {
        return None;
    }

    let bk = ((w >> 214usize) & U256::from(0x3ffu64)).to::<u16>();
    let init_o = ((w >> 212usize) & U256::from(0x3u64)).to::<u8>();

    let mut idx = [0u8; R_DAG];
    for (ell, slot) in idx.iter_mut().enumerate() {
        *slot = ((w >> (206usize - 6 * ell)) & U256::from(0x3fu64)).to::<u8>();
    }

    let mut cw = [0u8; R_DAG];
    for slot in &mut cw {
        *slot = (e_val % (N_CW as u64)) as u8;
        e_val /= N_CW as u64;
    }
    debug_assert_eq!(e_val, 0);

    Some(DecodedBlock {
        bk,
        init_o,
        idx,
        cw,
    })
}

/// Deterministically finds the smallest qualifying `ctr` in `0..=u32::MAX`.
///
/// Consecutive blocks of `65,536` counters run in parallel waves so that whenever a wave finds
/// a match, every strictly lower block has also completed, guaranteeing the global minimum `ctr`.
pub fn search_counter(
    pub_seed: &PubSeed,
    m_prime: &B256,
) -> Result<(u32, DecodedBlock), SignerError> {
    let wave_blocks = (rayon::current_num_threads().max(1) as u64).min(SEARCH_TOTAL_BLOCKS);
    let best_ctr = AtomicU64::new(u64::MAX);

    let mut base_block = 0u64;
    while base_block < SEARCH_TOTAL_BLOCKS {
        let end_block = (base_block + wave_blocks).min(SEARCH_TOTAL_BLOCKS);

        (base_block..end_block)
            .into_par_iter()
            .for_each(|block_idx| {
                let start = block_idx * SEARCH_BLOCK_SIZE;
                if start >= best_ctr.load(Ordering::Relaxed) {
                    return;
                }
                let end = start + SEARCH_BLOCK_SIZE;

                let mut buf = [0u8; 64];
                buf[0] = TAG_ENCODER;
                buf[1..12].copy_from_slice(pub_seed);
                buf[32..64].copy_from_slice(m_prime.as_slice());

                for ctr in start..end {
                    if (ctr & EARLY_ABORT_POLL_MASK) == 0
                        && start >= best_ctr.load(Ordering::Relaxed)
                    {
                        return;
                    }
                    buf[28..32].copy_from_slice(&(ctr as u32).to_be_bytes());
                    let h = keccak256(buf).0;
                    // Reject >99.998% of candidates on the top 32 bits before constructing U256.
                    let rej = u32::from_be_bytes([h[0], h[1], h[2], h[3]]);
                    if rej < DELTA && decode_encoder_output(&h).is_some() {
                        best_ctr.fetch_min(ctr, Ordering::AcqRel);
                        return;
                    }
                }
            });

        let found = best_ctr.load(Ordering::Acquire);
        if found != u64::MAX {
            let ctr = found as u32;
            let h = hash_encoder_block(pub_seed, m_prime, ctr);
            let decoded = decode_encoder_output(&h).expect("best_ctr already qualified");
            return Ok((ctr, decoded));
        }

        base_block = end_block;
    }

    Err(SignerError::CounterExhausted)
}

/// Reusable scratch buffers for owner/bucket hashing so secret material is overwritten
/// in place during tree construction and wiped via `ZeroizeOnDrop` on exit.
#[derive(Zeroize, ZeroizeOnDrop)]
struct OwnerScratch {
    k_buf: [u8; 64],
    s1_buf: [u8; 32],
    t16_buf: [u8; 48],
    keccak_out: [u8; 32],
    g0_pair: [Value; 2],
    g1: Value,
    g2: Value,
}

impl OwnerScratch {
    fn new(pub_seed: &PubSeed, chain_seed: &ChainSeed, fts_sk_seed: &[u8; 32]) -> Self {
        let mut k_buf = [0u8; 64];
        k_buf[0] = TAG_GUARD_SK;
        k_buf[1..12].copy_from_slice(pub_seed);
        k_buf[32..64].copy_from_slice(fts_sk_seed);

        let mut s1_buf = [0u8; 32];
        s1_buf[0] = TAG_CHAIN_STEP;
        s1_buf[1..12].copy_from_slice(chain_seed);

        let mut t16_buf = [0u8; 48];
        t16_buf[0] = TAG_COMBINE;
        t16_buf[1..12].copy_from_slice(chain_seed);

        Self {
            k_buf,
            s1_buf,
            t16_buf,
            keccak_out: [0u8; 32],
            g0_pair: [[0u8; N]; 2],
            g1: [0u8; N],
            g2: [0u8; N],
        }
    }

    #[inline]
    fn hash_s1_into(&mut self, local_pos: u32, a: &Value, dst: &mut Value) {
        self.s1_buf[12..16].copy_from_slice(&local_pos.to_be_bytes());
        self.s1_buf[16..32].copy_from_slice(a);
        self.keccak_out = keccak256(self.s1_buf.as_slice()).0;
        dst.copy_from_slice(&self.keccak_out[0..N]);
    }

    #[inline]
    fn hash_t16(&mut self, local_pos: u32, a: &Value, b: &Value) -> Value {
        self.t16_buf[12..16].copy_from_slice(&local_pos.to_be_bytes());
        self.t16_buf[16..32].copy_from_slice(a);
        self.t16_buf[32..48].copy_from_slice(b);
        trunc_16(&keccak256(self.t16_buf.as_slice()).0)
    }
}

#[allow(clippy::too_many_arguments)]
fn build_owner(
    scratch: &mut OwnerScratch,
    chain_id: u64,
    bk: u16,
    ell: u8,
    owner: u8,
    succ_roots: Option<&[Value; NUM_OWNERS]>,
    witness_req: Option<(u8, u8)>,
) -> (Value, Option<OwnerWitness>) {
    let mut nodes = [[0u8; N]; NUM_LEAVES];
    let mut guard_out = [0u8; N];
    let mut sibs_out = [[0u8; N]; L];
    let zero_succ = [0u8; N];

    for pair_idx in 0..(NUM_LEAVES / 2) {
        let pos = encode_bgs_sk_pos(bk, ell, owner, pair_idx as u8, chain_id);
        scratch.k_buf[12..24].copy_from_slice(&pos);
        scratch.keccak_out = keccak256(scratch.k_buf.as_slice()).0;
        scratch.g0_pair[0].copy_from_slice(&scratch.keccak_out[0..N]);
        scratch.g0_pair[1].copy_from_slice(&scratch.keccak_out[N..2 * N]);

        for offset in 0..2usize {
            let leaf_idx = (2 * pair_idx + offset) as u8;
            let pos1 = encode_local_pos_chain(bk, ell, owner, 0, leaf_idx, 1);
            let pos2 = encode_local_pos_chain(bk, ell, owner, 0, leaf_idx, 2);

            scratch.s1_buf[12..16].copy_from_slice(&pos1.to_be_bytes());
            scratch.s1_buf[16..32].copy_from_slice(&scratch.g0_pair[offset]);
            scratch.keccak_out = keccak256(scratch.s1_buf.as_slice()).0;
            scratch.g1.copy_from_slice(&scratch.keccak_out[0..N]);

            scratch.s1_buf[12..16].copy_from_slice(&pos2.to_be_bytes());
            scratch.s1_buf[16..32].copy_from_slice(&scratch.g1);
            scratch.keccak_out = keccak256(scratch.s1_buf.as_slice()).0;
            scratch.g2.copy_from_slice(&scratch.keccak_out[0..N]);

            let succ = match succ_roots {
                Some(roots) => &roots[leaf_idx as usize],
                None => &zero_succ,
            };
            let g2_copy = scratch.g2;
            nodes[leaf_idx as usize] =
                scratch.hash_t16(encode_pos_link(bk, ell, owner, leaf_idx), &g2_copy, succ);

            if let Some((target_leaf, entry)) = witness_req {
                if leaf_idx == target_leaf {
                    let e6 = entry & 3;
                    guard_out =
                        ct_select_guard(&scratch.g0_pair[offset], &scratch.g1, &scratch.g2, 2 - e6);
                    scratch.g0_pair[offset].zeroize();
                    scratch.g1.zeroize();
                    scratch.g2.zeroize();
                }
            }
        }
    }

    for d in (0..L).rev() {
        let count = 1usize << (d + 1);
        if d >= 1 {
            let mut raw_sib = Zeroizing::new([0u8; N]);
            if let Some((target_leaf, _)) = witness_req {
                let sib_pos = ((target_leaf >> (5 - d)) ^ 1) as usize;
                raw_sib.copy_from_slice(&nodes[sib_pos]);
            }

            let depth_bit = 1u8 << (d + 1);
            for (p, node) in nodes.iter_mut().enumerate().take(count) {
                let node_id = depth_bit | (p as u8);
                let prev = *node;
                scratch.hash_s1_into(
                    encode_local_pos_chain(bk, ell, owner, 1, node_id, 1),
                    &prev,
                    node,
                );
            }

            if let Some((target_leaf, entry)) = witness_req {
                let sib_pos = ((target_leaf >> (5 - d)) ^ 1) as usize;
                let ed = (entry >> (7 - d)) & 1;
                // When e_d == 1, the verifier advances the sibling by 1 step, so emit the raw node.
                sibs_out[5 - d] = ct_select_value(&nodes[sib_pos], &raw_sib, ed.ct_eq(&1u8));
            }
        } else if let Some((target_leaf, _)) = witness_req {
            let sib_pos = ((target_leaf >> 5) ^ 1) as usize;
            sibs_out[5] = nodes[sib_pos];
        }

        let parent_count = count / 2;
        let parent_bit = 1u8 << d;
        for q in 0..parent_count {
            let parent_1idx = parent_bit | (q as u8);
            let left = nodes[2 * q];
            let right = nodes[2 * q + 1];
            nodes[q] = scratch.hash_t16(
                encode_pos_owner_node(bk, ell, owner, parent_1idx),
                &left,
                &right,
            );
        }
    }

    let witness = witness_req.map(|_| OwnerWitness {
        guard: guard_out,
        sibs: sibs_out,
    });
    (nodes[0], witness)
}

fn combine_init_owners(
    chain_seed: &ChainSeed,
    bk: u16,
    init_roots: &[Value; NUM_INIT_OWNERS],
) -> (Value, [Value; 2]) {
    let n0 = hash_t16(
        chain_seed,
        encode_pos_init_tree(bk, 2),
        &init_roots[0],
        &init_roots[1],
    );
    let n1 = hash_t16(
        chain_seed,
        encode_pos_init_tree(bk, 3),
        &init_roots[2],
        &init_roots[3],
    );
    let bucket_root = hash_t16(chain_seed, encode_pos_init_tree(bk, 1), &n0, &n1);
    (bucket_root, [n0, n1])
}

/// Builds a single bucket root sequentially (intended to run inside an outer parallel loop over buckets).
pub fn build_bucket_root_seq(
    secrets: &LocalSecrets,
    pub_seed: &PubSeed,
    chain_seed: &ChainSeed,
    chain_id: u64,
    bk: u16,
) -> Value {
    let mut scratch = OwnerScratch::new(pub_seed, chain_seed, secrets.fts_sk_seed());

    let mut next_roots = [[0u8; N]; NUM_OWNERS];
    let mut cur_roots = [[0u8; N]; NUM_OWNERS];

    for ell in (1..R_DAG).rev() {
        let succ = if ell == R_DAG - 1 {
            None
        } else {
            Some(&next_roots)
        };
        for (o, slot) in cur_roots.iter_mut().enumerate() {
            let (root, _) = build_owner(&mut scratch, chain_id, bk, ell as u8, o as u8, succ, None);
            *slot = root;
        }
        next_roots = cur_roots;
    }

    let mut init_roots = [[0u8; N]; NUM_INIT_OWNERS];
    for (o, slot) in init_roots.iter_mut().enumerate() {
        let (root, _) = build_owner(
            &mut scratch,
            chain_id,
            bk,
            0,
            o as u8,
            Some(&next_roots),
            None,
        );
        *slot = root;
    }

    combine_init_owners(chain_seed, bk, &init_roots).0
}

/// Builds a single bucket root while parallelizing independent owners within each layer.
pub fn build_bucket_root_par(
    secrets: &LocalSecrets,
    pub_seed: &PubSeed,
    chain_seed: &ChainSeed,
    chain_id: u64,
    bk: u16,
) -> Value {
    let mut next_roots = [[0u8; N]; NUM_OWNERS];

    for ell in (1..R_DAG).rev() {
        let succ = if ell == R_DAG - 1 {
            None
        } else {
            Some(&next_roots)
        };
        let layer_roots: Vec<Value> = (0..NUM_OWNERS)
            .into_par_iter()
            .map(|o| {
                let mut scratch = OwnerScratch::new(pub_seed, chain_seed, secrets.fts_sk_seed());
                build_owner(&mut scratch, chain_id, bk, ell as u8, o as u8, succ, None).0
            })
            .collect();
        next_roots.copy_from_slice(&layer_roots);
    }

    let init_vec: Vec<Value> = (0..NUM_INIT_OWNERS)
        .into_par_iter()
        .map(|o| {
            let mut scratch = OwnerScratch::new(pub_seed, chain_seed, secrets.fts_sk_seed());
            build_owner(
                &mut scratch,
                chain_id,
                bk,
                0,
                o as u8,
                Some(&next_roots),
                None,
            )
            .0
        })
        .collect();
    let mut init_roots = [[0u8; N]; NUM_INIT_OWNERS];
    init_roots.copy_from_slice(&init_vec);

    combine_init_owners(chain_seed, bk, &init_roots).0
}

fn build_bucket_for_sign(
    secrets: &LocalSecrets,
    pub_seed: &PubSeed,
    chain_seed: &ChainSeed,
    chain_id: u64,
    decoded: &DecodedBlock,
) -> (Value, BucketWitness) {
    let bk = decoded.bk;
    let mut next_roots = [[0u8; N]; NUM_OWNERS];
    let mut layers = [OwnerWitness {
        guard: [0u8; N],
        sibs: [[0u8; N]; L],
    }; R_DAG];

    for ell in (1..R_DAG).rev() {
        let active_owner = decoded.idx[ell - 1];
        let target_leaf = decoded.idx[ell];
        let entry = CW_TABLE_BYTES[decoded.cw[ell] as usize];
        let succ = if ell == R_DAG - 1 {
            None
        } else {
            Some(&next_roots)
        };

        let results: Vec<(Value, Option<OwnerWitness>)> = (0..NUM_OWNERS)
            .into_par_iter()
            .map(|o| {
                let mut scratch = OwnerScratch::new(pub_seed, chain_seed, secrets.fts_sk_seed());
                let req = if o as u8 == active_owner {
                    Some((target_leaf, entry))
                } else {
                    None
                };
                build_owner(&mut scratch, chain_id, bk, ell as u8, o as u8, succ, req)
            })
            .collect();

        for (o, (root, witness)) in results.into_iter().enumerate() {
            next_roots[o] = root;
            if let Some(w) = witness {
                layers[ell] = w;
            }
        }
    }

    let active_init_owner = decoded.init_o;
    let target_leaf_0 = decoded.idx[0];
    let entry_0 = CW_TABLE_BYTES[decoded.cw[0] as usize];

    let init_results: Vec<(Value, Option<OwnerWitness>)> = (0..NUM_INIT_OWNERS)
        .into_par_iter()
        .map(|o| {
            let mut scratch = OwnerScratch::new(pub_seed, chain_seed, secrets.fts_sk_seed());
            let req = if o as u8 == active_init_owner {
                Some((target_leaf_0, entry_0))
            } else {
                None
            };
            build_owner(
                &mut scratch,
                chain_id,
                bk,
                0,
                o as u8,
                Some(&next_roots),
                req,
            )
        })
        .collect();

    let mut init_roots = [[0u8; N]; NUM_INIT_OWNERS];
    for (o, (root, witness)) in init_results.into_iter().enumerate() {
        init_roots[o] = root;
        if let Some(w) = witness {
            layers[0] = w;
        }
    }

    let (bucket_root, init_nodes) = combine_init_owners(chain_seed, bk, &init_roots);
    let init_sibs = [
        init_roots[(active_init_owner ^ 1) as usize],
        init_nodes[((active_init_owner >> 1) ^ 1) as usize],
    ];

    (bucket_root, BucketWitness { layers, init_sibs })
}

/// Builds all `1,024` bucket roots in parallel across available cores.
pub fn build_all_bucket_roots(
    secrets: &LocalSecrets,
    ctx: &SigningContext,
) -> Result<Box<[Value; NUM_BUCKETS]>, SignerError> {
    let (pub_seed, chain_seed) = ctx.derived_seeds()?;
    let vec_roots: Vec<Value> = (0..NUM_BUCKETS)
        .into_par_iter()
        .map(|bk| build_bucket_root_seq(secrets, &pub_seed, &chain_seed, ctx.chain_id, bk as u16))
        .collect();
    let boxed: Box<[Value; NUM_BUCKETS]> = vec_roots
        .into_boxed_slice()
        .try_into()
        .expect("NUM_BUCKETS elements");
    Ok(boxed)
}

/// Computes the 16-byte outer Merkle root over all `1,024` bucket roots (`subrole = 3`).
pub fn compute_outer_root(chain_seed: &ChainSeed, bucket_roots: &[Value; NUM_BUCKETS]) -> Root {
    let mut tree = vec![[0u8; N]; 2 * NUM_BUCKETS];
    tree[NUM_BUCKETS..2 * NUM_BUCKETS].copy_from_slice(bucket_roots);
    for p1idx in (1..NUM_BUCKETS).rev() {
        tree[p1idx] = hash_t16(
            chain_seed,
            encode_pos_outer_tree(p1idx as u16),
            &tree[2 * p1idx],
            &tree[2 * p1idx + 1],
        );
    }
    tree[1]
}

/// Computes both the 16-byte outer Merkle root and the `10` authentication siblings for bucket `bk`.
pub fn outer_tree_root_and_path(
    chain_seed: &ChainSeed,
    bucket_roots: &[Value; NUM_BUCKETS],
    bk: u16,
) -> (Root, [Value; B]) {
    debug_assert!((bk as usize) < NUM_BUCKETS);
    let mut tree = vec![[0u8; N]; 2 * NUM_BUCKETS];
    tree[NUM_BUCKETS..2 * NUM_BUCKETS].copy_from_slice(bucket_roots);
    for p1idx in (1..NUM_BUCKETS).rev() {
        tree[p1idx] = hash_t16(
            chain_seed,
            encode_pos_outer_tree(p1idx as u16),
            &tree[2 * p1idx],
            &tree[2 * p1idx + 1],
        );
    }

    let mut sibs = [[0u8; N]; B];
    let mut heap_idx = NUM_BUCKETS + (bk as usize);
    for slot in &mut sibs {
        *slot = tree[heap_idx ^ 1];
        heap_idx >>= 1;
    }
    (tree[1], sibs)
}

/// Signs `digest` using precomputed `bucket_roots`, rebuilding only the selected bucket
/// and running a full verifier self-check before returning the signature.
pub fn sign_with_bucket_roots(
    secrets: &LocalSecrets,
    ctx: &SigningContext,
    bucket_roots: &[Value; NUM_BUCKETS],
    digest: &B256,
) -> Result<Signature, SignerError> {
    let (pub_seed, chain_seed) = ctx.derived_seeds()?;
    let root = compute_outer_root(&chain_seed, bucket_roots);
    let salt_r = derive_salt_r(&pub_seed, secrets.fts_sk_prf(), digest);
    let m_prime = hash_message_compress(&pub_seed, &salt_r, &root, ctx.epoch, digest);
    let (ctr, decoded) = search_counter(&pub_seed, &m_prime)?;

    let (recomputed_bk_root, bk_witness) =
        build_bucket_for_sign(secrets, &pub_seed, &chain_seed, ctx.chain_id, &decoded);

    if !bool::from(recomputed_bk_root.ct_eq(&bucket_roots[decoded.bk as usize])) {
        return Err(SignerError::BucketRootMismatch { bucket: decoded.bk });
    }

    let (root_check, bucket_sibs) = outer_tree_root_and_path(&chain_seed, bucket_roots, decoded.bk);
    debug_assert_eq!(root, root_check);

    let mut sig_bytes = [0u8; SIG_LEN];
    sig_bytes[0..4].copy_from_slice(&ctr.to_be_bytes());
    sig_bytes[4..20].copy_from_slice(&salt_r);

    let mut cursor = 4 + N;
    for ell in (0..R_DAG).rev() {
        sig_bytes[cursor..cursor + N].copy_from_slice(&bk_witness.layers[ell].guard);
        cursor += N;
        for sib in &bk_witness.layers[ell].sibs {
            sig_bytes[cursor..cursor + N].copy_from_slice(sib);
            cursor += N;
        }
    }
    for sib in &bk_witness.init_sibs {
        sig_bytes[cursor..cursor + N].copy_from_slice(sib);
        cursor += N;
    }
    for sib in &bucket_sibs {
        sig_bytes[cursor..cursor + N].copy_from_slice(sib);
        cursor += N;
    }
    debug_assert_eq!(cursor, SIG_LEN);

    verify_signature_with_seeds(&pub_seed, &chain_seed, &root, ctx.epoch, digest, &sig_bytes)
        .map_err(|_| SignerError::SelfCheckFailed)?;

    Ok(Signature::from_bytes(sig_bytes))
}

/// Verifies a raw `1,332`-byte OMNI-BGS-127 signature against `(ctx, root, digest)`.
pub fn verify_signature(
    ctx: &SigningContext,
    root: &Root,
    digest: &B256,
    signature: &[u8],
) -> Result<(), SignerError> {
    if signature.len() != SIG_LEN {
        return Err(SignerError::invalid_sig_len(signature.len()));
    }
    let (pub_seed, chain_seed) = ctx.derived_seeds()?;
    verify_signature_with_seeds(&pub_seed, &chain_seed, root, ctx.epoch, digest, signature)
}

/// Low-level verifier accepting pre-derived `(pub_seed, chain_seed)`.
pub fn verify_signature_with_seeds(
    pub_seed: &PubSeed,
    chain_seed: &ChainSeed,
    root: &Root,
    epoch: u32,
    digest: &B256,
    signature: &[u8],
) -> Result<(), SignerError> {
    if signature.len() != SIG_LEN {
        return Err(SignerError::invalid_sig_len(signature.len()));
    }
    if epoch == 0 {
        return Err(SignerError::InvalidEpoch);
    }

    let ctr = u32::from_be_bytes([signature[0], signature[1], signature[2], signature[3]]);
    let mut salt_r = [0u8; N];
    salt_r.copy_from_slice(&signature[4..4 + N]);

    let m_prime = hash_message_compress(pub_seed, &salt_r, root, epoch, digest);
    let enc_hash = hash_encoder_block(pub_seed, &m_prime, ctr);
    let decoded = decode_encoder_output(&enc_hash).ok_or(SignerError::InvalidSignature)?;

    let mut cursor = 4 + N;
    let read_val = |buf: &[u8], cur: &mut usize| -> Value {
        let mut out = [0u8; N];
        out.copy_from_slice(&buf[*cur..*cur + N]);
        *cur += N;
        out
    };

    let mut next_root = [0u8; N];
    for ell in (0..R_DAG).rev() {
        let o = if ell == 0 {
            decoded.init_o
        } else {
            decoded.idx[ell - 1]
        };
        let leaf = decoded.idx[ell];
        let entry = CW_TABLE_BYTES[decoded.cw[ell] as usize];
        let e6 = entry & 3;

        let mut g = read_val(signature, &mut cursor);
        for step in (3 - e6)..=2 {
            g = hash_s1(
                chain_seed,
                encode_local_pos_chain(decoded.bk, ell as u8, o, 0, leaf, step),
                &g,
            );
        }

        let mut node = hash_t16(
            chain_seed,
            encode_pos_link(decoded.bk, ell as u8, o, leaf),
            &g,
            &next_root,
        );

        let mut pos_idx = leaf;
        for d in (0..L).rev() {
            let mut sib = read_val(signature, &mut cursor);
            if d >= 1 {
                let depth_bit = 1u8 << (d + 1);
                node = hash_s1(
                    chain_seed,
                    encode_local_pos_chain(decoded.bk, ell as u8, o, 1, depth_bit | pos_idx, 1),
                    &node,
                );
                let ed = (entry >> (7 - d)) & 1;
                if ed == 1 {
                    sib = hash_s1(
                        chain_seed,
                        encode_local_pos_chain(
                            decoded.bk,
                            ell as u8,
                            o,
                            1,
                            depth_bit | (pos_idx ^ 1),
                            1,
                        ),
                        &sib,
                    );
                }
            }

            let parent = pos_idx >> 1;
            let p1idx = (1u8 << d) | parent;
            let comb_pos = encode_pos_owner_node(decoded.bk, ell as u8, o, p1idx);
            node = if (pos_idx & 1) == 0 {
                hash_t16(chain_seed, comb_pos, &node, &sib)
            } else {
                hash_t16(chain_seed, comb_pos, &sib, &node)
            };
            pos_idx = parent;
        }
        next_root = node;
    }

    let mut node = next_root;
    let mut pos_idx = decoded.init_o;
    for h in 0..U {
        let sib = read_val(signature, &mut cursor);
        let parent = pos_idx >> 1;
        let p1idx = (1u8 << (1 - h)) | parent;
        let comb_pos = encode_pos_init_tree(decoded.bk, p1idx);
        node = if (pos_idx & 1) == 0 {
            hash_t16(chain_seed, comb_pos, &node, &sib)
        } else {
            hash_t16(chain_seed, comb_pos, &sib, &node)
        };
        pos_idx = parent;
    }

    let mut bk_idx = decoded.bk;
    for h in 0..B {
        let sib = read_val(signature, &mut cursor);
        let parent = bk_idx >> 1;
        let p1idx = (1u16 << (9 - h)) | parent;
        let comb_pos = encode_pos_outer_tree(p1idx);
        node = if (bk_idx & 1) == 0 {
            hash_t16(chain_seed, comb_pos, &node, &sib)
        } else {
            hash_t16(chain_seed, comb_pos, &sib, &node)
        };
        bk_idx = parent;
    }
    debug_assert_eq!(cursor, SIG_LEN);

    if bool::from(node.ct_eq(root)) {
        Ok(())
    } else {
        Err(SignerError::InvalidSignature)
    }
}
