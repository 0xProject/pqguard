//! BGS-CC-127 key generation, signing and verification. `src/BgsCc127Verifier.sol` defines the
//! key structure and the verification procedure that this module follows.

use std::sync::atomic::{AtomicU64, Ordering};

use alloy_primitives::{B256, U256};
use rayon::prelude::*;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::context::{KeySecrets, SigningContext};
use crate::error::SignerError;
use crate::hash::{
    bucket_node_position, compress_message, guard_chain_position, guard_secret_position,
    initial_owner_node_position, key_root_position, message_salt, node_chain_position,
    owner_leaf_position, owner_node_position, EncoderHasher, GuardSecretHasher, TreeHasher,
};
use crate::params::{
    Codeword, PublicSeed, Root, Signature, Value, BUCKET_COUNT, BUCKET_TREE_HEIGHT, CODEWORD_COUNT,
    CODEWORD_INTEGER_BITS, CODEWORD_SPACE, CODEWORD_TABLE, COORDINATE_COUNT, GUARD_CHAIN_STEPS,
    INITIAL_OWNER_COUNT, INITIAL_OWNER_TREE_HEIGHT, LAYER_COUNT, LEAF_COUNT, OWNER_TREE_HEIGHT,
    REJECTION_THRESHOLD, SIGNATURE_LEN, TOTAL_BUCKET_COUNT, VALUE_LEN,
};

const COUNTER_BLOCK_SIZE: u64 = 1 << 16;
const COUNTER_BLOCK_COUNT: u64 = (1 << 32) / COUNTER_BLOCK_SIZE;
/// A search thread looks for a result from a lower block once every this many counters.
const COUNTER_POLL_INTERVAL: u64 = 1 << 12;

/// The path that one encoder word selects through one coordinate's bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CoordinateSelection {
    bucket: u16,
    /// Owner tree of layer 0.
    initial_owner: u8,
    /// Leaf index in each layer.
    leaves: [u8; LAYER_COUNT],
    codewords: [Codeword; LAYER_COUNT],
}

impl CoordinateSelection {
    /// The owner tree of `layer`: the leaf index of the layer before it.
    fn owner(&self, layer: usize) -> u8 {
        match layer {
            0 => self.initial_owner,
            _ => self.leaves[layer - 1],
        }
    }
}

/// The paths that one encoder word selects across both coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Selection {
    coordinates: [CoordinateSelection; COORDINATE_COUNT],
}

/// Reads the fields of an encoder word. Returns `None` when the word fails a rejection check.
fn decode_selection(encoder_word: &[u8; 32]) -> Option<Selection> {
    // Nearly every word fails this check, so it runs before the 256-bit conversion.
    // Because `REJECTION_THRESHOLD == 2^16`, the big-endian 32-bit rejection field in bytes 0..4
    // is below `REJECTION_THRESHOLD` iff bytes 0 and 1 are zero.
    const _: () = assert!(REJECTION_THRESHOLD == 1 << 16);
    if encoder_word[0] != 0 || encoder_word[1] != 0 {
        return None;
    }

    let word = U256::from_be_bytes(*encoder_word);
    let field = |lowest_bit: usize, width: u32| -> u64 {
        (word >> lowest_bit).as_limbs()[0] & ((1 << width) - 1)
    };

    let mut codeword_integer = field(88, CODEWORD_INTEGER_BITS);
    if codeword_integer >= CODEWORD_SPACE {
        return None;
    }

    let mut coordinates = [CoordinateSelection {
        bucket: 0,
        initial_owner: 0,
        leaves: [0; LAYER_COUNT],
        codewords: [CODEWORD_TABLE[0]; LAYER_COUNT],
    }; COORDINATE_COUNT];

    for (coord, selection) in coordinates.iter_mut().enumerate() {
        for codeword in &mut selection.codewords {
            *codeword = CODEWORD_TABLE[(codeword_integer % CODEWORD_COUNT as u64) as usize];
            codeword_integer /= CODEWORD_COUNT as u64;
        }
        // Coordinate 0 occupies bits 223..177; coordinate 1 occupies bits 176..130 (47 bits lower).
        let shift = 47 * coord;
        selection.bucket = field(213 - shift, 11) as u16;
        selection.initial_owner = field(207 - shift, 6) as u8;
        for (layer, leaf) in selection.leaves.iter_mut().enumerate() {
            *leaf = field(202 - shift - 5 * layer, 5) as u8;
        }
    }

    Some(Selection { coordinates })
}

/// Finds the lowest counter whose encoder word passes both rejection checks.
///
/// Blocks of consecutive counters run in parallel, one wave of blocks at a time. A wave ends
/// only after every block in it has finished or has seen a result from a lower block, so the
/// lowest result of the first wave that has one is the lowest counter overall.
fn search_counter(
    public_seed: &PublicSeed,
    compressed_message: &[u8; 32],
) -> Result<(u32, Selection), SignerError> {
    let blocks_per_wave = (rayon::current_num_threads() as u64).clamp(1, COUNTER_BLOCK_COUNT);
    let lowest_found = AtomicU64::new(u64::MAX);

    let mut wave_start = 0;
    while wave_start < COUNTER_BLOCK_COUNT {
        let wave_end = (wave_start + blocks_per_wave).min(COUNTER_BLOCK_COUNT);
        (wave_start..wave_end).into_par_iter().for_each(|block| {
            let block_start = block * COUNTER_BLOCK_SIZE;
            let mut hasher = EncoderHasher::new(public_seed, compressed_message);
            for counter in block_start..block_start + COUNTER_BLOCK_SIZE {
                if counter % COUNTER_POLL_INTERVAL == 0
                    && lowest_found.load(Ordering::Relaxed) < block_start
                {
                    return;
                }
                if decode_selection(&hasher.encoder_word(counter as u32)).is_some() {
                    lowest_found.fetch_min(counter, Ordering::Relaxed);
                    return;
                }
            }
        });

        let counter = lowest_found.load(Ordering::Relaxed);
        if counter != u64::MAX {
            let counter = counter as u32;
            let encoder_word =
                EncoderHasher::new(public_seed, compressed_message).encoder_word(counter);
            let selection =
                decode_selection(&encoder_word).expect("the search accepted this counter");
            return Ok((counter, selection));
        }
        wave_start = wave_end;
    }

    Err(SignerError::CounterExhausted)
}

/// Returns `states[index]` without a branch or a memory access that depends on `index`.
fn select_guard_state(states: &[Value; GUARD_CHAIN_STEPS as usize + 1], index: u8) -> Value {
    debug_assert!(index <= GUARD_CHAIN_STEPS);
    let mut selected = [0u8; VALUE_LEN];
    for (state_index, state) in states.iter().enumerate() {
        let is_selected = index.ct_eq(&(state_index as u8));
        for (selected_byte, state_byte) in selected.iter_mut().zip(state) {
            selected_byte.conditional_assign(state_byte, is_selected);
        }
    }
    selected
}

/// Returns `if_true` when `choice` is set and `if_false` otherwise, without a branch.
fn select_value(if_false: &Value, if_true: &Value, choice: bool) -> Value {
    let choice = Choice::from(choice as u8);
    let mut selected = [0u8; VALUE_LEN];
    for ((selected_byte, false_byte), true_byte) in selected.iter_mut().zip(if_false).zip(if_true) {
        *selected_byte = u8::conditional_select(false_byte, true_byte, choice);
    }
    selected
}

/// The leaf and codeword of one layer of a `CoordinateSelection`.
#[derive(Clone, Copy)]
struct Reveal {
    leaf: u8,
    codeword: Codeword,
}

/// The values that a signature reveals from one owner tree.
#[derive(Default, Zeroize, ZeroizeOnDrop)]
struct OwnerWitness {
    guard: Value,
    /// Siblings at depths 4 down to 0, the order of the signature.
    siblings: [Value; OWNER_TREE_HEIGHT],
}

/// The values that a signature reveals from one bucket.
#[derive(Default, Zeroize, ZeroizeOnDrop)]
struct BucketWitness {
    layers: [OwnerWitness; LAYER_COUNT],
    /// Siblings in the initial owner tree, lowest level first.
    initial_owner_siblings: [Value; INITIAL_OWNER_TREE_HEIGHT],
}

impl BucketWitness {
    /// The values in the order in which a signature carries them.
    fn values(&self) -> impl Iterator<Item = &Value> {
        self.layers
            .iter()
            .rev()
            .flat_map(|layer| std::iter::once(&layer.guard).chain(&layer.siblings))
            .chain(&self.initial_owner_siblings)
    }
}

/// Working memory for building owner trees on one thread. Wiped on drop.
///
/// A builder is kept in a `Box` and receives the guard secret seed there, so that a move of the
/// builder copies a pointer and leaves no copy of the seed on the stack.
#[derive(Zeroize, ZeroizeOnDrop)]
struct OwnerTreeBuilder {
    tree_hasher: TreeHasher,
    guard_hasher: GuardSecretHasher,
    /// The nodes of the depth that is being built. `nodes[0]` ends as the root.
    nodes: [Value; LEAF_COUNT],
    /// States 0, 1 and 2 of the guard chain of the current leaf.
    guard_chain: [Value; GUARD_CHAIN_STEPS as usize + 1],
    /// The revealed sibling before its node chain step.
    sibling_before_step: Value,
}

impl OwnerTreeBuilder {
    fn new(public_seed: &PublicSeed, secrets: &KeySecrets) -> Box<Self> {
        let mut builder = Box::new(Self {
            tree_hasher: TreeHasher::new(public_seed),
            guard_hasher: GuardSecretHasher::new(public_seed),
            nodes: [[0u8; VALUE_LEN]; LEAF_COUNT],
            guard_chain: [[0u8; VALUE_LEN]; GUARD_CHAIN_STEPS as usize + 1],
            sibling_before_step: [0u8; VALUE_LEN],
        });
        builder.guard_hasher.load_seed(&secrets.guard_secret_seed);
        builder
    }

    /// Builds owner tree `owner` of `layer` in `bucket` of coordinate `coord` and writes its root
    /// to `root`.
    ///
    /// `next_layer_roots` holds the owner tree roots of the next layer and is `None` for the
    /// last layer. With `reveal`, returns the values that a signature reveals for that leaf and
    /// codeword.
    #[allow(clippy::too_many_arguments)]
    fn build(
        &mut self,
        coord: u8,
        bucket: u16,
        layer: u8,
        owner: u8,
        next_layer_roots: Option<&[Value; LEAF_COUNT]>,
        reveal: Option<Reveal>,
        root: &mut Value,
    ) -> Option<OwnerWitness> {
        let mut witness = reveal.map(|_| OwnerWitness::default());

        for leaf_pair in 0..LEAF_COUNT as u8 / 2 {
            let chain_starts = self.guard_hasher.guard_chain_starts(guard_secret_position(
                coord, bucket, layer, owner, leaf_pair,
            ));
            for (leaf, chain_start) in (2 * leaf_pair..).zip(chain_starts.chunks_exact(VALUE_LEN)) {
                self.guard_chain[0].copy_from_slice(chain_start);
                for step in 1..=GUARD_CHAIN_STEPS {
                    self.guard_chain[step as usize] = self.guard_chain[step as usize - 1];
                    self.tree_hasher.chain_step(
                        guard_chain_position(coord, bucket, layer, owner, leaf, step),
                        &mut self.guard_chain[step as usize],
                    );
                }

                let next_root = match next_layer_roots {
                    Some(roots) => &roots[leaf as usize],
                    None => &[0u8; VALUE_LEN],
                };
                self.nodes[leaf as usize] = *self.tree_hasher.combine(
                    owner_leaf_position(coord, bucket, layer, owner, leaf),
                    &self.guard_chain[GUARD_CHAIN_STEPS as usize],
                    next_root,
                );

                if let (Some(witness), Some(reveal)) = (&mut witness, reveal) {
                    if reveal.leaf == leaf {
                        witness.guard = select_guard_state(
                            &self.guard_chain,
                            GUARD_CHAIN_STEPS - reveal.codeword.guard_steps(),
                        );
                    }
                }
            }
        }

        for depth in (0..OWNER_TREE_HEIGHT).rev() {
            let node_count = 2 << depth;
            let revealed_sibling =
                reveal.map(|reveal| (reveal.leaf as usize >> (OWNER_TREE_HEIGHT - 1 - depth)) ^ 1);

            // Depth 0 has no node chain.
            if depth >= 1 {
                if let Some(sibling) = revealed_sibling {
                    self.sibling_before_step = self.nodes[sibling];
                }
                for index in 0..node_count {
                    self.tree_hasher.chain_step(
                        node_chain_position(
                            coord,
                            bucket,
                            layer,
                            owner,
                            (node_count + index) as u8,
                        ),
                        &mut self.nodes[index],
                    );
                }
            }

            if let (Some(witness), Some(reveal), Some(sibling)) =
                (&mut witness, reveal, revealed_sibling)
            {
                // When the codeword makes the verifier perform the sibling's node chain step,
                // the signature carries the sibling as it was before that step.
                witness.siblings[OWNER_TREE_HEIGHT - 1 - depth] = match depth {
                    0 => self.nodes[sibling],
                    _ => select_value(
                        &self.nodes[sibling],
                        &self.sibling_before_step,
                        reveal.codeword.sibling_step(depth),
                    ),
                };
            }

            for parent_index in 0..node_count / 2 {
                self.nodes[parent_index] = *self.tree_hasher.combine(
                    owner_node_position(
                        coord,
                        bucket,
                        layer,
                        owner,
                        (node_count / 2 + parent_index) as u8,
                    ),
                    &self.nodes[2 * parent_index],
                    &self.nodes[2 * parent_index + 1],
                );
            }
        }

        *root = self.nodes[0];
        witness
    }
}

/// Builds all owner trees of `layer` in parallel and writes their roots to `roots`. Returns the
/// revealed values of the owner tree that `selection` passes through.
#[allow(clippy::too_many_arguments)]
fn build_layer(
    secrets: &KeySecrets,
    public_seed: &PublicSeed,
    coord: u8,
    bucket: u16,
    layer: usize,
    next_layer_roots: Option<&[Value; LEAF_COUNT]>,
    selection: Option<&CoordinateSelection>,
    roots: &mut [Value],
) -> Option<OwnerWitness> {
    roots
        .par_iter_mut()
        .enumerate()
        .map_init(
            || OwnerTreeBuilder::new(public_seed, secrets),
            |builder, (owner, root)| {
                let reveal = selection
                    .filter(|selection| selection.owner(layer) as usize == owner)
                    .map(|selection| Reveal {
                        leaf: selection.leaves[layer],
                        codeword: selection.codewords[layer],
                    });
                builder.build(
                    coord,
                    bucket,
                    layer as u8,
                    owner as u8,
                    next_layer_roots,
                    reveal,
                    root,
                )
            },
        )
        .reduce(|| None, Option::or)
}

/// Builds `bucket` of coordinate `coord`. Returns its root and, when `selection` is given, the
/// values that the signature for `selection` reveals from the bucket.
fn build_bucket(
    secrets: &KeySecrets,
    public_seed: &PublicSeed,
    coord: u8,
    bucket: u16,
    selection: Option<&CoordinateSelection>,
) -> (Value, Option<BucketWitness>) {
    let mut witness = selection.map(|_| BucketWitness::default());

    // Each layer hashes the roots of the next layer, so the last layer is built first.
    let mut next_layer_roots = Zeroizing::new([[0u8; VALUE_LEN]; LEAF_COUNT]);
    let mut layer_roots = Zeroizing::new([[0u8; VALUE_LEN]; LEAF_COUNT]);
    for layer in (1..LAYER_COUNT).rev() {
        let layer_witness = build_layer(
            secrets,
            public_seed,
            coord,
            bucket,
            layer,
            (layer + 1 < LAYER_COUNT).then_some(&*next_layer_roots),
            selection,
            layer_roots.as_mut_slice(),
        );
        if let (Some(witness), Some(layer_witness)) = (&mut witness, layer_witness) {
            witness.layers[layer] = layer_witness;
        }
        std::mem::swap(&mut next_layer_roots, &mut layer_roots);
    }

    let mut level = Zeroizing::new([[0u8; VALUE_LEN]; INITIAL_OWNER_COUNT]);
    let layer_witness = build_layer(
        secrets,
        public_seed,
        coord,
        bucket,
        0,
        Some(&*next_layer_roots),
        selection,
        level.as_mut_slice(),
    );
    if let (Some(witness), Some(layer_witness)) = (&mut witness, layer_witness) {
        witness.layers[0] = layer_witness;
    }

    // Climb the height-6 initial owner tree in place; `level[0]` ends as the bucket root.
    let mut hasher = TreeHasher::new(public_seed);
    let mut owner_index = selection.map(|selection| selection.initial_owner as usize);
    for height in 0..INITIAL_OWNER_TREE_HEIGHT {
        let parent_count = INITIAL_OWNER_COUNT >> (height + 1);
        if let (Some(witness), Some(index)) = (&mut witness, owner_index.as_mut()) {
            witness.initial_owner_siblings[height] = level[*index ^ 1];
            *index >>= 1;
        }
        for parent_index in 0..parent_count {
            level[parent_index] = *hasher.combine(
                initial_owner_node_position(coord, bucket, (parent_count + parent_index) as u8),
                &level[2 * parent_index],
                &level[2 * parent_index + 1],
            );
        }
    }

    (level[0], witness)
}

/// Builds the roots of all 4,096 buckets of a key (coordinate 0 buckets `0..2047` followed by
/// coordinate 1 buckets `0..2047`). This is the whole cost of key generation.
pub(crate) fn build_all_bucket_roots(
    secrets: &KeySecrets,
    public_seed: &PublicSeed,
) -> Box<[Value; TOTAL_BUCKET_COUNT]> {
    let roots: Vec<Value> = (0..TOTAL_BUCKET_COUNT)
        .into_par_iter()
        .map(|flat_index| {
            let coord = (flat_index / BUCKET_COUNT) as u8;
            let bucket = (flat_index % BUCKET_COUNT) as u16;
            build_bucket(secrets, public_seed, coord, bucket, None).0
        })
        .collect();
    roots
        .into_boxed_slice()
        .try_into()
        .expect("one root for each bucket of each coordinate")
}

/// Returns the nodes of coordinate `coord`'s bucket tree by heap index: node 1 is the coordinate
/// root, and node `BUCKET_COUNT + bucket` is the root of `bucket`. Node 0 is unused.
fn coordinate_bucket_tree(
    public_seed: &PublicSeed,
    coord: u8,
    bucket_roots: &[Value],
) -> Vec<Value> {
    debug_assert_eq!(bucket_roots.len(), BUCKET_COUNT);
    let mut hasher = TreeHasher::new(public_seed);
    let mut nodes = vec![[0u8; VALUE_LEN]; 2 * BUCKET_COUNT];
    nodes[BUCKET_COUNT..].copy_from_slice(bucket_roots);
    for parent in (1..BUCKET_COUNT).rev() {
        nodes[parent] = *hasher.combine(
            bucket_node_position(coord, parent as u16),
            &nodes[2 * parent],
            &nodes[2 * parent + 1],
        );
    }
    nodes
}

fn combine_coordinate_roots(
    public_seed: &PublicSeed,
    coord0_root: &Value,
    coord1_root: &Value,
) -> Root {
    let mut hasher = TreeHasher::new(public_seed);
    *hasher.combine(key_root_position(), coord0_root, coord1_root)
}

pub(crate) fn bucket_tree_root(
    public_seed: &PublicSeed,
    bucket_roots: &[Value; TOTAL_BUCKET_COUNT],
) -> Root {
    let coord0_root = coordinate_bucket_tree(public_seed, 0, &bucket_roots[..BUCKET_COUNT])[1];
    let coord1_root = coordinate_bucket_tree(public_seed, 1, &bucket_roots[BUCKET_COUNT..])[1];
    combine_coordinate_roots(public_seed, &coord0_root, &coord1_root)
}

/// Signs `digest`. Rebuilds only the two selected buckets and verifies the signature before
/// returning it.
pub(crate) fn sign(
    secrets: &KeySecrets,
    context: &SigningContext,
    bucket_roots: &[Value; TOTAL_BUCKET_COUNT],
    digest: &B256,
) -> Result<Signature, SignerError> {
    let public_seed = context.public_seed();
    let coord_trees = [
        coordinate_bucket_tree(&public_seed, 0, &bucket_roots[..BUCKET_COUNT]),
        coordinate_bucket_tree(&public_seed, 1, &bucket_roots[BUCKET_COUNT..]),
    ];
    let root = combine_coordinate_roots(&public_seed, &coord_trees[0][1], &coord_trees[1][1]);

    let salt = message_salt(&public_seed, &secrets.salt_secret_key, &root, digest);
    let compressed_message = compress_message(&public_seed, &salt, &root, context.epoch(), digest);
    let (counter, selection) = search_counter(&public_seed, &compressed_message)?;

    let mut witnesses: [BucketWitness; COORDINATE_COUNT] = Default::default();
    for (coord, witness_slot) in witnesses.iter_mut().enumerate() {
        let coord_selection = &selection.coordinates[coord];
        let (bucket_root, witness) = build_bucket(
            secrets,
            &public_seed,
            coord as u8,
            coord_selection.bucket,
            Some(coord_selection),
        );
        // A mismatch means that `secrets` do not belong to `bucket_roots` or that the rebuild was
        // corrupted. A signature made from such values would not verify and would still reveal
        // tree values.
        let cached_root = &bucket_roots[coord * BUCKET_COUNT + coord_selection.bucket as usize];
        if !bool::from(bucket_root.ct_eq(cached_root)) {
            return Err(SignerError::BucketRootMismatch {
                coord: coord as u8,
                bucket: coord_selection.bucket,
            });
        }
        *witness_slot = witness.expect("a selection was given");
    }

    // The bytes stay in wiped memory until the signature has verified.
    let mut bytes = Zeroizing::new([0u8; SIGNATURE_LEN]);
    bytes[..4].copy_from_slice(&counter.to_be_bytes());
    let mut fields = bytes[4..].chunks_exact_mut(VALUE_LEN);
    fields.next().expect("salt slot").copy_from_slice(&salt);
    for (coord, witness) in witnesses.iter().enumerate() {
        let bucket_leaf = BUCKET_COUNT + selection.coordinates[coord].bucket as usize;
        let coord_values = witness.values().chain(
            (0..BUCKET_TREE_HEIGHT).map(|height| &coord_trees[coord][(bucket_leaf >> height) ^ 1]),
        );
        for value in coord_values {
            fields
                .next()
                .expect("signature has a slot for each value")
                .copy_from_slice(value);
        }
    }
    debug_assert!(fields.next().is_none());

    verify(&public_seed, &root, context.epoch(), digest, &bytes)
        .map_err(|_| SignerError::SelfCheckFailed)?;
    Ok(Signature::from_bytes(*bytes))
}

/// Verifies a BGS-CC-127 signature of `digest` under the key (`context`, `root`).
pub fn verify_signature(
    context: &SigningContext,
    root: &Root,
    digest: &B256,
    signature: &[u8],
) -> Result<(), SignerError> {
    let signature = signature
        .try_into()
        .map_err(|_| SignerError::invalid_signature_length(signature.len()))?;
    verify(
        &context.public_seed(),
        root,
        context.epoch(),
        digest,
        signature,
    )
}

/// Returns the parent of `node` and its `sibling`. `node` is the right child when its index at
/// its level is odd.
fn combine_with_sibling<'a>(
    hasher: &'a mut TreeHasher,
    position: u32,
    node_index: usize,
    node: &Value,
    sibling: &Value,
) -> &'a Value {
    match node_index & 1 {
        0 => hasher.combine(position, node, sibling),
        _ => hasher.combine(position, sibling, node),
    }
}

/// Computes the root of the selected bucket of coordinate `coord` from the values that a
/// signature reveals for it. `next_value` returns those values in signature order.
fn bucket_root_from_revealed_values<'a>(
    hasher: &mut TreeHasher,
    coord: u8,
    selection: &CoordinateSelection,
    mut next_value: impl FnMut() -> &'a Value,
) -> Value {
    let bucket = selection.bucket;

    // The root of the owner tree in the layer below; zero below the last layer.
    let mut node = [0u8; VALUE_LEN];
    for layer in (0..LAYER_COUNT).rev() {
        let owner = selection.owner(layer);
        let leaf = selection.leaves[layer];
        let codeword = selection.codewords[layer];
        let layer = layer as u8;

        let mut guard = *next_value();
        for step in GUARD_CHAIN_STEPS - codeword.guard_steps() + 1..=GUARD_CHAIN_STEPS {
            hasher.chain_step(
                guard_chain_position(coord, bucket, layer, owner, leaf, step),
                &mut guard,
            );
        }
        node = *hasher.combine(
            owner_leaf_position(coord, bucket, layer, owner, leaf),
            &guard,
            &node,
        );

        let mut index = leaf as usize;
        for depth in (0..OWNER_TREE_HEIGHT).rev() {
            let mut sibling = *next_value();
            if depth >= 1 {
                let node_count = 2 << depth;
                hasher.chain_step(
                    node_chain_position(coord, bucket, layer, owner, (node_count + index) as u8),
                    &mut node,
                );
                if codeword.sibling_step(depth) {
                    hasher.chain_step(
                        node_chain_position(
                            coord,
                            bucket,
                            layer,
                            owner,
                            (node_count + (index ^ 1)) as u8,
                        ),
                        &mut sibling,
                    );
                }
            }
            let parent = (1 << depth) + (index >> 1);
            let position = owner_node_position(coord, bucket, layer, owner, parent as u8);
            node = *combine_with_sibling(hasher, position, index, &node, &sibling);
            index >>= 1;
        }
    }

    let mut index = selection.initial_owner as usize;
    for height in 0..INITIAL_OWNER_TREE_HEIGHT {
        let parent = (INITIAL_OWNER_COUNT >> (height + 1)) + (index >> 1);
        let position = initial_owner_node_position(coord, bucket, parent as u8);
        node = *combine_with_sibling(hasher, position, index, &node, next_value());
        index >>= 1;
    }
    node
}

fn verify(
    public_seed: &PublicSeed,
    root: &Root,
    epoch: u32,
    digest: &B256,
    signature: &[u8; SIGNATURE_LEN],
) -> Result<(), SignerError> {
    let counter = u32::from_be_bytes(signature[..4].try_into().expect("4 bytes"));
    let mut values = signature[4..].chunks_exact(VALUE_LEN);
    let mut next_value = || -> &Value {
        let value = values
            .next()
            .expect("the signature has a value for each read");
        value.try_into().expect("chunks have the length of a value")
    };

    let salt = next_value();
    let compressed_message = compress_message(public_seed, salt, root, epoch, digest);
    let encoder_word = EncoderHasher::new(public_seed, &compressed_message).encoder_word(counter);
    let selection = decode_selection(&encoder_word).ok_or(SignerError::InvalidSignature)?;

    let mut hasher = TreeHasher::new(public_seed);
    let mut coord_roots = [[0u8; VALUE_LEN]; COORDINATE_COUNT];
    for (coord, coord_root) in coord_roots.iter_mut().enumerate() {
        let coord_selection = &selection.coordinates[coord];
        let coord_u8 = coord as u8;
        let mut node = bucket_root_from_revealed_values(
            &mut hasher,
            coord_u8,
            coord_selection,
            &mut next_value,
        );
        let mut index = coord_selection.bucket as usize;
        for height in 0..BUCKET_TREE_HEIGHT {
            let parent = (BUCKET_COUNT >> (height + 1)) + (index >> 1);
            let position = bucket_node_position(coord_u8, parent as u16);
            node = *combine_with_sibling(&mut hasher, position, index, &node, next_value());
            index >>= 1;
        }
        *coord_root = node;
    }
    debug_assert!(values.next().is_none());

    let computed_root = *hasher.combine(key_root_position(), &coord_roots[0], &coord_roots[1]);
    if bool::from(computed_root.ct_eq(root)) {
        Ok(())
    } else {
        Err(SignerError::InvalidSignature)
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{keccak256, Address};

    use super::*;
    use crate::context::MasterSeed;

    #[test]
    fn decode_selection_reads_each_field_and_rejects_at_both_bounds() {
        let leaves0 = [1, 2, 3, 4, 5, 31];
        let leaves1 = [30, 15, 7, 3, 1, 0];
        let encoder_word = |rejection_field: u32, codeword_integer: u64| -> [u8; 32] {
            let field = |value: u64, lowest_bit: usize| U256::from(value) << lowest_bit;
            let mut word = field(rejection_field as u64, 224)
                | field(2047, 213)
                | field(63, 207)
                | field(1234, 166)
                | field(42, 160)
                | field(codeword_integer, 88);
            for (layer, &leaf) in leaves0.iter().enumerate() {
                word |= field(leaf as u64, 202 - 5 * layer);
            }
            for (layer, &leaf) in leaves1.iter().enumerate() {
                word |= field(leaf as u64, 155 - 5 * layer);
            }
            word.to_be_bytes()
        };

        assert!(decode_selection(&encoder_word(REJECTION_THRESHOLD, 0)).is_none());
        assert!(decode_selection(&encoder_word(0, CODEWORD_SPACE)).is_none());

        let selection =
            decode_selection(&encoder_word(REJECTION_THRESHOLD - 1, CODEWORD_SPACE - 1))
                .expect("both fields are below their bounds");
        let c0 = selection.coordinates[0];
        let c1 = selection.coordinates[1];
        assert_eq!(c0.bucket, 2047);
        assert_eq!(c0.initial_owner, 63);
        assert_eq!(c0.leaves, leaves0);
        assert_eq!(c0.codewords, [CODEWORD_TABLE[10]; LAYER_COUNT]);
        assert_eq!(c0.owner(0), 63);
        assert_eq!(c0.owner(5), 5);
        assert_eq!(c1.bucket, 1234);
        assert_eq!(c1.initial_owner, 42);
        assert_eq!(c1.leaves, leaves1);
        assert_eq!(c1.codewords, [CODEWORD_TABLE[10]; LAYER_COUNT]);
        assert_eq!(c1.owner(0), 42);
        assert_eq!(c1.owner(5), 1);

        // Base-11 digit 0 belongs to coordinate 0 layer 0; digit 6 belongs to coordinate 1 layer 0.
        let cw = 7 + 9 * (CODEWORD_COUNT as u64).pow(LAYER_COUNT as u32);
        let selection = decode_selection(&encoder_word(0, cw)).unwrap();
        assert_eq!(selection.coordinates[0].codewords[0], CODEWORD_TABLE[7]);
        assert_eq!(selection.coordinates[0].codewords[1], CODEWORD_TABLE[0]);
        assert_eq!(selection.coordinates[1].codewords[0], CODEWORD_TABLE[9]);
        assert_eq!(selection.coordinates[1].codewords[1], CODEWORD_TABLE[0]);
    }

    #[test]
    fn search_counter_returns_the_lowest_accepted_counter() {
        let public_seed = [0x9au8; 11];
        let compressed_message = keccak256(b"counter search").0;
        let (counter, selection) = search_counter(&public_seed, &compressed_message).unwrap();

        let mut hasher = EncoderHasher::new(&public_seed, &compressed_message);
        for lower in 0..counter {
            assert!(decode_selection(&hasher.encoder_word(lower)).is_none());
        }
        assert_eq!(
            decode_selection(&hasher.encoder_word(counter)),
            Some(selection)
        );
    }

    #[test]
    fn select_functions_return_the_selected_value() {
        let states = [[0x10u8; VALUE_LEN], [0x20; VALUE_LEN], [0x30; VALUE_LEN]];
        for (index, state) in states.iter().enumerate() {
            assert_eq!(&select_guard_state(&states, index as u8), state);
        }
        assert_eq!(select_value(&states[0], &states[1], false), states[0]);
        assert_eq!(select_value(&states[0], &states[1], true), states[1]);
    }

    #[test]
    fn a_bucket_has_the_same_root_with_and_without_a_selection() {
        let context = SigningContext::new(
            U256::from(1),
            Address::repeat_byte(0x11),
            Address::repeat_byte(0x22),
            Address::repeat_byte(0x33),
            1,
        )
        .unwrap();
        let secrets = MasterSeed::from_bytes([0x5a; 32]).derive_key_secrets(&context);
        let public_seed = context.public_seed();

        for (coord, bucket, initial_owner) in [(0u8, 0u16, 0u8), (1u8, 2047u16, 63u8)] {
            let selection = CoordinateSelection {
                bucket,
                initial_owner,
                leaves: [0, 31, 15, 16, 1, 30],
                codewords: std::array::from_fn(|layer| {
                    CODEWORD_TABLE[(5 * layer) % CODEWORD_COUNT]
                }),
            };

            let (root, witness) = build_bucket(&secrets, &public_seed, coord, bucket, None);
            assert!(witness.is_none());
            let (root_with_selection, witness) =
                build_bucket(&secrets, &public_seed, coord, bucket, Some(&selection));
            assert_eq!(root, root_with_selection);

            // The verifier's computation leads from the revealed values back to the bucket root.
            let witness = witness.unwrap();
            let mut values = witness.values();
            let recomputed = bucket_root_from_revealed_values(
                &mut TreeHasher::new(&public_seed),
                coord,
                &selection,
                || values.next().unwrap(),
            );
            assert_eq!(recomputed, root);
            assert!(values.next().is_none());
        }
    }
}
