// SPDX-License-Identifier: MIT
pragma solidity =0.8.39;

/// @title BgsCc127Verifier
/// @notice Verifier for BGS-CC-127, a hash-based few-time signature scheme. BGS-CC (Ren and Yu,
///         ePrint 2026/2502) combines bucket thinning (B), guarded sharing (GS), chain encoding
///         (C) and compression by rejection sampling (C). This library uses it over Keccak-256
///         with 16-byte tree values. This file is the complete definition of a valid signature.
///         The signer in `signer/src` implements the same definition.
///
/// Key structure
/// -------------
/// A "value" is the leftmost 16 bytes of a Keccak-256 output. The public key is the 16-byte root
/// formed by combining the roots of 2 independent coordinates (coordinate 0 on the left,
/// coordinate 1 on the right). Each coordinate is a height-11 binary Merkle tree (the "bucket
/// tree") over 2¹¹ = 2,048 buckets. Each bucket holds 6 layers (0..5) of height-5 binary Merkle
/// trees called "owner trees" (32 leaves each):
///
///   - Layer 0 has 64 owner trees. Their roots are the leaves of a height-6 binary Merkle tree
///     (the "initial owner tree"), and the root of that tree is the bucket's leaf in the bucket
///     tree.
///   - Layers 1..5 have 32 owner trees each.
///   - Leaf `i` of every owner tree in layer ℓ combines the end of a secret 2-step hash chain
///     (the "guard chain" of that leaf) with the root of owner tree `i` in layer ℓ + 1, or with
///     16 zero bytes in layer 5. All owner trees of one layer therefore share the owner trees of
///     the next layer.
///   - Inside an owner tree, a node at depth d ∈ {1..4} passes through a 1-step hash chain (its
///     "node chain") before it is combined with its sibling. Depth 4 holds the 32 leaves. Depth 0
///     holds the two children of the root and has no chain.
///
/// What a signature selects and reveals
/// ------------------------------------
/// The encoder hash of the message selects, for each of the 2 coordinates (0 and 1), one bucket,
/// one owner tree of layer 0, one leaf index per layer, and one codeword per layer. Within each
/// coordinate, the leaf index selected in layer ℓ is also the index of the owner tree used in
/// layer ℓ + 1. A codeword e = (e₁, ..., e₅) gives the number of chain steps that the verifier
/// performs on the revealed values of one layer: e_d ∈ {0, 1} steps on the sibling at depth
/// d ∈ {1..4}, and e₅ ∈ {0, 1, 2} steps on the guard value. The signer reveals each value that
/// many steps before the end of its chain. Every codeword has e₁ + ... + e₅ = 2, which leaves the
/// 11 codewords of `CODEWORD_TABLE`. Chains only run forward and all codewords have the same sum,
/// so the values revealed for one codeword cannot be advanced to fit a different codeword.
///
/// For each coordinate (0 then 1), for each layer from 5 down to 0, the verifier finishes the
/// guard chain, combines the guard chain end with the owner tree root computed for the layer
/// below (16 zero bytes at layer 5), and climbs the owner tree with the 5 revealed siblings. It
/// then climbs the initial owner tree and the bucket tree to obtain the coordinate root. Finally,
/// it combines coordinate 0's root (left) with coordinate 1's root (right) and compares the result
/// with the root.
///
/// Hash inputs
/// -----------
/// Every hash is Keccak-256, and the first input byte is a role tag. Tags 0x01 and 0x04 belong
/// to the signer's secret derivation (`signer/src/hash.rs`) and never reach this contract.
///
///   Role                 Tag   Input                                                       Length
///   chain step           0x02  tag || publicSeed (11) || position (4) || value (16)        32 B
///   node combine         0x03  tag || publicSeed (11) || position (4) || left (16)         48 B
///                              || right (16)
///   message compression  0x05  tag || publicSeed (11) || salt (16) || zero (4)             96 B
///                              || root (16) || epoch (4) || zero (12) || digest (32)
///   encoder              0x06  tag || publicSeed (11) || zero (16) || counter (4)          64 B
///                              || compressedMessage (32)
///
/// A position is a 32-bit big-endian word that is unique for each chain step and each node of
/// one key (fields listed from the most significant bit):
///
///   chain step:    coord (1) || bucket (11) || layer (3) || owner (6) || chain (1) || node (6)
///                  || step (2) || zero (2)
///       chain = 0: guard chain of leaf `node` ∈ {0..31}; `step` ∈ {1, 2} is the step produced.
///       chain = 1: node chain of the owner tree node with heap index `node` = 2^(d + 1) + i,
///                  where d ∈ {1..4} is its depth and i its index at that depth; `step` = 1.
///   node combine:  tree (3) || fields (29)
///       tree = 0:  leaf of an owner tree: coord (1) || bucket (11) || layer (3) || owner (6)
///                  || leaf (5) || zero (3)
///       tree = 1:  inner node of an owner tree: coord (1) || bucket (11) || layer (3)
///                  || owner (6) || parent (5) || zero (3)
///       tree = 2:  node of the initial owner tree: coord (1) || bucket (11) || parent (6)
///                  || zero (11)
///       tree = 3:  node of the bucket tree: coord (1) || parent (11) || zero (17)
///       tree = 4:  key root combining coordinate 0 (left) and coordinate 1 (right): zero (29)
///       `parent` is the heap index of the node that the hash produces (1 is the tree's root, and
///       the children of node p are 2p and 2p + 1).
///
/// Encoder word
/// ------------
/// The encoder hash, read as a 256-bit big-endian integer, has these fields:
///
///   bits 255..224  rejection field; the signature is invalid unless it is below
///                  `REJECTION_THRESHOLD` (`65,536 = 2¹⁶`), equivalently bits 255..240 are zero
///   bits 223..213  bucket of coordinate 0
///   bits 212..207  owner tree of layer 0 of coordinate 0
///   bits 206..177  leaf index of layers 0..5 of coordinate 0, 5 bits each, layer 0 highest
///   bits 176..166  bucket of coordinate 1
///   bits 165..160  owner tree of layer 0 of coordinate 1
///   bits 159..130  leaf index of layers 0..5 of coordinate 1, 5 bits each, layer 0 highest
///   bits 129..88   codeword integer; the signature is invalid unless it is below
///                  `CODEWORD_SPACE`; its 12 base-11 digits, least significant first, are the
///                  `CODEWORD_TABLE` indices of coordinate 0 layers 0..5 (digits 0..5) followed
///                  by coordinate 1 layers 0..5 (digits 6..11)
///   bits 87..0     unused
///
/// The signer searches for the lowest counter whose encoder word passes both checks.
///
/// Signature wire layout (1,716 bytes)
/// -----------------------------------
///   Offset        Width    Field
///   0..3          4 B      counter (big-endian)
///   4..19         16 B     salt
///   20..595       576 B    coordinate 0, layers 5 down to 0, 96 B per layer:
///                            guard value (16 B) || siblings at depths 4 down to 0 (5 ⋅ 16 B)
///   596..691      96 B     coordinate 0, siblings in the initial owner tree, lowest level first
///   692..867      176 B    coordinate 0, siblings in the bucket tree, lowest level first
///   868..1443     576 B    coordinate 1, layers 5 down to 0, 96 B per layer:
///                            guard value (16 B) || siblings at depths 4 down to 0 (5 ⋅ 16 B)
///   1444..1539    96 B     coordinate 1, siblings in the initial owner tree, lowest level first
///   1540..1715    176 B    coordinate 1, siblings in the bucket tree, lowest level first
///
/// Memory use and unrolling
/// ------------------------
/// Both coordinates and all 6 layers per coordinate (12 layers total) are completely unrolled with
/// compile-time calldata offsets and folded coordinate/layer position constants, eliminating all
/// loop control flow and keeping zero stack spills (`memoryguard(0x80)`).
///
/// All 179 chain step and node combine hashes (plus the 0x06 encoder hash) write only to
/// Solidity's scratch space (bytes 0x00..0x3f). The 0x05 message compression hash uses 96 bytes
/// transiently at `mload(0x40)` without advancing the free memory pointer.
///
///   Memory        Width    Field
///   0x00          1 B      role tag: 0x02 (32 B hashed) or 0x03 (48 B hashed)
///   0x01..0x0b    11 B     publicSeed (written once by the 0x06 encoder hash)
///   0x0c..0x0f    4 B      position
///   0x10..0x1f    16 B     chain step value, or left node
///   0x20..0x2f    16 B     right node
///   0x30..0x3f    16 B     low half of the word written at 0x20; never hashed
///
/// A 16-byte value occupies the high half of a stack word. The low half holds unrelated bytes
/// (the next signature field, or the discarded half of a hash output). Each memory write places
/// that low half either where the next write replaces it or beyond the hashed length:
///   - When both children come from stack words (owner tree depths 4..1), `mstore(0x10, left)`
///     runs before `mstore(0x20, right)` so the right child overwrites the left child's low half.
///   - When the sibling comes straight from calldata without hashing (owner tree depth 0, initial
///     owner tree, bucket tree), `mstore(add(0x10, sideOff), node)` runs before
///     `calldatacopy(sub(0x20, sideOff), sibOffset, 0x10)` so the 16-byte copy fills the opposite
///     slot without clobbering `node`, keeping all writes within 0x00..0x3f.
library BgsCc127Verifier {
    /// @dev Wire length of a signature: 4 + 16 + 2⋅(6⋅6⋅16 + 6⋅16 + 11⋅16) bytes.
    uint256 internal constant SIGNATURE_LENGTH = 1716;

    /// @dev 2¹⁶, the exclusive upper bound of the 32-bit rejection field of the encoder word.
    uint256 internal constant REJECTION_THRESHOLD = 65_536;

    /// @dev 11¹², the exclusive upper bound of the codeword integer of the encoder word.
    uint256 internal constant CODEWORD_SPACE = 3_138_428_376_721;

    /// @dev The 11 codewords in lexicographic order of (e₁, ..., e₅), one byte per codeword
    ///      left-aligned with index 0 in byte 0 so `byte(digit, CODEWORD_TABLE)` indexes directly.
    ///      A byte is `e₅ | (e₄ ≪ 2) | (e₃ ≪ 3) | (e₂ ≪ 4) | (e₁ ≪ 5)`.
    uint256 internal constant CODEWORD_TABLE = 0x0205090c11141821242830000000000000000000000000000000000000000000;

    /// @dev Domain separator of `derivePublicSeed`.
    bytes32 internal constant PUBLIC_SEED_DOMAIN = keccak256("PQGuard.v1.public_seed");

    /// @dev Derives the 11-byte `publicSeed` of the key that `signer` uses in `epoch` for `safe`
    ///      under `guard`. The seed enters every hash of that key.
    function derivePublicSeed(uint256 chainId, address safe, address guard, address signer, uint32 epoch)
        internal
        pure
        returns (bytes11)
    {
        return bytes11(keccak256(abi.encode(PUBLIC_SEED_DOMAIN, chainId, safe, guard, signer, uint256(epoch))));
    }

    /// @dev Returns whether `signature` is a valid BGS-CC-127 signature of `digest` under the key
    ///      (`publicSeed`, `root`, `epoch`).
    function verify(bytes11 publicSeed, bytes16 root, uint32 epoch, bytes32 digest, bytes calldata signature)
        internal
        pure
        returns (bool valid)
    {
        if (signature.length != SIGNATURE_LENGTH) {
            return false;
        }

        // Positions are built already shifted left by 224 bits, so one `mstore(0x0c, position)`
        // places them at bytes 0x0c..0x0f.
        assembly ("memory-safe") {
            let header := calldataload(signature.offset)
            let shiftedSeed := shr(0x08, publicSeed)

            // Message compression (tag 0x05, 96 B) uses temporary memory at the free memory
            // pointer without advancing it.
            let ptr := mload(0x40)
            mstore(ptr, or(shl(0xf8, 0x05), or(shiftedSeed, shl(0x20, shr(0x80, shl(0x20, header))))))
            mstore(add(0x20, ptr), or(root, shl(0x60, epoch)))
            mstore(add(0x40, ptr), digest)
            let compressedMessage := keccak256(ptr, 0x60)

            // Encoder hash (tag 0x06, 64 B) in scratch space. Bytes 0x01..0x0b keep `publicSeed`
            // for all 179 subsequent hashes, which rewrite only byte 0x00 and bytes 0x0c..0x3f.
            mstore(0x00, or(shl(0xf8, 0x06), or(shiftedSeed, shr(0xe0, header))))
            mstore(0x20, compressedMessage)
            let encoderWord := keccak256(0x00, 0x40)

            let codewordInteger := and(0x3ffffffffff, shr(0x58, encoderWord))
            // `REJECTION_THRESHOLD` is 2^16, so bits 255..224 are below it iff bits 255..240 are zero.
            if and(iszero(shr(0xf0, encoderWord)), lt(codewordInteger, CODEWORD_SPACE)) {
                let coord0Root := 0

                // All tree hashes except chain steps use tag 0x03; chain steps restore 0x03.
                mstore8(0x00, 0x03)

                // Coordinate 0
                {
                    let coordBits := shr(0xb1, encoderWord)
                    let coordCw := mod(codewordInteger, 1771561)
                    let bucketChainBase := shl(0xf4, and(0x7ff, shr(0x24, coordBits)))
                    let node := 0
                    let leaf := and(0x1f, coordBits)
                    let owner := and(0x1f, shr(0x05, coordBits))

                    // Layer 5
                    {
                        let cw := byte(div(coordCw, 161051), CODEWORD_TABLE)
                        coordCw := mod(coordCw, 161051)
                        let bucketOwner := or(bucketChainBase, shl(0xeb, owner))
                        let guardValue := calldataload(add(0x14, signature.offset))
                        // Guard chain: e5 in {0, 1, 2}; bit 1 is set iff e5 == 2.
                        if and(0x03, cw) {
                            mstore8(0x00, 0x02)
                            let guardChainBase := or(bucketOwner, shl(0xe4, leaf))
                            if and(0x02, cw) {
                                mstore(0x0c, or(guardChainBase, or(shl(0xf1, 0x05), shl(0xe2, 0x01))))
                                mstore(0x10, guardValue)
                                guardValue := keccak256(0x00, 0x20)
                            }
                            mstore(0x0c, or(guardChainBase, or(shl(0xf1, 0x05), shl(0xe2, 0x02))))
                            mstore(0x10, guardValue)
                            guardValue := keccak256(0x00, 0x20)
                            mstore8(0x00, 0x03)
                        }
                        // Leaf combine (tree = 0)
                        let bucketOwnerComb := shr(0x03, bucketOwner)
                        mstore(0x0c, or(bucketOwnerComb, or(shl(0xee, 0x05), shl(0xe3, leaf))))
                        mstore(0x10, guardValue)
                        mstore(0x20, 0)
                        node := keccak256(0x00, 0x30)
                        // Owner tree (height 5, tree = 1). `add` prevents solc from re-associating these bases
                        // into every depth's `or` expression.
                        let heapIdx := or(0x20, leaf)
                        let ownerNodeBase := add(or(shl(0xfd, 0x01), shl(0xee, 0x05)), bucketOwnerComb)
                        let internalEdgeBase := add(or(shl(0xf1, 0x05), shl(0xe2, 0x101)), bucketOwner)
                        // Depth 4
                        let p := 0
                        {
                            let sibling := calldataload(add(0x24, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, shl(0xe4, heapIdx)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x04, cw) {
                                // Flip the node parity bit (bit 228, 0x10 in byte 0x0f) in place for the sibling chain.
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            p := shl(0xe3, shr(0x01, heapIdx))
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, p))
                            switch and(0x01, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 3
                        {
                            let sibling := calldataload(add(0x34, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, add(p, p)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x08, cw) {
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            p := shl(0xe3, shr(0x02, heapIdx))
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, p))
                            switch and(0x02, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 2
                        {
                            let sibling := calldataload(add(0x44, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, add(p, p)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x10, cw) {
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            p := shl(0xe3, shr(0x03, heapIdx))
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, p))
                            switch and(0x04, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 1
                        {
                            let sibling := calldataload(add(0x54, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, add(p, p)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x20, cw) {
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, shl(0xe3, shr(0x04, heapIdx))))
                            switch and(0x08, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 0 (no chain)
                        {
                            mstore(0x0c, or(ownerNodeBase, shl(0xe3, 0x01)))
                            let sideOff := and(0x10, heapIdx)
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x64, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                    }
                    leaf := owner
                    owner := and(0x1f, shr(0x0a, coordBits))

                    // Layer 4
                    {
                        let cw := byte(div(coordCw, 14641), CODEWORD_TABLE)
                        coordCw := mod(coordCw, 14641)
                        let bucketOwner := or(bucketChainBase, shl(0xeb, owner))
                        let guardValue := calldataload(add(0x74, signature.offset))
                        // Guard chain: e5 in {0, 1, 2}; bit 1 is set iff e5 == 2.
                        if and(0x03, cw) {
                            mstore8(0x00, 0x02)
                            let guardChainBase := or(bucketOwner, shl(0xe4, leaf))
                            if and(0x02, cw) {
                                mstore(0x0c, or(guardChainBase, or(shl(0xf1, 0x04), shl(0xe2, 0x01))))
                                mstore(0x10, guardValue)
                                guardValue := keccak256(0x00, 0x20)
                            }
                            mstore(0x0c, or(guardChainBase, or(shl(0xf1, 0x04), shl(0xe2, 0x02))))
                            mstore(0x10, guardValue)
                            guardValue := keccak256(0x00, 0x20)
                            mstore8(0x00, 0x03)
                        }
                        // Leaf combine (tree = 0)
                        let bucketOwnerComb := shr(0x03, bucketOwner)
                        mstore(0x0c, or(bucketOwnerComb, or(shl(0xee, 0x04), shl(0xe3, leaf))))
                        mstore(0x10, guardValue)
                        mstore(0x20, node)
                        node := keccak256(0x00, 0x30)
                        // Owner tree (height 5, tree = 1). `add` prevents solc from re-associating these bases
                        // into every depth's `or` expression.
                        let heapIdx := or(0x20, leaf)
                        let ownerNodeBase := add(or(shl(0xfd, 0x01), shl(0xee, 0x04)), bucketOwnerComb)
                        let internalEdgeBase := add(or(shl(0xf1, 0x04), shl(0xe2, 0x101)), bucketOwner)
                        // Depth 4
                        let p := 0
                        {
                            let sibling := calldataload(add(0x84, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, shl(0xe4, heapIdx)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x04, cw) {
                                // Flip the node parity bit (bit 228, 0x10 in byte 0x0f) in place for the sibling chain.
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            p := shl(0xe3, shr(0x01, heapIdx))
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, p))
                            switch and(0x01, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 3
                        {
                            let sibling := calldataload(add(0x94, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, add(p, p)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x08, cw) {
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            p := shl(0xe3, shr(0x02, heapIdx))
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, p))
                            switch and(0x02, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 2
                        {
                            let sibling := calldataload(add(0xa4, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, add(p, p)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x10, cw) {
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            p := shl(0xe3, shr(0x03, heapIdx))
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, p))
                            switch and(0x04, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 1
                        {
                            let sibling := calldataload(add(0xb4, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, add(p, p)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x20, cw) {
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, shl(0xe3, shr(0x04, heapIdx))))
                            switch and(0x08, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 0 (no chain)
                        {
                            mstore(0x0c, or(ownerNodeBase, shl(0xe3, 0x01)))
                            let sideOff := and(0x10, heapIdx)
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0xc4, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                    }
                    leaf := owner
                    owner := and(0x1f, shr(0x0f, coordBits))

                    // Layer 3
                    {
                        let cw := byte(div(coordCw, 1331), CODEWORD_TABLE)
                        coordCw := mod(coordCw, 1331)
                        let bucketOwner := or(bucketChainBase, shl(0xeb, owner))
                        let guardValue := calldataload(add(0xd4, signature.offset))
                        // Guard chain: e5 in {0, 1, 2}; bit 1 is set iff e5 == 2.
                        if and(0x03, cw) {
                            mstore8(0x00, 0x02)
                            let guardChainBase := or(bucketOwner, shl(0xe4, leaf))
                            if and(0x02, cw) {
                                mstore(0x0c, or(guardChainBase, or(shl(0xf1, 0x03), shl(0xe2, 0x01))))
                                mstore(0x10, guardValue)
                                guardValue := keccak256(0x00, 0x20)
                            }
                            mstore(0x0c, or(guardChainBase, or(shl(0xf1, 0x03), shl(0xe2, 0x02))))
                            mstore(0x10, guardValue)
                            guardValue := keccak256(0x00, 0x20)
                            mstore8(0x00, 0x03)
                        }
                        // Leaf combine (tree = 0)
                        let bucketOwnerComb := shr(0x03, bucketOwner)
                        mstore(0x0c, or(bucketOwnerComb, or(shl(0xee, 0x03), shl(0xe3, leaf))))
                        mstore(0x10, guardValue)
                        mstore(0x20, node)
                        node := keccak256(0x00, 0x30)
                        // Owner tree (height 5, tree = 1). `add` prevents solc from re-associating these bases
                        // into every depth's `or` expression.
                        let heapIdx := or(0x20, leaf)
                        let ownerNodeBase := add(or(shl(0xfd, 0x01), shl(0xee, 0x03)), bucketOwnerComb)
                        let internalEdgeBase := add(or(shl(0xf1, 0x03), shl(0xe2, 0x101)), bucketOwner)
                        // Depth 4
                        let p := 0
                        {
                            let sibling := calldataload(add(0xe4, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, shl(0xe4, heapIdx)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x04, cw) {
                                // Flip the node parity bit (bit 228, 0x10 in byte 0x0f) in place for the sibling chain.
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            p := shl(0xe3, shr(0x01, heapIdx))
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, p))
                            switch and(0x01, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 3
                        {
                            let sibling := calldataload(add(0xf4, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, add(p, p)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x08, cw) {
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            p := shl(0xe3, shr(0x02, heapIdx))
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, p))
                            switch and(0x02, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 2
                        {
                            let sibling := calldataload(add(0x104, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, add(p, p)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x10, cw) {
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            p := shl(0xe3, shr(0x03, heapIdx))
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, p))
                            switch and(0x04, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 1
                        {
                            let sibling := calldataload(add(0x114, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, add(p, p)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x20, cw) {
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, shl(0xe3, shr(0x04, heapIdx))))
                            switch and(0x08, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 0 (no chain)
                        {
                            mstore(0x0c, or(ownerNodeBase, shl(0xe3, 0x01)))
                            let sideOff := and(0x10, heapIdx)
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x124, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                    }
                    leaf := owner
                    owner := and(0x1f, shr(0x14, coordBits))

                    // Layer 2
                    {
                        let cw := byte(div(coordCw, 121), CODEWORD_TABLE)
                        coordCw := mod(coordCw, 121)
                        let bucketOwner := or(bucketChainBase, shl(0xeb, owner))
                        let guardValue := calldataload(add(0x134, signature.offset))
                        // Guard chain: e5 in {0, 1, 2}; bit 1 is set iff e5 == 2.
                        if and(0x03, cw) {
                            mstore8(0x00, 0x02)
                            let guardChainBase := or(bucketOwner, shl(0xe4, leaf))
                            if and(0x02, cw) {
                                mstore(0x0c, or(guardChainBase, or(shl(0xf1, 0x02), shl(0xe2, 0x01))))
                                mstore(0x10, guardValue)
                                guardValue := keccak256(0x00, 0x20)
                            }
                            mstore(0x0c, or(guardChainBase, or(shl(0xf1, 0x02), shl(0xe2, 0x02))))
                            mstore(0x10, guardValue)
                            guardValue := keccak256(0x00, 0x20)
                            mstore8(0x00, 0x03)
                        }
                        // Leaf combine (tree = 0)
                        let bucketOwnerComb := shr(0x03, bucketOwner)
                        mstore(0x0c, or(bucketOwnerComb, or(shl(0xee, 0x02), shl(0xe3, leaf))))
                        mstore(0x10, guardValue)
                        mstore(0x20, node)
                        node := keccak256(0x00, 0x30)
                        // Owner tree (height 5, tree = 1). `add` prevents solc from re-associating these bases
                        // into every depth's `or` expression.
                        let heapIdx := or(0x20, leaf)
                        let ownerNodeBase := add(or(shl(0xfd, 0x01), shl(0xee, 0x02)), bucketOwnerComb)
                        let internalEdgeBase := add(or(shl(0xf1, 0x02), shl(0xe2, 0x101)), bucketOwner)
                        // Depth 4
                        let p := 0
                        {
                            let sibling := calldataload(add(0x144, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, shl(0xe4, heapIdx)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x04, cw) {
                                // Flip the node parity bit (bit 228, 0x10 in byte 0x0f) in place for the sibling chain.
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            p := shl(0xe3, shr(0x01, heapIdx))
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, p))
                            switch and(0x01, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 3
                        {
                            let sibling := calldataload(add(0x154, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, add(p, p)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x08, cw) {
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            p := shl(0xe3, shr(0x02, heapIdx))
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, p))
                            switch and(0x02, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 2
                        {
                            let sibling := calldataload(add(0x164, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, add(p, p)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x10, cw) {
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            p := shl(0xe3, shr(0x03, heapIdx))
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, p))
                            switch and(0x04, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 1
                        {
                            let sibling := calldataload(add(0x174, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, add(p, p)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x20, cw) {
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, shl(0xe3, shr(0x04, heapIdx))))
                            switch and(0x08, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 0 (no chain)
                        {
                            mstore(0x0c, or(ownerNodeBase, shl(0xe3, 0x01)))
                            let sideOff := and(0x10, heapIdx)
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x184, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                    }
                    leaf := owner
                    owner := and(0x1f, shr(0x19, coordBits))

                    // Layer 1
                    {
                        let cw := byte(div(coordCw, 11), CODEWORD_TABLE)
                        coordCw := mod(coordCw, 11)
                        let bucketOwner := or(bucketChainBase, shl(0xeb, owner))
                        let guardValue := calldataload(add(0x194, signature.offset))
                        // Guard chain: e5 in {0, 1, 2}; bit 1 is set iff e5 == 2.
                        if and(0x03, cw) {
                            mstore8(0x00, 0x02)
                            let guardChainBase := or(bucketOwner, shl(0xe4, leaf))
                            if and(0x02, cw) {
                                mstore(0x0c, or(guardChainBase, or(shl(0xf1, 0x01), shl(0xe2, 0x01))))
                                mstore(0x10, guardValue)
                                guardValue := keccak256(0x00, 0x20)
                            }
                            mstore(0x0c, or(guardChainBase, or(shl(0xf1, 0x01), shl(0xe2, 0x02))))
                            mstore(0x10, guardValue)
                            guardValue := keccak256(0x00, 0x20)
                            mstore8(0x00, 0x03)
                        }
                        // Leaf combine (tree = 0)
                        let bucketOwnerComb := shr(0x03, bucketOwner)
                        mstore(0x0c, or(bucketOwnerComb, or(shl(0xee, 0x01), shl(0xe3, leaf))))
                        mstore(0x10, guardValue)
                        mstore(0x20, node)
                        node := keccak256(0x00, 0x30)
                        // Owner tree (height 5, tree = 1). `add` prevents solc from re-associating these bases
                        // into every depth's `or` expression.
                        let heapIdx := or(0x20, leaf)
                        let ownerNodeBase := add(or(shl(0xfd, 0x01), shl(0xee, 0x01)), bucketOwnerComb)
                        let internalEdgeBase := add(or(shl(0xf1, 0x01), shl(0xe2, 0x101)), bucketOwner)
                        // Depth 4
                        let p := 0
                        {
                            let sibling := calldataload(add(0x1a4, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, shl(0xe4, heapIdx)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x04, cw) {
                                // Flip the node parity bit (bit 228, 0x10 in byte 0x0f) in place for the sibling chain.
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            p := shl(0xe3, shr(0x01, heapIdx))
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, p))
                            switch and(0x01, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 3
                        {
                            let sibling := calldataload(add(0x1b4, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, add(p, p)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x08, cw) {
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            p := shl(0xe3, shr(0x02, heapIdx))
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, p))
                            switch and(0x02, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 2
                        {
                            let sibling := calldataload(add(0x1c4, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, add(p, p)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x10, cw) {
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            p := shl(0xe3, shr(0x03, heapIdx))
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, p))
                            switch and(0x04, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 1
                        {
                            let sibling := calldataload(add(0x1d4, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, add(p, p)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x20, cw) {
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, shl(0xe3, shr(0x04, heapIdx))))
                            switch and(0x08, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 0 (no chain)
                        {
                            mstore(0x0c, or(ownerNodeBase, shl(0xe3, 0x01)))
                            let sideOff := and(0x10, heapIdx)
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x1e4, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                    }
                    leaf := owner
                    owner := and(0x3f, shr(0x1e, coordBits))

                    // Layer 0
                    {
                        let cw := byte(coordCw, CODEWORD_TABLE)
                        let bucketOwner := or(bucketChainBase, shl(0xeb, owner))
                        let guardValue := calldataload(add(0x1f4, signature.offset))
                        // Guard chain: e5 in {0, 1, 2}; bit 1 is set iff e5 == 2.
                        if and(0x03, cw) {
                            mstore8(0x00, 0x02)
                            let guardChainBase := or(bucketOwner, shl(0xe4, leaf))
                            if and(0x02, cw) {
                                mstore(0x0c, or(guardChainBase, shl(0xe2, 0x01)))
                                mstore(0x10, guardValue)
                                guardValue := keccak256(0x00, 0x20)
                            }
                            mstore(0x0c, or(guardChainBase, shl(0xe2, 0x02)))
                            mstore(0x10, guardValue)
                            guardValue := keccak256(0x00, 0x20)
                            mstore8(0x00, 0x03)
                        }
                        // Leaf combine (tree = 0)
                        let bucketOwnerComb := shr(0x03, bucketOwner)
                        mstore(0x0c, or(bucketOwnerComb, shl(0xe3, leaf)))
                        mstore(0x10, guardValue)
                        mstore(0x20, node)
                        node := keccak256(0x00, 0x30)
                        // Owner tree (height 5, tree = 1). `add` prevents solc from re-associating these bases
                        // into every depth's `or` expression.
                        let heapIdx := or(0x20, leaf)
                        let ownerNodeBase := add(shl(0xfd, 0x01), bucketOwnerComb)
                        let internalEdgeBase := add(shl(0xe2, 0x101), bucketOwner)
                        // Depth 4
                        let p := 0
                        {
                            let sibling := calldataload(add(0x204, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, shl(0xe4, heapIdx)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x04, cw) {
                                // Flip the node parity bit (bit 228, 0x10 in byte 0x0f) in place for the sibling chain.
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            p := shl(0xe3, shr(0x01, heapIdx))
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, p))
                            switch and(0x01, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 3
                        {
                            let sibling := calldataload(add(0x214, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, add(p, p)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x08, cw) {
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            p := shl(0xe3, shr(0x02, heapIdx))
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, p))
                            switch and(0x02, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 2
                        {
                            let sibling := calldataload(add(0x224, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, add(p, p)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x10, cw) {
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            p := shl(0xe3, shr(0x03, heapIdx))
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, p))
                            switch and(0x04, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 1
                        {
                            let sibling := calldataload(add(0x234, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, add(p, p)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x20, cw) {
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, shl(0xe3, shr(0x04, heapIdx))))
                            switch and(0x08, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 0 (no chain)
                        {
                            mstore(0x0c, or(ownerNodeBase, shl(0xe3, 0x01)))
                            let sideOff := and(0x10, heapIdx)
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x244, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                    }

                    // Initial owner tree (height 6, tree = 2)
                    {
                        let heapIdx := or(0x40, owner)
                        let initialOwnerBase := add(shl(0xfd, 0x02), shl(0xf1, and(0x7ff, shr(0x24, coordBits))))
                        // Height 0
                        {
                            mstore(0x0c, or(initialOwnerBase, shl(0xeb, shr(0x01, heapIdx))))
                            let sideOff := and(0x10, shl(0x04, heapIdx))
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x254, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                        // Height 1
                        {
                            mstore(0x0c, or(initialOwnerBase, shl(0xeb, shr(0x02, heapIdx))))
                            let sideOff := and(0x10, shl(0x03, heapIdx))
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x264, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                        // Height 2
                        {
                            mstore(0x0c, or(initialOwnerBase, shl(0xeb, shr(0x03, heapIdx))))
                            let sideOff := and(0x10, shl(0x02, heapIdx))
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x274, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                        // Height 3
                        {
                            mstore(0x0c, or(initialOwnerBase, shl(0xeb, shr(0x04, heapIdx))))
                            let sideOff := and(0x10, shl(0x01, heapIdx))
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x284, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                        // Height 4
                        {
                            mstore(0x0c, or(initialOwnerBase, shl(0xeb, shr(0x05, heapIdx))))
                            let sideOff := and(0x10, heapIdx)
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x294, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                        // Height 5
                        {
                            mstore(0x0c, or(initialOwnerBase, shl(0xeb, 0x01)))
                            let sideOff := and(0x10, shr(0x01, heapIdx))
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x2a4, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                    }

                    // Bucket tree (height 11, tree = 3)
                    {
                        let heapIdx := or(0x800, and(0x7ff, shr(0x24, coordBits)))
                        // Height 0
                        {
                            mstore(0x0c, or(shl(0xfd, 0x03), shl(0xf1, shr(0x01, heapIdx))))
                            let sideOff := and(0x10, shl(0x04, heapIdx))
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x2b4, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                        // Height 1
                        {
                            mstore(0x0c, or(shl(0xfd, 0x03), shl(0xf1, shr(0x02, heapIdx))))
                            let sideOff := and(0x10, shl(0x03, heapIdx))
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x2c4, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                        // Height 2
                        {
                            mstore(0x0c, or(shl(0xfd, 0x03), shl(0xf1, shr(0x03, heapIdx))))
                            let sideOff := and(0x10, shl(0x02, heapIdx))
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x2d4, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                        // Height 3
                        {
                            mstore(0x0c, or(shl(0xfd, 0x03), shl(0xf1, shr(0x04, heapIdx))))
                            let sideOff := and(0x10, shl(0x01, heapIdx))
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x2e4, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                        // Height 4
                        {
                            mstore(0x0c, or(shl(0xfd, 0x03), shl(0xf1, shr(0x05, heapIdx))))
                            let sideOff := and(0x10, heapIdx)
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x2f4, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                        // Height 5
                        {
                            mstore(0x0c, or(shl(0xfd, 0x03), shl(0xf1, shr(0x06, heapIdx))))
                            let sideOff := and(0x10, shr(0x01, heapIdx))
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x304, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                        // Height 6
                        {
                            mstore(0x0c, or(shl(0xfd, 0x03), shl(0xf1, shr(0x07, heapIdx))))
                            let sideOff := and(0x10, shr(0x02, heapIdx))
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x314, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                        // Height 7
                        {
                            mstore(0x0c, or(shl(0xfd, 0x03), shl(0xf1, shr(0x08, heapIdx))))
                            let sideOff := and(0x10, shr(0x03, heapIdx))
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x324, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                        // Height 8
                        {
                            mstore(0x0c, or(shl(0xfd, 0x03), shl(0xf1, shr(0x09, heapIdx))))
                            let sideOff := and(0x10, shr(0x04, heapIdx))
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x334, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                        // Height 9
                        {
                            mstore(0x0c, or(shl(0xfd, 0x03), shl(0xf1, shr(0x0a, heapIdx))))
                            let sideOff := and(0x10, shr(0x05, heapIdx))
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x344, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                        // Height 10
                        {
                            mstore(0x0c, or(shl(0xfd, 0x03), shl(0xf1, 0x01)))
                            let sideOff := and(0x10, shr(0x06, heapIdx))
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x354, signature.offset), 0x10)
                            coord0Root := keccak256(0x00, 0x30)
                        }
                    }
                }

                // Coordinate 1
                {
                    let coordBits := shr(0x82, encoderWord)
                    let coordCw := div(codewordInteger, 1771561)
                    let bucketChainBase := shl(0xf4, and(0x7ff, shr(0x24, coordBits)))
                    let node := 0
                    let leaf := and(0x1f, coordBits)
                    let owner := and(0x1f, shr(0x05, coordBits))

                    // Layer 5
                    {
                        let cw := byte(div(coordCw, 161051), CODEWORD_TABLE)
                        coordCw := mod(coordCw, 161051)
                        let bucketOwner := or(bucketChainBase, shl(0xeb, owner))
                        let guardValue := calldataload(add(0x364, signature.offset))
                        // Guard chain: e5 in {0, 1, 2}; bit 1 is set iff e5 == 2.
                        if and(0x03, cw) {
                            mstore8(0x00, 0x02)
                            let guardChainBase := or(bucketOwner, shl(0xe4, leaf))
                            if and(0x02, cw) {
                                mstore(
                                    0x0c,
                                    or(guardChainBase, or(shl(0xff, 0x01), or(shl(0xf1, 0x05), shl(0xe2, 0x01))))
                                )
                                mstore(0x10, guardValue)
                                guardValue := keccak256(0x00, 0x20)
                            }
                            mstore(0x0c, or(guardChainBase, or(shl(0xff, 0x01), or(shl(0xf1, 0x05), shl(0xe2, 0x02)))))
                            mstore(0x10, guardValue)
                            guardValue := keccak256(0x00, 0x20)
                            mstore8(0x00, 0x03)
                        }
                        // Leaf combine (tree = 0)
                        let bucketOwnerComb := shr(0x03, bucketOwner)
                        mstore(0x0c, or(bucketOwnerComb, or(or(shl(0xfc, 0x01), shl(0xee, 0x05)), shl(0xe3, leaf))))
                        mstore(0x10, guardValue)
                        mstore(0x20, 0)
                        node := keccak256(0x00, 0x30)
                        // Owner tree (height 5, tree = 1). `add` prevents solc from re-associating these bases
                        // into every depth's `or` expression.
                        let heapIdx := or(0x20, leaf)
                        let ownerNodeBase := add(or(shl(0xfc, 0x03), shl(0xee, 0x05)), bucketOwnerComb)
                        let internalEdgeBase :=
                            add(or(shl(0xff, 0x01), or(shl(0xf1, 0x05), shl(0xe2, 0x101))), bucketOwner)
                        // Depth 4
                        let p := 0
                        {
                            let sibling := calldataload(add(0x374, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, shl(0xe4, heapIdx)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x04, cw) {
                                // Flip the node parity bit (bit 228, 0x10 in byte 0x0f) in place for the sibling chain.
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            p := shl(0xe3, shr(0x01, heapIdx))
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, p))
                            switch and(0x01, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 3
                        {
                            let sibling := calldataload(add(0x384, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, add(p, p)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x08, cw) {
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            p := shl(0xe3, shr(0x02, heapIdx))
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, p))
                            switch and(0x02, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 2
                        {
                            let sibling := calldataload(add(0x394, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, add(p, p)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x10, cw) {
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            p := shl(0xe3, shr(0x03, heapIdx))
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, p))
                            switch and(0x04, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 1
                        {
                            let sibling := calldataload(add(0x3a4, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, add(p, p)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x20, cw) {
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, shl(0xe3, shr(0x04, heapIdx))))
                            switch and(0x08, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 0 (no chain)
                        {
                            mstore(0x0c, or(ownerNodeBase, shl(0xe3, 0x01)))
                            let sideOff := and(0x10, heapIdx)
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x3b4, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                    }
                    leaf := owner
                    owner := and(0x1f, shr(0x0a, coordBits))

                    // Layer 4
                    {
                        let cw := byte(div(coordCw, 14641), CODEWORD_TABLE)
                        coordCw := mod(coordCw, 14641)
                        let bucketOwner := or(bucketChainBase, shl(0xeb, owner))
                        let guardValue := calldataload(add(0x3c4, signature.offset))
                        // Guard chain: e5 in {0, 1, 2}; bit 1 is set iff e5 == 2.
                        if and(0x03, cw) {
                            mstore8(0x00, 0x02)
                            let guardChainBase := or(bucketOwner, shl(0xe4, leaf))
                            if and(0x02, cw) {
                                mstore(
                                    0x0c,
                                    or(guardChainBase, or(shl(0xff, 0x01), or(shl(0xf1, 0x04), shl(0xe2, 0x01))))
                                )
                                mstore(0x10, guardValue)
                                guardValue := keccak256(0x00, 0x20)
                            }
                            mstore(0x0c, or(guardChainBase, or(shl(0xff, 0x01), or(shl(0xf1, 0x04), shl(0xe2, 0x02)))))
                            mstore(0x10, guardValue)
                            guardValue := keccak256(0x00, 0x20)
                            mstore8(0x00, 0x03)
                        }
                        // Leaf combine (tree = 0)
                        let bucketOwnerComb := shr(0x03, bucketOwner)
                        mstore(0x0c, or(bucketOwnerComb, or(or(shl(0xfc, 0x01), shl(0xee, 0x04)), shl(0xe3, leaf))))
                        mstore(0x10, guardValue)
                        mstore(0x20, node)
                        node := keccak256(0x00, 0x30)
                        // Owner tree (height 5, tree = 1). `add` prevents solc from re-associating these bases
                        // into every depth's `or` expression.
                        let heapIdx := or(0x20, leaf)
                        let ownerNodeBase := add(or(shl(0xfc, 0x03), shl(0xee, 0x04)), bucketOwnerComb)
                        let internalEdgeBase :=
                            add(or(shl(0xff, 0x01), or(shl(0xf1, 0x04), shl(0xe2, 0x101))), bucketOwner)
                        // Depth 4
                        let p := 0
                        {
                            let sibling := calldataload(add(0x3d4, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, shl(0xe4, heapIdx)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x04, cw) {
                                // Flip the node parity bit (bit 228, 0x10 in byte 0x0f) in place for the sibling chain.
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            p := shl(0xe3, shr(0x01, heapIdx))
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, p))
                            switch and(0x01, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 3
                        {
                            let sibling := calldataload(add(0x3e4, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, add(p, p)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x08, cw) {
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            p := shl(0xe3, shr(0x02, heapIdx))
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, p))
                            switch and(0x02, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 2
                        {
                            let sibling := calldataload(add(0x3f4, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, add(p, p)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x10, cw) {
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            p := shl(0xe3, shr(0x03, heapIdx))
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, p))
                            switch and(0x04, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 1
                        {
                            let sibling := calldataload(add(0x404, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, add(p, p)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x20, cw) {
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, shl(0xe3, shr(0x04, heapIdx))))
                            switch and(0x08, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 0 (no chain)
                        {
                            mstore(0x0c, or(ownerNodeBase, shl(0xe3, 0x01)))
                            let sideOff := and(0x10, heapIdx)
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x414, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                    }
                    leaf := owner
                    owner := and(0x1f, shr(0x0f, coordBits))

                    // Layer 3
                    {
                        let cw := byte(div(coordCw, 1331), CODEWORD_TABLE)
                        coordCw := mod(coordCw, 1331)
                        let bucketOwner := or(bucketChainBase, shl(0xeb, owner))
                        let guardValue := calldataload(add(0x424, signature.offset))
                        // Guard chain: e5 in {0, 1, 2}; bit 1 is set iff e5 == 2.
                        if and(0x03, cw) {
                            mstore8(0x00, 0x02)
                            let guardChainBase := or(bucketOwner, shl(0xe4, leaf))
                            if and(0x02, cw) {
                                mstore(
                                    0x0c,
                                    or(guardChainBase, or(shl(0xff, 0x01), or(shl(0xf1, 0x03), shl(0xe2, 0x01))))
                                )
                                mstore(0x10, guardValue)
                                guardValue := keccak256(0x00, 0x20)
                            }
                            mstore(0x0c, or(guardChainBase, or(shl(0xff, 0x01), or(shl(0xf1, 0x03), shl(0xe2, 0x02)))))
                            mstore(0x10, guardValue)
                            guardValue := keccak256(0x00, 0x20)
                            mstore8(0x00, 0x03)
                        }
                        // Leaf combine (tree = 0)
                        let bucketOwnerComb := shr(0x03, bucketOwner)
                        mstore(0x0c, or(bucketOwnerComb, or(or(shl(0xfc, 0x01), shl(0xee, 0x03)), shl(0xe3, leaf))))
                        mstore(0x10, guardValue)
                        mstore(0x20, node)
                        node := keccak256(0x00, 0x30)
                        // Owner tree (height 5, tree = 1). `add` prevents solc from re-associating these bases
                        // into every depth's `or` expression.
                        let heapIdx := or(0x20, leaf)
                        let ownerNodeBase := add(or(shl(0xfc, 0x03), shl(0xee, 0x03)), bucketOwnerComb)
                        let internalEdgeBase :=
                            add(or(shl(0xff, 0x01), or(shl(0xf1, 0x03), shl(0xe2, 0x101))), bucketOwner)
                        // Depth 4
                        let p := 0
                        {
                            let sibling := calldataload(add(0x434, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, shl(0xe4, heapIdx)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x04, cw) {
                                // Flip the node parity bit (bit 228, 0x10 in byte 0x0f) in place for the sibling chain.
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            p := shl(0xe3, shr(0x01, heapIdx))
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, p))
                            switch and(0x01, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 3
                        {
                            let sibling := calldataload(add(0x444, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, add(p, p)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x08, cw) {
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            p := shl(0xe3, shr(0x02, heapIdx))
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, p))
                            switch and(0x02, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 2
                        {
                            let sibling := calldataload(add(0x454, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, add(p, p)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x10, cw) {
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            p := shl(0xe3, shr(0x03, heapIdx))
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, p))
                            switch and(0x04, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 1
                        {
                            let sibling := calldataload(add(0x464, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, add(p, p)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x20, cw) {
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, shl(0xe3, shr(0x04, heapIdx))))
                            switch and(0x08, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 0 (no chain)
                        {
                            mstore(0x0c, or(ownerNodeBase, shl(0xe3, 0x01)))
                            let sideOff := and(0x10, heapIdx)
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x474, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                    }
                    leaf := owner
                    owner := and(0x1f, shr(0x14, coordBits))

                    // Layer 2
                    {
                        let cw := byte(div(coordCw, 121), CODEWORD_TABLE)
                        coordCw := mod(coordCw, 121)
                        let bucketOwner := or(bucketChainBase, shl(0xeb, owner))
                        let guardValue := calldataload(add(0x484, signature.offset))
                        // Guard chain: e5 in {0, 1, 2}; bit 1 is set iff e5 == 2.
                        if and(0x03, cw) {
                            mstore8(0x00, 0x02)
                            let guardChainBase := or(bucketOwner, shl(0xe4, leaf))
                            if and(0x02, cw) {
                                mstore(
                                    0x0c,
                                    or(guardChainBase, or(shl(0xff, 0x01), or(shl(0xf1, 0x02), shl(0xe2, 0x01))))
                                )
                                mstore(0x10, guardValue)
                                guardValue := keccak256(0x00, 0x20)
                            }
                            mstore(0x0c, or(guardChainBase, or(shl(0xff, 0x01), or(shl(0xf1, 0x02), shl(0xe2, 0x02)))))
                            mstore(0x10, guardValue)
                            guardValue := keccak256(0x00, 0x20)
                            mstore8(0x00, 0x03)
                        }
                        // Leaf combine (tree = 0)
                        let bucketOwnerComb := shr(0x03, bucketOwner)
                        mstore(0x0c, or(bucketOwnerComb, or(or(shl(0xfc, 0x01), shl(0xee, 0x02)), shl(0xe3, leaf))))
                        mstore(0x10, guardValue)
                        mstore(0x20, node)
                        node := keccak256(0x00, 0x30)
                        // Owner tree (height 5, tree = 1). `add` prevents solc from re-associating these bases
                        // into every depth's `or` expression.
                        let heapIdx := or(0x20, leaf)
                        let ownerNodeBase := add(or(shl(0xfc, 0x03), shl(0xee, 0x02)), bucketOwnerComb)
                        let internalEdgeBase :=
                            add(or(shl(0xff, 0x01), or(shl(0xf1, 0x02), shl(0xe2, 0x101))), bucketOwner)
                        // Depth 4
                        let p := 0
                        {
                            let sibling := calldataload(add(0x494, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, shl(0xe4, heapIdx)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x04, cw) {
                                // Flip the node parity bit (bit 228, 0x10 in byte 0x0f) in place for the sibling chain.
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            p := shl(0xe3, shr(0x01, heapIdx))
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, p))
                            switch and(0x01, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 3
                        {
                            let sibling := calldataload(add(0x4a4, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, add(p, p)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x08, cw) {
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            p := shl(0xe3, shr(0x02, heapIdx))
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, p))
                            switch and(0x02, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 2
                        {
                            let sibling := calldataload(add(0x4b4, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, add(p, p)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x10, cw) {
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            p := shl(0xe3, shr(0x03, heapIdx))
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, p))
                            switch and(0x04, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 1
                        {
                            let sibling := calldataload(add(0x4c4, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, add(p, p)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x20, cw) {
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, shl(0xe3, shr(0x04, heapIdx))))
                            switch and(0x08, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 0 (no chain)
                        {
                            mstore(0x0c, or(ownerNodeBase, shl(0xe3, 0x01)))
                            let sideOff := and(0x10, heapIdx)
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x4d4, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                    }
                    leaf := owner
                    owner := and(0x1f, shr(0x19, coordBits))

                    // Layer 1
                    {
                        let cw := byte(div(coordCw, 11), CODEWORD_TABLE)
                        coordCw := mod(coordCw, 11)
                        let bucketOwner := or(bucketChainBase, shl(0xeb, owner))
                        let guardValue := calldataload(add(0x4e4, signature.offset))
                        // Guard chain: e5 in {0, 1, 2}; bit 1 is set iff e5 == 2.
                        if and(0x03, cw) {
                            mstore8(0x00, 0x02)
                            let guardChainBase := or(bucketOwner, shl(0xe4, leaf))
                            if and(0x02, cw) {
                                mstore(
                                    0x0c,
                                    or(guardChainBase, or(shl(0xff, 0x01), or(shl(0xf1, 0x01), shl(0xe2, 0x01))))
                                )
                                mstore(0x10, guardValue)
                                guardValue := keccak256(0x00, 0x20)
                            }
                            mstore(0x0c, or(guardChainBase, or(shl(0xff, 0x01), or(shl(0xf1, 0x01), shl(0xe2, 0x02)))))
                            mstore(0x10, guardValue)
                            guardValue := keccak256(0x00, 0x20)
                            mstore8(0x00, 0x03)
                        }
                        // Leaf combine (tree = 0)
                        let bucketOwnerComb := shr(0x03, bucketOwner)
                        mstore(0x0c, or(bucketOwnerComb, or(or(shl(0xfc, 0x01), shl(0xee, 0x01)), shl(0xe3, leaf))))
                        mstore(0x10, guardValue)
                        mstore(0x20, node)
                        node := keccak256(0x00, 0x30)
                        // Owner tree (height 5, tree = 1). `add` prevents solc from re-associating these bases
                        // into every depth's `or` expression.
                        let heapIdx := or(0x20, leaf)
                        let ownerNodeBase := add(or(shl(0xfc, 0x03), shl(0xee, 0x01)), bucketOwnerComb)
                        let internalEdgeBase :=
                            add(or(shl(0xff, 0x01), or(shl(0xf1, 0x01), shl(0xe2, 0x101))), bucketOwner)
                        // Depth 4
                        let p := 0
                        {
                            let sibling := calldataload(add(0x4f4, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, shl(0xe4, heapIdx)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x04, cw) {
                                // Flip the node parity bit (bit 228, 0x10 in byte 0x0f) in place for the sibling chain.
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            p := shl(0xe3, shr(0x01, heapIdx))
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, p))
                            switch and(0x01, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 3
                        {
                            let sibling := calldataload(add(0x504, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, add(p, p)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x08, cw) {
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            p := shl(0xe3, shr(0x02, heapIdx))
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, p))
                            switch and(0x02, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 2
                        {
                            let sibling := calldataload(add(0x514, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, add(p, p)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x10, cw) {
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            p := shl(0xe3, shr(0x03, heapIdx))
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, p))
                            switch and(0x04, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 1
                        {
                            let sibling := calldataload(add(0x524, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, add(p, p)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x20, cw) {
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, shl(0xe3, shr(0x04, heapIdx))))
                            switch and(0x08, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 0 (no chain)
                        {
                            mstore(0x0c, or(ownerNodeBase, shl(0xe3, 0x01)))
                            let sideOff := and(0x10, heapIdx)
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x534, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                    }
                    leaf := owner
                    owner := and(0x3f, shr(0x1e, coordBits))

                    // Layer 0
                    {
                        let cw := byte(coordCw, CODEWORD_TABLE)
                        let bucketOwner := or(bucketChainBase, shl(0xeb, owner))
                        let guardValue := calldataload(add(0x544, signature.offset))
                        // Guard chain: e5 in {0, 1, 2}; bit 1 is set iff e5 == 2.
                        if and(0x03, cw) {
                            mstore8(0x00, 0x02)
                            let guardChainBase := or(bucketOwner, shl(0xe4, leaf))
                            if and(0x02, cw) {
                                mstore(0x0c, or(guardChainBase, or(shl(0xff, 0x01), shl(0xe2, 0x01))))
                                mstore(0x10, guardValue)
                                guardValue := keccak256(0x00, 0x20)
                            }
                            mstore(0x0c, or(guardChainBase, or(shl(0xff, 0x01), shl(0xe2, 0x02))))
                            mstore(0x10, guardValue)
                            guardValue := keccak256(0x00, 0x20)
                            mstore8(0x00, 0x03)
                        }
                        // Leaf combine (tree = 0)
                        let bucketOwnerComb := shr(0x03, bucketOwner)
                        mstore(0x0c, or(bucketOwnerComb, or(shl(0xfc, 0x01), shl(0xe3, leaf))))
                        mstore(0x10, guardValue)
                        mstore(0x20, node)
                        node := keccak256(0x00, 0x30)
                        // Owner tree (height 5, tree = 1). `add` prevents solc from re-associating these bases
                        // into every depth's `or` expression.
                        let heapIdx := or(0x20, leaf)
                        let ownerNodeBase := add(shl(0xfc, 0x03), bucketOwnerComb)
                        let internalEdgeBase := add(or(shl(0xff, 0x01), shl(0xe2, 0x101)), bucketOwner)
                        // Depth 4
                        let p := 0
                        {
                            let sibling := calldataload(add(0x554, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, shl(0xe4, heapIdx)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x04, cw) {
                                // Flip the node parity bit (bit 228, 0x10 in byte 0x0f) in place for the sibling chain.
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            p := shl(0xe3, shr(0x01, heapIdx))
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, p))
                            switch and(0x01, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 3
                        {
                            let sibling := calldataload(add(0x564, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, add(p, p)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x08, cw) {
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            p := shl(0xe3, shr(0x02, heapIdx))
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, p))
                            switch and(0x02, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 2
                        {
                            let sibling := calldataload(add(0x574, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, add(p, p)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x10, cw) {
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            p := shl(0xe3, shr(0x03, heapIdx))
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, p))
                            switch and(0x04, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 1
                        {
                            let sibling := calldataload(add(0x584, signature.offset))
                            mstore8(0x00, 0x02)
                            mstore(0x0c, or(internalEdgeBase, add(p, p)))
                            mstore(0x10, node)
                            node := keccak256(0x00, 0x20)
                            if and(0x20, cw) {
                                mstore8(0x0f, xor(0x10, byte(0x0f, mload(0x00))))
                                mstore(0x10, sibling)
                                sibling := keccak256(0x00, 0x20)
                            }
                            mstore8(0x00, 0x03)
                            mstore(0x0c, or(ownerNodeBase, shl(0xe3, shr(0x04, heapIdx))))
                            switch and(0x08, heapIdx)
                            case 0 {
                                mstore(0x10, node)
                                mstore(0x20, sibling)
                            }
                            default {
                                mstore(0x10, sibling)
                                mstore(0x20, node)
                            }
                            node := keccak256(0x00, 0x30)
                        }
                        // Depth 0 (no chain)
                        {
                            mstore(0x0c, or(ownerNodeBase, shl(0xe3, 0x01)))
                            let sideOff := and(0x10, heapIdx)
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x594, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                    }

                    // Initial owner tree (height 6, tree = 2)
                    {
                        let heapIdx := or(0x40, owner)
                        let initialOwnerBase := add(shl(0xfc, 0x05), shl(0xf1, and(0x7ff, shr(0x24, coordBits))))
                        // Height 0
                        {
                            mstore(0x0c, or(initialOwnerBase, shl(0xeb, shr(0x01, heapIdx))))
                            let sideOff := and(0x10, shl(0x04, heapIdx))
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x5a4, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                        // Height 1
                        {
                            mstore(0x0c, or(initialOwnerBase, shl(0xeb, shr(0x02, heapIdx))))
                            let sideOff := and(0x10, shl(0x03, heapIdx))
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x5b4, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                        // Height 2
                        {
                            mstore(0x0c, or(initialOwnerBase, shl(0xeb, shr(0x03, heapIdx))))
                            let sideOff := and(0x10, shl(0x02, heapIdx))
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x5c4, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                        // Height 3
                        {
                            mstore(0x0c, or(initialOwnerBase, shl(0xeb, shr(0x04, heapIdx))))
                            let sideOff := and(0x10, shl(0x01, heapIdx))
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x5d4, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                        // Height 4
                        {
                            mstore(0x0c, or(initialOwnerBase, shl(0xeb, shr(0x05, heapIdx))))
                            let sideOff := and(0x10, heapIdx)
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x5e4, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                        // Height 5
                        {
                            mstore(0x0c, or(initialOwnerBase, shl(0xeb, 0x01)))
                            let sideOff := and(0x10, shr(0x01, heapIdx))
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x5f4, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                    }

                    // Bucket tree (height 11, tree = 3)
                    {
                        let heapIdx := or(0x800, and(0x7ff, shr(0x24, coordBits)))
                        // Height 0
                        {
                            mstore(0x0c, or(shl(0xfc, 0x07), shl(0xf1, shr(0x01, heapIdx))))
                            let sideOff := and(0x10, shl(0x04, heapIdx))
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x604, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                        // Height 1
                        {
                            mstore(0x0c, or(shl(0xfc, 0x07), shl(0xf1, shr(0x02, heapIdx))))
                            let sideOff := and(0x10, shl(0x03, heapIdx))
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x614, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                        // Height 2
                        {
                            mstore(0x0c, or(shl(0xfc, 0x07), shl(0xf1, shr(0x03, heapIdx))))
                            let sideOff := and(0x10, shl(0x02, heapIdx))
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x624, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                        // Height 3
                        {
                            mstore(0x0c, or(shl(0xfc, 0x07), shl(0xf1, shr(0x04, heapIdx))))
                            let sideOff := and(0x10, shl(0x01, heapIdx))
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x634, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                        // Height 4
                        {
                            mstore(0x0c, or(shl(0xfc, 0x07), shl(0xf1, shr(0x05, heapIdx))))
                            let sideOff := and(0x10, heapIdx)
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x644, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                        // Height 5
                        {
                            mstore(0x0c, or(shl(0xfc, 0x07), shl(0xf1, shr(0x06, heapIdx))))
                            let sideOff := and(0x10, shr(0x01, heapIdx))
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x654, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                        // Height 6
                        {
                            mstore(0x0c, or(shl(0xfc, 0x07), shl(0xf1, shr(0x07, heapIdx))))
                            let sideOff := and(0x10, shr(0x02, heapIdx))
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x664, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                        // Height 7
                        {
                            mstore(0x0c, or(shl(0xfc, 0x07), shl(0xf1, shr(0x08, heapIdx))))
                            let sideOff := and(0x10, shr(0x03, heapIdx))
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x674, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                        // Height 8
                        {
                            mstore(0x0c, or(shl(0xfc, 0x07), shl(0xf1, shr(0x09, heapIdx))))
                            let sideOff := and(0x10, shr(0x04, heapIdx))
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x684, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                        // Height 9
                        {
                            mstore(0x0c, or(shl(0xfc, 0x07), shl(0xf1, shr(0x0a, heapIdx))))
                            let sideOff := and(0x10, shr(0x05, heapIdx))
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x694, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                        // Height 10
                        {
                            mstore(0x0c, or(shl(0xfc, 0x07), shl(0xf1, 0x01)))
                            let sideOff := and(0x10, shr(0x06, heapIdx))
                            mstore(add(0x10, sideOff), node)
                            calldatacopy(sub(0x20, sideOff), add(0x6a4, signature.offset), 0x10)
                            node := keccak256(0x00, 0x30)
                        }
                    }

                    // Key root (tree = 4): coordinate 0 on the left, coordinate 1 on the right.
                    mstore(0x0c, shl(0xfd, 0x04))
                    mstore(0x10, coord0Root)
                    mstore(0x20, node)
                    valid := eq(shr(0x80, root), shr(0x80, keccak256(0x00, 0x30)))
                }
            }
        }
    }
}
