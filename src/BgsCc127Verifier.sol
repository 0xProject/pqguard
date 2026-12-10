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
///                  `REJECTION_THRESHOLD`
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
/// Memory use
/// ----------
/// The 179 chain step and node combine hashes run in inline assembly and write only to Solidity's
/// scratch space (bytes 0x00..0x3f). The climb of each fixed-height tree is written out level by
/// level, because a Yul loop or function call would add jumps to each of those hashes.
///
///   Memory        Width    Field
///   0x00          1 B      role tag: 0x02 (32 B hashed) or 0x03 (48 B hashed)
///   0x01..0x0b    11 B     publicSeed (written once)
///   0x0c..0x0f    4 B      position
///   0x10..0x1f    16 B     chain step value, or left node
///   0x20..0x2f    16 B     right node
///   0x30..0x3f    16 B     low half of the word written at 0x20; never hashed
///
/// A 16-byte value occupies the high half of a stack word. The low half holds unrelated bytes
/// (the next signature field, or the discarded half of a hash output). Each memory write places
/// that low half either where the next write replaces it or beyond the hashed length.
library BgsCc127Verifier {
    /// @dev Wire length of a signature: 4 + 16 + 10⋅7⋅16 + 2⋅16 + 10⋅16 bytes.
    uint256 internal constant SIGNATURE_LENGTH = 1332;

    /// @dev Exclusive upper bound of the 32-bit rejection field of the encoder word.
    uint256 internal constant REJECTION_THRESHOLD = 49_798;

    /// @dev 25¹⁰, the exclusive upper bound of the codeword integer of the encoder word.
    uint256 internal constant CODEWORD_SPACE = 95_367_431_640_625;

    /// @dev The 25 codewords in lexicographic order of (e₁, ..., e₆), one byte per codeword with
    ///      index 0 in the least significant byte. A byte is `e₆ | (e₅ ≪ 2) | (e₄ ≪ 3) |
    ///      (e₃ ≪ 4) | (e₂ ≪ 5) | (e₁ ≪ 6)`.
    uint256 internal constant CODEWORD_TABLE = 0x00000000000000706864615854514c4945423834312c2925221c1915120d0a06;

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
        returns (bool)
    {
        if (signature.length != SIGNATURE_LENGTH) {
            return false;
        }

        bytes4 counter = bytes4(signature[0:4]);
        bytes16 salt = bytes16(signature[4:20]);

        bytes32 compressedMessage =
            keccak256(bytes.concat(bytes1(0x05), publicSeed, salt, bytes4(0), root, bytes4(epoch), bytes12(0), digest));
        uint256 encoderWord =
            uint256(keccak256(bytes.concat(bytes1(0x06), publicSeed, bytes16(0), counter, compressedMessage)));

        if ((encoderWord >> 224) >= REJECTION_THRESHOLD) {
            return false;
        }

        uint256 codewordInteger = (encoderWord >> 105) & ((1 << 47) - 1);
        if (codewordInteger >= CODEWORD_SPACE) {
            return false;
        }

        // Byte ℓ of `packedCodewords` is the `CODEWORD_TABLE` byte of layer ℓ.
        uint256 packedCodewords;
        unchecked {
            packedCodewords = (CODEWORD_TABLE >> ((codewordInteger % 25) << 3)) & 0xff;
            codewordInteger /= 25;
            packedCodewords |= ((CODEWORD_TABLE >> ((codewordInteger % 25) << 3)) & 0xff) << 8;
            codewordInteger /= 25;
            packedCodewords |= ((CODEWORD_TABLE >> ((codewordInteger % 25) << 3)) & 0xff) << 16;
            codewordInteger /= 25;
            packedCodewords |= ((CODEWORD_TABLE >> ((codewordInteger % 25) << 3)) & 0xff) << 24;
            codewordInteger /= 25;
            packedCodewords |= ((CODEWORD_TABLE >> ((codewordInteger % 25) << 3)) & 0xff) << 32;
            codewordInteger /= 25;
            packedCodewords |= ((CODEWORD_TABLE >> ((codewordInteger % 25) << 3)) & 0xff) << 40;
            codewordInteger /= 25;
            packedCodewords |= ((CODEWORD_TABLE >> ((codewordInteger % 25) << 3)) & 0xff) << 48;
            codewordInteger /= 25;
            packedCodewords |= ((CODEWORD_TABLE >> ((codewordInteger % 25) << 3)) & 0xff) << 56;
            codewordInteger /= 25;
            packedCodewords |= ((CODEWORD_TABLE >> ((codewordInteger % 25) << 3)) & 0xff) << 64;
            codewordInteger /= 25;
            packedCodewords |= ((CODEWORD_TABLE >> (codewordInteger << 3)) & 0xff) << 72;
        }

        bytes32 computedRoot;

        // Positions are built already shifted left by 224 bits, so one `mstore(0x0c, position)`
        // places them at bytes 0x0c..0x0f.
        assembly ("memory-safe") {
            // Bytes 0x01..0x0b keep `publicSeed`; later code rewrites only the tag at byte 0x00.
            mstore(0x00, shr(0x08, publicSeed))

            let cursor := add(0x14, signature.offset)
            let bucket := and(0x3ff, shr(0xd6, encoderWord))
            let bucketChainBase := shl(0xf6, bucket)
            let bucketCombineBase := shl(0xf4, bucket)
            let nextRoot := 0
            let sibling := 0
            let parent := 0
            let activeNodeId := 0

            // 1. Layers 9 down to 0
            for { let layer := 0x09 } true { layer := sub(layer, 0x01) } {
                let leafShift := sub(0xce, mul(0x06, layer))
                let leaf := and(0x3f, shr(leafShift, encoderWord))

                // The owner tree index is the 2-bit field at bit 212 for layer 0 and the leaf index
                // of layer `layer - 1` otherwise. Both start at bit `leafShift + 6`; only the width
                // differs.
                let ownerMask := 0x3f
                if iszero(layer) { ownerMask := 0x03 }
                let owner := and(ownerMask, shr(add(0x06, leafShift), encoderWord))

                let codeword := and(0xff, shr(shl(0x03, layer), packedCodewords))
                let layerChainBase := or(bucketChainBase, or(shl(0xf2, layer), shl(0xec, owner)))
                let layerCombineBase := or(bucketCombineBase, or(shl(0xf0, layer), shl(0xea, owner)))

                // 1a. Guard chain (tag 0x02, chain = 0): e₆ ∈ {0, 1, 2} steps
                let guardValue := calldataload(cursor)
                let guardSteps := and(0x03, codeword)
                if guardSteps {
                    mstore8(0x00, 0x02)
                    let guardChainBase := or(layerChainBase, shl(0xe4, leaf))
                    if eq(0x02, guardSteps) {
                        mstore(0x0c, or(guardChainBase, shl(0xe2, 0x01)))
                        mstore(0x10, guardValue)
                        guardValue := keccak256(0x00, 0x20)
                    }
                    mstore(0x0c, or(guardChainBase, shl(0xe2, 0x02)))
                    mstore(0x10, guardValue)
                    guardValue := keccak256(0x00, 0x20)
                }

                // 1b. Owner tree leaf (tag 0x03, tree = 0): guard chain end with the root from the
                //     layer below
                mstore8(0x00, 0x03)
                mstore(0x0c, or(layerCombineBase, shl(0xe4, leaf)))
                mstore(0x10, guardValue)
                mstore(0x20, nextRoot)
                let node := keccak256(0x00, 0x30)

                // 1c. Owner tree (tag 0x03, tree = 1), depths 5 down to 0. Depths 5..1 have a
                //     node chain (tag 0x02, chain = 1); depth 0 has none.
                let nodeIndex := leaf
                let ownerNodeBase := or(shl(0xfe, 0x01), layerCombineBase)
                let internalEdgeBase := or(shl(0xe2, 0x201), layerChainBase)

                // Depth 5 (depthBit = 0x40, parentBit = 0x20, e₅ = bit 2 = 0x04)
                sibling := calldataload(add(0x10, cursor))
                mstore8(0x00, 0x02)
                activeNodeId := or(0x40, nodeIndex)
                mstore(0x0c, or(internalEdgeBase, shl(0xe4, activeNodeId)))
                mstore(0x10, node)
                node := keccak256(0x00, 0x20)
                if and(0x04, codeword) {
                    mstore(0x0c, or(internalEdgeBase, shl(0xe4, xor(0x01, activeNodeId))))
                    mstore(0x10, sibling)
                    sibling := keccak256(0x00, 0x20)
                }
                mstore8(0x00, 0x03)
                parent := shr(0x01, nodeIndex)
                mstore(0x0c, or(ownerNodeBase, shl(0xe4, or(0x20, parent))))
                switch and(0x01, nodeIndex)
                case 0 {
                    mstore(0x10, node)
                    mstore(0x20, sibling)
                }
                default {
                    mstore(0x10, sibling)
                    mstore(0x20, node)
                }
                node := keccak256(0x00, 0x30)
                nodeIndex := parent

                // Depth 4 (depthBit = 0x20, parentBit = 0x10, e₄ = bit 3 = 0x08)
                sibling := calldataload(add(0x20, cursor))
                mstore8(0x00, 0x02)
                activeNodeId := or(0x20, nodeIndex)
                mstore(0x0c, or(internalEdgeBase, shl(0xe4, activeNodeId)))
                mstore(0x10, node)
                node := keccak256(0x00, 0x20)
                if and(0x08, codeword) {
                    mstore(0x0c, or(internalEdgeBase, shl(0xe4, xor(0x01, activeNodeId))))
                    mstore(0x10, sibling)
                    sibling := keccak256(0x00, 0x20)
                }
                mstore8(0x00, 0x03)
                parent := shr(0x01, nodeIndex)
                mstore(0x0c, or(ownerNodeBase, shl(0xe4, or(0x10, parent))))
                switch and(0x01, nodeIndex)
                case 0 {
                    mstore(0x10, node)
                    mstore(0x20, sibling)
                }
                default {
                    mstore(0x10, sibling)
                    mstore(0x20, node)
                }
                node := keccak256(0x00, 0x30)
                nodeIndex := parent

                // Depth 3 (depthBit = 0x10, parentBit = 0x08, e₃ = bit 4 = 0x10)
                sibling := calldataload(add(0x30, cursor))
                mstore8(0x00, 0x02)
                activeNodeId := or(0x10, nodeIndex)
                mstore(0x0c, or(internalEdgeBase, shl(0xe4, activeNodeId)))
                mstore(0x10, node)
                node := keccak256(0x00, 0x20)
                if and(0x10, codeword) {
                    mstore(0x0c, or(internalEdgeBase, shl(0xe4, xor(0x01, activeNodeId))))
                    mstore(0x10, sibling)
                    sibling := keccak256(0x00, 0x20)
                }
                mstore8(0x00, 0x03)
                parent := shr(0x01, nodeIndex)
                mstore(0x0c, or(ownerNodeBase, shl(0xe4, or(0x08, parent))))
                switch and(0x01, nodeIndex)
                case 0 {
                    mstore(0x10, node)
                    mstore(0x20, sibling)
                }
                default {
                    mstore(0x10, sibling)
                    mstore(0x20, node)
                }
                node := keccak256(0x00, 0x30)
                nodeIndex := parent

                // Depth 2 (depthBit = 0x08, parentBit = 0x04, e₂ = bit 5 = 0x20)
                sibling := calldataload(add(0x40, cursor))
                mstore8(0x00, 0x02)
                activeNodeId := or(0x08, nodeIndex)
                mstore(0x0c, or(internalEdgeBase, shl(0xe4, activeNodeId)))
                mstore(0x10, node)
                node := keccak256(0x00, 0x20)
                if and(0x20, codeword) {
                    mstore(0x0c, or(internalEdgeBase, shl(0xe4, xor(0x01, activeNodeId))))
                    mstore(0x10, sibling)
                    sibling := keccak256(0x00, 0x20)
                }
                mstore8(0x00, 0x03)
                parent := shr(0x01, nodeIndex)
                mstore(0x0c, or(ownerNodeBase, shl(0xe4, or(0x04, parent))))
                switch and(0x01, nodeIndex)
                case 0 {
                    mstore(0x10, node)
                    mstore(0x20, sibling)
                }
                default {
                    mstore(0x10, sibling)
                    mstore(0x20, node)
                }
                node := keccak256(0x00, 0x30)
                nodeIndex := parent

                // Depth 1 (depthBit = 0x04, parentBit = 0x02, e₁ = bit 6 = 0x40)
                sibling := calldataload(add(0x50, cursor))
                mstore8(0x00, 0x02)
                activeNodeId := or(0x04, nodeIndex)
                mstore(0x0c, or(internalEdgeBase, shl(0xe4, activeNodeId)))
                mstore(0x10, node)
                node := keccak256(0x00, 0x20)
                if and(0x40, codeword) {
                    mstore(0x0c, or(internalEdgeBase, shl(0xe4, xor(0x01, activeNodeId))))
                    mstore(0x10, sibling)
                    sibling := keccak256(0x00, 0x20)
                }
                mstore8(0x00, 0x03)
                parent := shr(0x01, nodeIndex)
                mstore(0x0c, or(ownerNodeBase, shl(0xe4, or(0x02, parent))))
                switch and(0x01, nodeIndex)
                case 0 {
                    mstore(0x10, node)
                    mstore(0x20, sibling)
                }
                default {
                    mstore(0x10, sibling)
                    mstore(0x20, node)
                }
                node := keccak256(0x00, 0x30)
                nodeIndex := parent

                // Depth 0 (no chain; parent = 1; tag 0x03 is already at byte 0x00)
                sibling := calldataload(add(0x60, cursor))
                mstore(0x0c, or(ownerNodeBase, shl(0xe4, 0x01)))
                switch and(0x01, nodeIndex)
                case 0 {
                    mstore(0x10, node)
                    mstore(0x20, sibling)
                }
                default {
                    mstore(0x10, sibling)
                    mstore(0x20, node)
                }
                nextRoot := keccak256(0x00, 0x30)

                cursor := add(0x70, cursor)
                if iszero(layer) { break }
            }

            // 2. Initial owner tree (tag 0x03 is already at byte 0x00; tree = 2)
            let node := nextRoot
            let nodeIndex := and(0x03, shr(0xd4, encoderWord))
            let initialOwnerBase := or(shl(0xfe, 0x02), bucketCombineBase)

            // Height 0 (parentBit = 0x02)
            sibling := calldataload(cursor)
            parent := shr(0x01, nodeIndex)
            mstore(0x0c, or(initialOwnerBase, shl(0xf2, or(0x02, parent))))
            switch and(0x01, nodeIndex)
            case 0 {
                mstore(0x10, node)
                mstore(0x20, sibling)
            }
            default {
                mstore(0x10, sibling)
                mstore(0x20, node)
            }
            node := keccak256(0x00, 0x30)
            nodeIndex := parent

            // Height 1 (parent = 1)
            sibling := calldataload(add(0x10, cursor))
            mstore(0x0c, or(initialOwnerBase, shl(0xf2, 0x01)))
            switch and(0x01, nodeIndex)
            case 0 {
                mstore(0x10, node)
                mstore(0x20, sibling)
            }
            default {
                mstore(0x10, sibling)
                mstore(0x20, node)
            }
            node := keccak256(0x00, 0x30)

            // 3. Bucket tree (tag 0x03 is already at byte 0x00; tree = 3)
            nodeIndex := bucket
            let outerBucketBase := shl(0xfe, 0x03)

            // Height 0 (parentBit = 0x200)
            sibling := calldataload(add(0x20, cursor))
            parent := shr(0x01, nodeIndex)
            mstore(0x0c, or(outerBucketBase, shl(0xf4, or(0x200, parent))))
            switch and(0x01, nodeIndex)
            case 0 {
                mstore(0x10, node)
                mstore(0x20, sibling)
            }
            default {
                mstore(0x10, sibling)
                mstore(0x20, node)
            }
            node := keccak256(0x00, 0x30)
            nodeIndex := parent

            // Height 1 (parentBit = 0x100)
            sibling := calldataload(add(0x30, cursor))
            parent := shr(0x01, nodeIndex)
            mstore(0x0c, or(outerBucketBase, shl(0xf4, or(0x100, parent))))
            switch and(0x01, nodeIndex)
            case 0 {
                mstore(0x10, node)
                mstore(0x20, sibling)
            }
            default {
                mstore(0x10, sibling)
                mstore(0x20, node)
            }
            node := keccak256(0x00, 0x30)
            nodeIndex := parent

            // Height 2 (parentBit = 0x80)
            sibling := calldataload(add(0x40, cursor))
            parent := shr(0x01, nodeIndex)
            mstore(0x0c, or(outerBucketBase, shl(0xf4, or(0x80, parent))))
            switch and(0x01, nodeIndex)
            case 0 {
                mstore(0x10, node)
                mstore(0x20, sibling)
            }
            default {
                mstore(0x10, sibling)
                mstore(0x20, node)
            }
            node := keccak256(0x00, 0x30)
            nodeIndex := parent

            // Height 3 (parentBit = 0x40)
            sibling := calldataload(add(0x50, cursor))
            parent := shr(0x01, nodeIndex)
            mstore(0x0c, or(outerBucketBase, shl(0xf4, or(0x40, parent))))
            switch and(0x01, nodeIndex)
            case 0 {
                mstore(0x10, node)
                mstore(0x20, sibling)
            }
            default {
                mstore(0x10, sibling)
                mstore(0x20, node)
            }
            node := keccak256(0x00, 0x30)
            nodeIndex := parent

            // Height 4 (parentBit = 0x20)
            sibling := calldataload(add(0x60, cursor))
            parent := shr(0x01, nodeIndex)
            mstore(0x0c, or(outerBucketBase, shl(0xf4, or(0x20, parent))))
            switch and(0x01, nodeIndex)
            case 0 {
                mstore(0x10, node)
                mstore(0x20, sibling)
            }
            default {
                mstore(0x10, sibling)
                mstore(0x20, node)
            }
            node := keccak256(0x00, 0x30)
            nodeIndex := parent

            // Height 5 (parentBit = 0x10)
            sibling := calldataload(add(0x70, cursor))
            parent := shr(0x01, nodeIndex)
            mstore(0x0c, or(outerBucketBase, shl(0xf4, or(0x10, parent))))
            switch and(0x01, nodeIndex)
            case 0 {
                mstore(0x10, node)
                mstore(0x20, sibling)
            }
            default {
                mstore(0x10, sibling)
                mstore(0x20, node)
            }
            node := keccak256(0x00, 0x30)
            nodeIndex := parent

            // Height 6 (parentBit = 0x08)
            sibling := calldataload(add(0x80, cursor))
            parent := shr(0x01, nodeIndex)
            mstore(0x0c, or(outerBucketBase, shl(0xf4, or(0x08, parent))))
            switch and(0x01, nodeIndex)
            case 0 {
                mstore(0x10, node)
                mstore(0x20, sibling)
            }
            default {
                mstore(0x10, sibling)
                mstore(0x20, node)
            }
            node := keccak256(0x00, 0x30)
            nodeIndex := parent

            // Height 7 (parentBit = 0x04)
            sibling := calldataload(add(0x90, cursor))
            parent := shr(0x01, nodeIndex)
            mstore(0x0c, or(outerBucketBase, shl(0xf4, or(0x04, parent))))
            switch and(0x01, nodeIndex)
            case 0 {
                mstore(0x10, node)
                mstore(0x20, sibling)
            }
            default {
                mstore(0x10, sibling)
                mstore(0x20, node)
            }
            node := keccak256(0x00, 0x30)
            nodeIndex := parent

            // Height 8 (parentBit = 0x02)
            sibling := calldataload(add(0xa0, cursor))
            parent := shr(0x01, nodeIndex)
            mstore(0x0c, or(outerBucketBase, shl(0xf4, or(0x02, parent))))
            switch and(0x01, nodeIndex)
            case 0 {
                mstore(0x10, node)
                mstore(0x20, sibling)
            }
            default {
                mstore(0x10, sibling)
                mstore(0x20, node)
            }
            node := keccak256(0x00, 0x30)
            nodeIndex := parent

            // Height 9 (parent = 1)
            sibling := calldataload(add(0xb0, cursor))
            mstore(0x0c, or(outerBucketBase, shl(0xf4, 0x01)))
            switch and(0x01, nodeIndex)
            case 0 {
                mstore(0x10, node)
                mstore(0x20, sibling)
            }
            default {
                mstore(0x10, sibling)
                mstore(0x20, node)
            }
            computedRoot := keccak256(0x00, 0x30)
        }

        return bytes16(computedRoot) == root;
    }
}
