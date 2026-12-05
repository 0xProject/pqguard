// SPDX-License-Identifier: MIT
pragma solidity =0.8.39;

/// @title BgsCc127Verifier
/// @notice Verifier for the BGS-CC-127 hash-based few-time signature scheme (Ren and Yu,
///         ePrint 2026/2502, instantiated over Ethereum Keccak-256 at 127-bit query-step security).
///
/// Overview of BGS-CC-127
/// ----------------------
/// Every protocol hash uses Ethereum `keccak256` with a fixed 1-byte leading role tag and a fixed
/// byte width so distinct roles never collide. Truncated internal values have width n = 16 bytes
/// (128 bits), always taking the leftmost 16 bytes `digest[0..16]`.
///
/// The signer's public key is a 16-byte outer Merkle root over 2¹⁰ = 1,024 independent subgraphs
/// called "buckets". Each bucket contains 10 guarded DAG layers (ℓ ∈ {0..9}):
///
///   - Layer 0 has 2² = 4 initial owner trees (height 6, 2⁶ = 64 leaves each).
///   - Layers 1..9 each have 64 shared owner trees (height 6, 64 leaves each).
///   - Leaf `leaf` of owner `owner` at layer ℓ hashes a 2-step leaf guard chain endpoint together
///     with the root of owner `leaf` in layer ℓ + 1 (or 0¹⁶ at terminal layer ℓ = 9).
///   - Each owner tree chains internal nodes by 1 step at depths 1..5 and leaves depth 0 unchained
///     (chain capacities c = (0, 1, 1, 1, 1, 1, 2)).
///   - Each layer's revealed chain positions obey a constant-sum codeword e = (e₀..e₆) with
///     0 ≤ eⱼ ≤ cⱼ and ∑ eⱼ = 3 (25 valid codewords packed into `CODEWORD_TABLE`).
///
/// Fixed 1,332-byte signature wire layout
/// --------------------------------------
///   Offset        Width    Field
///   0..3          4 B      counter (big-endian uint32 rejection-sampling counter)
///   4..19         16 B     salt R (deterministic per-message salt)
///   20..1139      1,120 B  10 layers in bottom-up order (ℓ = 9 down to 0), 112 B per layer:
///                            guardValue (16 B) || sibling[5..0] (6 ⋅ 16 B)
///   1140..1171    32 B     initialOwnerSiblings[0..1] (height-2 initial owner tree, bottom first)
///   1172..1331    160 B    outerBucketSiblings[0..9] (height-10 outer bucket tree, bottom first)
///
/// Assembly scope, unrolling, and memory safety
/// --------------------------------------------
/// All framing, seed derivation, message compression (tag 0x05), single-block encoding (tag 0x06),
/// rejection checks, and base-25 codeword unpacking run in plain Solidity. Inline `memory-safe`
/// Yul is restricted strictly to the 162 inner tree and chain hashes. The fixed small loops
/// (guard chain 0..2, height-6 owner tree depths 5..0, height-2 initial owner tree, and height-10
/// outer bucket tree) are unrolled inside the Yul block to cut ~10.4k gas per verification so a
/// single signature fits underneath both EIP-7623 and EIP-7976 calldata floors. All memory writes
/// stay strictly inside Solidity scratch space (bytes 0x00..0x3f):
///
///   Memory        Width    Field
///   0x00          1 B      role tag: 0x02 (Layout S1, 32 B) or 0x03 (Layout T16, 48 B)
///   0x01..0x0b    11 B     chainSeed (written once before the loops; unchanged thereafter)
///   0x0c..0x0f    4 B      32-bit position encoding (`local_pos`)
///   0x10..0x1f    16 B     left input value A (kept left-aligned in the upper 128 bits)
///   0x20..0x2f    16 B     right input value B (kept left-aligned; ignored by 32-byte tag 0x02)
///   0x30..0x3f    16 B     trailing low bytes of `mstore(0x20, B)`; never read by `keccak256`
library BgsCc127Verifier {
    /// @dev Fixed wire length of a BGS-CC-127 signature: 4 + 16 + 10⋅7⋅16 + 2⋅16 + 10⋅16 bytes.
    uint256 internal constant SIGNATURE_LENGTH = 1332;

    /// @dev Upper bound on the 32-bit encoder rejection field `W ≫ 224`.
    uint256 internal constant REJECTION_THRESHOLD = 49_798;

    /// @dev Exact base-25 codeword space 25¹⁰ used for uniform rejection sampling of `e_val`.
    uint256 internal constant CODEWORD_SPACE = 95_367_431_640_625;

    /// @dev Lexicographically ordered 25-entry codeword table packed one byte per entry (index 0 in
    ///      the least significant byte). Each byte encodes `e₆ | (e₅ ≪ 2) | ... | (e₁ ≪ 6)`.
    uint256 internal constant CODEWORD_TABLE = 0x00000000000000706864615854514c4945423834312c2925221c1915120d0a06;

    /// @dev Exclusive upper bound on chain IDs (2⁵³), matching the 53-bit `original_chainid` width
    ///      in BGS-CC-127 secret derivation (tag 0x01).
    uint256 internal constant MAX_CHAIN_ID = 1 << 53;

    /// @dev Domain separator for deriving a signer's per-epoch 11-byte `publicSeed`.
    bytes32 internal constant PUBLIC_SEED_DOMAIN = keccak256("PQGuard.v1.pub_seed");

    /// @dev Derives the 11-byte `publicSeed` bound to `(chainId, safe, guard, signer, epoch)`.
    function derivePublicSeed(uint256 chainId, address safe, address guard, address signer, uint32 epoch)
        internal
        pure
        returns (bytes11)
    {
        return bytes11(keccak256(abi.encode(PUBLIC_SEED_DOMAIN, chainId, safe, guard, signer, uint256(epoch))));
    }

    /// @dev Derives the 11-byte `chainSeed` via BGS-CC-127 Layout CS (tag 0x0E, 32 bytes):
    ///      `0x0E (1) || publicSeed (11) || zero (12) || be(chainId, 8)`.
    function deriveChainSeed(bytes11 publicSeed, uint256 chainId) internal pure returns (bytes11) {
        return bytes11(keccak256(bytes.concat(bytes1(0x0E), publicSeed, bytes12(0), bytes8(uint64(chainId)))));
    }

    /// @dev Verifies a BGS-CC-127 signature against a 128-bit outer root and 32-bit epoch.
    ///      Truncates the final outer combine to 16 bytes (matching every internal node and
    ///      preserving full 127-bit security) and packs `root (16 B) || epoch (4 B) || zero (12 B)`
    ///      into Layout M word 1.
    function verify(
        bytes11 publicSeed,
        bytes11 chainSeed,
        bytes16 root,
        uint32 epoch,
        bytes32 digest,
        bytes calldata signature
    ) internal pure returns (bool) {
        if (signature.length != SIGNATURE_LENGTH) {
            return false;
        }

        bytes4 counter = bytes4(signature[0:4]);
        bytes16 salt = bytes16(signature[4:20]);

        // Layout M (tag 0x05, 96 bytes):
        //   word0 = 0x05 (1) || publicSeed (11) || salt (16) || zero (4)
        //   word1 = root (16) || be(epoch, 4) || zero (12)
        //   word2 = digest (32)
        bytes32 compressedMessage =
            keccak256(bytes.concat(bytes1(0x05), publicSeed, salt, bytes4(0), root, bytes4(epoch), bytes12(0), digest));

        // Layout B (tag 0x06, 64 bytes):
        //   word0 = 0x06 (1) || publicSeed (11) || zero (16) || counter (4)
        //   word1 = compressedMessage (32)
        uint256 encoderWord =
            uint256(keccak256(bytes.concat(bytes1(0x06), publicSeed, bytes16(0), counter, compressedMessage)));

        if ((encoderWord >> 224) >= REJECTION_THRESHOLD) {
            return false;
        }

        uint256 codewordInteger = (encoderWord >> 105) & ((1 << 47) - 1);
        if (codewordInteger >= CODEWORD_SPACE) {
            return false;
        }

        // Unroll base-25 decoding for layers 0..9 and pack the 10 table bytes into one word.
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

        // Inner verification routine: 162 scratch-only Keccak-256 calls (bytes 0x00..0x3f).
        // Position encodings are pre-shifted by 224 bits (`0xe0`) for direct `mstore(0x0c, pos)`.
        // Hash values stay left-aligned in the upper 128 bits to eliminate per-hash shifts.
        assembly ("memory-safe") {
            // Write `0x00 || chainSeed` into 0x00..0x0b once; inner code toggles only byte 0x00.
            mstore(0x00, shr(0x08, chainSeed))

            let cursor := add(0x14, signature.offset)
            let bucket := and(0x3ff, shr(0xd6, encoderWord))
            let bucketChainBase := shl(0xf6, bucket)
            let bucketCombineBase := shl(0xf4, bucket)
            let nextRoot := 0
            let sibling := 0
            let parent := 0
            let activeNodeId := 0

            // 1. Walk guarded DAG layers from layer 9 down to 0
            for { let layer := 0x09 } true { layer := sub(layer, 0x01) } {
                let leafShift := sub(0xce, mul(0x06, layer))
                let leaf := and(0x3f, shr(leafShift, encoderWord))

                // Owner is `init_o` (2 bits at bit 212) when layer == 0, else `idx[layer - 1]`
                // (6 bits at bit `leafShift + 6`). Both sit at `leafShift + 6`; only the mask differs.
                let ownerMask := 0x3f
                if iszero(layer) { ownerMask := 0x03 }
                let owner := and(ownerMask, shr(add(0x06, leafShift), encoderWord))

                let entry := and(0xff, shr(shl(0x03, layer), packedCodewords))
                let layerChainBase := or(bucketChainBase, or(shl(0xf2, layer), shl(0xec, owner)))
                let layerCombineBase := or(bucketCombineBase, or(shl(0xf0, layer), shl(0xea, owner)))

                // 1a. Unrolled leaf guard chain (tag 0x02, kind = 0): advance e₆ ∈ {0, 1, 2} steps
                let guardValue := calldataload(cursor)
                let guardSteps := and(0x03, entry)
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

                // 1b. Leaf link combine (tag 0x03, subrole = 0): bind guard to shared successor root
                mstore8(0x00, 0x03)
                mstore(0x0c, or(layerCombineBase, shl(0xe4, leaf)))
                mstore(0x10, guardValue)
                mstore(0x20, nextRoot)
                let node := keccak256(0x00, 0x30)

                // 1c. Unrolled height-6 owner tree (depths 5 down to 0)
                //     Depths 5..1 carry 1-step edge chains (`c_d = 1`); depth 0 is unchained (`c_0 = 0`).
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
                if and(0x04, entry) {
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
                if and(0x08, entry) {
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
                if and(0x10, entry) {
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
                if and(0x20, entry) {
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
                if and(0x40, entry) {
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

                // Depth 0 (unchained, parent_1idx = 1; tag 0x03 already in byte 0x00)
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

            // 2. Unrolled height-2 initial owner tree (tag 0x03 already in byte 0x00, subrole = 2)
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

            // Height 1 (parent_1idx = 1)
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

            // 3. Unrolled height-10 outer bucket tree (tag 0x03 already in byte 0x00, subrole = 3)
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

            // Height 9 (parent_1idx = 1)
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
