// SPDX-License-Identifier: MIT
pragma solidity =0.8.39;

/// @notice Verifier for the OMNI-BGS-127 hash-based few-time signature scheme.
/// @dev Inline Yul is restricted strictly to the inner verification loops, which
///      operate solely in scratch space (bytes 0x00..0x2f) to avoid per-hash
///      memory allocation across the 162 loop keccak256 calls.
library Bgs127Verifier {
    uint256 internal constant SIG_LEN = 1332;
    uint256 internal constant DELTA = 49_798;
    uint256 internal constant R_DAG = 10;
    uint256 internal constant CW_POW = 95_367_431_640_625; // 25 ** 10
    uint256 internal constant CW_TABLE = 0x00000000000000706864615854514c4945423834312c2925221c1915120d0a06;
    uint256 internal constant MAX_CHAIN_ID = 1 << 53;

    bytes32 internal constant PUB_SEED_DOMAIN = keccak256("PQGuard.v1.pub_seed");

    /// @dev Derives the 11-byte public seed bound to chain, Safe, Guard, signer, and epoch.
    function derivePubSeed(uint256 chainId, address safe, address guard, address signer, uint32 epoch)
        internal
        pure
        returns (bytes11)
    {
        return bytes11(keccak256(abi.encode(PUB_SEED_DOMAIN, chainId, safe, guard, signer, uint256(epoch))));
    }

    /// @dev Derives the 11-byte per-chain seed (OMNI-BGS-127 Layout CS, tag 0x0E).
    function deriveChainSeed(bytes11 pubSeed, uint256 chainId) internal pure returns (bytes11) {
        // Layout CS (32 bytes): 0x0E (1) || pubSeed (11) || zero (12) || be(chainId, 8)
        return bytes11(keccak256(abi.encodePacked(bytes1(0x0E), pubSeed, bytes12(0), uint64(chainId))));
    }

    /// @dev Verifies an OMNI-BGS-127 signature against a 128-bit outer root and 32-bit epoch.
    function verify(bytes11 pubSeed, bytes11 chainSeed, bytes16 root, uint32 epoch, bytes32 digest, bytes calldata sig)
        internal
        pure
        returns (bool)
    {
        if (sig.length != SIG_LEN) {
            return false;
        }

        bytes4 ctr = bytes4(sig[0:4]);
        bytes16 rSalt = bytes16(sig[4:20]);

        // Layout M (96 bytes):
        //   word0 = 0x05 (1) || pubSeed (11) || R (16) || zero (4)
        //   word1 = root (16) || be(epoch, 4) || zero (12)
        //   word2 = digest (32)
        bytes32 mPrime =
            keccak256(abi.encodePacked(bytes1(0x05), pubSeed, rSalt, bytes4(0), root, epoch, bytes12(0), digest));

        // Layout B (64 bytes):
        //   word0 = 0x06 (1) || pubSeed (11) || zero (16) || ctr (4)
        //   word1 = mPrime (32)
        uint256 w = uint256(keccak256(abi.encodePacked(bytes1(0x06), pubSeed, bytes16(0), ctr, mPrime)));

        if ((w >> 224) >= DELTA) {
            return false;
        }

        uint256 eVal = (w >> 105) & ((1 << 47) - 1);
        if (eVal >= CW_POW) {
            return false;
        }

        // Pack the 10 decoded 1-byte codeword entries into one word (byte ell = layer ell entry).
        uint256 cwEntries;
        unchecked {
            for (uint256 ell; ell < R_DAG; ++ell) {
                uint256 cw = eVal % 25;
                eVal /= 25;
                uint256 entry = (CW_TABLE >> (cw << 3)) & 0xff;
                cwEntries |= entry << (ell << 3);
            }
        }

        uint256 pfx02 = (uint256(0x02) << 248) | (uint256(bytes32(chainSeed)) >> 8);
        uint256 pfx03 = (uint256(0x03) << 248) | (uint256(bytes32(chainSeed)) >> 8);
        uint256 computedRoot;

        // Scratch-only memory-safe assembly for the inner 162 hash loop steps.
        // Layout S1 (tag 0x02, 32 B) occupies 0x00..0x1f; Layout T16 (tag 0x03, 48 B) occupies 0x00..0x2f.
        assembly ("memory-safe") {
            let cursor := add(0x14, sig.offset)
            let bk := and(0x3ff, shr(0xd6, w))
            let bkChain := shl(0x16, bk)
            let bkComb := shl(0x14, bk)
            let nextRoot := 0

            // Walk guarded DAG layers from ell = 9 down to 0
            for { let ell := 0x09 } true { ell := sub(ell, 0x01) } {
                let shiftLeaf := sub(0xce, mul(0x06, ell))
                let leaf := and(0x3f, shr(shiftLeaf, w))

                // Owner index is init_o (2 bits at 212) for ell == 0, else idx[ell - 1] (6 bits at shiftLeaf + 6).
                let oMask := 0x3f
                if iszero(ell) { oMask := 0x03 }
                let o := and(oMask, shr(add(0x06, shiftLeaf), w))

                let entry := and(0xff, shr(shl(0x03, ell), cwEntries))
                let e6 := and(0x03, entry)

                let baseChain := or(bkChain, or(shl(0x12, ell), shl(0x0c, o)))
                let baseComb := or(bkComb, or(shl(0x10, ell), shl(0x0a, o)))

                // 1. Leaf guard chain (kind = 0): advance e6 steps from (3 - e6) to 2
                let g := shr(0x80, calldataload(cursor))
                cursor := add(0x10, cursor)
                if e6 {
                    let leafChainBase := or(baseChain, shl(0x04, leaf))
                    for { let s := sub(0x03, e6) } gt(0x03, s) { s := add(0x01, s) } {
                        let pos := or(leafChainBase, shl(0x02, s))
                        mstore(0x00, or(pfx02, or(shl(0x80, pos), g)))
                        g := shr(0x80, keccak256(0x00, 0x20))
                    }
                }

                // 2. Leaf link hash (subrole = 0): bind guard endpoint to shared successor root
                let linkPos := or(baseComb, shl(0x04, leaf))
                mstore(0x00, or(pfx03, or(shl(0x80, linkPos), g)))
                mstore(0x20, shl(0x80, nextRoot))
                let node := shr(0x80, keccak256(0x00, 0x30))

                // 3. Height-6 owner tree (d = 5 down to 0)
                let posIdx := leaf
                let nodeBase := or(0x40000000, baseComb)
                let edgeBase := or(0x804, baseChain)
                for { let d := 0x05 } true { d := sub(d, 0x01) } {
                    let sib := shr(0x80, calldataload(cursor))
                    cursor := add(0x10, cursor)

                    if d {
                        let depthBit := shl(add(0x01, d), 0x01)
                        let actPos := or(edgeBase, shl(0x04, or(depthBit, posIdx)))
                        mstore(0x00, or(pfx02, or(shl(0x80, actPos), node)))
                        node := shr(0x80, keccak256(0x00, 0x20))

                        if and(0x01, shr(sub(0x07, d), entry)) {
                            let sibPos := or(edgeBase, shl(0x04, or(depthBit, xor(0x01, posIdx))))
                            mstore(0x00, or(pfx02, or(shl(0x80, sibPos), sib)))
                            sib := shr(0x80, keccak256(0x00, 0x20))
                        }
                    }

                    let parent := shr(0x01, posIdx)
                    let combPos := or(nodeBase, shl(0x04, or(shl(d, 0x01), parent)))
                    switch and(0x01, posIdx)
                    case 0 {
                        mstore(0x00, or(pfx03, or(shl(0x80, combPos), node)))
                        mstore(0x20, shl(0x80, sib))
                    }
                    default {
                        mstore(0x00, or(pfx03, or(shl(0x80, combPos), sib)))
                        mstore(0x20, shl(0x80, node))
                    }
                    node := shr(0x80, keccak256(0x00, 0x30))
                    posIdx := parent

                    if iszero(d) { break }
                }

                nextRoot := node
                if iszero(ell) { break }
            }

            // 4. Height-2 initial owner tree (subrole = 2)
            let node := nextRoot
            let posIdx := and(0x03, shr(0xd4, w))
            let initBase := or(0x80000000, bkComb)
            for { let h := 0x00 } gt(0x02, h) { h := add(0x01, h) } {
                let sib := shr(0x80, calldataload(cursor))
                cursor := add(0x10, cursor)
                let parent := shr(0x01, posIdx)
                let p1idx := or(shl(sub(0x01, h), 0x01), parent)
                let combPos := or(initBase, shl(0x12, p1idx))
                switch and(0x01, posIdx)
                case 0 {
                    mstore(0x00, or(pfx03, or(shl(0x80, combPos), node)))
                    mstore(0x20, shl(0x80, sib))
                }
                default {
                    mstore(0x00, or(pfx03, or(shl(0x80, combPos), sib)))
                    mstore(0x20, shl(0x80, node))
                }
                node := shr(0x80, keccak256(0x00, 0x30))
                posIdx := parent
            }

            // 5. Height-10 outer bucket tree (subrole = 3)
            posIdx := bk
            for { let h := 0x00 } gt(0x0a, h) { h := add(0x01, h) } {
                let sib := shr(0x80, calldataload(cursor))
                cursor := add(0x10, cursor)
                let parent := shr(0x01, posIdx)
                let p1idx := or(shl(sub(0x09, h), 0x01), parent)
                let combPos := or(0xc0000000, shl(0x14, p1idx))
                switch and(0x01, posIdx)
                case 0 {
                    mstore(0x00, or(pfx03, or(shl(0x80, combPos), node)))
                    mstore(0x20, shl(0x80, sib))
                }
                default {
                    mstore(0x00, or(pfx03, or(shl(0x80, combPos), sib)))
                    mstore(0x20, shl(0x80, node))
                }
                node := shr(0x80, keccak256(0x00, 0x30))
                posIdx := parent
            }

            computedRoot := shl(0x80, node)
        }

        return bytes16(bytes32(computedRoot)) == root;
    }
}
