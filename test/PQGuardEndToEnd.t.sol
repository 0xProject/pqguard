// SPDX-License-Identifier: MIT
pragma solidity =0.8.39;

import {Vm} from "@forge-std/Vm.sol";
import {ISafe} from "@safe/interfaces/ISafe.sol";
import {ISignatureValidator} from "@safe/interfaces/ISignatureValidator.sol";
import {Enum} from "@safe/libraries/Enum.sol";
import {PQGuardBase, PQGuardOnePointFive, PQGuardOnePointFourPointOne, PQGuardOnePointThree} from "../src/PQGuard.sol";
import {SafeLib} from "../src/SafeLib.sol";
import {AlwaysValidErc1271, CallTarget, SafeTestBase} from "./SafeTestBase.sol";

interface ILegacyErc1271E2E {
    function isValidSignature(bytes calldata data, bytes calldata signature) external view returns (bytes4);
}

/// @notice End-to-end cross-verification of real Rust-generated BGS-CC-127 signatures
///         against PQGuard and real Safe v1.3.0, v1.4.1, and v1.5.0 contracts.
/// @dev The public test master seeds are 32 repetitions of 0x11 for wallets[0] and 0x22 for wallets[1].
contract PQGuardEndToEndTest is SafeTestBase {
    string internal vectorsJson;
    Vm.Wallet[] internal wallets;
    address[] internal ownerAddrs;
    CallTarget internal target;

    bytes32 internal constant SALT_V13 = bytes32(uint256(101));
    bytes32 internal constant SALT_V14 = bytes32(uint256(102));
    bytes32 internal constant SALT_V15 = bytes32(uint256(103));
    bytes32 internal constant SALT_TARGET = bytes32(uint256(200));

    function setUp() public {
        _initSafeInfrastructure();
        vectorsJson = vm.readFile("test/fixtures/pq-vectors.json");

        wallets = _sortedWallets(3);
        ownerAddrs = new address[](3);
        for (uint256 i; i < 3; ++i) {
            ownerAddrs[i] = wallets[i].addr;
        }

        target = CallTarget(_deployViaFactory(SAFE_SINGLETON_FACTORY, SALT_TARGET, type(CallTarget).creationCode));
        assertEq(address(target), vm.parseJsonAddress(vectorsJson, ".target"));
    }

    function _vecBytes(string memory key) internal view returns (bytes memory) {
        return vm.parseJsonBytes(vectorsJson, string.concat(".", key));
    }

    function _vecRoot(string memory key) internal view returns (bytes16) {
        bytes memory b = _vecBytes(key);
        require(b.length == 16, "expected 16-byte root");
        return bytes16(b);
    }

    function test_safeV15_endToEnd_multiSigner_7702_rotation_erc1271_and_tamper() public {
        ISafe safe15 = _deploySafeProxy("v150_proxy", v150SafeL2, ownerAddrs, 2, address(0), SALT_V15);
        PQGuardOnePointFive guard15 = _deployGuardV15(safe15, SALT_V15);
        assertEq(address(safe15), vm.parseJsonAddress(vectorsJson, ".safe15"));
        assertEq(address(guard15), vm.parseJsonAddress(vectorsJson, ".guard15"));

        _installGuardAndHandler(safe15, guard15);

        bytes16 w0RootE1 = _vecRoot("v15_w0_e1_root");
        bytes16 w1RootE1 = _vecRoot("v15_w1_e1_root");
        bytes16 w0RootE2 = _vecRoot("v15_w0_e2_root");

        vm.startPrank(address(safe15));
        guard15.setRoot(wallets[0].addr, w0RootE1, 1);
        guard15.setRoot(wallets[1].addr, w1RootE1, 1);
        vm.stopPrank();

        bytes memory bumpData = abi.encodeCall(CallTarget.bump, ());

        // Nonce 0: 2-of-3 Safe tx with ECDSA + real Rust BGS-CC-127 signatures from both signers
        {
            bytes32 h0 = _txHash(safe15, address(target), 0, bumpData, Enum.Operation.Call);
            bytes memory pq0 = _vecBytes("v15_tx0_sig_w0");
            bytes memory pq1 = _vecBytes("v15_tx0_sig_w1");

            // Flipping 1 bit in wallets[0]'s PQ signature must revert InvalidPqSignature
            bytes memory tampered = bytes.concat(pq0);
            tampered[500] ^= 0x01;
            bytes memory badSigs = bytes.concat(_signEcdsa(wallets[0], h0), _signEcdsa(wallets[1], h0), tampered, pq1);
            vm.expectRevert(abi.encodeWithSelector(PQGuardBase.InvalidPqSignature.selector, wallets[0].addr, h0));
            _execSafeTx(safe15, address(target), 0, bumpData, Enum.Operation.Call, badSigs);

            // Bytes between the part that Safe reads and the post-quantum signatures are ignored
            guard15.verifySignatures(
                h0, bytes.concat(_signEcdsa(wallets[0], h0), _signEcdsa(wallets[1], h0), hex"00112233445566", pq0, pq1)
            );

            // A v == 0 payload must not reach into a post-quantum signature. wallets[0] has code
            // here and signs with v == 0, so only wallets[1] needs a post-quantum signature.
            vm.etch(wallets[0].addr, hex"00");
            bytes memory contractAndEcdsa =
                bytes.concat(_signContractHeader(wallets[0].addr, 130), _signEcdsa(wallets[1], h0));
            guard15.verifySignatures(h0, bytes.concat(contractAndEcdsa, abi.encode(uint256(0)), pq1));
            vm.expectRevert(abi.encodeWithSelector(PQGuardBase.InvalidSignatureLength.selector, 1878, 1879));
            guard15.verifySignatures(h0, bytes.concat(contractAndEcdsa, abi.encode(uint256(1)), pq1));
            vm.etch(wallets[0].addr, "");

            // Valid 2-signer PQ transaction succeeds
            bytes memory sigs0 = bytes.concat(_signEcdsa(wallets[0], h0), _signEcdsa(wallets[1], h0), pq0, pq1);
            assertTrue(_execSafeTx(safe15, address(target), 0, bumpData, Enum.Operation.Call, sigs0));
            assertEq(target.count(), 1);
        }

        // Nonce 1: EIP-7702 delegated EOA signing via v == 0 + eth_sign (v > 30), both with real PQ sigs
        {
            AlwaysValidErc1271 delegateTarget = new AlwaysValidErc1271();
            vm.etch(wallets[0].addr, abi.encodePacked(hex"ef0100", address(delegateTarget)));

            bytes32 h1 = _txHash(safe15, address(target), 0, bumpData, Enum.Operation.Call);
            bytes memory pq0 = _vecBytes("v15_tx1_sig_w0");
            bytes memory pq1 = _vecBytes("v15_tx1_sig_w1");

            // Dynamic payload for v == 0 sits at offset 130 (32-byte length = 0); PQ tail follows at 162
            bytes memory sigs1 = bytes.concat(
                _signContractHeader(wallets[0].addr, 130),
                _signEthSign(wallets[1], h1),
                abi.encode(uint256(0)),
                pq0,
                pq1
            );
            assertTrue(_execSafeTx(safe15, address(target), 0, bumpData, Enum.Operation.Call, sigs1));
            assertEq(target.count(), 2);

            // Clear 7702 delegation back to plain EOA
            vm.etch(wallets[0].addr, "");
        }

        // Nonce 2: Root rotation inside a Safe transaction after a network chain-ID change
        //          (verified under keyChainId = 31337, epoch 1; rotates wallets[0] to epoch 2).
        //          Nonce 3 and the ERC-1271 checks below also execute on the changed live chain ID.
        //          Also exercises v == 1 pre-approved hash for wallets[1].
        {
            bytes memory rotateData = abi.encodeCall(PQGuardBase.setRoot, (wallets[0].addr, w0RootE2, 2));
            vm.chainId(type(uint64).max);
            bytes32 h2 = _txHash(safe15, address(guard15), 0, rotateData, Enum.Operation.Call);
            vm.prank(wallets[1].addr);
            safe15.approveHash(h2);

            bytes memory sigs2 = bytes.concat(
                _signEcdsa(wallets[0], h2),
                _signApprovedHash(wallets[1].addr),
                _vecBytes("v15_tx2_rot_sig_w0"),
                _vecBytes("v15_tx2_rot_sig_w1")
            );
            assertTrue(_execSafeTx(safe15, address(guard15), 0, rotateData, Enum.Operation.Call, sigs2));

            (bytes16 newRoot, uint32 newEpoch) = guard15.signerKey(wallets[0].addr);
            assertEq(newRoot, w0RootE2);
            assertEq(newEpoch, 2);
        }

        // Nonce 3: Old epoch-1 PQ signature is rejected; rotated epoch-2 PQ signature succeeds
        {
            bytes32 h3 = _txHash(safe15, address(target), 0, bumpData, Enum.Operation.Call);
            bytes memory pq1 = _vecBytes("v15_tx3_sig_w1");

            bytes memory staleSigs = bytes.concat(
                _signEcdsa(wallets[0], h3), _signEcdsa(wallets[1], h3), _vecBytes("v15_tx3_sig_w0_e1_stale"), pq1
            );
            vm.expectRevert(abi.encodeWithSelector(PQGuardBase.InvalidPqSignature.selector, wallets[0].addr, h3));
            _execSafeTx(safe15, address(target), 0, bumpData, Enum.Operation.Call, staleSigs);

            bytes memory sigs3 = bytes.concat(
                _signEcdsa(wallets[0], h3), _signEcdsa(wallets[1], h3), _vecBytes("v15_tx3_sig_w0_e2"), pq1
            );
            assertTrue(_execSafeTx(safe15, address(target), 0, bumpData, Enum.Operation.Call, sigs3));
            assertEq(target.count(), 3);
        }

        // PQ-protected ERC-1271 via paired PQFallbackHandlerOnePointFive
        {
            bytes32 appDigest = vm.parseJsonBytes32(vectorsJson, ".appDigest");
            bytes32 msgHash = SafeLib.getMessageHash(safe15, abi.encode(appDigest));
            bytes memory pq0 = _vecBytes("v15_erc1271_sig_w0_e2");
            bytes memory pq1 = _vecBytes("v15_erc1271_sig_w1");

            bytes memory validErc1271 =
                bytes.concat(_signEcdsa(wallets[0], msgHash), _signEcdsa(wallets[1], msgHash), pq0, pq1);
            assertEq(ISignatureValidator(address(safe15)).isValidSignature(appDigest, validErc1271), bytes4(0x1626ba7e));

            // Flipping 1 bit in wallets[1]'s PQ signature rejects ERC-1271
            bytes memory badPq1 = bytes.concat(pq1);
            badPq1[1715] ^= 0x80;
            bytes memory badErc1271 =
                bytes.concat(_signEcdsa(wallets[0], msgHash), _signEcdsa(wallets[1], msgHash), pq0, badPq1);
            vm.expectRevert(abi.encodeWithSelector(PQGuardBase.InvalidPqSignature.selector, wallets[1].addr, msgHash));
            ISignatureValidator(address(safe15)).isValidSignature(appDigest, badErc1271);
        }
    }

    function test_safeV13_endToEnd_txAndModernAndLegacyErc1271() public {
        ISafe safe13 = _deploySafeProxy("v130_proxy", v130SafeL2, ownerAddrs, 2, v130CompatFallback, SALT_V13);
        PQGuardOnePointThree guard13 = _installGuardV13(safe13, SAFE_SINGLETON_FACTORY, SALT_V13, wallets);
        assertEq(address(safe13), vm.parseJsonAddress(vectorsJson, ".safe13"));
        assertEq(address(guard13), vm.parseJsonAddress(vectorsJson, ".guard13"));

        _execTwoOwnerCall(
            safe13,
            wallets,
            address(guard13),
            abi.encodeCall(guard13.setRoot, (wallets[0].addr, _vecRoot("v13_w0_e1_root"), 1))
        );

        // Safe v1.3.0 execTransaction: wallets[0] with PQ root + wallets[1] with zero root
        bytes memory bumpData = abi.encodeCall(CallTarget.bump, ());
        bytes32 txHash = _txHash(safe13, address(target), 0, bumpData, Enum.Operation.Call);
        bytes memory signatures =
            bytes.concat(_signEcdsa(wallets[0], txHash), _signEcdsa(wallets[1], txHash), _vecBytes("v13_tx3_sig_w0"));
        assertTrue(_execSafeTx(safe13, address(target), 0, bumpData, Enum.Operation.Call, signatures));
        assertEq(target.count(), 1);

        // Safe v1.3.0 modern ERC-1271 with real PQ signature
        bytes32 appDigest = vm.parseJsonBytes32(vectorsJson, ".appDigest");
        bytes32 modernHash = SafeLib.getMessageHash(safe13, abi.encode(appDigest));
        bytes memory classical = bytes.concat(_signEcdsa(wallets[0], modernHash), _signEcdsa(wallets[1], modernHash));
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.InvalidSignatureLength.selector, 130, 1846));
        ISignatureValidator(address(safe13)).isValidSignature(appDigest, classical);
        bytes memory modernSigs = bytes.concat(classical, _vecBytes("v13_erc1271_modern_sig_w0"));
        assertEq(ISignatureValidator(address(safe13)).isValidSignature(appDigest, modernSigs), bytes4(0x1626ba7e));

        // Safe v1.3.0 legacy ERC-1271 (bytes, bytes) with real PQ signature
        bytes memory rawMsg = _vecBytes("rawLegacyMsg");
        bytes32 legacyHash = SafeLib.getMessageHash(safe13, rawMsg);
        bytes memory legacySigs = bytes.concat(
            _signEcdsa(wallets[0], legacyHash),
            _signEcdsa(wallets[1], legacyHash),
            _vecBytes("v13_erc1271_legacy_sig_w0")
        );
        assertEq(ILegacyErc1271E2E(address(safe13)).isValidSignature(rawMsg, legacySigs), bytes4(0x20c13b0b));
    }

    function test_safeV14_endToEnd_ethSignExecutorAndErc1271() public {
        ISafe safe14 = _deploySafeProxy("v141_proxy", v141SafeL2, ownerAddrs, 2, address(0), SALT_V14);
        PQGuardOnePointFourPointOne guard14 = _deployGuardV14(safe14, SALT_V14);
        assertEq(address(safe14), vm.parseJsonAddress(vectorsJson, ".safe14"));
        assertEq(address(guard14), vm.parseJsonAddress(vectorsJson, ".guard14"));

        _installGuardAndHandler(safe14, guard14);
        vm.prank(address(safe14));
        guard14.setRoot(wallets[0].addr, _vecRoot("v14_w0_e1_root"), 1);

        // Safe v1.4.1 execTransaction: wallets[0] via eth_sign + real PQ sig, wallets[1] via v == 1 executor
        bytes memory bumpData = abi.encodeCall(CallTarget.bump, ());
        bytes32 h0 = _txHash(safe14, address(target), 0, bumpData, Enum.Operation.Call);
        bytes memory sigs0 =
            bytes.concat(_signEthSign(wallets[0], h0), _signApprovedHash(wallets[1].addr), _vecBytes("v14_tx0_sig_w0"));
        vm.prank(wallets[1].addr);
        assertTrue(_execSafeTx(safe14, address(target), 0, bumpData, Enum.Operation.Call, sigs0));
        assertEq(target.count(), 1);

        // Safe v1.4.1 ERC-1271 with real PQ signature
        bytes32 appDigest = vm.parseJsonBytes32(vectorsJson, ".appDigest");
        bytes32 msgHash = SafeLib.getMessageHash(safe14, abi.encode(appDigest));
        bytes memory msgSigs = bytes.concat(
            _signEcdsa(wallets[0], msgHash), _signEcdsa(wallets[1], msgHash), _vecBytes("v14_erc1271_modern_sig_w0")
        );
        assertEq(ISignatureValidator(address(safe14)).isValidSignature(appDigest, msgSigs), bytes4(0x1626ba7e));
    }
}
