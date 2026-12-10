// SPDX-License-Identifier: MIT
pragma solidity =0.8.39;

import {Vm} from "@forge-std/Vm.sol";
import {ITransactionGuard} from "@safe/base/GuardManager.sol";
import {IModuleGuard} from "@safe/base/ModuleManager.sol";
import {IERC165} from "@safe/interfaces/IERC165.sol";
import {ISafe} from "@safe/interfaces/ISafe.sol";
import {ISignatureValidator} from "@safe/interfaces/ISignatureValidator.sol";
import {Enum} from "@safe/libraries/Enum.sol";
import {
    IGuard,
    PQGuardBase,
    PQGuardOnePointFive,
    PQGuardOnePointFourPointOne,
    PQGuardOnePointThree
} from "../src/PQGuard.sol";
import {PQFallbackHandlerBase} from "../src/PQFallbackHandler.sol";
import {SafeLib, StorageSlot} from "../src/SafeLib.sol";
import {
    AlwaysValidErc1271,
    CallTarget,
    ISignMessageLib,
    RawOutcome,
    SafeTestBase,
    SimpleErc1271Signer,
    TestModule
} from "./SafeTestBase.sol";

interface ILegacyErc1271 {
    function isValidSignature(bytes calldata data, bytes calldata signature) external view returns (bytes4);
}

interface ISimulate {
    function simulate(address targetContract, bytes calldata calldataPayload) external returns (bytes memory);
}

interface ITokenCallbacks {
    function onERC721Received(address, address, uint256, bytes calldata) external view returns (bytes4);
    function onERC1155Received(address, address, uint256, uint256, bytes calldata) external view returns (bytes4);
}

contract PQGuardTest is SafeTestBase {
    Vm.Wallet[] internal wallets;
    address[] internal ownerAddrs;

    function setUp() public {
        _initSafeInfrastructure();
        wallets = _sortedWallets(3);
        ownerAddrs = new address[](3);
        for (uint256 i; i < 3; ++i) {
            ownerAddrs[i] = wallets[i].addr;
        }
    }

    function _seedSignerKey(PQGuardBase guard, address signer, bytes16 root, uint32 epoch) private {
        bytes32 slot = keccak256(abi.encode(signer, uint256(0)));
        bytes32 packed = bytes32(root) | (bytes32(uint256(epoch)) << 96);
        vm.store(address(guard), slot, packed);
        (bytes16 storedRoot, uint32 storedEpoch) = guard.signerKey(signer);
        assertEq(storedRoot, root);
        assertEq(storedEpoch, epoch);
    }

    function test_deployAndSanityChecks_v13_v14_v15() public {
        assertEq(type(IGuard).interfaceId, type(ITransactionGuard).interfaceId);

        // v1.3.0 L1 & L2 via Safe Singleton Factory, plus v1.3.0 canonical via Nick's factory
        ISafe safe13L1 = _deploySafeProxy("v130_proxy", v130SafeL1, ownerAddrs, 2, address(0), bytes32(uint256(1)));
        PQGuardOnePointThree guard13L1 =
            _installGuardV13(safe13L1, SAFE_SINGLETON_FACTORY, bytes32(uint256(1)), wallets);
        assertEq(address(guard13L1.safe()), address(safe13L1));

        // The v1.3.0 guard has no supportsInterface function
        (bool hasErc165,) =
            address(guard13L1).staticcall(abi.encodeCall(IERC165.supportsInterface, (type(IERC165).interfaceId)));
        assertFalse(hasErc165);

        // A reinstalled v1.3.0 guard enforces the roots that were stored before its removal
        _seedSignerKey(guard13L1, wallets[0].addr, bytes16(keccak256("v13-reinstall")), 1);
        vm.prank(address(safe13L1));
        safe13L1.setGuard(address(0));
        vm.prank(address(safe13L1));
        safe13L1.setGuard(address(guard13L1));
        CallTarget target = new CallTarget();
        bytes memory bumpData = abi.encodeCall(CallTarget.bump, ());
        bytes32 hReinstall = _txHash(safe13L1, address(target), 0, bumpData, Enum.Operation.Call);
        bytes memory ecdsaOnly = bytes.concat(_signEcdsa(wallets[0], hReinstall), _signEcdsa(wallets[1], hReinstall));
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.InvalidSignatureLength.selector, 130, 130 + 1716));
        _execSafeTx(safe13L1, address(target), 0, bumpData, Enum.Operation.Call, ecdsaOnly);

        ISafe safe13L2 = _deploySafeProxy("v130_proxy", v130SafeL2, ownerAddrs, 2, address(0), bytes32(uint256(2)));
        PQGuardOnePointThree guard13L2 =
            _installGuardV13(safe13L2, SAFE_SINGLETON_FACTORY, bytes32(uint256(2)), wallets);
        assertEq(address(guard13L2.safe()), address(safe13L2));

        // Canonical v1.3.0 L2 deployed through Nick's factory
        address canonicalV130L2 = _deployViaFactory(NICKS_FACTORY, bytes32(0), _artifact("v130_safe_l2"));
        assertEq(canonicalV130L2, 0x3E5c63644E683549055b9Be8653de26E0B4CD36E);
        bytes memory proxyInit = bytes.concat(_artifact("v130_proxy"), abi.encode(canonicalV130L2));
        ISafe safe13Canon = ISafe(payable(_deployViaFactory(NICKS_FACTORY, bytes32(uint256(3)), proxyInit)));
        safe13Canon.setup(ownerAddrs, 2, address(0), "", address(0), address(0), 0, payable(address(0)));
        PQGuardOnePointThree guard13Canon = _installGuardV13(safe13Canon, NICKS_FACTORY, bytes32(uint256(3)), wallets);
        assertEq(address(guard13Canon.safe()), address(safe13Canon));

        // v1.4.1 L1 & L2
        ISafe safe14L1 = _deploySafeProxy("v141_proxy", v141SafeL1, ownerAddrs, 2, address(0), bytes32(uint256(4)));
        PQGuardOnePointFourPointOne guard14L1 = _deployGuardV14(safe14L1, bytes32(uint256(4)));
        assertEq(address(guard14L1.safe()), address(safe14L1));

        ISafe safe14L2 = _deploySafeProxy("v141_proxy", v141SafeL2, ownerAddrs, 2, address(0), bytes32(uint256(5)));
        PQGuardOnePointFourPointOne guard14L2 = _deployGuardV14(safe14L2, bytes32(uint256(5)));
        assertEq(address(guard14L2.safe()), address(safe14L2));

        // Safe v1.4.1 calls supportsInterface inside setGuard. The v1.3.0 guard has no such
        // function, so the call reverts without data.
        vm.prank(address(safe14L2));
        (bool installed, bytes memory revertData) =
            address(safe14L2).call(abi.encodeCall(safe14L2.setGuard, (address(guard13L2))));
        assertFalse(installed);
        assertEq(revertData.length, 0);

        // v1.5.0 L1 (with canonical TokenCallbackHandler) & L2 (with paired PQFallbackHandler)
        ISafe safe15L1 =
            _deploySafeProxy("v150_proxy", v150SafeL1, ownerAddrs, 2, v150TokenCallback, bytes32(uint256(6)));
        PQGuardOnePointFive guard15L1 = _deployGuardV15(safe15L1, bytes32(uint256(6)));
        assertEq(address(guard15L1.safe()), address(safe15L1));
        vm.prank(address(safe15L1));
        safe15L1.setGuard(address(guard15L1));
        assertEq(SafeLib.getGuard(safe15L1), address(guard15L1));

        ISafe safe15L2 = _deploySafeProxy("v150_proxy", v150SafeL2, ownerAddrs, 2, address(0), bytes32(uint256(7)));
        PQGuardOnePointFive guard15L2 = _deployGuardV15(safe15L2, bytes32(uint256(7)));
        _installGuardAndHandler(safe15L2, guard15L2);
        assertEq(SafeLib.getGuard(safe15L2), address(guard15L2));

        // Guard v1.5.0 must NOT advertise IModuleGuard
        assertTrue(guard15L2.supportsInterface(type(IERC165).interfaceId));
        assertFalse(guard15L2.supportsInterface(0xffffffff));
        vm.prank(address(safe15L2));
        assertFalse(guard15L2.supportsInterface(type(IModuleGuard).interfaceId));
        assertFalse(guard15L2.supportsInterface(type(ITransactionGuard).interfaceId));
    }

    function test_v13_misconfigurationRejectsSetRootAndAllowsRecovery() public {
        ISafe wallet = _deploySafeProxy("v130_proxy", v130SafeL1, ownerAddrs, 2, v130CompatFallback, bytes32(0));
        PQGuardOnePointThree guard = _deployGuardV13(wallet, SAFE_SINGLETON_FACTORY, bytes32(0));

        // setRoot before setGuard and with CompatibilityFallbackHandler reverts IncorrectFallbackHandler
        vm.prank(wallets[0].addr);
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.IncorrectFallbackHandler.selector, v130CompatFallback));
        guard.setRoot(bytes16(uint128(1)), 1, "", "");

        // Even after switching fallback handler, setRoot before setGuard reverts GuardNotInstalled
        _execTwoOwnerCall(
            wallet, wallets, address(wallet), abi.encodeCall(wallet.setFallbackHandler, (guard.fallbackHandler()))
        );
        vm.prank(wallets[0].addr);
        vm.expectRevert(PQGuardBase.GuardNotInstalled.selector);
        guard.setRoot(bytes16(uint128(1)), 1, "", "");

        // Install guard while CompatibilityFallbackHandler is still active
        _execTwoOwnerCall(
            wallet, wallets, address(wallet), abi.encodeCall(wallet.setFallbackHandler, (v130CompatFallback))
        );
        _execTwoOwnerCall(wallet, wallets, address(wallet), abi.encodeCall(wallet.setGuard, (address(guard))));

        // Ordinary transaction reverts IncorrectFallbackHandler in checkAfterExecution
        CallTarget target = new CallTarget();
        bytes memory bumpData = abi.encodeCall(CallTarget.bump, ());
        bytes32 hBump = _txHash(wallet, address(target), 0, bumpData, Enum.Operation.Call);
        bytes memory sigsBump = bytes.concat(_signEcdsa(wallets[0], hBump), _signEcdsa(wallets[1], hBump));
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.IncorrectFallbackHandler.selector, v130CompatFallback));
        _execSafeTx(wallet, address(target), 0, bumpData, Enum.Operation.Call, sigsBump);

        // setRoot also rejects activating a key while CompatibilityFallbackHandler is set
        vm.prank(wallets[0].addr);
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.IncorrectFallbackHandler.selector, v130CompatFallback));
        guard.setRoot(bytes16(uint128(1)), 1, "", "");

        // Owners can recover either by setting the paired handler or by clearing the guard
        _execTwoOwnerCall(
            wallet, wallets, address(wallet), abi.encodeCall(wallet.setFallbackHandler, (guard.fallbackHandler()))
        );
        bytes32 expectedDigest = guard.setRootDigest(wallets[0].addr, bytes16(0), 0, bytes16(uint128(1)), 1);
        vm.prank(wallets[0].addr);
        vm.expectRevert(
            abi.encodeWithSelector(PQGuardBase.InvalidPqSignature.selector, wallets[0].addr, expectedDigest)
        );
        guard.setRoot(bytes16(uint128(1)), 1, "", "");

        _execTwoOwnerCall(wallet, wallets, address(target), bumpData);
        assertEq(target.count(), 1);

        // Unsupported singleton installed under v1.3.0 guard still lets owners recover via setGuard(0)
        address canonicalV130L2 = _deployViaFactory(NICKS_FACTORY, bytes32(0), _artifact("v130_safe_l2"));
        bytes memory proxyInit = bytes.concat(_artifact("v130_proxy"), abi.encode(canonicalV130L2));
        ISafe wrongSingletonSafe = ISafe(payable(_deployViaFactory(NICKS_FACTORY, bytes32(uint256(99)), proxyInit)));
        wrongSingletonSafe.setup(ownerAddrs, 2, address(0), "", address(0), address(0), 0, payable(address(0)));

        // The constructor does not read the singleton, so deployment succeeds; setRoot and ordinary
        // transactions reject the singleton
        PQGuardOnePointThree mismatchedGuard =
            _deployGuardV13(wrongSingletonSafe, SAFE_SINGLETON_FACTORY, bytes32(uint256(99)));
        _execTwoOwnerCall(
            wrongSingletonSafe,
            wallets,
            address(wrongSingletonSafe),
            abi.encodeCall(wrongSingletonSafe.setGuard, (address(mismatchedGuard)))
        );

        vm.prank(wallets[0].addr);
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.UnexpectedSingleton.selector, canonicalV130L2));
        mismatchedGuard.setRoot(bytes16(uint128(1)), 1, "", "");

        bytes32 hWrong = _txHash(wrongSingletonSafe, address(target), 0, bumpData, Enum.Operation.Call);
        bytes memory sigsWrong = bytes.concat(_signEcdsa(wallets[0], hWrong), _signEcdsa(wallets[1], hWrong));
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.UnexpectedSingleton.selector, canonicalV130L2));
        _execSafeTx(wrongSingletonSafe, address(target), 0, bumpData, Enum.Operation.Call, sigsWrong);

        // Recovery via setGuard(0) exits checkAfterExecution early and unbricks the Safe
        _execTwoOwnerCall(
            wrongSingletonSafe,
            wallets,
            address(wrongSingletonSafe),
            abi.encodeCall(wrongSingletonSafe.setGuard, (address(0)))
        );
        assertEq(SafeLib.getGuard(wrongSingletonSafe), address(0));
    }

    function test_guardForNewerVersionDeploysBeforeSingletonMigration() public {
        // Deploy a v1.4.1 guard for a Safe that still runs the v1.3.0 singleton
        ISafe safe13 = _deploySafeProxy("v130_proxy", v130SafeL2, ownerAddrs, 2, address(0), bytes32(uint256(12)));
        PQGuardOnePointFourPointOne guard14 = _deployGuardV14(safe13, bytes32(uint256(12)));
        assertEq(guard14.keyChainId(), block.chainid);

        // While the Safe runs the v1.3.0 singleton, supportsInterface reverts for the Safe
        vm.prank(address(safe13));
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.UnexpectedSingleton.selector, v130SafeL2));
        guard14.supportsInterface(type(ITransactionGuard).interfaceId);

        // After the singleton slot points to v1.4.1, setGuard succeeds
        vm.store(address(safe13), bytes32(0), bytes32(uint256(uint160(v141SafeL2))));
        _installGuardAndHandler(safe13, guard14);
        assertEq(SafeLib.getGuard(safe13), address(guard14));
    }

    /// A signature of a signatory that is a contract must be valid under the paired handler exactly
    /// when it is valid under Safe's `CompatibilityFallbackHandler` of the same version.
    function test_contractSignatoryGetsTheDataThatSafesOwnHandlerPasses() public {
        Vm.Wallet memory contractKey = vm.createWallet("contract-signatory-key");
        address contractSignatory = address(new SimpleErc1271Signer(contractKey.addr));
        address[] memory signatories = new address[](2);
        signatories[0] = contractSignatory;
        signatories[1] = wallets[0].addr;

        ISafe safe13 =
            _deploySafeProxy("v130_proxy", v130SafeL2, signatories, 2, v130CompatFallback, bytes32(uint256(14)));
        PQGuardBase guard13 = _deployGuardV13(safe13, SAFE_SINGLETON_FACTORY, bytes32(uint256(14)));
        ISafe safe14 =
            _deploySafeProxy("v141_proxy", v141SafeL2, signatories, 2, v141CompatFallback, bytes32(uint256(15)));
        PQGuardBase guard14 = _deployGuardV14(safe14, bytes32(uint256(15)));

        bytes32 appDigest = keccak256("message-for-a-contract-signatory");
        bytes memory message = abi.encode(appDigest);
        // `SimpleErc1271Signer` approves the hash of the bytes that the Safe passes to it. Safe
        // v1.3.0's handler passes the message, and Safe v1.4.1's passes the `SafeMessage` preimage.
        bytes32 messageHash13 = SafeLib.getMessageHash(safe13, message);
        bytes32 messageHash14 = SafeLib.getMessageHash(safe14, message);
        bytes memory approvesMessage13 =
            _signWithContractSignatory(contractSignatory, contractKey, keccak256(message), messageHash13);
        bytes memory approvesPreimage13 =
            _signWithContractSignatory(contractSignatory, contractKey, messageHash13, messageHash13);
        bytes memory approvesMessage14 =
            _signWithContractSignatory(contractSignatory, contractKey, keccak256(message), messageHash14);
        bytes memory approvesPreimage14 =
            _signWithContractSignatory(contractSignatory, contractKey, messageHash14, messageHash14);

        // Under Safe's own handlers
        _assertOnlyFirstIsValid(safe13, appDigest, approvesMessage13, approvesPreimage13);
        _assertOnlyFirstIsValid(safe14, appDigest, approvesPreimage14, approvesMessage14);

        // Under the paired handlers
        _installGuardAndHandler(safe13, guard13);
        _installGuardAndHandler(safe14, guard14);
        _assertOnlyFirstIsValid(safe13, appDigest, approvesMessage13, approvesPreimage13);
        _assertOnlyFirstIsValid(safe14, appDigest, approvesPreimage14, approvesMessage14);
    }

    /// Safe signatures of `messageHash` by `wallets[0]` and of `contractDigest` by `contractSignatory`.
    function _signWithContractSignatory(
        address contractSignatory,
        Vm.Wallet memory contractKey,
        bytes32 contractDigest,
        bytes32 messageHash
    ) internal view returns (bytes memory) {
        bytes memory contractPart = _signContractHeader(contractSignatory, 130);
        bytes memory ecdsaPart = _signEcdsa(wallets[0], messageHash);
        bytes memory contractSignature = _signEcdsa(contractKey, contractDigest);
        return bytes.concat(
            contractSignatory < wallets[0].addr ? contractPart : ecdsaPart,
            contractSignatory < wallets[0].addr ? ecdsaPart : contractPart,
            bytes32(contractSignature.length),
            contractSignature
        );
    }

    function _assertOnlyFirstIsValid(ISafe safe, bytes32 appDigest, bytes memory valid, bytes memory invalid) internal {
        assertEq(ISignatureValidator(address(safe)).isValidSignature(appDigest, valid), bytes4(0x1626ba7e));
        assertEq(ILegacyErc1271(address(safe)).isValidSignature(abi.encode(appDigest), valid), bytes4(0x20c13b0b));
        vm.expectRevert(bytes("GS024"));
        ISignatureValidator(address(safe)).isValidSignature(appDigest, invalid);
        vm.expectRevert(bytes("GS024"));
        ILegacyErc1271(address(safe)).isValidSignature(abi.encode(appDigest), invalid);
    }

    /// `simulate` through a Safe must give the same bytes under the paired handler as under Safe's
    /// `CompatibilityFallbackHandler` of the same version.
    function test_simulateGivesTheResultOfSafesOwnHandler() public {
        ISafe[3] memory safes = [
            _deploySafeProxy("v130_proxy", v130SafeL2, ownerAddrs, 2, v130CompatFallback, bytes32(uint256(16))),
            _deploySafeProxy("v141_proxy", v141SafeL2, ownerAddrs, 2, v141CompatFallback, bytes32(uint256(17))),
            _deploySafeProxy("v150_proxy", v150SafeL2, ownerAddrs, 2, v150CompatFallback, bytes32(uint256(18)))
        ];
        PQGuardBase[3] memory guards = [
            PQGuardBase(_deployGuardV13(safes[0], SAFE_SINGLETON_FACTORY, bytes32(uint256(16)))),
            PQGuardBase(_deployGuardV14(safes[1], bytes32(uint256(17)))),
            PQGuardBase(_deployGuardV15(safes[2], bytes32(uint256(18))))
        ];
        address target = address(new RawOutcome());
        uint256[6] memory lengths = [uint256(0), 1, 31, 32, 33, 100];

        for (uint256 version; version < 3; ++version) {
            bytes[12] memory calls;
            bool[12] memory succeeded;
            bytes[12] memory results;
            for (uint256 i; i < 12; ++i) {
                bytes memory data = new bytes(lengths[i / 2]);
                for (uint256 j; j < data.length; ++j) {
                    data[j] = bytes1(uint8(j + 1));
                }
                calls[i] =
                    abi.encodeCall(ISimulate.simulate, (target, abi.encodeCall(RawOutcome.give, (data, i % 2 == 1))));
                (succeeded[i], results[i]) = address(safes[version]).call(calls[i]);
                assertEq(succeeded[i], i % 2 == 0);
            }

            _installGuardAndHandler(safes[version], guards[version]);
            for (uint256 i; i < 12; ++i) {
                (bool success, bytes memory result) = address(safes[version]).call(calls[i]);
                assertEq(success, succeeded[i]);
                bytes memory expected = results[i];
                if (version == 2 && !success) {
                    // Safe v1.5.0's handler appends 32 bytes of leftover memory to the revert data
                    // of the delegate call. The paired handler does not.
                    assertEq(expected.length, result.length + 32);
                    assembly ("memory-safe") {
                        mstore(expected, mload(result))
                    }
                }
                assertEq(result, expected);
            }
        }
    }

    function test_legacyHandlerRejectsValidationWhileItIsAnOwner() public {
        ISafe safe14 = _deploySafeProxy("v141_proxy", v141SafeL2, ownerAddrs, 2, address(0), bytes32(uint256(13)));
        PQGuardOnePointFourPointOne guard14 = _deployGuardV14(safe14, bytes32(uint256(13)));
        _installGuardAndHandler(safe14, guard14);
        address handler = guard14.fallbackHandler();
        vm.prank(address(safe14));
        safe14.addOwnerWithThreshold(handler, 2);

        // Safe v1.4.1 accepts a v == 1 signature from the caller of checkSignatures. The handler
        // is that caller, so one real owner signature would otherwise satisfy a threshold of 2.
        bytes32 appDigest = keccak256("handler-as-owner");
        bytes32 msgHash = SafeLib.getMessageHash(safe14, abi.encode(appDigest));
        bytes memory handlerSig = _signApprovedHash(handler);
        bytes memory ownerSig = _signEcdsa(wallets[0], msgHash);
        bytes memory sigs =
            handler < wallets[0].addr ? bytes.concat(handlerSig, ownerSig) : bytes.concat(ownerSig, handlerSig);
        vm.expectRevert(PQFallbackHandlerBase.FallbackHandlerIsOwner.selector);
        ISignatureValidator(address(safe14)).isValidSignature(appDigest, sigs);
    }

    function test_rejectsWrongFactoryAndWrongVersionAndCompatFallback() public {
        ISafe safe15 =
            _deploySafeProxy("v150_proxy", v150SafeL2, ownerAddrs, 2, v150CompatFallback, bytes32(uint256(10)));

        // Direct deployment (not via canonical CREATE2 factory) must revert
        vm.expectRevert(PQGuardBase.UnsupportedSafeDeployment.selector);
        new PQGuardOnePointFive(safe15);

        // Deploying through a supported factory with no v1.5.0 singleton deployed on-chain reverts
        bytes memory missingSingletonInit = bytes.concat(type(PQGuardOnePointFive).creationCode, abi.encode(safe15));
        (bool missingOk,) = NICKS_FACTORY.call(bytes.concat(bytes32(uint256(10)), missingSingletonInit));
        assertFalse(missingOk);

        // Deploying v1.4.1 Guard for a v1.5.0 Safe must fail (proxy codehash mismatch)
        bytes memory badVersionInit = bytes.concat(type(PQGuardOnePointFourPointOne).creationCode, abi.encode(safe15));
        (bool ok,) = SAFE_SINGLETON_FACTORY.call(bytes.concat(bytes32(uint256(10)), badVersionInit));
        assertFalse(ok);

        // CompatibilityFallbackHandler is rejected during setGuard because it bypasses PQ on ERC-1271.
        // Safe forwards the guard's revert data.
        PQGuardOnePointFive guard15 = _deployGuardV15(safe15, bytes32(uint256(11)));
        vm.prank(address(safe15));
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.IncorrectFallbackHandler.selector, v150CompatFallback));
        safe15.setGuard(address(guard15));

        // Switching to the paired PQFallbackHandler allows setGuard to succeed
        _installGuardAndHandler(safe15, guard15);

        // Attempting to switch back to CompatibilityFallbackHandler in a Safe tx fails checkAfterExecution
        bytes memory data = abi.encodeCall(safe15.setFallbackHandler, (v150CompatFallback));
        bytes32 h = _txHash(safe15, address(safe15), 0, data, Enum.Operation.Call);
        bytes memory sigs = bytes.concat(_signEcdsa(wallets[0], h), _signEcdsa(wallets[1], h));
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.IncorrectFallbackHandler.selector, v150CompatFallback));
        _execSafeTx(safe15, address(safe15), 0, data, Enum.Operation.Call, sigs);
    }

    function test_setRootAccessControlMonotonicEpochAndContractRejection() public {
        ISafe safe15 = _deploySafeProxy("v150_proxy", v150SafeL2, ownerAddrs, 2, address(0), bytes32(uint256(20)));
        PQGuardOnePointFive guard = _deployGuardV15(safe15, bytes32(uint256(20)));
        address handler = guard.fallbackHandler();

        bytes16 root1 = bytes16(keccak256("root1"));
        bytes16 root2 = bytes16(keccak256("root2"));
        bytes16 root3 = bytes16(keccak256("root3"));
        bytes memory dummySig = new bytes(1716);

        // External attacker cannot reach setRoot through Safe's fallback handler
        vm.prank(address(safe15));
        safe15.setFallbackHandler(handler);
        (bool fallbackCallOk,) = address(safe15).call(abi.encodeCall(PQGuardBase.setRoot, (root1, 1, "", "")));
        assertFalse(fallbackCallOk);

        // Calling setRoot before guard installation reverts GuardNotInstalled
        vm.prank(wallets[0].addr);
        vm.expectRevert(PQGuardBase.GuardNotInstalled.selector);
        guard.setRoot(root1, 1, "", "");

        // Install guard
        vm.prank(address(safe15));
        safe15.setGuard(address(guard));

        // Safe itself calling setRoot reverts PermissionDenied (Safe is not an owner of itself)
        vm.prank(address(safe15));
        vm.expectRevert(PQGuardBase.PermissionDenied.selector);
        guard.setRoot(root1, 1, "", "");

        // Non-owner EOA calling setRoot reverts PermissionDenied
        address nonOwner = makeAddr("non-owner");
        vm.prank(nonOwner);
        vm.expectRevert(PQGuardBase.PermissionDenied.selector);
        guard.setRoot(root1, 1, "", "");

        // Real contract that IS a Safe owner calling setRoot reverts ContractSignerNotAllowed
        SimpleErc1271Signer realContract = new SimpleErc1271Signer(wallets[0].addr);
        vm.prank(address(safe15));
        safe15.addOwnerWithThreshold(address(realContract), 2);
        vm.prank(address(realContract));
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.ContractSignerNotAllowed.selector, address(realContract)));
        guard.setRoot(root1, 1, "", "");

        // EIP-7702 delegated EOA (0xef0100 || target) passes _isContract and reaches signature verification
        AlwaysValidErc1271 delegateTarget = new AlwaysValidErc1271();
        vm.etch(wallets[1].addr, abi.encodePacked(hex"ef0100", address(delegateTarget)));
        bytes32 w1Digest = guard.setRootDigest(wallets[1].addr, bytes16(0), 0, root1, 1);
        vm.prank(wallets[1].addr);
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.InvalidPqSignature.selector, wallets[1].addr, w1Digest));
        guard.setRoot(root1, 1, "", "");

        // Any other 0xef-prefixed bytecode also fails closed as non-contract
        vm.etch(wallets[2].addr, hex"ef02");
        bytes32 w2Digest = guard.setRootDigest(wallets[2].addr, bytes16(0), 0, root1, 1);
        vm.prank(wallets[2].addr);
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.InvalidPqSignature.selector, wallets[2].addr, w2Digest));
        guard.setRoot(root1, 1, "", "");

        // Clearing when no root is set reverts RootNotSet (even with nonzero epoch or non-empty signatures)
        vm.prank(wallets[0].addr);
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.RootNotSet.selector, wallets[0].addr));
        guard.setRoot(bytes16(0), 0, "", "");

        vm.prank(wallets[0].addr);
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.RootNotSet.selector, wallets[0].addr));
        guard.setRoot(bytes16(0), 1, hex"01", hex"02");

        // Invalid epochs on initial enrollment (0, +2) revert InvalidEpoch
        vm.prank(wallets[0].addr);
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.InvalidEpoch.selector, wallets[0].addr, 0, 0));
        guard.setRoot(root1, 0, "", "");

        vm.prank(wallets[0].addr);
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.InvalidEpoch.selector, wallets[0].addr, 0, 2));
        guard.setRoot(root1, 2, "", "");

        // Non-empty currentRootSignature when enrolling reverts UnexpectedSignature before verification
        vm.prank(wallets[0].addr);
        vm.expectRevert(PQGuardBase.UnexpectedSignature.selector);
        guard.setRoot(root1, 1, "", hex"01");

        // Empty or invalid newRootSignature on enroll reverts InvalidPqSignature
        bytes32 enrollDigest = guard.setRootDigest(wallets[0].addr, bytes16(0), 0, root1, 1);
        vm.prank(wallets[0].addr);
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.InvalidPqSignature.selector, wallets[0].addr, enrollDigest));
        guard.setRoot(root1, 1, "", "");

        vm.prank(wallets[0].addr);
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.InvalidPqSignature.selector, wallets[0].addr, enrollDigest));
        guard.setRoot(root1, 1, dummySig, "");

        // Seed active root at epoch 1 to exercise rotation and clearing checks
        _seedSignerKey(guard, wallets[0].addr, root1, 1);

        // Replaying currentEpoch or skipping ahead (+2, uint32.max) reverts InvalidEpoch
        vm.prank(wallets[0].addr);
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.InvalidEpoch.selector, wallets[0].addr, 1, 1));
        guard.setRoot(root2, 1, "", "");

        vm.prank(wallets[0].addr);
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.InvalidEpoch.selector, wallets[0].addr, 1, 3));
        guard.setRoot(root2, 3, "", "");

        vm.prank(wallets[0].addr);
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.InvalidEpoch.selector, wallets[0].addr, 1, type(uint32).max));
        guard.setRoot(root2, type(uint32).max, "", "");

        // Clearing with nonzero epoch reverts InvalidEpoch
        vm.prank(wallets[0].addr);
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.InvalidEpoch.selector, wallets[0].addr, 1, 2));
        guard.setRoot(bytes16(0), 2, "", "");

        // Non-empty newRootSignature when clearing reverts UnexpectedSignature before verification
        vm.prank(wallets[0].addr);
        vm.expectRevert(PQGuardBase.UnexpectedSignature.selector);
        guard.setRoot(bytes16(0), 0, hex"01", "");

        // Empty or invalid currentRootSignature on rotate reverts InvalidPqSignature
        bytes32 rotateDigest = guard.setRootDigest(wallets[0].addr, root1, 1, root2, 2);
        vm.prank(wallets[0].addr);
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.InvalidPqSignature.selector, wallets[0].addr, rotateDigest));
        guard.setRoot(root2, 2, "", "");

        vm.prank(wallets[0].addr);
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.InvalidPqSignature.selector, wallets[0].addr, rotateDigest));
        guard.setRoot(root2, 2, dummySig, dummySig);

        // Empty or invalid currentRootSignature on clear reverts InvalidPqSignature
        bytes32 clearDigest = guard.setRootDigest(wallets[0].addr, root1, 1, bytes16(0), 0);
        vm.prank(wallets[0].addr);
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.InvalidPqSignature.selector, wallets[0].addr, clearDigest));
        guard.setRoot(bytes16(0), 0, "", "");

        vm.prank(wallets[0].addr);
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.InvalidPqSignature.selector, wallets[0].addr, clearDigest));
        guard.setRoot(bytes16(0), 0, "", dummySig);

        // Cleared key preserves high-water epoch 1: clearing again reverts RootNotSet, re-enrolling at
        // epoch 1 reverts InvalidEpoch, and non-empty currentRootSignature reverts UnexpectedSignature
        _seedSignerKey(guard, wallets[0].addr, bytes16(0), 1);

        vm.prank(wallets[0].addr);
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.RootNotSet.selector, wallets[0].addr));
        guard.setRoot(bytes16(0), 0, "", "");

        vm.prank(wallets[0].addr);
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.InvalidEpoch.selector, wallets[0].addr, 1, 1));
        guard.setRoot(root3, 1, "", "");

        vm.prank(wallets[0].addr);
        vm.expectRevert(PQGuardBase.UnexpectedSignature.selector);
        guard.setRoot(root3, 2, "", hex"01");

        // At uint32.max, setting a nonzero root cannot wrap around to 0 or reuse uint32.max
        _seedSignerKey(guard, wallets[0].addr, root1, type(uint32).max);

        vm.prank(wallets[0].addr);
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.InvalidEpoch.selector, wallets[0].addr, type(uint32).max, 0));
        guard.setRoot(root2, 0, "", "");

        vm.prank(wallets[0].addr);
        vm.expectRevert(
            abi.encodeWithSelector(
                PQGuardBase.InvalidEpoch.selector, wallets[0].addr, type(uint32).max, type(uint32).max
            )
        );
        guard.setRoot(root2, type(uint32).max, "", "");

        // Clearing at uint32.max still passes epoch validation and reaches signature verification
        bytes32 maxClearDigest = guard.setRootDigest(wallets[0].addr, root1, type(uint32).max, bytes16(0), 0);
        vm.prank(wallets[0].addr);
        vm.expectRevert(
            abi.encodeWithSelector(PQGuardBase.InvalidPqSignature.selector, wallets[0].addr, maxClearDigest)
        );
        guard.setRoot(bytes16(0), 0, "", "");

        // Verify domainSeparator and setRootDigest match standard EIP-712 hashing using live block.chainid
        bytes32 domainTypehash =
            keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
        bytes32 setRootTypehash = keccak256(
            "SetRoot(address safe,address signer,bytes16 currentRoot,uint32 currentEpoch,bytes16 newRoot,uint32 expectedEpoch)"
        );
        bytes32 expectedStructHash = keccak256(
            abi.encode(setRootTypehash, address(safe15), wallets[0].addr, root1, uint32(7), root2, uint32(8))
        );
        bytes32 expectedDomain =
            keccak256(abi.encode(domainTypehash, keccak256("PQGuard"), keccak256("1"), block.chainid, address(guard)));
        assertEq(guard.domainSeparator(), expectedDomain);
        bytes32 expectedSetRootDigest = keccak256(abi.encodePacked(bytes2(0x1901), expectedDomain, expectedStructHash));
        assertEq(guard.setRootDigest(wallets[0].addr, root1, 7, root2, 8), expectedSetRootDigest);

        vm.chainId(type(uint64).max);
        bytes32 expectedForkDomain = keccak256(
            abi.encode(domainTypehash, keccak256("PQGuard"), keccak256("1"), uint256(type(uint64).max), address(guard))
        );
        assertEq(guard.domainSeparator(), expectedForkDomain);
        assertTrue(expectedForkDomain != expectedDomain);
        bytes32 expectedForkDigest = keccak256(abi.encodePacked(bytes2(0x1901), expectedForkDomain, expectedStructHash));
        assertEq(guard.setRootDigest(wallets[0].addr, root1, 7, root2, 8), expectedForkDigest);
        assertTrue(expectedForkDigest != expectedSetRootDigest);
    }

    function test_eip7702DelegatedEoaCannotBypassPqGuardViaV0() public {
        ISafe safe15 = _deploySafeProxy("v150_proxy", v150SafeL2, ownerAddrs, 2, address(0), bytes32(uint256(30)));
        PQGuardOnePointFive guard = _deployGuardV15(safe15, bytes32(uint256(30)));
        _installGuardAndHandler(safe15, guard);

        // Seed PQ root for wallets[0]
        _seedSignerKey(guard, wallets[0].addr, bytes16(keccak256("alice-pq-root")), 1);

        // Attacker breaks wallets[0]'s ECDSA key and installs an EIP-7702 delegate returning ERC-1271 magic
        AlwaysValidErc1271 evilDelegate = new AlwaysValidErc1271();
        vm.etch(wallets[0].addr, abi.encodePacked(hex"ef0100", address(evilDelegate)));

        // Attacker submits v == 0 for wallets[0] (passes Safe.checkSignatures) and ECDSA for wallets[1] (zero root)
        CallTarget target = new CallTarget();
        bytes memory data = abi.encodeCall(CallTarget.bump, ());
        bytes32 h = _txHash(safe15, address(target), 0, data, Enum.Operation.Call);

        bytes memory sigs =
            bytes.concat(_signContractHeader(wallets[0].addr, 130), _signEcdsa(wallets[1], h), abi.encode(uint256(0)));

        // Safe accepts v == 0 via the 7702 delegate, but PQGuard still demands wallets[0]'s PQ signature
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.InvalidSignatureLength.selector, 162, 162 + 1716));
        _execSafeTx(safe15, address(target), 0, data, Enum.Operation.Call, sigs);
    }

    function test_counterfactualContractDeployedAfterSetRootSkipsPq() public {
        bytes memory contractInit = bytes.concat(type(SimpleErc1271Signer).creationCode, abi.encode(wallets[0].addr));
        bytes32 salt = bytes32(uint256(42));
        address cfContract = address(
            uint160(
                uint256(
                    keccak256(
                        bytes.concat(bytes1(0xff), bytes20(SAFE_SINGLETON_FACTORY), salt, keccak256(contractInit))
                    )
                )
            )
        );
        assertEq(cfContract.code.length, 0);

        address[] memory cfOwners = new address[](2);
        bool cfFirst = cfContract < wallets[0].addr;
        cfOwners[0] = cfFirst ? cfContract : wallets[0].addr;
        cfOwners[1] = cfFirst ? wallets[0].addr : cfContract;

        ISafe safe15 = _deploySafeProxy("v150_proxy", v150SafeL2, cfOwners, 2, address(0), bytes32(uint256(40)));
        PQGuardOnePointFive guard = _deployGuardV15(safe15, bytes32(uint256(40)));
        _installGuardAndHandler(safe15, guard);

        // Seed a PQ root while cfContract is still undeployed
        _seedSignerKey(guard, cfContract, bytes16(keccak256("accidental")), 1);

        // Deploy cfContract at its counterfactual address
        address deployed = _deployViaFactory(SAFE_SINGLETON_FACTORY, salt, contractInit);
        assertEq(deployed, cfContract);

        // cfContract signs via v == 0 and wallets[0] (zero root) signs via ECDSA -> succeeds with 0 PQ sigs
        CallTarget target = new CallTarget();
        bytes memory data = abi.encodeCall(CallTarget.bump, ());
        bytes32 h = _txHash(safe15, address(target), 0, data, Enum.Operation.Call);
        bytes memory innerSig = _signEcdsa(wallets[0], h);
        bytes memory dynamicPayload = abi.encodePacked(uint256(innerSig.length), innerSig);

        bytes memory sigs = cfFirst
            ? bytes.concat(_signContractHeader(cfContract, 130), _signEcdsa(wallets[0], h), dynamicPayload)
            : bytes.concat(_signEcdsa(wallets[0], h), _signContractHeader(cfContract, 130), dynamicPayload);

        assertTrue(_execSafeTx(safe15, address(target), 0, data, Enum.Operation.Call, sigs));
        assertEq(target.count(), 1);
    }

    function test_v15ModuleExecutionRequiresNoSignatureAndUninstallSucceeds() public {
        ISafe safe15 = _deploySafeProxy("v150_proxy", v150SafeL2, ownerAddrs, 2, address(0), bytes32(uint256(50)));
        PQGuardOnePointFive guard = _deployGuardV15(safe15, bytes32(uint256(50)));
        _installGuardAndHandler(safe15, guard);

        _seedSignerKey(guard, wallets[0].addr, bytes16(keccak256("r0")), 1);
        _seedSignerKey(guard, wallets[1].addr, bytes16(keccak256("r1")), 1);
        _seedSignerKey(guard, wallets[2].addr, bytes16(keccak256("r2")), 1);

        vm.startPrank(address(safe15));
        TestModule module = new TestModule();
        safe15.enableModule(address(module));
        vm.stopPrank();

        CallTarget target = new CallTarget();
        assertTrue(module.exec(safe15, address(target), 0, abi.encodeCall(CallTarget.bump, ())));
        assertEq(target.count(), 1);

        // Zero-root owners can uninstall the guard cleanly
        ISafe safe15b = _deploySafeProxy("v150_proxy", v150SafeL2, ownerAddrs, 2, address(0), bytes32(uint256(51)));
        PQGuardOnePointFive guardB = _deployGuardV15(safe15b, bytes32(uint256(51)));
        vm.prank(address(safe15b));
        safe15b.setGuard(address(guardB));

        bytes memory uninstallData = abi.encodeCall(safe15b.setGuard, (address(0)));
        bytes32 h = _txHash(safe15b, address(safe15b), 0, uninstallData, Enum.Operation.Call);
        bytes memory sigs = bytes.concat(_signEcdsa(wallets[0], h), _signEcdsa(wallets[1], h));
        assertTrue(_execSafeTx(safe15b, address(safe15b), 0, uninstallData, Enum.Operation.Call, sigs));
        assertEq(SafeLib.getGuard(safe15b), address(0));
    }

    function test_erc1271SignedMessagesAndTokenCallbacksAcrossVersions() public {
        ISafe safe15 = _deploySafeProxy("v150_proxy", v150SafeL2, ownerAddrs, 2, address(0), bytes32(uint256(60)));
        PQGuardOnePointFive guard15 = _deployGuardV15(safe15, bytes32(uint256(60)));
        _installGuardAndHandler(safe15, guard15);

        // Token callbacks via Safe fallback
        assertEq(ITokenCallbacks(address(safe15)).onERC721Received(address(0), address(0), 1, ""), bytes4(0x150b7a02));
        assertEq(
            ITokenCallbacks(address(safe15)).onERC1155Received(address(0), address(0), 1, 1, ""), bytes4(0xf23a6e61)
        );

        // Sign a hash on-chain via SignMessageLib (DELEGATECALL inside execTransaction)
        bytes32 appDigest = keccak256("order-digest");
        bytes memory signCall = abi.encodeCall(ISignMessageLib.signMessage, (abi.encode(appDigest)));
        bytes32 txH = _txHash(safe15, v150SignMessageLib, 0, signCall, Enum.Operation.DelegateCall);
        bytes memory sigs = bytes.concat(_signEcdsa(wallets[0], txH), _signEcdsa(wallets[1], txH));
        assertTrue(_execSafeTx(safe15, v150SignMessageLib, 0, signCall, Enum.Operation.DelegateCall, sigs));

        // Empty signature validates against signedMessages
        assertEq(ISignatureValidator(address(safe15)).isValidSignature(appDigest, ""), bytes4(0x1626ba7e));

        // Once PQ root is set on wallets[0], ECDSA-only ERC-1271 signature fails
        _seedSignerKey(guard15, wallets[0].addr, bytes16(keccak256("pq-erc1271")), 1);
        bytes32 msgHash = SafeLib.getMessageHash(safe15, abi.encode(keccak256("other-digest")));
        bytes memory ecdsaOnly = bytes.concat(_signEcdsa(wallets[0], msgHash), _signEcdsa(wallets[1], msgHash));
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.InvalidSignatureLength.selector, 130, 130 + 1716));
        ISignatureValidator(address(safe15)).isValidSignature(keccak256("other-digest"), ecdsaOnly);

        // Legacy isValidSignature(bytes,bytes) must NOT exist on v1.5.0
        (bool legacyOk,) =
            address(safe15).staticcall(abi.encodeCall(ILegacyErc1271.isValidSignature, (bytes("hello"), "")));
        assertFalse(legacyOk);

        // Legacy isValidSignature(bytes,bytes) DOES work on v1.3.0 and v1.4.1
        ISafe safe14 = _deploySafeProxy("v141_proxy", v141SafeL2, ownerAddrs, 2, address(0), bytes32(uint256(61)));
        PQGuardOnePointFourPointOne guard14 = _deployGuardV14(safe14, bytes32(uint256(61)));
        _installGuardAndHandler(safe14, guard14);

        bytes memory rawMsg = bytes("hello-safe-1.4");
        bytes32 msg14Hash = SafeLib.getMessageHash(safe14, rawMsg);
        bytes memory sigs14 = bytes.concat(_signEcdsa(wallets[0], msg14Hash), _signEcdsa(wallets[1], msg14Hash));
        assertEq(ILegacyErc1271(address(safe14)).isValidSignature(rawMsg, sigs14), bytes4(0x20c13b0b));

        // Both modern and legacy ERC-1271 work on Safe v1.3.0
        ISafe safe13 = _deploySafeProxy("v130_proxy", v130SafeL2, ownerAddrs, 2, address(0), bytes32(uint256(62)));
        _installGuardV13(safe13, SAFE_SINGLETON_FACTORY, bytes32(uint256(62)), wallets);

        bytes32 msg13Hash = SafeLib.getMessageHash(safe13, abi.encode(appDigest));
        bytes memory sigs13 = bytes.concat(_signEcdsa(wallets[0], msg13Hash), _signEcdsa(wallets[1], msg13Hash));
        assertEq(ISignatureValidator(address(safe13)).isValidSignature(appDigest, sigs13), bytes4(0x1626ba7e));

        bytes memory rawMsg13 = bytes("hello-safe-1.3");
        bytes32 raw13Hash = SafeLib.getMessageHash(safe13, rawMsg13);
        bytes memory rawSigs13 = bytes.concat(_signEcdsa(wallets[0], raw13Hash), _signEcdsa(wallets[1], raw13Hash));
        assertEq(ILegacyErc1271(address(safe13)).isValidSignature(rawMsg13, rawSigs13), bytes4(0x20c13b0b));
    }

    function test_signatureEdgeCases() public {
        ISafe safe15 = _deploySafeProxy("v150_proxy", v150SafeL2, ownerAddrs, 2, address(0), bytes32(uint256(70)));
        PQGuardOnePointFive guard = _deployGuardV15(safe15, bytes32(uint256(70)));
        _installGuardAndHandler(safe15, guard);

        _seedSignerKey(guard, wallets[0].addr, bytes16(keccak256("edge-root")), 1);

        bytes32 digest = keccak256("edge-digest");

        // A v == 0 payload offset of type(uint256).max reverts with the custom error, not a panic
        bytes memory badOffset =
            bytes.concat(_signContractHeader(wallets[0].addr, type(uint256).max), _signEcdsa(wallets[1], digest));
        vm.expectRevert(
            abi.encodeWithSelector(PQGuardBase.InvalidContractSignature.selector, wallets[0].addr, type(uint256).max)
        );
        guard.verifySignatures(digest, badOffset);

        // A v == 0 payload offset inside the static parts is rejected
        bytes memory insideStatic =
            bytes.concat(_signContractHeader(wallets[0].addr, 129), _signEcdsa(wallets[1], digest), new bytes(64));
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.InvalidContractSignature.selector, wallets[0].addr, 129));
        guard.verifySignatures(digest, insideStatic);

        // A v == 0 payload length of type(uint256).max reverts with the custom error, not a panic
        bytes memory badLen = bytes.concat(
            _signContractHeader(wallets[0].addr, 130), _signEcdsa(wallets[1], digest), abi.encode(type(uint256).max)
        );
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.InvalidContractSignature.selector, wallets[0].addr, 130));
        guard.verifySignatures(digest, badLen);

        // Signatories must ascend strictly, and a signature that recovers no address is rejected
        bytes memory sig0 = _signEcdsa(wallets[1], digest);
        bytes memory sig1 = _signEcdsa(wallets[2], digest);
        guard.verifySignatures(digest, bytes.concat(sig0, sig1));
        vm.expectRevert(
            abi.encodeWithSelector(PQGuardBase.InvalidSignatureOrder.selector, wallets[2].addr, wallets[1].addr)
        );
        guard.verifySignatures(digest, bytes.concat(sig1, sig0));
        vm.expectRevert(
            abi.encodeWithSelector(PQGuardBase.InvalidSignatureOrder.selector, wallets[1].addr, wallets[1].addr)
        );
        guard.verifySignatures(digest, bytes.concat(sig0, sig0));
        bytes memory unrecoverable = abi.encodePacked(bytes32(0), bytes32(0), uint8(27));
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.InvalidSignatureOrder.selector, address(0), address(0)));
        guard.verifySignatures(digest, bytes.concat(sig0, unrecoverable));
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.InvalidSignatureOrder.selector, address(0), wallets[1].addr));
        guard.verifySignatures(digest, bytes.concat(unrecoverable, sig0));

        // Fewer bytes than the static parts need
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.InvalidSignatureLength.selector, 129, 130));
        guard.verifySignatures(digest, new bytes(129));

        // Dirty upper 96 bits in FALLBACK_HANDLER_STORAGE_SLOT are rejected by abi.decode
        bytes32 dirtySlot = bytes32((uint256(1) << 224) | uint256(uint160(guard.fallbackHandler())));
        vm.store(address(safe15), bytes32(StorageSlot.unwrap(SafeLib.FALLBACK_HANDLER_STORAGE_SLOT)), dirtySlot);
        vm.prank(address(safe15));
        vm.expectRevert();
        guard.supportsInterface(type(ITransactionGuard).interfaceId);
    }
}
