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
import {SafeLib, StorageSlot} from "../src/SafeLib.sol";
import {
    AlwaysValidErc1271,
    CallTarget,
    ISignMessageLib,
    SafeTestBase,
    SimpleErc1271Signer,
    TestModule
} from "./SafeTestBase.sol";

interface ILegacyErc1271 {
    function isValidSignature(bytes calldata data, bytes calldata signature) external view returns (bytes4);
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

    function test_deployAndSanityChecks_v13_v14_v15() public {
        assertEq(type(IGuard).interfaceId, type(ITransactionGuard).interfaceId);

        // v1.3.0 L1 & L2 via Safe Singleton Factory, plus v1.3.0 canonical via Nick's factory
        ISafe safe13L1 = _deploySafeProxy("v130_proxy", v130SafeL1, ownerAddrs, 2, address(0), bytes32(uint256(1)));
        PQGuardOnePointThree guard13L1 =
            _installGuardV13(safe13L1, SAFE_SINGLETON_FACTORY, bytes32(uint256(1)), wallets);
        assertEq(address(guard13L1.safe()), address(safe13L1));

        // v1.3.0 guard omits IERC165 completely
        (bool hasErc165,) =
            address(guard13L1).staticcall(abi.encodeCall(IERC165.supportsInterface, (type(IERC165).interfaceId)));
        assertFalse(hasErc165);

        // Uninstalling and reinstalling v1.3.0 resumes enforcement instead of failing open
        _execTwoOwnerCall(
            safe13L1,
            wallets,
            address(guard13L1),
            abi.encodeCall(PQGuardBase.setRoot, (wallets[0].addr, bytes16(keccak256("v13-reinstall")), 1))
        );
        vm.prank(address(safe13L1));
        safe13L1.setGuard(address(0));
        vm.prank(address(safe13L1));
        safe13L1.setGuard(address(guard13L1));
        CallTarget target = new CallTarget();
        bytes memory bumpData = abi.encodeCall(CallTarget.bump, ());
        bytes32 hReinstall = _txHash(safe13L1, address(target), 0, bumpData, Enum.Operation.Call);
        bytes memory ecdsaOnly = bytes.concat(_signEcdsa(wallets[0], hReinstall), _signEcdsa(wallets[1], hReinstall));
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.InvalidSignatureLength.selector, 130, 130 + 1332));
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

        // Passing a v1.3.0 guard to Safe v1.4.1 setGuard reverts because v1.3.0 omits IERC165
        vm.prank(address(safe14L2));
        vm.expectRevert();
        safe14L2.setGuard(address(guard13L2));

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
        vm.prank(address(wallet));
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.IncorrectFallbackHandler.selector, v130CompatFallback));
        guard.setRoot(wallets[0].addr, bytes16(uint128(1)), 1);

        // Even after switching fallback handler, setRoot before setGuard reverts GuardNotInstalled
        _execTwoOwnerCall(
            wallet, wallets, address(wallet), abi.encodeCall(wallet.setFallbackHandler, (guard.fallbackHandler()))
        );
        vm.prank(address(wallet));
        vm.expectRevert(PQGuardBase.GuardNotInstalled.selector);
        guard.setRoot(wallets[0].addr, bytes16(uint128(1)), 1);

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
        vm.prank(address(wallet));
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.IncorrectFallbackHandler.selector, v130CompatFallback));
        guard.setRoot(wallets[0].addr, bytes16(uint128(1)), 1);

        // Owners can recover either by setting the paired handler or by clearing the guard
        _execTwoOwnerCall(
            wallet, wallets, address(wallet), abi.encodeCall(wallet.setFallbackHandler, (guard.fallbackHandler()))
        );
        _execTwoOwnerCall(
            wallet,
            wallets,
            address(guard),
            abi.encodeCall(PQGuardBase.setRoot, (wallets[0].addr, bytes16(uint128(1)), 1))
        );
        (bytes16 root, uint32 epoch) = guard.signerKey(wallets[0].addr);
        assertEq(root, bytes16(uint128(1)));
        assertEq(epoch, 1);

        // Unsupported singleton installed under v1.3.0 guard still lets owners recover via setGuard(0)
        address canonicalV130L2 = _deployViaFactory(NICKS_FACTORY, bytes32(0), _artifact("v130_safe_l2"));
        bytes memory proxyInit = bytes.concat(_artifact("v130_proxy"), abi.encode(canonicalV130L2));
        ISafe wrongSingletonSafe = ISafe(payable(_deployViaFactory(NICKS_FACTORY, bytes32(uint256(99)), proxyInit)));
        wrongSingletonSafe.setup(ownerAddrs, 2, address(0), "", address(0), address(0), 0, payable(address(0)));

        // Constructor defers masterCopy(), so deployment succeeds, while setRoot and normal txs reject the singleton
        PQGuardOnePointThree mismatchedGuard =
            _deployGuardV13(wrongSingletonSafe, SAFE_SINGLETON_FACTORY, bytes32(uint256(99)));
        _execTwoOwnerCall(
            wrongSingletonSafe,
            wallets,
            address(wrongSingletonSafe),
            abi.encodeCall(wrongSingletonSafe.setGuard, (address(mismatchedGuard)))
        );

        vm.prank(address(wrongSingletonSafe));
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.UnexpectedSingleton.selector, canonicalV130L2));
        mismatchedGuard.setRoot(wallets[0].addr, bytes16(uint128(1)), 1);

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

        // Deploying v1.3.0 on chainId >= 2^53 reverts in constructor
        vm.chainId(1 << 53);
        vm.prank(SAFE_SINGLETON_FACTORY);
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.ChainIdTooLarge.selector, uint256(1 << 53)));
        new PQGuardOnePointThree(wallet);
    }

    function test_deferredSingletonAndOwnerChecksSupportPreMigrationDeployment() public {
        // Pre-deploy a v1.4.1 guard for a Safe still running v1.3.0 before migrating its singleton
        ISafe safe13 = _deploySafeProxy("v130_proxy", v130SafeL2, ownerAddrs, 2, address(0), bytes32(uint256(12)));
        PQGuardOnePointFourPointOne guard14 = _deployGuardV14(safe13, bytes32(uint256(12)));

        // While still on v1.3.0 singleton, supportsInterface returns false
        vm.prank(address(safe13));
        assertFalse(guard14.supportsInterface(type(ITransactionGuard).interfaceId));

        // After migrating singleton slot to v1.4.1, setGuard succeeds
        vm.store(address(safe13), bytes32(0), bytes32(uint256(uint160(v141SafeL2))));
        _installGuardAndHandler(safe13, guard14);
        assertEq(SafeLib.getGuard(safe13), address(guard14));

        // If guard or handler is added as an owner, supportsInterface rejects installation
        ISafe safe15 = _deploySafeProxy("v150_proxy", v150SafeL2, ownerAddrs, 2, address(0), bytes32(uint256(13)));
        PQGuardOnePointFive guard15 = _deployGuardV15(safe15, bytes32(uint256(13)));
        vm.startPrank(address(safe15));
        safe15.addOwnerWithThreshold(guard15.fallbackHandler(), 2);
        assertFalse(guard15.supportsInterface(type(ITransactionGuard).interfaceId));
        vm.expectRevert(bytes("GS300"));
        safe15.setGuard(address(guard15));
        vm.stopPrank();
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

        // CompatibilityFallbackHandler is rejected during setGuard (GS300) because it bypasses PQ on ERC-1271
        PQGuardOnePointFive guard15 = _deployGuardV15(safe15, bytes32(uint256(11)));
        vm.prank(address(safe15));
        vm.expectRevert(bytes("GS300"));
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

        // Signer EOA cannot rotate their own root directly
        vm.prank(wallets[0].addr);
        vm.expectRevert(PQGuardBase.PermissionDenied.selector);
        guard.setRoot(wallets[0].addr, root1, 1);

        // External attacker cannot reach setRoot through Safe's fallback handler
        vm.prank(address(safe15));
        safe15.setFallbackHandler(handler);
        (bool fallbackCallOk,) = address(safe15).call(abi.encodeCall(PQGuardBase.setRoot, (wallets[0].addr, root1, 1)));
        assertFalse(fallbackCallOk);

        // Nonzero setRoot before guard installation reverts GuardNotInstalled
        vm.prank(address(safe15));
        vm.expectRevert(PQGuardBase.GuardNotInstalled.selector);
        guard.setRoot(wallets[0].addr, root1, 1);

        // Install guard before enrolling roots
        vm.prank(address(safe15));
        safe15.setGuard(address(guard));

        // Zero epoch with nonzero root reverts
        vm.prank(address(safe15));
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.InvalidEpoch.selector, wallets[0].addr, 0, 0));
        guard.setRoot(wallets[0].addr, root1, 0);

        // Valid setRoot emits both root and epoch
        vm.prank(address(safe15));
        vm.expectEmit(true, true, true, true, address(guard));
        emit PQGuardBase.RootUpdated(wallets[0].addr, root1, 1);
        guard.setRoot(wallets[0].addr, root1, 1);

        (bytes16 storedRoot, uint32 storedEpoch) = guard.signerKey(wallets[0].addr);
        assertEq(storedRoot, root1);
        assertEq(storedEpoch, 1);

        // Replaying epoch 1 reverts
        vm.prank(address(safe15));
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.InvalidEpoch.selector, wallets[0].addr, 1, 1));
        guard.setRoot(wallets[0].addr, root2, 1);

        // Skipping ahead (e.g. +2 or uint32.max) reverts to prevent epoch-exhaustion DoS
        vm.prank(address(safe15));
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.InvalidEpoch.selector, wallets[0].addr, 1, 3));
        guard.setRoot(wallets[0].addr, root2, 3);

        vm.prank(address(safe15));
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.InvalidEpoch.selector, wallets[0].addr, 1, type(uint32).max));
        guard.setRoot(wallets[0].addr, root2, type(uint32).max);

        // Clearing root with nonzero epoch reverts
        vm.prank(address(safe15));
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.InvalidEpoch.selector, wallets[0].addr, 1, 2));
        guard.setRoot(wallets[0].addr, bytes16(0), 2);

        // Clearing root with epoch 0 preserves high-water epoch 1
        vm.prank(address(safe15));
        vm.expectEmit(true, true, true, true, address(guard));
        emit PQGuardBase.RootUpdated(wallets[0].addr, bytes16(0), 1);
        guard.setRoot(wallets[0].addr, bytes16(0), 0);

        (storedRoot, storedEpoch) = guard.signerKey(wallets[0].addr);
        assertEq(storedRoot, bytes16(0));
        assertEq(storedEpoch, 1);

        // Re-enabling at epoch 1 still reverts; epoch 2 succeeds
        vm.prank(address(safe15));
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.InvalidEpoch.selector, wallets[0].addr, 1, 1));
        guard.setRoot(wallets[0].addr, root3, 1);

        vm.prank(address(safe15));
        guard.setRoot(wallets[0].addr, root3, 2);
        (storedRoot, storedEpoch) = guard.signerKey(wallets[0].addr);
        assertEq(storedRoot, root3);
        assertEq(storedEpoch, 2);

        // Real deployed contract is rejected in setRoot
        SimpleErc1271Signer realContract = new SimpleErc1271Signer(wallets[0].addr);
        vm.prank(address(safe15));
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.ContractSignerNotAllowed.selector, address(realContract)));
        guard.setRoot(address(realContract), root1, 1);

        // EIP-7702 delegated EOA (0xef0100 || target) IS allowed in setRoot
        AlwaysValidErc1271 delegateTarget = new AlwaysValidErc1271();
        vm.etch(wallets[1].addr, abi.encodePacked(hex"ef0100", address(delegateTarget)));
        vm.prank(address(safe15));
        guard.setRoot(wallets[1].addr, root1, 1);

        // Any other 0xef-prefixed bytecode also fails closed as non-contract
        vm.etch(wallets[2].addr, hex"ef02");
        vm.prank(address(safe15));
        guard.setRoot(wallets[2].addr, root1, 1);
    }

    function test_eip7702DelegatedEoaCannotBypassPqGuardViaV0() public {
        ISafe safe15 = _deploySafeProxy("v150_proxy", v150SafeL2, ownerAddrs, 2, address(0), bytes32(uint256(30)));
        PQGuardOnePointFive guard = _deployGuardV15(safe15, bytes32(uint256(30)));
        _installGuardAndHandler(safe15, guard);

        // Register PQ root for wallets[0]
        vm.prank(address(safe15));
        guard.setRoot(wallets[0].addr, bytes16(keccak256("alice-pq-root")), 1);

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
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.InvalidSignatureLength.selector, 162, 162 + 1332));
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

        // Set a PQ root while cfContract is still undeployed
        vm.prank(address(safe15));
        guard.setRoot(cfContract, bytes16(keccak256("accidental")), 1);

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

        vm.startPrank(address(safe15));
        guard.setRoot(wallets[0].addr, bytes16(keccak256("r0")), 1);
        guard.setRoot(wallets[1].addr, bytes16(keccak256("r1")), 1);
        guard.setRoot(wallets[2].addr, bytes16(keccak256("r2")), 1);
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
        vm.prank(address(safe15));
        guard15.setRoot(wallets[0].addr, bytes16(keccak256("pq-erc1271")), 1);
        bytes32 msgHash = SafeLib.getMessageHash(safe15, abi.encode(keccak256("other-digest")));
        bytes memory ecdsaOnly = bytes.concat(_signEcdsa(wallets[0], msgHash), _signEcdsa(wallets[1], msgHash));
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.InvalidSignatureLength.selector, 130, 130 + 1332));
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

    function test_signatureEdgeCasesAndChainIdBound() public {
        ISafe safe15 = _deploySafeProxy("v150_proxy", v150SafeL2, ownerAddrs, 2, address(0), bytes32(uint256(70)));
        PQGuardOnePointFive guard = _deployGuardV15(safe15, bytes32(uint256(70)));
        _installGuardAndHandler(safe15, guard);

        vm.prank(address(safe15));
        guard.setRoot(wallets[0].addr, bytes16(keccak256("edge-root")), 1);

        bytes32 digest = keccak256("edge-digest");

        // Adversarial v == 0 dynamic offset == type(uint256).max reverts cleanly without panic
        bytes memory badOffset =
            bytes.concat(_signContractHeader(wallets[0].addr, type(uint256).max), _signEcdsa(wallets[1], digest));
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.InvalidSignatureLength.selector, 130, type(uint256).max));
        guard.verifySignatures(digest, badOffset);

        // Adversarial v == 0 dynamic length == type(uint256).max reverts cleanly without panic
        bytes memory badLen = bytes.concat(
            _signContractHeader(wallets[0].addr, 130), _signEcdsa(wallets[1], digest), abi.encode(type(uint256).max)
        );
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.InvalidSignatureLength.selector, 0, type(uint256).max));
        guard.verifySignatures(digest, badLen);

        // Dirty upper 96 bits in FALLBACK_HANDLER_STORAGE_SLOT are rejected by abi.decode
        bytes32 dirtySlot = bytes32((uint256(1) << 224) | uint256(uint160(guard.fallbackHandler())));
        vm.store(address(safe15), bytes32(StorageSlot.unwrap(SafeLib.FALLBACK_HANDLER_STORAGE_SLOT)), dirtySlot);
        vm.prank(address(safe15));
        vm.expectRevert();
        guard.supportsInterface(type(ITransactionGuard).interfaceId);

        vm.chainId(1 << 53);
        vm.prank(SAFE_SINGLETON_FACTORY);
        vm.expectRevert(abi.encodeWithSelector(PQGuardBase.ChainIdTooLarge.selector, uint256(1 << 53)));
        new PQGuardOnePointFive(safe15);
    }
}
