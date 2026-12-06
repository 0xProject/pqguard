// SPDX-License-Identifier: MIT
pragma solidity =0.8.39;

import {Test} from "@forge-std/Test.sol";
import {Vm} from "@forge-std/Vm.sol";
import {ISafe} from "@safe/interfaces/ISafe.sol";
import {Enum} from "@safe/libraries/Enum.sol";
import {PQGuardBase, PQGuardOnePointFive, PQGuardOnePointFourPointOne, PQGuardOnePointThree} from "../src/PQGuard.sol";
import {SafeLib} from "../src/SafeLib.sol";

/// @notice Minimal ERC-1271 contract owner used in tests for real contract and EIP-7702 delegate scenarios.
contract SimpleErc1271Signer {
    address public immutable authorizedSigner;

    constructor(address _authorizedSigner) {
        authorizedSigner = _authorizedSigner;
    }

    function isValidSignature(bytes32 hash, bytes calldata sig) external view returns (bytes4) {
        if (sig.length != 65) return 0xffffffff;
        bytes32 r = bytes32(sig[0:32]);
        bytes32 s = bytes32(sig[32:64]);
        uint8 v = uint8(sig[64]);
        return ecrecover(hash, v, r, s) == authorizedSigner ? bytes4(0x1626ba7e) : bytes4(0xffffffff);
    }

    function isValidSignature(bytes calldata data, bytes calldata sig) external view returns (bytes4) {
        if (sig.length != 65) return 0xffffffff;
        bytes32 r = bytes32(sig[0:32]);
        bytes32 s = bytes32(sig[32:64]);
        uint8 v = uint8(sig[64]);
        return ecrecover(keccak256(data), v, r, s) == authorizedSigner ? bytes4(0x20c13b0b) : bytes4(0xffffffff);
    }
}

/// @notice Permissive ERC-1271 contract simulating an attacker's EIP-7702 delegate.
contract AlwaysValidErc1271 {
    function isValidSignature(bytes32, bytes calldata) external pure returns (bytes4) {
        return 0x1626ba7e;
    }

    function isValidSignature(bytes calldata, bytes calldata) external pure returns (bytes4) {
        return 0x20c13b0b;
    }
}

/// @notice Minimal Safe module exercising execTransactionFromModule on Safe v1.5.0.
contract TestModule {
    function exec(ISafe safe, address to, uint256 value, bytes calldata data) external returns (bool) {
        return safe.execTransactionFromModule(to, value, data, Enum.Operation.Call);
    }
}

/// @notice Target contract recording calls authorized by a Safe.
contract CallTarget {
    uint256 public count;

    function bump() external {
        ++count;
    }
}

/// @notice Delegate call target for `simulate`: returns `data` or reverts with it, as raw bytes.
contract RawOutcome {
    function give(bytes calldata data, bool fail) external pure {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            calldatacopy(ptr, data.offset, data.length)
            if fail { revert(ptr, data.length) }
            return(ptr, data.length)
        }
    }
}

interface ISignMessageLib {
    function signMessage(bytes calldata _data) external;
}

/// @notice Shared test harness deploying real Safe v1.3.0, v1.4.1, and v1.5.0 contracts via canonical CREATE2 factories.
abstract contract SafeTestBase is Test {
    address internal constant SAFE_SINGLETON_FACTORY = 0x914d7Fec6aaC8cd542e72Bca78B30650d45643d7;
    address internal constant NICKS_FACTORY = 0x4e59b44847b379578588920cA78FbF26c0B4956C;

    // Canonical EIP-2470 / Safe Singleton Factory runtime bytecode.
    bytes internal constant CREATE2_FACTORY_RUNTIME =
        hex"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3";

    string internal artifactsJson;

    address internal v130SafeL1;
    address internal v130SafeL2;
    address internal v130CompatFallback;
    address internal v141SafeL1;
    address internal v141SafeL2;
    address internal v141CompatFallback;
    address internal v150SafeL1;
    address internal v150SafeL2;
    address internal v150TokenCallback;
    address internal v150CompatFallback;
    address internal v150SignMessageLib;

    function _initSafeInfrastructure() internal {
        vm.etch(SAFE_SINGLETON_FACTORY, CREATE2_FACTORY_RUNTIME);
        vm.etch(NICKS_FACTORY, CREATE2_FACTORY_RUNTIME);

        artifactsJson = vm.readFile("test/fixtures/safe-artifacts.json");

        v130SafeL1 = _deployViaFactory(SAFE_SINGLETON_FACTORY, bytes32(0), _artifact("v130_safe"));
        v130SafeL2 = _deployViaFactory(SAFE_SINGLETON_FACTORY, bytes32(0), _artifact("v130_safe_l2"));
        v130CompatFallback = _deployViaFactory(SAFE_SINGLETON_FACTORY, bytes32(0), _artifact("v130_compat_fallback"));

        v141SafeL1 = _deployViaFactory(SAFE_SINGLETON_FACTORY, bytes32(0), _artifact("v141_safe"));
        v141SafeL2 = _deployViaFactory(SAFE_SINGLETON_FACTORY, bytes32(0), _artifact("v141_safe_l2"));
        v141CompatFallback = _deployViaFactory(SAFE_SINGLETON_FACTORY, bytes32(0), _artifact("v141_compat_fallback"));

        v150SafeL1 = _deployViaFactory(SAFE_SINGLETON_FACTORY, bytes32(0), _artifact("v150_safe"));
        v150SafeL2 = _deployViaFactory(SAFE_SINGLETON_FACTORY, bytes32(0), _artifact("v150_safe_l2"));
        v150TokenCallback = _deployViaFactory(SAFE_SINGLETON_FACTORY, bytes32(0), _artifact("v150_token_callback"));
        v150CompatFallback = _deployViaFactory(SAFE_SINGLETON_FACTORY, bytes32(0), _artifact("v150_compat_fallback"));
        v150SignMessageLib = _deployViaFactory(SAFE_SINGLETON_FACTORY, bytes32(0), _artifact("v150_sign_message_lib"));

        // Verify deployed singletons match Safe's official canonical addresses.
        assertEq(v130SafeL1, 0x69f4D1788e39c87893C980c06EdF4b7f686e2938);
        assertEq(v130SafeL2, 0xfb1bffC9d739B8D520DaF37dF666da4C687191EA);
        assertEq(v141SafeL1, 0x41675C099F32341bf84BFc5382aF534df5C7461a);
        assertEq(v141SafeL2, 0x29fcB43b46531BcA003ddC8FCB67FFE91900C762);
        assertEq(v150SafeL1, 0xFf51A5898e281Db6DfC7855790607438dF2ca44b);
        assertEq(v150SafeL2, 0xEdd160fEBBD92E350D4D398fb636302fccd67C7e);
        assertEq(v150TokenCallback, 0x54e86d004d71a8D2112ec75FaCE57D730b0433F3);
    }

    function _artifact(string memory key) internal view returns (bytes memory) {
        return vm.parseJsonBytes(artifactsJson, string.concat(".", key));
    }

    function _deployViaFactory(address factory, bytes32 salt, bytes memory creationCode) internal returns (address) {
        (bool ok, bytes memory ret) = factory.call(bytes.concat(salt, creationCode));
        require(ok && ret.length == 20, "CREATE2 factory deploy failed");
        return address(uint160(bytes20(ret)));
    }

    function _deploySafeProxy(
        string memory proxyKey,
        address singleton,
        address[] memory owners,
        uint256 threshold,
        address fallbackHandler,
        bytes32 salt
    ) internal returns (ISafe safe) {
        bytes memory proxyInit = bytes.concat(_artifact(proxyKey), abi.encode(singleton));
        safe = ISafe(payable(_deployViaFactory(SAFE_SINGLETON_FACTORY, salt, proxyInit)));
        safe.setup(owners, threshold, address(0), "", fallbackHandler, address(0), 0, payable(address(0)));
    }

    function _deployGuardV13(ISafe safe, address factory, bytes32 salt) internal returns (PQGuardOnePointThree) {
        bytes memory init = bytes.concat(type(PQGuardOnePointThree).creationCode, abi.encode(safe));
        return PQGuardOnePointThree(_deployViaFactory(factory, salt, init));
    }

    function _installGuardV13(ISafe safe, address factory, bytes32 salt, Vm.Wallet[] memory owners)
        internal
        returns (PQGuardOnePointThree guard)
    {
        guard = _deployGuardV13(safe, factory, salt);
        _execTwoOwnerCall(
            safe, owners, address(safe), abi.encodeCall(safe.setFallbackHandler, (guard.fallbackHandler()))
        );
        _execTwoOwnerCall(safe, owners, address(safe), abi.encodeCall(safe.setGuard, (address(guard))));
    }

    function _deployGuardV14(ISafe safe, bytes32 salt) internal returns (PQGuardOnePointFourPointOne) {
        bytes memory init = bytes.concat(type(PQGuardOnePointFourPointOne).creationCode, abi.encode(safe));
        return PQGuardOnePointFourPointOne(_deployViaFactory(SAFE_SINGLETON_FACTORY, salt, init));
    }

    function _deployGuardV15(ISafe safe, bytes32 salt) internal returns (PQGuardOnePointFive) {
        bytes memory init = bytes.concat(type(PQGuardOnePointFive).creationCode, abi.encode(safe));
        return PQGuardOnePointFive(_deployViaFactory(SAFE_SINGLETON_FACTORY, salt, init));
    }

    function _installGuardAndHandler(ISafe safe, PQGuardBase guard) internal {
        address handler = guard.fallbackHandler();
        vm.startPrank(address(safe));
        safe.setFallbackHandler(handler);
        safe.setGuard(address(guard));
        vm.stopPrank();
    }

    function _signEcdsa(Vm.Wallet memory wallet, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(wallet.privateKey, digest);
        return abi.encodePacked(r, s, v);
    }

    function _signEthSign(Vm.Wallet memory wallet, bytes32 digest) internal pure returns (bytes memory) {
        bytes32 ethHash = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", digest));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(wallet.privateKey, ethHash);
        return abi.encodePacked(r, s, uint8(v + 4));
    }

    function _signApprovedHash(address owner) internal pure returns (bytes memory) {
        return abi.encodePacked(bytes32(uint256(uint160(owner))), bytes32(0), uint8(1));
    }

    function _signContractHeader(address owner, uint256 dataOffset) internal pure returns (bytes memory) {
        return abi.encodePacked(bytes32(uint256(uint160(owner))), bytes32(dataOffset), uint8(0));
    }

    function _sortedWallets(uint256 count) internal returns (Vm.Wallet[] memory wallets) {
        wallets = new Vm.Wallet[](count);
        for (uint256 i; i < count; ++i) {
            wallets[i] = vm.createWallet(uint256(keccak256(abi.encode("pqguard-owner", i))));
        }
        for (uint256 i = 1; i < count; ++i) {
            for (uint256 j = i; j > 0; --j) {
                if (wallets[j - 1].addr > wallets[j].addr) {
                    Vm.Wallet memory tmp = wallets[j - 1];
                    wallets[j - 1] = wallets[j];
                    wallets[j] = tmp;
                }
            }
        }
    }

    function _execSafeTx(
        ISafe safe,
        address to,
        uint256 value,
        bytes memory data,
        Enum.Operation operation,
        bytes memory signatures
    ) internal returns (bool) {
        return safe.execTransaction(to, value, data, operation, 0, 0, 0, address(0), payable(address(0)), signatures);
    }

    function _execTwoOwnerCall(ISafe safe, Vm.Wallet[] memory owners, address to, bytes memory data) internal {
        bytes32 digest = _txHash(safe, to, 0, data, Enum.Operation.Call);
        bytes memory signatures = bytes.concat(_signEcdsa(owners[0], digest), _signEcdsa(owners[1], digest));
        assertTrue(_execSafeTx(safe, to, 0, data, Enum.Operation.Call, signatures));
    }

    function _txHash(ISafe safe, address to, uint256 value, bytes memory data, Enum.Operation operation)
        internal
        view
        returns (bytes32)
    {
        return SafeLib.getTransactionHash(
            safe, to, value, data, operation, 0, 0, 0, address(0), payable(address(0)), safe.nonce()
        );
    }
}
