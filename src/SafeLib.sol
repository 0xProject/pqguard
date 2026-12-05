// SPDX-License-Identifier: MIT
pragma solidity =0.8.39;

import {ISafe} from "@safe/interfaces/ISafe.sol";
import {Enum} from "@safe/libraries/Enum.sol";

/// @notice Unstructured storage slot number inside a Safe proxy.
type StorageSlot is uint256;

/// @notice Safe v1.3.0 and v1.4.1 signature check interface taking `(dataHash, data, signatures)`.
interface ISafeLegacy {
    function checkSignatures(bytes32 dataHash, bytes memory data, bytes memory signatures) external view;
}

/// @notice Proxy accessor implemented directly by SafeProxy fallback bytecode (v1.1.1 through v1.5.0).
interface ISafeProxy {
    function masterCopy() external view returns (address);
}

/// @title SafeLib
/// @notice Pure-Solidity helpers mirroring Safe's EIP-712 hashing and unstructured storage accessors.
///
/// Why mirror Safe's hashing locally
/// ---------------------------------
/// Recomputing `domainSeparator`, `SafeTx` hashes, and `SafeMessage` hashes locally avoids extra
/// `STATICCALL` hops into the Safe proxy and remains identical across Safe v1.3.0, v1.4.1, and
/// v1.5.0. Safe stores its guard and fallback handler addresses in unstructured EIP-style slots
/// read via `StorageAccessible.getStorageAt`.
library SafeLib {
    /// @dev `keccak256("EIP712Domain(uint256 chainId,address verifyingContract)")`
    bytes32 internal constant DOMAIN_SEPARATOR_TYPEHASH =
        0x47e79534a245952e8b16893a336b85a3d9ea9fa8c573f3d803afb92a79469218;

    /// @dev `keccak256("SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)")`
    bytes32 internal constant SAFE_TRANSACTION_TYPEHASH =
        0xbb8310d486368db6bd6f849402fdd73ad53d316b5a4b2644ad6efe0f941286d8;

    /// @dev `keccak256("SafeMessage(bytes message)")`
    bytes32 internal constant SAFE_MESSAGE_TYPEHASH =
        0x60b3cbf8b4a223d68d641b3b6ddf9a298e7f33710cf3d3a9d1146b5a6150fbca;

    /// @dev `keccak256("guard_manager.guard.address")`
    StorageSlot internal constant GUARD_STORAGE_SLOT =
        StorageSlot.wrap(0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8);

    /// @dev `keccak256("fallback_manager.handler.address")`
    StorageSlot internal constant FALLBACK_HANDLER_STORAGE_SLOT =
        StorageSlot.wrap(0x6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b939918d5);

    function domainSeparator(ISafe safe) internal view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_SEPARATOR_TYPEHASH, block.chainid, safe));
    }

    function encodeTransactionData(
        ISafe safe,
        address to,
        uint256 value,
        bytes memory data,
        Enum.Operation operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        uint256 nonce
    ) internal view returns (bytes memory) {
        bytes32 safeTransactionHash = keccak256(
            abi.encode(
                SAFE_TRANSACTION_TYPEHASH,
                to,
                value,
                keccak256(data),
                operation,
                safeTxGas,
                baseGas,
                gasPrice,
                gasToken,
                refundReceiver,
                nonce
            )
        );
        return abi.encodePacked(bytes2(0x1901), domainSeparator(safe), safeTransactionHash);
    }

    function getTransactionHash(
        ISafe safe,
        address to,
        uint256 value,
        bytes memory data,
        Enum.Operation operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        uint256 nonce
    ) internal view returns (bytes32) {
        return keccak256(
            encodeTransactionData(
                safe, to, value, data, operation, safeTxGas, baseGas, gasPrice, gasToken, refundReceiver, nonce
            )
        );
    }

    function encodeMessageData(ISafe safe, bytes memory message) internal view returns (bytes memory) {
        bytes32 safeMessageHash = keccak256(abi.encode(SAFE_MESSAGE_TYPEHASH, keccak256(message)));
        return abi.encodePacked(bytes2(0x1901), domainSeparator(safe), safeMessageHash);
    }

    function getMessageHash(ISafe safe, bytes memory message) internal view returns (bytes32) {
        return keccak256(encodeMessageData(safe, message));
    }

    function readAddressSlot(ISafe safe, StorageSlot slot) internal view returns (address) {
        // The EVM uses the low 160 bits as the call target even if a migration left higher bits set.
        return address(uint160(abi.decode(safe.getStorageAt(StorageSlot.unwrap(slot), 1), (uint256))));
    }

    function getGuard(ISafe safe) internal view returns (address) {
        return readAddressSlot(safe, GUARD_STORAGE_SLOT);
    }

    function getFallback(ISafe safe) internal view returns (address) {
        return readAddressSlot(safe, FALLBACK_HANDLER_STORAGE_SLOT);
    }

    function masterCopy(ISafe safe) internal view returns (address) {
        return ISafeProxy(address(safe)).masterCopy();
    }
}

/// @notice Minimal pure-Solidity contract whose creation code hash pins compilation to London EVM.
/// @dev Compiling for Shanghai or newer substitutes `PUSH0` (0x5f) for `PUSH1 0x00`, changing the
///      creation code hash and failing the Guard constructor check.
contract EvmVersionDummy {
    function dummy() external pure returns (uint256) {
        return 0;
    }
}
