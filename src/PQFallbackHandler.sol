// SPDX-License-Identifier: MIT
pragma solidity =0.8.39;

import {ISafe} from "@safe/interfaces/ISafe.sol";
import {TokenCallbackHandler} from "@safe/handler/TokenCallbackHandler.sol";
import {ISignatureValidator} from "@safe/interfaces/ISignatureValidator.sol";
import {SafeLib} from "./SafeLib.sol";

/// @notice Signature check of Safe v1.3.0 and v1.4.1, which takes `(dataHash, data, signatures)`.
///         The Safe passes `data` to each signatory that is a contract (`v == 0`).
interface ISafeLegacy {
    function checkSignatures(bytes32 dataHash, bytes memory data, bytes memory signatures) external view;
}

/// @notice Read-only verification entry point exposed by PQGuard to its paired fallback handler.
interface IPQGuardVerifier {
    function verifySignatures(bytes32 digest, bytes calldata signatures) external view;
}

/// @title PQFallbackHandlerBase
/// @notice Stateless ERC-1271 and token-callback fallback handler paired with one PQGuard.
///
/// Why this contract is separate from PQGuard
/// ------------------------------------------
/// Safe's `FallbackManager` forwards every unrecognized call sent to the Safe to the configured
/// fallback handler with `msg.sender == address(safe)` (appending the 20-byte original caller to
/// calldata). Keeping this handler separate from `PQGuard` ensures no external call through the
/// Safe's fallback can reach `onlySafe` guard hooks (`checkTransaction` and
/// `checkAfterExecution`), and keeps the guard's bytecode focused on signature verification. This
/// handler has no storage, and the only function of the guard that it calls is the read-only
/// `verifySignatures`.
///
/// ERC-1271 call flow
/// ------------------
///   Caller ──► Safe.isValidSignature(hash, sig)
///                 │  FallbackManager appends 20-byte Caller
///                 ▼
///              PQFallbackHandler.isValidSignature(hash, sig)   [requires msg.sender == safe]
///                 ├─ sig.length == 0 ─► require safe.signedMessages(messageHash) ≠ 0
///                 └─ sig.length ≠ 0  ─► safe.checkSignatures(...) + guard.verifySignatures(...)
///
/// Empty signatures support Safe's on-chain `SignMessageLib.signMessage` workflow. Because
/// `safe.signedMessages` is written only through `execTransaction` (which passes `PQGuard`), empty
/// signatures remain post-quantum protected while keeping standard Safe UI signing intact.
abstract contract PQFallbackHandlerBase is TokenCallbackHandler, ISignatureValidator {
    using SafeLib for ISafe;

    error PermissionDenied();
    error HashNotApproved(bytes32 messageHash);
    error FallbackHandlerIsOwner();

    ISafe public immutable safe;
    IPQGuardVerifier public immutable guard;

    constructor(ISafe safe_, IPQGuardVerifier guard_) {
        safe = safe_;
        guard = guard_;
    }

    modifier onlySafe() {
        _requireSafe();
        _;
    }

    function _requireSafe() private view {
        if (msg.sender != address(safe)) {
            revert PermissionDenied();
        }
    }

    /// @notice Returns the EIP-712 `SafeMessage` preimage for `targetSafe` and `message`.
    function encodeMessageDataForSafe(ISafe targetSafe, bytes memory message) public view returns (bytes memory) {
        return targetSafe.encodeMessageData(message);
    }

    /// @notice Returns the EIP-712 `SafeMessage` hash for `targetSafe` and `message`.
    function getMessageHashForSafe(ISafe targetSafe, bytes memory message) public view returns (bytes32) {
        return targetSafe.getMessageHash(message);
    }

    /// @notice Returns the EIP-712 `SafeMessage` hash for the bound Safe.
    function getMessageHash(bytes memory message) public view returns (bytes32) {
        return safe.getMessageHash(message);
    }

    /// @notice Makes the calling Safe perform a delegate call to `targetContract` with
    ///         `calldataPayload` that has no lasting effect. Returns the data that the delegate
    ///         call returned, or reverts with its revert data.
    /// @dev The same interface as `simulate` of Safe's `CompatibilityFallbackHandler`, which gas
    ///      estimation tools call through the Safe. This function calls `simulateAndRevert` of its
    ///      caller. Every Safe has that function, anyone can call it, and it always reverts, so
    ///      this function gives a caller no ability that the caller lacks without it.
    function simulate(address targetContract, bytes calldata calldataPayload) external returns (bytes memory) {
        targetContract;
        calldataPayload;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            // `simulateAndRevert(address,bytes)` takes the arguments of this function, so the
            // calldata is forwarded with a different selector.
            mstore(ptr, 0xb4faba0900000000000000000000000000000000000000000000000000000000)
            calldatacopy(add(ptr, 0x04), 0x04, sub(calldatasize(), 0x04))
            // A Safe answers with `succeeded (32) || length (32) || data (length)`: the outcome of
            // the delegate call.
            pop(call(gas(), caller(), 0x00, ptr, calldatasize(), 0x00, 0x40))
            if lt(returndatasize(), 0x40) { revert(0x00, 0x00) }
            let length := mload(0x20)
            if iszero(mload(0x00)) {
                returndatacopy(ptr, 0x40, length)
                revert(ptr, length)
            }
            // The ABI encoding of `bytes`: offset, length, data, and zero bytes up to a multiple
            // of 32 bytes.
            mstore(ptr, 0x20)
            mstore(add(ptr, 0x20), length)
            returndatacopy(add(ptr, 0x40), 0x40, length)
            mstore(add(add(ptr, 0x40), length), 0x00)
            return(ptr, add(0x40, and(add(length, 0x1f), not(0x1f))))
        }
    }

    /// @inheritdoc ISignatureValidator
    function isValidSignature(bytes32 dataHash, bytes calldata signature)
        external
        view
        override
        onlySafe
        returns (bytes4)
    {
        _validateMessageSignature(abi.encode(dataHash), signature);
        return EIP1271_MAGIC_VALUE;
    }

    function _validateMessageSignature(bytes memory message, bytes calldata signature) internal view {
        bytes memory messageData = safe.encodeMessageData(message);
        bytes32 messageHash = keccak256(messageData);
        if (signature.length == 0) {
            if (safe.signedMessages(messageHash) == 0) {
                revert HashNotApproved(messageHash);
            }
        } else {
            _checkSafeSignatures(messageHash, message, messageData, signature);
            guard.verifySignatures(messageHash, signature);
        }
    }

    /// @dev Calls `checkSignatures` of the Safe version that this handler serves. `messageData` is
    ///      the EIP-712 `SafeMessage` preimage of `message`, and `messageHash` is its hash.
    function _checkSafeSignatures(
        bytes32 messageHash,
        bytes memory message,
        bytes memory messageData,
        bytes calldata signature
    ) internal view virtual;
}

/// @title PQFallbackHandlerLegacy
/// @notice The part that the handlers for Safe v1.3.0 and v1.4.1 share.
/// @dev Exposes both `isValidSignature(bytes32,bytes)` (0x1626ba7e) and the legacy
///      `isValidSignature(bytes,bytes)` overload (0x20c13b0b) used by Safe v1.3.0 and v1.4.1.
abstract contract PQFallbackHandlerLegacy is PQFallbackHandlerBase {
    /// @dev `bytes4(keccak256("isValidSignature(bytes,bytes)"))`
    bytes4 internal constant LEGACY_EIP1271_MAGIC_VALUE = 0x20c13b0b;

    /// @notice Legacy ERC-1271 signature validation for Safe v1.3.0 and v1.4.1 callers.
    function isValidSignature(bytes calldata message, bytes calldata signature)
        external
        view
        onlySafe
        returns (bytes4)
    {
        _validateMessageSignature(message, signature);
        return LEGACY_EIP1271_MAGIC_VALUE;
    }

    function _checkSafeSignatures(
        bytes32 messageHash,
        bytes memory message,
        bytes memory messageData,
        bytes calldata signature
    ) internal view override {
        // Safe v1.3.0 and v1.4.1 treat `msg.sender` as an implicitly approved signer for `v == 1`.
        // Reject if this handler is an owner so `v == 1` cannot satisfy a signature slot via caller.
        if (safe.isOwner(address(this))) {
            revert FallbackHandlerIsOwner();
        }
        ISafeLegacy(address(safe)).checkSignatures(messageHash, _contractSignatoryData(message, messageData), signature);
    }

    /// @dev Returns the `data` argument of `checkSignatures`. The Safe passes these bytes to the
    ///      `isValidSignature(bytes,bytes)` function of each signatory that is a contract. A
    ///      contract signature that is valid under Safe's `CompatibilityFallbackHandler` of the
    ///      same version is valid here only if this function returns the bytes that Safe's
    ///      handler passes.
    function _contractSignatoryData(bytes memory message, bytes memory messageData)
        internal
        pure
        virtual
        returns (bytes memory);
}

/// @title PQFallbackHandlerOnePointThree
/// @notice Post-quantum ERC-1271 fallback handler for Safe v1.3.0.
contract PQFallbackHandlerOnePointThree is PQFallbackHandlerLegacy {
    constructor(ISafe safe_, IPQGuardVerifier guard_) PQFallbackHandlerBase(safe_, guard_) {}

    /// @dev Safe v1.3.0's handler passes the message itself.
    function _contractSignatoryData(bytes memory message, bytes memory) internal pure override returns (bytes memory) {
        return message;
    }
}

/// @title PQFallbackHandlerOnePointFourPointOne
/// @notice Post-quantum ERC-1271 fallback handler for Safe v1.4.1.
contract PQFallbackHandlerOnePointFourPointOne is PQFallbackHandlerLegacy {
    constructor(ISafe safe_, IPQGuardVerifier guard_) PQFallbackHandlerBase(safe_, guard_) {}

    /// @dev Safe v1.4.1's handler passes the `SafeMessage` preimage.
    function _contractSignatoryData(bytes memory, bytes memory messageData)
        internal
        pure
        override
        returns (bytes memory)
    {
        return messageData;
    }
}

/// @title PQFallbackHandlerOnePointFive
/// @notice Post-quantum ERC-1271 fallback handler for Safe v1.5.0.
/// @dev Passes `executor = address(0)` to Safe v1.5.0 `checkSignatures` and exposes only the
///      standard `isValidSignature(bytes32,bytes)` overload.
contract PQFallbackHandlerOnePointFive is PQFallbackHandlerBase {
    constructor(ISafe safe_, IPQGuardVerifier guard_) PQFallbackHandlerBase(safe_, guard_) {}

    function _checkSafeSignatures(bytes32 messageHash, bytes memory, bytes memory, bytes calldata signature)
        internal
        view
        override
    {
        safe.checkSignatures(address(0), messageHash, signature);
    }
}
