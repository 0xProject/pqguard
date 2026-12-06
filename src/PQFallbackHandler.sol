// SPDX-License-Identifier: MIT
pragma solidity =0.8.39;

import {ISafe} from "@safe/interfaces/ISafe.sol";
import {TokenCallbackHandler} from "@safe/handler/TokenCallbackHandler.sol";
import {ISignatureValidator} from "@safe/interfaces/ISignatureValidator.sol";
import {ISafeLegacy, SafeLib} from "./SafeLib.sol";

/// @notice Read-only verification entry point exposed by PQGuard to its paired fallback handler.
interface IPQGuardVerifier {
    function verifySignatures(bytes32 digest, bytes calldata signatures) external view;
}

/// @notice Extended verifier interface for Safe v1.3.0 guards that can permanently disable themselves.
interface IPQGuardOnePointThree is IPQGuardVerifier {
    error GuardDisabled();

    /// @notice True if this guard permanently disabled itself due to misconfiguration or removal.
    function disabled() external view returns (bool);
}

/// @title PQFallbackHandlerBase
/// @notice Stateless ERC-1271 and token-callback fallback handler paired with one PQGuard.
///
/// Why this contract is separate from PQGuard
/// ------------------------------------------
/// Safe's `FallbackManager` forwards every unrecognized call sent to the Safe straight to the
/// configured fallback handler with `msg.sender == address(safe)` (appending the 20-byte original
/// caller to calldata). Installing `PQGuard` itself as the fallback handler would let any external
/// caller invoke `PQGuard.setRoot` through the Safe and satisfy `onlySafe`. Keeping this handler
/// in a separate read-only contract with zero state-mutating functions eliminates that attack path.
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

    /// @inheritdoc ISignatureValidator
    function isValidSignature(bytes32 dataHash, bytes calldata signature)
        external
        view
        override
        onlySafe
        returns (bytes4)
    {
        bytes memory messageData = safe.encodeMessageData(abi.encode(dataHash));
        bytes32 messageHash = keccak256(messageData);
        _validateMessageSignature(messageHash, messageData, signature);
        return EIP1271_MAGIC_VALUE;
    }

    /// @dev No-op for Safe v1.4.1 and v1.5.0 guards, which can never enter a disabled state.
    function _requireGuardEnabled() internal view virtual {}

    function _validateMessageSignature(bytes32 messageHash, bytes memory messageData, bytes calldata signature)
        internal
        view
    {
        _requireGuardEnabled();
        if (signature.length == 0) {
            if (safe.signedMessages(messageHash) == 0) {
                revert HashNotApproved(messageHash);
            }
        } else {
            _checkSafeSignatures(messageHash, messageData, signature);
            guard.verifySignatures(messageHash, signature);
        }
    }

    function _checkSafeSignatures(bytes32 messageHash, bytes memory messageData, bytes calldata signature)
        internal
        view
        virtual;
}

/// @title PQFallbackHandlerLegacy
/// @notice Post-quantum ERC-1271 fallback handler for Safe v1.4.1 (and base for Safe v1.3.0).
/// @dev Exposes both `isValidSignature(bytes32,bytes)` (0x1626ba7e) and the legacy
///      `isValidSignature(bytes,bytes)` overload (0x20c13b0b) used by Safe v1.3.0 and v1.4.1.
contract PQFallbackHandlerLegacy is PQFallbackHandlerBase {
    using SafeLib for ISafe;

    /// @dev `bytes4(keccak256("isValidSignature(bytes,bytes)"))`
    bytes4 internal constant LEGACY_EIP1271_MAGIC_VALUE = 0x20c13b0b;

    constructor(ISafe safe_, IPQGuardVerifier guard_) PQFallbackHandlerBase(safe_, guard_) {}

    /// @notice Legacy ERC-1271 signature validation for Safe v1.3.0 and v1.4.1 callers.
    function isValidSignature(bytes calldata data, bytes calldata signature) external view onlySafe returns (bytes4) {
        bytes memory messageData = safe.encodeMessageData(data);
        bytes32 messageHash = keccak256(messageData);
        _validateMessageSignature(messageHash, messageData, signature);
        return LEGACY_EIP1271_MAGIC_VALUE;
    }

    function _checkSafeSignatures(bytes32 messageHash, bytes memory messageData, bytes calldata signature)
        internal
        view
        override
    {
        // Safe v1.3.0 and v1.4.1 treat `msg.sender` as an implicitly approved signer for `v == 1`.
        // Reject if this handler is an owner so `v == 1` cannot satisfy a signature slot via caller.
        if (safe.isOwner(address(this))) {
            revert FallbackHandlerIsOwner();
        }
        ISafeLegacy(address(safe)).checkSignatures(messageHash, messageData, signature);
    }
}

/// @title PQFallbackHandlerOnePointThree
/// @notice Post-quantum ERC-1271 fallback handler for Safe v1.3.0.
/// @dev Rejects both empty and signed message checks if the paired Safe v1.3.0 guard is disabled.
contract PQFallbackHandlerOnePointThree is PQFallbackHandlerLegacy {
    constructor(ISafe safe_, IPQGuardOnePointThree guard_) PQFallbackHandlerLegacy(safe_, guard_) {}

    function _requireGuardEnabled() internal view override {
        if (IPQGuardOnePointThree(address(guard)).disabled()) {
            revert IPQGuardOnePointThree.GuardDisabled();
        }
    }
}

/// @title PQFallbackHandlerOnePointFive
/// @notice Post-quantum ERC-1271 fallback handler for Safe v1.5.0.
/// @dev Passes `executor = address(0)` to Safe v1.5.0 `checkSignatures` and exposes only the
///      standard `isValidSignature(bytes32,bytes)` overload.
contract PQFallbackHandlerOnePointFive is PQFallbackHandlerBase {
    constructor(ISafe safe_, IPQGuardVerifier guard_) PQFallbackHandlerBase(safe_, guard_) {}

    function _checkSafeSignatures(bytes32 messageHash, bytes memory, bytes calldata signature) internal view override {
        safe.checkSignatures(address(0), messageHash, signature);
    }
}
