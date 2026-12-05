// SPDX-License-Identifier: MIT
pragma solidity =0.8.39;

import {ISafe} from "@safe/interfaces/ISafe.sol";
import {TokenCallbackHandler} from "@safe/handler/TokenCallbackHandler.sol";
import {ISignatureValidator} from "@safe/interfaces/ISignatureValidator.sol";
import {ISafeLegacy, SafeLib} from "./SafeLib.sol";

/// @notice Minimal verifier interface exposed by PQGuard to its paired fallback handler.
interface IPQGuardVerifier {
    function verifySignatures(bytes32 digest, bytes calldata signatures) external view;
}

/// @notice Stateless ERC-1271 and token-callback fallback handler paired with a PQGuard.
/// @dev Deployed as a separate contract from the Guard so Safe's FallbackManager cannot
///      forward external calls to privileged `onlySafe` state-mutating functions on the Guard.
abstract contract PQFallbackHandlerBase is TokenCallbackHandler, ISignatureValidator {
    using SafeLib for ISafe;

    error PermissionDenied();
    error HashNotApproved(bytes32 messageHash);
    error FallbackHandlerIsOwner();

    ISafe public immutable safe;
    IPQGuardVerifier public immutable guard;

    constructor(ISafe _safe, IPQGuardVerifier _guard) {
        safe = _safe;
        guard = _guard;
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

    /// @notice Returns the EIP-712 SafeMessage preimage for `safe` and `message`.
    function encodeMessageDataForSafe(ISafe _safe, bytes memory message) public view returns (bytes memory) {
        return _safe.encodeMessageData(message);
    }

    /// @notice Returns the EIP-712 SafeMessage hash for `safe` and `message`.
    function getMessageHashForSafe(ISafe _safe, bytes memory message) public view returns (bytes32) {
        return _safe.getMessageHash(message);
    }

    /// @notice Returns the EIP-712 SafeMessage hash for the bound Safe.
    function getMessageHash(bytes memory message) public view returns (bytes32) {
        return safe.getMessageHash(message);
    }

    /// @inheritdoc ISignatureValidator
    function isValidSignature(bytes32 _dataHash, bytes calldata _signature)
        external
        view
        override
        onlySafe
        returns (bytes4)
    {
        bytes memory messageData = safe.encodeMessageData(abi.encode(_dataHash));
        bytes32 messageHash = keccak256(messageData);
        _validateMessageSignature(messageHash, messageData, _signature);
        return EIP1271_MAGIC_VALUE;
    }

    function _validateMessageSignature(bytes32 messageHash, bytes memory messageData, bytes calldata _signature)
        internal
        view
    {
        if (_signature.length == 0) {
            if (safe.signedMessages(messageHash) == 0) {
                revert HashNotApproved(messageHash);
            }
        } else {
            _checkSafeSignatures(messageHash, messageData, _signature);
            guard.verifySignatures(messageHash, _signature);
        }
    }

    function _checkSafeSignatures(bytes32 messageHash, bytes memory messageData, bytes calldata _signature)
        internal
        view
        virtual;
}

/// @notice PQ-protected ERC-1271 fallback handler for Safe v1.3.0 and v1.4.1.
/// @dev Exposes both modern `isValidSignature(bytes32,bytes)` and legacy
///      `isValidSignature(bytes,bytes)` to match Safe v1.3.0 and v1.4.1 compatibility.
contract PQFallbackHandlerLegacy is PQFallbackHandlerBase {
    using SafeLib for ISafe;

    // bytes4(keccak256("isValidSignature(bytes,bytes)"))
    bytes4 internal constant LEGACY_EIP1271_MAGIC_VALUE = 0x20c13b0b;

    constructor(ISafe _safe, IPQGuardVerifier _guard) PQFallbackHandlerBase(_safe, _guard) {}

    /// @notice Legacy ERC-1271 signature validation used by Safe v1.3.0 and v1.4.1 callers.
    function isValidSignature(bytes calldata _data, bytes calldata _signature) external view onlySafe returns (bytes4) {
        bytes memory messageData = safe.encodeMessageData(_data);
        bytes32 messageHash = keccak256(messageData);
        _validateMessageSignature(messageHash, messageData, _signature);
        return LEGACY_EIP1271_MAGIC_VALUE;
    }

    function _checkSafeSignatures(bytes32 messageHash, bytes memory messageData, bytes calldata _signature)
        internal
        view
        override
    {
        // Safe v1.3.0 and v1.4.1 treat `msg.sender` as an implicitly approved signer for `v == 1`.
        // Reject if this fallback handler is itself a Safe owner so `v == 1` cannot be abused.
        if (safe.isOwner(address(this))) {
            revert FallbackHandlerIsOwner();
        }
        ISafeLegacy(address(safe)).checkSignatures(messageHash, messageData, _signature);
    }
}

/// @notice PQ-protected ERC-1271 fallback handler for Safe v1.5.0.
/// @dev Passes `executor = address(0)` to Safe v1.5.0 `checkSignatures` and exposes only
///      the standard `isValidSignature(bytes32,bytes)` overload.
contract PQFallbackHandlerOnePointFive is PQFallbackHandlerBase {
    constructor(ISafe _safe, IPQGuardVerifier _guard) PQFallbackHandlerBase(_safe, _guard) {}

    function _checkSafeSignatures(bytes32 messageHash, bytes memory, bytes calldata _signature) internal view override {
        safe.checkSignatures(address(0), messageHash, _signature);
    }
}
