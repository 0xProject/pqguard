// SPDX-License-Identifier: MIT
pragma solidity =0.8.39;

import {ITransactionGuard} from "@safe/base/GuardManager.sol";
import {IERC165} from "@safe/interfaces/IERC165.sol";
import {ISafe} from "@safe/interfaces/ISafe.sol";
import {Enum} from "@safe/libraries/Enum.sol";
import {BgsCc127Verifier} from "./BgsCc127Verifier.sol";
import {
    IPQGuardOnePointThree,
    IPQGuardVerifier,
    PQFallbackHandlerLegacy,
    PQFallbackHandlerOnePointFive,
    PQFallbackHandlerOnePointThree
} from "./PQFallbackHandler.sol";
import {EvmVersionDummy, SafeLib} from "./SafeLib.sol";

/// @notice Single-slot packed storage word holding a signer's 128-bit BGS-CC-127 root and 32-bit
///         epoch. Bits are packed only for storage; stack callers pass and return separate values.
///
///   bit  255                128 127     96 95                  0
///       ┌──────────────────────┬──────────┬─────────────────────┐
///       │   bytes16 root (16B) │ epoch(4B)│     zero (12B)      │
///       └──────────────────────┴──────────┴─────────────────────┘
type PackedSignerKey is bytes32;

/// @notice Bit-packing helpers for `PackedSignerKey`.
library PackedSignerKeyLib {
    function pack(bytes16 rootValue, uint32 epochValue) internal pure returns (PackedSignerKey) {
        return PackedSignerKey.wrap(bytes32(rootValue) | (bytes32(uint256(epochValue)) << 96));
    }

    function root(PackedSignerKey packed) internal pure returns (bytes16) {
        return bytes16(PackedSignerKey.unwrap(packed));
    }

    function epoch(PackedSignerKey packed) internal pure returns (uint32) {
        return uint32(uint256(PackedSignerKey.unwrap(packed)) >> 96);
    }
}

/// @title PQGuardBase
/// @notice Base Safe{Wallet} transaction guard requiring BGS-CC-127 post-quantum signatures from
///         every non-contract signatory that has a registered root.
///
/// System Architecture
/// -------------------
/// One `PQGuard` instance binds immutably to one Safe proxy and is deployed through a canonical
/// `CREATE2` factory so its constructor can predict the Safe singleton addresses without relying on
/// unverified inputs. The constructor also records `keyChainId = block.chainid` and deploys a
/// paired, read-only `PQFallbackHandler` so the Safe can validate post-quantum `ERC-1271`
/// signatures without forwarding fallback calls to this Guard.
///
///   1. Transaction execution (`Safe.execTransaction`):
///      Safe increments `nonce`, verifies `threshold` standard Safe signatures (ascending owner
///      order), and calls `PQGuard.checkTransaction`. This Guard recomputes `txHash` using
///      `safe.nonce() - 1` and live `block.chainid`, recovers the same `threshold` signatories, and
///      verifies one `BGS-CC-127` signature per signatory that has a nonzero root (unless it is a
///      deployed non-0xef contract signing via `v == 0` or `v == 1`). Post-quantum key derivation
///      uses the immutable `keyChainId` so enrolled owners remain able to sign if the network later
///      changes its chain ID. After execution, `checkAfterExecution` verifies that the Safe still
///      points to a pinned singleton and an allowed fallback handler (skipping those checks if the
///      Guard was just uninstalled so migration stays atomic; Safe v1.3.0 also retires the guard
///      instance on removal).
///   2. Root registration and rotation (`setRoot`):
///      Callable exclusively by `safe` (`onlySafe`), never directly by a signer's EOA. Requiring
///      `expectedEpoch == currentEpoch + 1` prevents both replaying past epochs and jumping near
///      `type(uint32).max` to exhaust future rotations. Clearing a root (`newRoot == 0`,
///      `expectedEpoch == 0`) keeps `currentEpoch` intact so re-enabling still advances to
///      `currentEpoch + 1`.
///   3. ERC-1271 message validation (`PQFallbackHandler` → `verifySignatures`):
///      Safe's default `CompatibilityFallbackHandler` calls `safe.checkSignatures` directly without
///      invoking the Guard, which would allow ECDSA-only `ERC-1271` forgery. Version-specific
///      guards reject `CompatibilityFallbackHandler` and accept the paired `PQFallbackHandler`
///      instead. Safe v1.4.1 and v1.5.0 enforce this check inside `supportsInterface` during
///      `setGuard`; Safe v1.3.0 does not call `supportsInterface`, so `PQGuardOnePointThree` checks
///      the preselected Safe at deployment and permanently disables itself if misconfigured.
///
/// Tail-Appended Signature Wire Layout
/// -----------------------------------
/// Safe validates the first `threshold ⋅ 65` static bytes and any `v == 0` dynamic contract
/// signature chunks pointed to by `s`, and ignores trailing bytes. Post-quantum signatures are
/// appended directly after Safe's payload in the same ascending owner order, with zero framing
/// overhead and without shifting `v == 0` offsets:
///
///   ┌──────────────────────┬───────────────────────────┬──────────────────┬─────┬──────────────────┐
///   │ Safe static headers  │ v == 0 dynamic payloads   │ PQ sig 0         │ ... │ PQ sig (k - 1)   │
///   │ threshold ⋅ 65 B     │ (optional, 0+ bytes)      │ 1,332 B          │     │ 1,332 B          │
///   └──────────────────────┴───────────────────────────┴──────────────────┴─────┴──────────────────┘
///   0                staticEnd                    safeSignaturesEnd     postQuantumCursor   length
///
/// Contract Detection and EIP-7702
/// -------------------------------
/// Under EIP-3541, deployed contract bytecode cannot begin with `0xef`. Under EIP-7702, a delegated
/// EOA holds `0xef0100 || target` (`code[0] == 0xef`), and an attacker with a broken ECDSA key can
/// install a malicious `ERC-1271` delegate and sign with `v == 0`. `_isContract` treats all
/// `0xef`-prefixed bytecode as non-contract so delegated EOAs cannot bypass post-quantum checks.
/// Counterfactual contracts (empty code before deployment) with zero root skip checks both before
/// and after deployment; even if a root was erroneously set before deployment, signing via `v == 0`
/// or `v == 1` once deployed skips post-quantum verification once `_isContract` becomes true.
abstract contract PQGuardBase is ITransactionGuard, IPQGuardVerifier {
    using PackedSignerKeyLib for PackedSignerKey;
    using SafeLib for ISafe;

    event RootUpdated(address indexed signer, bytes16 indexed root, uint32 indexed epoch);

    error PermissionDenied();
    error InvalidSigner(address signer);
    error ContractSignerNotAllowed(address signer);
    error InvalidEpoch(address signer, uint32 currentEpoch, uint32 providedEpoch);
    error ChainIdTooLarge(uint256 chainId);
    error InvalidThreshold();
    error InvalidSignatureLength(uint256 actual, uint256 minimum);
    error InvalidSignatureOrder(address previousSigner, address currentSigner);
    error InvalidPqSignature(address signer, bytes32 digest);
    error UnsupportedSafeDeployment();
    error UnexpectedSingleton(address singleton);
    error IncorrectFallbackHandler(address handler);
    error GuardOrHandlerIsOwner(address account);

    ISafe public immutable safe;
    address public immutable fallbackHandler;
    /// @notice Chain ID captured at deployment and used for all BGS-CC-127 key derivation.
    uint256 public immutable keyChainId;

    address internal immutable _SINGLETON_L1 = _predictCreate2(_singletonL1Inithash());
    address internal immutable _SINGLETON_L2 = _predictCreate2(_singletonL2Inithash());

    address internal constant _NON_EIP155_CREATE2_FACTORY = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    address internal constant _SAFE_SINGLETON_FACTORY = 0x914d7Fec6aaC8cd542e72Bca78B30650d45643d7;
    address internal constant _ERC7955_CREATE2_FACTORY = 0xC0DEb853af168215879d284cc8B4d0A645fA9b0E;
    address internal constant _EIP7997_CREATE2_FACTORY = 0x0000000000000000000000000000000000000012;

    bytes32 internal constant _SAFE_PROXY_1_1_CODEHASH =
        0xaea7d4252f6245f301e540cfbee27d3a88de543af8e49c5c62405d5499fab7e5;
    bytes32 internal constant _SAFE_PROXY_1_3_CODEHASH =
        0xb89c1b3bdf2cf8827818646bce9a8f6e372885f8c55e5c07acbd307cb133b000;
    bytes32 internal constant _SAFE_PROXY_1_4_CODEHASH =
        0xd7d408ebcd99b2b70be43e20253d6d92a8ea8fab29bd3be7f55b10032331fb4c;
    bytes32 internal constant _SAFE_PROXY_1_5_CODEHASH =
        0x4e381985ca68b3e5d27b4425fa581c19cf33146d3f887a3cfca96f55528ea46f;

    /// @dev `keccak256(type(EvmVersionDummy).creationCode)` under solc 0.8.39, London EVM, via-IR, runs = 999,999.
    bytes32 internal constant _EVM_VERSION_DUMMY_INITHASH =
        0x51d7dac6578ec3b856ad87ce631e3a5b9a3b271589fe6c831fd85cd093506e42;

    mapping(address signer => PackedSignerKey) internal _signerKeys;

    function _singletonL1Inithash() internal pure virtual returns (bytes32);
    function _singletonL2Inithash() internal pure virtual returns (bytes32);
    function _isSupportedProxyCodeHash(bytes32 safeCodeHash) internal pure virtual returns (bool);
    function _deployFallbackHandler(ISafe safe_) internal virtual returns (address);

    function _isSupportedFactory(address deployer) internal pure virtual returns (bool) {
        return deployer == _NON_EIP155_CREATE2_FACTORY || deployer == _SAFE_SINGLETON_FACTORY
            || deployer == _ERC7955_CREATE2_FACTORY || deployer == _EIP7997_CREATE2_FACTORY;
    }

    function _predictCreate2(bytes32 initHash) internal view virtual returns (address) {
        return address(
            uint160(uint256(keccak256(bytes.concat(bytes1(0xff), bytes20(uint160(msg.sender)), bytes32(0), initHash))))
        );
    }

    constructor(ISafe safe_) {
        safe = safe_;
        keyChainId = block.chainid;
        fallbackHandler = _initDeployment(safe_);
    }

    function _isSupportedDeployment(ISafe safe_) internal view returns (bool) {
        return keccak256(type(EvmVersionDummy).creationCode) == _EVM_VERSION_DUMMY_INITHASH
            && _isSupportedFactory(msg.sender) && _isSupportedProxyCodeHash(address(safe_).codehash);
    }

    function _isSupportedSingleton(address singleton) internal view returns (bool) {
        return (singleton == _SINGLETON_L1 || singleton == _SINGLETON_L2) && singleton.code.length != 0;
    }

    /// @dev Validates Safe v1.4.1 and v1.5.0 deployment preconditions before creating the handler.
    function _initDeployment(ISafe safe_) internal virtual returns (address handler) {
        if (keyChainId >= BgsCc127Verifier.MAX_CHAIN_ID) revert ChainIdTooLarge(keyChainId);
        if (!_isSupportedDeployment(safe_)) revert UnsupportedSafeDeployment();
        address singleton = safe_.masterCopy();
        if (!_isSupportedSingleton(singleton)) revert UnexpectedSingleton(singleton);
        if (safe_.isOwner(address(this))) revert GuardOrHandlerIsOwner(address(this));

        handler = _deployFallbackHandler(safe_);
        if (safe_.isOwner(handler)) revert GuardOrHandlerIsOwner(handler);
    }

    /// @dev Always false for Safe v1.4.1 and v1.5.0, allowing solc to eliminate all disabled branches.
    function _isDisabled() internal view virtual returns (bool) {
        return false;
    }

    /// @dev No-op for Safe v1.4.1 and v1.5.0, which re-run `supportsInterface` on reinstallation.
    function _onRemoval() internal virtual {}

    modifier onlySafe() {
        _requireSafe();
        _;
    }

    function _requireSafe() private view {
        if (msg.sender != address(safe)) {
            revert PermissionDenied();
        }
    }

    /// @notice Returns the stored 128-bit BGS-CC-127 root and 32-bit epoch for `signer`.
    function signerKey(address signer) external view returns (bytes16 root, uint32 epoch) {
        PackedSignerKey packed = _signerKeys[signer];
        return (packed.root(), packed.epoch());
    }

    /// @notice Sets, rotates, or clears `signer`'s BGS-CC-127 root and epoch.
    /// @dev Callable exclusively by the Safe itself so a compromised ECDSA key cannot rotate its
    ///      own root. Activating or rotating requires `expectedEpoch == currentEpoch + 1`
    ///      (preventing both stale-transaction overwrites and jumping near `type(uint32).max`).
    ///      Clearing (`newRoot == 0`) requires `expectedEpoch == 0` and preserves `currentEpoch`.
    function setRoot(address signer, bytes16 newRoot, uint32 expectedEpoch) external onlySafe {
        if (_isDisabled()) revert IPQGuardOnePointThree.GuardDisabled();
        if (signer == address(0)) {
            revert InvalidSigner(signer);
        }
        uint32 currentEpoch = _signerKeys[signer].epoch();
        if (newRoot != bytes16(0)) {
            if (_isContract(signer)) {
                revert ContractSignerNotAllowed(signer);
            }
            uint256 nextEpoch;
            unchecked {
                nextEpoch = uint256(currentEpoch) + 1;
            }
            if (uint256(expectedEpoch) != nextEpoch) {
                revert InvalidEpoch(signer, currentEpoch, expectedEpoch);
            }
            _signerKeys[signer] = PackedSignerKeyLib.pack(newRoot, expectedEpoch);
            emit RootUpdated(signer, newRoot, expectedEpoch);
        } else {
            if (expectedEpoch != 0) {
                revert InvalidEpoch(signer, currentEpoch, expectedEpoch);
            }
            _signerKeys[signer] = PackedSignerKeyLib.pack(bytes16(0), currentEpoch);
            emit RootUpdated(signer, bytes16(0), currentEpoch);
        }
    }

    /// @inheritdoc ITransactionGuard
    function checkTransaction(
        address to,
        uint256 value,
        bytes calldata data,
        Enum.Operation operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        bytes calldata signatures,
        address // msgSender
    ) external view override onlySafe {
        if (_isDisabled()) return;
        ISafe safe_ = safe;
        // Safe increments nonce prior to invoking checkTransaction.
        uint256 nonce = safe_.nonce() - 1;
        bytes32 transactionHash = SafeLib.getTransactionHash(
            safe_, to, value, data, operation, safeTxGas, baseGas, gasPrice, gasToken, refundReceiver, nonce
        );
        _verifySignatures(safe_, transactionHash, signatures);
    }

    /// @inheritdoc IPQGuardVerifier
    function verifySignatures(bytes32 digest, bytes calldata signatures) external view override {
        if (_isDisabled()) revert IPQGuardOnePointThree.GuardDisabled();
        _verifySignatures(safe, digest, signatures);
    }

    /// @inheritdoc ITransactionGuard
    function checkAfterExecution(bytes32, bool) external override onlySafe {
        if (_isDisabled()) return;
        ISafe safe_ = safe;
        // Skip configuration checks when this Guard was uninstalled in the executing transaction
        // so owners can remove the Guard and migrate the Safe atomically.
        if (safe_.getGuard() != address(this)) {
            _onRemoval();
            return;
        }
        _checkSafeConfiguration(safe_);
    }

    /// @inheritdoc IERC165
    function supportsInterface(bytes4 interfaceId) external view virtual override returns (bool) {
        if (uint32(interfaceId) == uint32(type(IERC165).interfaceId)) {
            return true;
        }
        if (uint32(interfaceId) == 0xffffffff) {
            return false;
        }
        ISafe safe_ = safe;
        return msg.sender == address(safe_) && uint32(interfaceId) == uint32(type(ITransactionGuard).interfaceId)
            && !_isDisabled() && _checkSafeConfigurationReturnBool(safe_, fallbackHandler);
    }

    function _isAllowedFallback(address handler, address pairedHandler) internal view virtual returns (bool) {
        return handler == address(0) || handler == pairedHandler;
    }

    function _checkSafeConfiguration(ISafe safe_) internal view {
        address singleton = safe_.masterCopy();
        if (!_isSupportedSingleton(singleton)) {
            revert UnexpectedSingleton(singleton);
        }
        address handler = safe_.getFallback();
        if (!_isAllowedFallback(handler, fallbackHandler)) {
            revert IncorrectFallbackHandler(handler);
        }
        if (safe_.isOwner(address(this))) {
            revert GuardOrHandlerIsOwner(address(this));
        }
        if (safe_.isOwner(fallbackHandler)) {
            revert GuardOrHandlerIsOwner(fallbackHandler);
        }
    }

    /// @dev Mirrors `_checkSafeConfiguration` without reverting so `supportsInterface` obeys
    ///      ERC-165 and Safe v1.3.0 can inspect the predicted handler address before deployment.
    function _checkSafeConfigurationReturnBool(ISafe safe_, address pairedHandler) internal view returns (bool) {
        address singleton = safe_.masterCopy();
        if (!_isSupportedSingleton(singleton)) {
            return false;
        }
        if (!_isAllowedFallback(safe_.getFallback(), pairedHandler)) {
            return false;
        }
        if (safe_.isOwner(address(this)) || safe_.isOwner(pairedHandler)) {
            return false;
        }
        return true;
    }

    /// @dev Returns true iff `account` holds deployed non-0xef smart-contract bytecode.
    ///      EIP-3541 forbids deploying contracts starting with `0xef`, while EIP-7702 writes
    ///      `0xef0100 || target` to delegated EOAs. Failing closed on every `0xef` prefix ensures
    ///      delegated EOAs always remain subject to post-quantum verification.
    function _isContract(address account) internal view returns (bool) {
        bytes memory code = account.code;
        return code.length != 0 && code[0] != 0xef;
    }

    /// @dev Recovers the first `threshold` Safe signatories and verifies one tail-appended
    ///      BGS-CC-127 signature per signatory with a nonzero root (skipping deployed non-0xef
    ///      contracts signing via `v == 0` or `v == 1` to handle counterfactual contracts).
    function _verifySignatures(ISafe safe_, bytes32 digest, bytes calldata signatures) internal view {
        uint256 chainId = keyChainId;
        uint256 threshold = safe_.getThreshold();
        if (threshold == 0) {
            revert InvalidThreshold();
        }

        uint256 staticEnd = threshold * 65;
        if (signatures.length < staticEnd) {
            revert InvalidSignatureLength(signatures.length, staticEnd);
        }

        address[] memory requiredSigners = new address[](threshold);
        bytes16[] memory requiredRoots = new bytes16[](threshold);
        uint32[] memory requiredEpochs = new uint32[](threshold);
        uint256 requiredCount;
        uint256 safeSignaturesEnd = staticEnd;
        address previousOwner;

        for (uint256 index; index < threshold;) {
            uint256 signatureOffset;
            unchecked {
                signatureOffset = index * 65;
            }
            bytes32 r = bytes32(signatures[signatureOffset:signatureOffset + 32]);
            bytes32 s = bytes32(signatures[signatureOffset + 32:signatureOffset + 64]);
            uint8 v = uint8(signatures[signatureOffset + 64]);

            address currentOwner;
            if (v == 0) {
                currentOwner = address(uint160(uint256(r)));
                uint256 dataOffset = uint256(s);
                uint256 maxHeaderOffset;
                unchecked {
                    // `signatures.length >= staticEnd >= 65 >= 32` is already established.
                    maxHeaderOffset = signatures.length - 32;
                }
                if (dataOffset < staticEnd || maxHeaderOffset < dataOffset) {
                    revert InvalidSignatureLength(signatures.length, dataOffset);
                }
                uint256 contractSignatureLength = uint256(bytes32(signatures[dataOffset:dataOffset + 32]));
                uint256 remainingAfterHeader;
                unchecked {
                    remainingAfterHeader = maxHeaderOffset - dataOffset;
                }
                if (contractSignatureLength > remainingAfterHeader) {
                    revert InvalidSignatureLength(remainingAfterHeader, contractSignatureLength);
                }
                uint256 contractSignatureEnd;
                unchecked {
                    contractSignatureEnd = dataOffset + 32 + contractSignatureLength;
                }
                if (contractSignatureEnd > safeSignaturesEnd) {
                    safeSignaturesEnd = contractSignatureEnd;
                }
            } else if (v == 1) {
                currentOwner = address(uint160(uint256(r)));
            } else if (v > 30) {
                uint8 adjustedV;
                unchecked {
                    adjustedV = v - 4;
                }
                currentOwner =
                    ecrecover(keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", digest)), adjustedV, r, s);
            } else {
                currentOwner = ecrecover(digest, v, r, s);
            }

            if (currentOwner <= previousOwner) {
                revert InvalidSignatureOrder(previousOwner, currentOwner);
            }
            previousOwner = currentOwner;

            PackedSignerKey packed = _signerKeys[currentOwner];
            bytes16 signerRoot = packed.root();
            if (signerRoot != bytes16(0) && !((v == 0 || v == 1) && _isContract(currentOwner))) {
                requiredSigners[requiredCount] = currentOwner;
                requiredRoots[requiredCount] = signerRoot;
                requiredEpochs[requiredCount] = packed.epoch();
                unchecked {
                    ++requiredCount;
                }
            }

            unchecked {
                ++index;
            }
        }

        if (requiredCount == 0) {
            return;
        }

        uint256 postQuantumLength = requiredCount * BgsCc127Verifier.SIGNATURE_LENGTH;
        uint256 minimumLength = safeSignaturesEnd + postQuantumLength;
        if (signatures.length < minimumLength) {
            revert InvalidSignatureLength(signatures.length, minimumLength);
        }

        uint256 postQuantumCursor;
        unchecked {
            postQuantumCursor = signatures.length - postQuantumLength;
        }
        for (uint256 index; index < requiredCount;) {
            address signer = requiredSigners[index];
            bytes16 signerRoot = requiredRoots[index];
            uint32 signerEpoch = requiredEpochs[index];
            bytes11 publicSeed =
                BgsCc127Verifier.derivePublicSeed(chainId, address(safe_), address(this), signer, signerEpoch);
            bytes11 chainSeed = BgsCc127Verifier.deriveChainSeed(publicSeed, chainId);
            bytes calldata postQuantumSignature =
                signatures[postQuantumCursor:postQuantumCursor + BgsCc127Verifier.SIGNATURE_LENGTH];
            if (!BgsCc127Verifier.verify(publicSeed, chainSeed, signerRoot, signerEpoch, digest, postQuantumSignature))
            {
                revert InvalidPqSignature(signer, digest);
            }
            unchecked {
                postQuantumCursor += BgsCc127Verifier.SIGNATURE_LENGTH;
                ++index;
            }
        }
    }
}

/// @title PQGuardOnePointThree
/// @notice Post-quantum transaction guard for Safe v1.3.0 (supports both GnosisSafe and GnosisSafeL2).
/// @dev Safe v1.3.0 does not call `supportsInterface` during `setGuard`, so owners preselect the
///      predicted guard address (and predicted nonce-1 handler address) using a fresh unguessable
///      salt before deploying this contract. If any deploy-time check fails, the guard permanently
///      disables itself and skips deploying the paired handler so the preselected Safe can recover.
///      Removing an active v1.3.0 guard also permanently disables it; do not reinstall a disabled
///      instance because Safe v1.3.0 will accept it silently without enforcing PQ signatures.
contract PQGuardOnePointThree is PQGuardBase, IPQGuardOnePointThree {
    event Uninstalled();

    /// @inheritdoc IPQGuardOnePointThree
    bool public override disabled;

    function _isDisabled() internal view override returns (bool) {
        return disabled;
    }

    function _initDeployment(ISafe safe_) internal override returns (address) {
        // Predict the paired handler address (CREATE nonce 1) so failed checks do not deploy an
        // orphaned handler contract on-chain.
        address predictedHandler = address(
            uint160(uint256(keccak256(abi.encodePacked(bytes1(0xd6), bytes1(0x94), address(this), bytes1(0x01)))))
        );
        if (
            keyChainId < BgsCc127Verifier.MAX_CHAIN_ID && _isSupportedDeployment(safe_)
                && _checkSafeConfigurationReturnBool(safe_, predictedHandler)
                && SafeLib.getGuard(safe_) == address(this)
        ) {
            return _deployFallbackHandler(safe_);
        }
        _onRemoval();
        return address(0);
    }

    function _onRemoval() internal override {
        disabled = true;
        emit Uninstalled();
    }

    function _singletonL1Inithash() internal pure override returns (bytes32) {
        return 0x30632ce72e4de7408243bfe08d3359ce0f494543f08c113cc4d4232282bf6c6c;
    }

    function _singletonL2Inithash() internal pure override returns (bytes32) {
        return 0x49f30800a6ac5996a48b80c47ff20f19f8728812498a2a7fe75a14864fab6438;
    }

    function _isSupportedProxyCodeHash(bytes32 safeCodeHash) internal pure override returns (bool) {
        return safeCodeHash == _SAFE_PROXY_1_1_CODEHASH || safeCodeHash == _SAFE_PROXY_1_3_CODEHASH;
    }

    function _deployFallbackHandler(ISafe safe_) internal override returns (address) {
        return address(new PQFallbackHandlerOnePointThree(safe_, this));
    }

    constructor(ISafe safe_) PQGuardBase(safe_) {}
}

/// @title PQGuardOnePointFourPointOne
/// @notice Post-quantum transaction guard for Safe v1.4.1 (supports both Safe and SafeL2).
contract PQGuardOnePointFourPointOne is PQGuardBase {
    function _singletonL1Inithash() internal pure override returns (bytes32) {
        return 0xbdd9e3833a8bdf0f6b4312e07bc851afc298d53690a00a28cade5de8b6ac0f36;
    }

    function _singletonL2Inithash() internal pure override returns (bytes32) {
        return 0x3555bd3ee95b1c6605c602740d71efaf200068e0395ccd701ac82ab8e42307bd;
    }

    function _isSupportedProxyCodeHash(bytes32 safeCodeHash) internal pure override returns (bool) {
        return safeCodeHash == _SAFE_PROXY_1_1_CODEHASH || safeCodeHash == _SAFE_PROXY_1_3_CODEHASH
            || safeCodeHash == _SAFE_PROXY_1_4_CODEHASH;
    }

    function _deployFallbackHandler(ISafe safe_) internal override returns (address) {
        return address(new PQFallbackHandlerLegacy(safe_, this));
    }

    constructor(ISafe safe_) PQGuardBase(safe_) {}
}

/// @title PQGuardOnePointFive
/// @notice Post-quantum transaction guard for Safe v1.5.0 (supports both Safe and SafeL2).
/// @dev Implements only `ITransactionGuard`, not `IModuleGuard`, because Safe module transactions
///      carry no owner signatures. Permits `address(0)`, the paired `PQFallbackHandlerOnePointFive`,
///      or Safe v1.5.0's canonical `TokenCallbackHandler` as the Safe's fallback handler.
contract PQGuardOnePointFive is PQGuardBase {
    address private immutable _TOKEN_CALLBACK_HANDLER =
        _predictCreate2(0xabaed42c0b2d8612d844777555608d819901cfeab4e294b0030ea970a6097e24);

    function _singletonL1Inithash() internal pure override returns (bytes32) {
        return 0x3c32e7eb3961c145eef8620b24e8b829e6d2062a5730629d6169319f29fc1d07;
    }

    function _singletonL2Inithash() internal pure override returns (bytes32) {
        return 0x4784b1a3de5d71a416f0f5d987aef075f63287002bd2de704a9e68e57ffee658;
    }

    function _isSupportedProxyCodeHash(bytes32 safeCodeHash) internal pure override returns (bool) {
        return safeCodeHash == _SAFE_PROXY_1_1_CODEHASH || safeCodeHash == _SAFE_PROXY_1_3_CODEHASH
            || safeCodeHash == _SAFE_PROXY_1_4_CODEHASH || safeCodeHash == _SAFE_PROXY_1_5_CODEHASH;
    }

    function _deployFallbackHandler(ISafe safe_) internal override returns (address) {
        return address(new PQFallbackHandlerOnePointFive(safe_, this));
    }

    function _isAllowedFallback(address handler, address pairedHandler) internal view override returns (bool) {
        return super._isAllowedFallback(handler, pairedHandler)
            || (handler == _TOKEN_CALLBACK_HANDLER && _TOKEN_CALLBACK_HANDLER.code.length != 0);
    }

    constructor(ISafe safe_) PQGuardBase(safe_) {}
}
