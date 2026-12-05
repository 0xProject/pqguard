// SPDX-License-Identifier: MIT
pragma solidity =0.8.39;

import {ITransactionGuard} from "@safe/base/GuardManager.sol";
import {IERC165} from "@safe/interfaces/IERC165.sol";
import {ISafe} from "@safe/interfaces/ISafe.sol";
import {Enum} from "@safe/libraries/Enum.sol";
import {Bgs127Verifier} from "./Bgs127Verifier.sol";
import {IPQGuardVerifier, PQFallbackHandlerLegacy, PQFallbackHandlerOnePointFive} from "./PQFallbackHandler.sol";
import {EvmVersionDummy, SafeLib} from "./SafeLib.sol";

/// @notice Base Safe{Wallet} transaction guard enforcing OMNI-BGS-127 post-quantum signatures.
/// @dev Deployed per Safe through a canonical CREATE2 factory. Each signer's 128-bit root and
///      32-bit epoch pack into a single storage slot. Only the Safe itself may set or rotate roots.
abstract contract PQGuardBase is ITransactionGuard, IPQGuardVerifier {
    using SafeLib for ISafe;

    struct PqKey {
        bytes16 root;
        uint32 epoch;
    }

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

    address internal immutable _SINGLETON_L1 = _predictCreate2(_singletonL1Inithash());
    address internal immutable _SINGLETON_L2 = _predictCreate2(_singletonL2Inithash());

    address internal constant _NONEIP155_CREATE2_FACTORY = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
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

    // `keccak256(type(EvmVersionDummy).creationCode)` under solc 0.8.39, London EVM, via-IR, runs=999999.
    bytes32 internal constant _EVM_VERSION_DUMMY_INITHASH =
        0x51d7dac6578ec3b856ad87ce631e3a5b9a3b271589fe6c831fd85cd093506e42;

    mapping(address signer => PqKey) public pqKeys;

    function _singletonL1Inithash() internal pure virtual returns (bytes32);
    function _singletonL2Inithash() internal pure virtual returns (bytes32);
    function _isSupportedProxyCodeHash(bytes32 safeCodeHash) internal pure virtual returns (bool);
    function _deployFallbackHandler(ISafe _safe) internal virtual returns (address);

    function _isSupportedFactory(address deployer) internal pure virtual returns (bool) {
        return deployer == _NONEIP155_CREATE2_FACTORY || deployer == _SAFE_SINGLETON_FACTORY
            || deployer == _ERC7955_CREATE2_FACTORY || deployer == _EIP7997_CREATE2_FACTORY;
    }

    function _predictCreate2(bytes32 inithash) internal view virtual returns (address) {
        return address(
            uint160(uint256(keccak256(bytes.concat(bytes1(0xff), bytes20(uint160(msg.sender)), bytes32(0), inithash))))
        );
    }

    constructor(ISafe _safe) {
        if (keccak256(type(EvmVersionDummy).creationCode) != _EVM_VERSION_DUMMY_INITHASH) {
            revert UnsupportedSafeDeployment();
        }
        if (!_isSupportedProxyCodeHash(address(_safe).codehash) || !_isSupportedFactory(msg.sender)) {
            revert UnsupportedSafeDeployment();
        }
        address singleton = _safe.masterCopy();
        if ((singleton != _SINGLETON_L1 && singleton != _SINGLETON_L2) || singleton.code.length == 0) {
            revert UnexpectedSingleton(singleton);
        }

        safe = _safe;
        address handler = _deployFallbackHandler(_safe);
        fallbackHandler = handler;

        if (_safe.isOwner(address(this))) {
            revert GuardOrHandlerIsOwner(address(this));
        }
        if (_safe.isOwner(handler)) {
            revert GuardOrHandlerIsOwner(handler);
        }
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

    /// @notice Sets, rotates, or clears a signer's OMNI-BGS-127 root and epoch.
    /// @dev Callable exclusively by the Safe itself so a compromised ECDSA key cannot rotate its own root.
    ///      Clearing (`newRoot == bytes16(0)`) requires `newEpoch == 0` and retains the previous epoch
    ///      high-water mark so re-enabling later cannot reuse a past epoch.
    function setRoot(address signer, bytes16 newRoot, uint32 newEpoch) external onlySafe {
        if (signer == address(0)) {
            revert InvalidSigner(signer);
        }
        PqKey memory current = pqKeys[signer];
        if (newRoot != bytes16(0)) {
            if (_isContract(signer)) {
                revert ContractSignerNotAllowed(signer);
            }
            if (newEpoch <= current.epoch) {
                revert InvalidEpoch(signer, current.epoch, newEpoch);
            }
            pqKeys[signer] = PqKey({root: newRoot, epoch: newEpoch});
            emit RootUpdated(signer, newRoot, newEpoch);
        } else {
            if (newEpoch != 0) {
                revert InvalidEpoch(signer, current.epoch, newEpoch);
            }
            pqKeys[signer].root = bytes16(0);
            emit RootUpdated(signer, bytes16(0), current.epoch);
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
        ISafe _safe = safe;
        // Safe increments nonce prior to invoking checkTransaction.
        uint256 nonce = _safe.nonce() - 1;
        bytes32 txHash = SafeLib.getTransactionHash(
            _safe, to, value, data, operation, safeTxGas, baseGas, gasPrice, gasToken, refundReceiver, nonce
        );
        _verifySignatures(_safe, txHash, signatures);
    }

    /// @inheritdoc IPQGuardVerifier
    function verifySignatures(bytes32 digest, bytes calldata signatures) external view override {
        _verifySignatures(safe, digest, signatures);
    }

    /// @inheritdoc ITransactionGuard
    function checkAfterExecution(bytes32, bool) external view override onlySafe {
        ISafe _safe = safe;
        // Skip post-execution Safe configuration checks when this Guard was uninstalled
        // in the executing transaction so owners can uninstall and migrate atomically.
        if (_safe.getGuard() != address(this)) {
            return;
        }
        _checkSafeConfiguration(_safe);
    }

    /// @inheritdoc IERC165
    function supportsInterface(bytes4 interfaceId) external view virtual override returns (bool) {
        if (uint32(interfaceId) == uint32(type(IERC165).interfaceId)) {
            return true;
        }
        if (uint32(interfaceId) == 0xffffffff) {
            return false;
        }
        ISafe _safe = safe;
        return msg.sender == address(_safe) && uint32(interfaceId) == uint32(type(ITransactionGuard).interfaceId)
            && _checkSafeConfigurationReturnBool(_safe);
    }

    function _isAllowedFallback(address handler) internal view virtual returns (bool) {
        return handler == address(0) || handler == fallbackHandler;
    }

    function _checkSafeConfiguration(ISafe _safe) internal view {
        address singleton = _safe.masterCopy();
        if ((singleton != _SINGLETON_L1 && singleton != _SINGLETON_L2) || singleton.code.length == 0) {
            revert UnexpectedSingleton(singleton);
        }
        address handler = _safe.getFallback();
        if (!_isAllowedFallback(handler)) {
            revert IncorrectFallbackHandler(handler);
        }
        if (_safe.isOwner(address(this))) {
            revert GuardOrHandlerIsOwner(address(this));
        }
        if (_safe.isOwner(fallbackHandler)) {
            revert GuardOrHandlerIsOwner(fallbackHandler);
        }
    }

    /// @dev Mirrors `_checkSafeConfiguration` without reverting so `supportsInterface` satisfies ERC-165.
    function _checkSafeConfigurationReturnBool(ISafe _safe) internal view returns (bool) {
        address singleton = _safe.masterCopy();
        if ((singleton != _SINGLETON_L1 && singleton != _SINGLETON_L2) || singleton.code.length == 0) {
            return false;
        }
        if (!_isAllowedFallback(_safe.getFallback())) {
            return false;
        }
        if (_safe.isOwner(address(this)) || _safe.isOwner(fallbackHandler)) {
            return false;
        }
        return true;
    }

    /// @dev Returns true iff `account` holds deployed non-0xef smart-contract bytecode.
    ///      EIP-3541 forbids deploying contracts starting with 0xef, while EIP-7702 writes
    ///      `0xef0100 || target` to delegated EOAs. Treating all 0xef-prefixed code as
    ///      non-contract fails closed for delegated EOAs.
    function _isContract(address account) internal view returns (bool) {
        bytes memory code = account.code;
        return code.length != 0 && code[0] != 0xef;
    }

    /// @dev Recovers the first `threshold` Safe signatories and verifies one tail-appended
    ///      OMNI-BGS-127 signature per signatory with a nonzero root (skipping true contracts
    ///      signing via `v == 0` or `v == 1` to handle counterfactual contracts deployed after `setRoot`).
    function _verifySignatures(ISafe _safe, bytes32 digest, bytes calldata signatures) internal view {
        uint256 chainId = block.chainid;
        if (chainId >= Bgs127Verifier.MAX_CHAIN_ID) {
            revert ChainIdTooLarge(chainId);
        }

        uint256 threshold = _safe.getThreshold();
        if (threshold == 0) {
            revert InvalidThreshold();
        }

        uint256 staticEnd = threshold * 65;
        if (signatures.length < staticEnd) {
            revert InvalidSignatureLength(signatures.length, staticEnd);
        }

        address[] memory pqSigners = new address[](threshold);
        bytes16[] memory pqRoots = new bytes16[](threshold);
        uint32[] memory pqEpochs = new uint32[](threshold);
        uint256 pqCount;
        uint256 safeSigsEnd = staticEnd;
        address lastOwner;

        for (uint256 i; i < threshold;) {
            uint256 pos = i * 65;
            bytes32 r = bytes32(signatures[pos:pos + 32]);
            bytes32 s = bytes32(signatures[pos + 32:pos + 64]);
            uint8 v = uint8(signatures[pos + 64]);

            address currentOwner;
            if (v == 0) {
                currentOwner = address(uint160(uint256(r)));
                uint256 dataOffset = uint256(s);
                if (dataOffset < staticEnd || signatures.length - 32 < dataOffset) {
                    revert InvalidSignatureLength(signatures.length, dataOffset);
                }
                uint256 contractSigLen = uint256(bytes32(signatures[dataOffset:dataOffset + 32]));
                uint256 remainingAfterHeader = signatures.length - dataOffset - 32;
                if (contractSigLen > remainingAfterHeader) {
                    revert InvalidSignatureLength(remainingAfterHeader, contractSigLen);
                }
                uint256 contractSigEnd = dataOffset + 32 + contractSigLen;
                if (contractSigEnd > safeSigsEnd) {
                    safeSigsEnd = contractSigEnd;
                }
            } else if (v == 1) {
                currentOwner = address(uint160(uint256(r)));
            } else if (v > 30) {
                currentOwner =
                    ecrecover(keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", digest)), v - 4, r, s);
            } else {
                currentOwner = ecrecover(digest, v, r, s);
            }

            if (currentOwner <= lastOwner) {
                revert InvalidSignatureOrder(lastOwner, currentOwner);
            }
            lastOwner = currentOwner;

            PqKey memory key = pqKeys[currentOwner];
            if (key.root != bytes16(0) && !((v == 0 || v == 1) && _isContract(currentOwner))) {
                pqSigners[pqCount] = currentOwner;
                pqRoots[pqCount] = key.root;
                pqEpochs[pqCount] = key.epoch;
                unchecked {
                    ++pqCount;
                }
            }

            unchecked {
                ++i;
            }
        }

        if (pqCount == 0) {
            return;
        }

        uint256 pqTotalLen = pqCount * Bgs127Verifier.SIG_LEN;
        uint256 minLen = safeSigsEnd + pqTotalLen;
        if (signatures.length < minLen) {
            revert InvalidSignatureLength(signatures.length, minLen);
        }

        uint256 pqCursor = signatures.length - pqTotalLen;
        for (uint256 k; k < pqCount;) {
            address signer = pqSigners[k];
            bytes16 root = pqRoots[k];
            uint32 epoch = pqEpochs[k];
            bytes11 pubSeed = Bgs127Verifier.derivePubSeed(chainId, address(_safe), address(this), signer, epoch);
            bytes11 chainSeed = Bgs127Verifier.deriveChainSeed(pubSeed, chainId);
            bytes calldata pqSig = signatures[pqCursor:pqCursor + Bgs127Verifier.SIG_LEN];
            if (!Bgs127Verifier.verify(pubSeed, chainSeed, root, epoch, digest, pqSig)) {
                revert InvalidPqSignature(signer, digest);
            }
            unchecked {
                pqCursor += Bgs127Verifier.SIG_LEN;
                ++k;
            }
        }
    }
}

/// @notice Post-quantum transaction guard for Safe v1.3.0 (supports both GnosisSafe and GnosisSafeL2).
contract PQGuardOnePointThree is PQGuardBase {
    function _singletonL1Inithash() internal pure override returns (bytes32) {
        return 0x30632ce72e4de7408243bfe08d3359ce0f494543f08c113cc4d4232282bf6c6c;
    }

    function _singletonL2Inithash() internal pure override returns (bytes32) {
        return 0x49f30800a6ac5996a48b80c47ff20f19f8728812498a2a7fe75a14864fab6438;
    }

    function _isSupportedProxyCodeHash(bytes32 safeCodeHash) internal pure override returns (bool) {
        return safeCodeHash == _SAFE_PROXY_1_1_CODEHASH || safeCodeHash == _SAFE_PROXY_1_3_CODEHASH;
    }

    function _deployFallbackHandler(ISafe _safe) internal override returns (address) {
        return address(new PQFallbackHandlerLegacy(_safe, this));
    }

    constructor(ISafe _safe) PQGuardBase(_safe) {}
}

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

    function _deployFallbackHandler(ISafe _safe) internal override returns (address) {
        return address(new PQFallbackHandlerLegacy(_safe, this));
    }

    constructor(ISafe _safe) PQGuardBase(_safe) {}
}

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

    function _deployFallbackHandler(ISafe _safe) internal override returns (address) {
        return address(new PQFallbackHandlerOnePointFive(_safe, this));
    }

    function _isAllowedFallback(address handler) internal view override returns (bool) {
        return super._isAllowedFallback(handler)
            || (handler == _TOKEN_CALLBACK_HANDLER && _TOKEN_CALLBACK_HANDLER.code.length != 0);
    }

    constructor(ISafe _safe) PQGuardBase(_safe) {}
}
