// SPDX-License-Identifier: MIT
pragma solidity =0.8.39;

import {IERC165} from "@safe/interfaces/IERC165.sol";
import {ISafe} from "@safe/interfaces/ISafe.sol";
import {Enum} from "@safe/libraries/Enum.sol";
import {BgsCc127Verifier} from "./BgsCc127Verifier.sol";
import {
    IPQGuardVerifier,
    PQFallbackHandlerOnePointFive,
    PQFallbackHandlerOnePointFourPointOne,
    PQFallbackHandlerOnePointThree
} from "./PQFallbackHandler.sol";
import {SafeLib} from "./SafeLib.sol";

/// @notice Safe transaction guard interface without ERC-165 (compatible with Safe v1.3.0+).
/// @dev `type(IGuard).interfaceId` equals Safe's `type(ITransactionGuard).interfaceId` (`0xe6d7a83a`).
interface IGuard {
    function checkTransaction(
        address to,
        uint256 value,
        bytes memory data,
        Enum.Operation operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        bytes memory signatures,
        address msgSender
    ) external;

    function checkAfterExecution(bytes32 hash, bool success) external;
}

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

/// @notice Contract whose creation code hash depends on the EVM version that the compiler targets.
/// @dev A compiler that targets Shanghai or later emits `PUSH0` (0x5f) where a London target emits
///      `PUSH1 0x00`. The guard constructor compares this contract's creation code hash with the
///      London value, so a guard compiled for a later EVM version cannot be deployed.
contract EvmVersionDummy {
    function dummy() external pure returns (uint256) {
        return 0;
    }
}

/// @title PQGuardBase
/// @notice Safe transaction guard that requires a BGS-CC-127 post-quantum signature from every
///         signatory that has a registered root and is not a contract.
///
/// Structure
/// ---------
/// One guard serves one Safe proxy. The guard must be deployed through the `CREATE2` factory that
/// deployed the Safe singleton, because the constructor computes the singleton addresses from
/// `msg.sender`. The constructor checks the EVM version that the compiler targeted, the factory,
/// the code hash of the Safe proxy, and that at least one of the two singletons exists. It does
/// not read the Safe's current singleton, so the guard for a newer Safe version can be deployed
/// before the Safe migrates to that version. The constructor also deploys the paired fallback
/// handler (`fallbackHandler`), a separate contract without state-changing functions that
/// answers `ERC-1271` requests for the Safe.
///
///   1. Transaction execution (`Safe.execTransaction`):
///      Safe increments `nonce`, checks `threshold` Safe signatures in ascending signatory order,
///      and calls `checkTransaction`. The guard recomputes the transaction hash from
///      `safe.nonce() - 1` and the current `block.chainid`, recovers the same signatories, and
///      verifies one post-quantum signature for each signatory that needs one (see
///      `_verifySignatures`). After execution, `checkAfterExecution` requires the Safe to use a
///      supported singleton and an allowed fallback handler, unless the transaction removed this
///      guard from the Safe.
///   2. Root registration, rotation, and clearing (`setRoot`):
///      Each owner of `safe` that is not a contract calls `setRoot` from its own address. The call
///      requires `safe` to pass `_checkSafeConfiguration` and to have this guard installed. Safe
///      v1.3.0 does not query a guard when it installs one, so on that version this is the first
///      point at which the configuration is checked. Every call verifies `BGS-CC-127` signatures
///      over `setRootDigest`, an EIP-712 digest that binds `block.chainid`, this guard, `safe`,
///      the caller, the stored root and epoch, and the requested root and epoch. Setting a nonzero
///      root requires a signature under the new root and epoch (`currentEpoch + 1`). Replacing or
///      clearing a nonzero root also requires a signature under the current root and epoch, so an
///      attacker with the owner's ECDSA key cannot overwrite or clear a registered root.
///   3. `ERC-1271` message validation (`PQFallbackHandler` calls `verifySignatures`):
///      Safe's `CompatibilityFallbackHandler` calls `safe.checkSignatures` and never calls a
///      guard, so it would accept a message with ECDSA signatures alone. `_isAllowedFallback`
///      therefore permits only the paired handler, which calls both `safe.checkSignatures` and
///      `verifySignatures`, or no handler.
///
/// Signature layout
/// ----------------
/// Safe reads the first `threshold * 65` bytes of `signatures` and the `v == 0` contract
/// signature payloads that those bytes point to. Safe ignores all other bytes. The post-quantum
/// signatures are the last `k * 1,716` bytes: one for each signatory that needs one, in the
/// ascending signatory order that Safe requires. They must not overlap the bytes that Safe reads.
/// Bytes between the two regions are ignored.
///
///   0           staticEnd         safeSignaturesEnd      length - k * 1,716               length
///   ┌───────────┬─────────────────┬──────────────────────┬───────────┬─────┬───────────────┐
///   │ static    │ v == 0 payloads │ ignored              │ PQ sig 0  │ ... │ PQ sig k - 1  │
///   │ parts     │ (0+ bytes)      │ (0+ bytes)           │ 1,716 B   │     │ 1,716 B       │
///   └───────────┴─────────────────┴──────────────────────┴───────────┴─────┴───────────────┘
///
/// Contracts and EIP-7702
/// ----------------------
/// A signatory that is a contract signs through `v == 0` (`ERC-1271`) or `v == 1` (approved hash)
/// and has no post-quantum key, so `_verifySignatures` asks such a signatory for no post-quantum
/// signature. EIP-7702 lets the holder of an ECDSA key give that account the code
/// `0xef0100 || target`. EIP-3541 forbids every other deployed code that starts with `0xef`.
/// `_isContract` therefore treats code that starts with `0xef` as no code, so an account with an
/// EIP-7702 delegation still needs its post-quantum signature. `setRoot` rejects a contract as
/// signer. A root can still exist for a contract if the root was set before the contract was
/// deployed at that address; that root has no effect while the contract signs with `v == 0` or
/// `v == 1`.
abstract contract PQGuardBase is IGuard, IPQGuardVerifier {
    using PackedSignerKeyLib for PackedSignerKey;
    using SafeLib for ISafe;

    event RootUpdated(address indexed signer, bytes16 indexed root, uint32 indexed epoch);

    error PermissionDenied();
    error GuardNotInstalled();
    error ContractSignerNotAllowed(address signer);
    error InvalidEpoch(address signer, uint32 currentEpoch, uint32 providedEpoch);
    error RootNotSet(address signer);
    error UnexpectedSignature();
    error InvalidThreshold();
    /// @dev `signatures` has `actual` bytes, and the static parts, the `v == 0` payloads and the
    ///      required post-quantum signatures need `minimum` bytes.
    error InvalidSignatureLength(uint256 actual, uint256 minimum);
    /// @dev The `v == 0` payload of `signer` at `dataOffset` does not lie between the static parts
    ///      and the end of `signatures`.
    error InvalidContractSignature(address signer, uint256 dataOffset);
    /// @dev `signer` is the zero address, or is not below `nextSigner`, the signatory of the next
    ///      Safe signature (zero when `signer` belongs to the last one).
    error InvalidSignatureOrder(address signer, address nextSigner);
    error InvalidPqSignature(address signer, bytes32 digest);
    error UnsupportedSafeDeployment();
    error UnexpectedSingleton(address singleton);
    error IncorrectFallbackHandler(address handler);

    ISafe public immutable safe;
    /// @notice The fallback handler that this guard deployed for `safe`. `_isAllowedFallback`
    ///         decides whether the handler that `safe` currently uses is acceptable.
    address public immutable fallbackHandler;
    /// @notice `block.chainid` at deployment. Every key under this guard is derived for this
    ///         value, so keys stay valid if the network changes its chain ID.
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

    bytes32 internal constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 internal constant EIP712_NAME_HASH = keccak256("PQGuard");
    bytes32 internal constant EIP712_VERSION_HASH = keccak256("1");
    bytes32 internal constant SET_ROOT_TYPEHASH = keccak256(
        "SetRoot(address safe,address signer,bytes16 currentRoot,uint32 currentEpoch,bytes16 newRoot,uint32 expectedEpoch)"
    );

    /// @dev `keccak256(type(EvmVersionDummy).creationCode)` under solc 0.8.39, London EVM, via-IR, runs = 999,999.
    bytes32 internal constant _EVM_VERSION_DUMMY_INITHASH =
        0x51d7dac6578ec3b856ad87ce631e3a5b9a3b271589fe6c831fd85cd093506e42;

    mapping(address signer => PackedSignerKey) internal _signerKeys;

    function _singletonL1Inithash() internal pure virtual returns (bytes32);
    function _singletonL2Inithash() internal pure virtual returns (bytes32);

    /// @dev A Safe keeps the proxy it was created with when it migrates to a newer singleton, so
    ///      the guard for one Safe version accepts the proxies of that version and of all earlier
    ///      versions. Each later version adds its own proxy in an override.
    function _isSupportedProxyCodeHash(bytes32 safeCodeHash) internal pure virtual returns (bool) {
        return safeCodeHash == _SAFE_PROXY_1_1_CODEHASH || safeCodeHash == _SAFE_PROXY_1_3_CODEHASH;
    }

    function _deployFallbackHandler(ISafe safe_) internal virtual returns (address);

    function _isSupportedFactory(address deployer) internal pure returns (bool) {
        return deployer == _NON_EIP155_CREATE2_FACTORY || deployer == _SAFE_SINGLETON_FACTORY
            || deployer == _ERC7955_CREATE2_FACTORY || deployer == _EIP7997_CREATE2_FACTORY;
    }

    function _predictCreate2(bytes32 initHash) internal view returns (address) {
        return address(
            uint160(uint256(keccak256(bytes.concat(bytes1(0xff), bytes20(uint160(msg.sender)), bytes32(0), initHash))))
        );
    }

    constructor(ISafe safe_) {
        if (!_isSupportedDeployment(safe_)) {
            revert UnsupportedSafeDeployment();
        }
        safe = safe_;
        keyChainId = block.chainid;
        fallbackHandler = _deployFallbackHandler(safe_);
    }

    function _isSupportedDeployment(ISafe safe_) internal view returns (bool) {
        return keccak256(type(EvmVersionDummy).creationCode) == _EVM_VERSION_DUMMY_INITHASH
            && _isSupportedFactory(msg.sender) && _isSupportedProxyCodeHash(address(safe_).codehash)
            && (_SINGLETON_L1.code.length != 0 || _SINGLETON_L2.code.length != 0);
    }

    function _isSupportedSingleton(address singleton) internal view returns (bool) {
        return (singleton == _SINGLETON_L1 || singleton == _SINGLETON_L2) && singleton.code.length != 0;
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

    /// @notice Returns the stored 128-bit BGS-CC-127 root and 32-bit epoch for `signer`.
    function signerKey(address signer) external view returns (bytes16 root, uint32 epoch) {
        PackedSignerKey packed = _signerKeys[signer];
        return (packed.root(), packed.epoch());
    }

    /// @notice Returns the EIP-712 domain separator of this guard for the current `block.chainid`.
    function domainSeparator() public view returns (bytes32) {
        return keccak256(
            abi.encode(EIP712_DOMAIN_TYPEHASH, EIP712_NAME_HASH, EIP712_VERSION_HASH, block.chainid, address(this))
        );
    }

    /// @notice Returns the EIP-712 digest that a signer signs to register, replace, or clear its root.
    /// @dev Binds `block.chainid` in the EIP-712 domain so a signed root update cannot be replayed
    ///      after a chain ID change. Key derivation still uses `keyChainId`.
    function setRootDigest(
        address signer,
        bytes16 currentRoot,
        uint32 currentEpoch,
        bytes16 newRoot,
        uint32 expectedEpoch
    ) public view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(SET_ROOT_TYPEHASH, address(safe), signer, currentRoot, currentEpoch, newRoot, expectedEpoch)
        );
        return keccak256(abi.encodePacked(bytes2(0x1901), domainSeparator(), structHash));
    }

    /// @notice Sets, replaces, or clears the BGS-CC-127 root of `msg.sender`.
    /// @dev A nonzero `newRoot` requires `expectedEpoch == currentEpoch + 1` and a valid
    ///      `newRootSignature` under `(newRoot, expectedEpoch)`. The epoch is part of key
    ///      derivation, so the signer must know the epoch before it can compute the root, and steps
    ///      of exactly 1 keep the 32-bit epoch from being exhausted by one call. Clearing
    ///      (`newRoot == 0`) requires an active root, `expectedEpoch == 0`, and an empty
    ///      `newRootSignature`; it keeps the stored epoch so the next nonzero root still gets a new
    ///      epoch. Any change to an active root requires a valid `currentRootSignature` under
    ///      `(currentRoot, currentEpoch)`; setting a root when none is stored requires an empty
    ///      `currentRootSignature`.
    function setRoot(
        bytes16 newRoot,
        uint32 expectedEpoch,
        bytes calldata newRootSignature,
        bytes calldata currentRootSignature
    ) external {
        address signer = msg.sender;
        ISafe safe_ = safe;
        // `_checkSafeConfiguration` reads the singleton from the proxy's own code first. The
        // `getGuard` and `isOwner` calls below run singleton code, which is trusted only after that
        // check.
        _checkSafeConfiguration(safe_);
        if (safe_.getGuard() != address(this)) {
            revert GuardNotInstalled();
        }
        if (!safe_.isOwner(signer)) {
            revert PermissionDenied();
        }
        if (_isContract(signer)) {
            revert ContractSignerNotAllowed(signer);
        }

        PackedSignerKey packed = _signerKeys[signer];
        bytes16 currentRoot = packed.root();
        uint32 currentEpoch = packed.epoch();

        if (newRoot != bytes16(0)) {
            uint256 nextEpoch;
            unchecked {
                nextEpoch = uint256(currentEpoch) + 1;
            }
            if (uint256(expectedEpoch) != nextEpoch) {
                revert InvalidEpoch(signer, currentEpoch, expectedEpoch);
            }
        } else {
            if (currentRoot == bytes16(0)) {
                revert RootNotSet(signer);
            }
            if (expectedEpoch != 0) {
                revert InvalidEpoch(signer, currentEpoch, expectedEpoch);
            }
        }

        if (currentRoot == bytes16(0) && currentRootSignature.length != 0) {
            revert UnexpectedSignature();
        }
        if (newRoot == bytes16(0) && newRootSignature.length != 0) {
            revert UnexpectedSignature();
        }

        bytes32 digest = setRootDigest(signer, currentRoot, currentEpoch, newRoot, expectedEpoch);
        if (currentRoot != bytes16(0)) {
            _verifySignerSignature(safe_, signer, currentRoot, currentEpoch, digest, currentRootSignature);
        }
        if (newRoot != bytes16(0)) {
            _verifySignerSignature(safe_, signer, newRoot, expectedEpoch, digest, newRootSignature);
            _signerKeys[signer] = PackedSignerKeyLib.pack(newRoot, expectedEpoch);
            emit RootUpdated(signer, newRoot, expectedEpoch);
        } else {
            _signerKeys[signer] = PackedSignerKeyLib.pack(bytes16(0), currentEpoch);
            emit RootUpdated(signer, bytes16(0), currentEpoch);
        }
    }

    /// @inheritdoc IGuard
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
        ISafe safe_ = safe;
        // Safe increments its nonce before it calls `checkTransaction`.
        uint256 nonce = safe_.nonce() - 1;
        bytes32 transactionHash = SafeLib.getTransactionHash(
            safe_, to, value, data, operation, safeTxGas, baseGas, gasPrice, gasToken, refundReceiver, nonce
        );
        _verifySignatures(safe_, transactionHash, signatures);
    }

    /// @inheritdoc IPQGuardVerifier
    function verifySignatures(bytes32 digest, bytes calldata signatures) external view override {
        _verifySignatures(safe, digest, signatures);
    }

    /// @inheritdoc IGuard
    function checkAfterExecution(bytes32, bool) external view override onlySafe {
        ISafe safe_ = safe;
        // A transaction that removes this guard may leave the Safe in any configuration, so the
        // owners can remove the guard and reconfigure or migrate the Safe in one transaction.
        if (safe_.getGuard() != address(this)) {
            return;
        }
        _checkSafeConfiguration(safe_);
    }

    function _isAllowedFallback(address handler) internal view virtual returns (bool) {
        return handler == address(0) || handler == fallbackHandler;
    }

    function _checkSafeConfiguration(ISafe safe_) internal view {
        address singleton = safe_.masterCopy();
        if (!_isSupportedSingleton(singleton)) {
            revert UnexpectedSingleton(singleton);
        }
        address handler = safe_.getFallback();
        if (!_isAllowedFallback(handler)) {
            revert IncorrectFallbackHandler(handler);
        }
    }

    /// @dev Returns whether `account` has code that does not start with `0xef`.
    function _isContract(address account) internal view returns (bool result) {
        assembly ("memory-safe") {
            // Only the first code byte is needed. `extcodecopy` writes 0x00 for an account
            // without code, and `extcodesize` tells that case from code that starts with 0x00.
            extcodecopy(account, 0x00, 0x00, 0x01)
            result := iszero(or(iszero(extcodesize(account)), eq(0xef, byte(0x00, mload(0x00)))))
        }
    }

    function _requireLength(uint256 actual, uint256 minimum) private pure {
        if (actual < minimum) {
            revert InvalidSignatureLength(actual, minimum);
        }
    }

    function _verifySignerSignature(
        ISafe safe_,
        address signer,
        bytes16 signerRoot,
        uint32 signerEpoch,
        bytes32 digest,
        bytes calldata signature
    ) internal view {
        bytes11 publicSeed = BgsCc127Verifier.derivePublicSeed(
            keyChainId, address(safe_), address(this), signer, signerEpoch
        );
        if (!BgsCc127Verifier.verify(publicSeed, signerRoot, signerEpoch, digest, signature)) {
            revert InvalidPqSignature(signer, digest);
        }
    }

    /// @dev Recovers the first `threshold` Safe signatories of `signatures` and verifies one
    ///      BGS-CC-127 signature for each signatory that has a nonzero root, except a contract
    ///      (see `_isContract`) that signs with `v == 0` or `v == 1`. Safe must have accepted
    ///      `signatures` for `digest`; this function does not check that the signatories are
    ///      owners or that their Safe signatures are valid.
    ///
    ///      The loop runs from the last Safe signature to the first. The post-quantum signatures
    ///      are in the same order at the end of `signatures`, so each one is found by counting
    ///      back from the end, and their number need not be known in advance.
    function _verifySignatures(ISafe safe_, bytes32 digest, bytes calldata signatures) internal view {
        uint256 threshold = safe_.getThreshold();
        if (threshold == 0) {
            revert InvalidThreshold();
        }
        uint256 staticEnd = threshold * 65;
        _requireLength(signatures.length, staticEnd);

        uint256 safeSignaturesEnd = staticEnd;
        uint256 postQuantumLength;
        address nextOwner;

        for (uint256 index = threshold; index != 0;) {
            unchecked {
                --index;
            }
            bytes32 r;
            bytes32 s;
            uint256 v;
            assembly ("memory-safe") {
                // `signatures.length >= threshold * 65` keeps these reads inside `signatures`,
                // except the 31 bytes after `v`, which `byte` discards.
                let staticPart := add(signatures.offset, mul(0x41, index))
                r := calldataload(staticPart)
                s := calldataload(add(0x20, staticPart))
                v := byte(0x00, calldataload(add(0x40, staticPart)))
            }

            address currentOwner;
            if (v == 0) {
                currentOwner = address(uint160(uint256(r)));
                uint256 dataOffset = uint256(s);
                unchecked {
                    // `signatures.length >= staticEnd >= 65`, and each subtraction follows the
                    // comparison that bounds it.
                    uint256 lastLengthOffset = signatures.length - 32;
                    if (dataOffset < staticEnd || dataOffset > lastLengthOffset) {
                        revert InvalidContractSignature(currentOwner, dataOffset);
                    }
                    uint256 dataLength;
                    assembly ("memory-safe") {
                        dataLength := calldataload(add(signatures.offset, dataOffset))
                    }
                    if (dataLength > lastLengthOffset - dataOffset) {
                        revert InvalidContractSignature(currentOwner, dataOffset);
                    }
                    uint256 dataEnd = dataOffset + 32 + dataLength;
                    if (dataEnd > safeSignaturesEnd) {
                        safeSignaturesEnd = dataEnd;
                    }
                }
            } else if (v == 1) {
                currentOwner = address(uint160(uint256(r)));
            } else if (v > 30) {
                unchecked {
                    currentOwner = ecrecover(
                        keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", digest)), uint8(v - 4), r, s
                    );
                }
            } else {
                currentOwner = ecrecover(digest, uint8(v), r, s);
            }

            unchecked {
                // Subtracting 1 modulo 2^160 places the zero address above every other address.
                // A zero `nextOwner` (no signatory checked yet) is then a bound that only the
                // zero address fails, and a zero `currentOwner` (failed `ecrecover`) fails
                // against every bound.
                if (uint160(currentOwner) - 1 >= uint160(nextOwner) - 1) {
                    revert InvalidSignatureOrder(currentOwner, nextOwner);
                }
            }
            nextOwner = currentOwner;

            PackedSignerKey packed = _signerKeys[currentOwner];
            bytes16 signerRoot = packed.root();
            if (signerRoot != bytes16(0) && !(v < 2 && _isContract(currentOwner))) {
                uint256 postQuantumStart;
                unchecked {
                    // `safeSignaturesEnd <= signatures.length`, so the sum cannot overflow, and
                    // `_requireLength` bounds the subtraction.
                    postQuantumLength += BgsCc127Verifier.SIGNATURE_LENGTH;
                    _requireLength(signatures.length, safeSignaturesEnd + postQuantumLength);
                    postQuantumStart = signatures.length - postQuantumLength;
                }
                _verifySignerSignature(
                    safe_,
                    currentOwner,
                    signerRoot,
                    packed.epoch(),
                    digest,
                    signatures[postQuantumStart:postQuantumStart + BgsCc127Verifier.SIGNATURE_LENGTH]
                );
            }
        }

        // A `v == 0` payload of an earlier signatory may end after the start of a post-quantum
        // signature that the loop has already verified.
        unchecked {
            _requireLength(signatures.length, safeSignaturesEnd + postQuantumLength);
        }
    }
}

/// @title PQGuardErc165
/// @notice ERC-165 support for the guards of Safe v1.4.1 and v1.5.0, which query a guard inside
///         `setGuard` and refuse to install it unless the answer is `true`.
abstract contract PQGuardErc165 is PQGuardBase, IERC165 {
    /// @inheritdoc IERC165
    /// @dev Reverts when `safe` asks for the guard interface and does not pass
    ///      `_checkSafeConfiguration`. Safe forwards the revert data to the caller of `setGuard`.
    ///      After an answer of `false`, Safe reverts with `GS300`, which does not say which part of
    ///      the configuration is wrong.
    function supportsInterface(bytes4 interfaceId) external view override returns (bool) {
        if (uint32(interfaceId) == uint32(type(IERC165).interfaceId)) {
            return true;
        }
        ISafe safe_ = safe;
        if (msg.sender != address(safe_) || uint32(interfaceId) != uint32(type(IGuard).interfaceId)) {
            return false;
        }
        _checkSafeConfiguration(safe_);
        return true;
    }

    function _isSupportedProxyCodeHash(bytes32 safeCodeHash) internal pure virtual override returns (bool) {
        return super._isSupportedProxyCodeHash(safeCodeHash) || safeCodeHash == _SAFE_PROXY_1_4_CODEHASH;
    }
}

/// @title PQGuardOnePointThree
/// @notice Post-quantum transaction guard for Safe v1.3.0 (`GnosisSafe` and `GnosisSafeL2`).
/// @dev Has no `supportsInterface` function, which Safe v1.3.0 never calls. Safe v1.4.1 and
///      v1.5.0 call it inside `setGuard`. That call reverts for this contract, so those versions
///      cannot install it.
contract PQGuardOnePointThree is PQGuardBase {
    constructor(ISafe safe_) PQGuardBase(safe_) {}

    function _singletonL1Inithash() internal pure override returns (bytes32) {
        return 0x30632ce72e4de7408243bfe08d3359ce0f494543f08c113cc4d4232282bf6c6c;
    }

    function _singletonL2Inithash() internal pure override returns (bytes32) {
        return 0x49f30800a6ac5996a48b80c47ff20f19f8728812498a2a7fe75a14864fab6438;
    }

    function _deployFallbackHandler(ISafe safe_) internal override returns (address) {
        return address(new PQFallbackHandlerOnePointThree(safe_, this));
    }
}

/// @title PQGuardOnePointFourPointOne
/// @notice Post-quantum transaction guard for Safe v1.4.1 (`Safe` and `SafeL2`).
contract PQGuardOnePointFourPointOne is PQGuardErc165 {
    constructor(ISafe safe_) PQGuardBase(safe_) {}

    function _singletonL1Inithash() internal pure override returns (bytes32) {
        return 0xbdd9e3833a8bdf0f6b4312e07bc851afc298d53690a00a28cade5de8b6ac0f36;
    }

    function _singletonL2Inithash() internal pure override returns (bytes32) {
        return 0x3555bd3ee95b1c6605c602740d71efaf200068e0395ccd701ac82ab8e42307bd;
    }

    function _deployFallbackHandler(ISafe safe_) internal override returns (address) {
        return address(new PQFallbackHandlerOnePointFourPointOne(safe_, this));
    }
}

/// @title PQGuardOnePointFive
/// @notice Post-quantum transaction guard for Safe v1.5.0 (`Safe` and `SafeL2`).
/// @dev Implements the transaction guard interface and not `IModuleGuard`, because a module
///      transaction carries no owner signatures. Also accepts Safe v1.5.0's `TokenCallbackHandler`
///      as the Safe's fallback handler; that handler has no `ERC-1271` function.
contract PQGuardOnePointFive is PQGuardErc165 {
    address private immutable _TOKEN_CALLBACK_HANDLER =
        _predictCreate2(0xabaed42c0b2d8612d844777555608d819901cfeab4e294b0030ea970a6097e24);

    constructor(ISafe safe_) PQGuardBase(safe_) {}

    function _singletonL1Inithash() internal pure override returns (bytes32) {
        return 0x3c32e7eb3961c145eef8620b24e8b829e6d2062a5730629d6169319f29fc1d07;
    }

    function _singletonL2Inithash() internal pure override returns (bytes32) {
        return 0x4784b1a3de5d71a416f0f5d987aef075f63287002bd2de704a9e68e57ffee658;
    }

    function _isSupportedProxyCodeHash(bytes32 safeCodeHash) internal pure override returns (bool) {
        return super._isSupportedProxyCodeHash(safeCodeHash) || safeCodeHash == _SAFE_PROXY_1_5_CODEHASH;
    }

    function _deployFallbackHandler(ISafe safe_) internal override returns (address) {
        return address(new PQFallbackHandlerOnePointFive(safe_, this));
    }

    function _isAllowedFallback(address handler) internal view override returns (bool) {
        return super._isAllowedFallback(handler)
            || (handler == _TOKEN_CALLBACK_HANDLER && _TOKEN_CALLBACK_HANDLER.code.length != 0);
    }
}
