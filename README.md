# pqguard

`pqguard` is a post-quantum transaction guard and `ERC-1271` fallback handler for Safe{Wallet} smart accounts (versions `v1.3.0`, `v1.4.1`, and `v1.5.0`), paired with a Rust off-chain signer.

Every non-contract Safe owner enrolled in the guard must supply a `BGS-CC-127` hash-based few-time signature (Ren and Yu, [ePrint 2026/2502](https://eprint.iacr.org/2026/2502), instantiated over Ethereum `Keccak-256` at `127`-bit query-step security) alongside their standard Safe signature. Because root registration and rotation happen only through Safe transactions (`onlySafe`), an adversary who recovers every owner's ECDSA private key cannot execute transactions, forge `ERC-1271` messages, or overwrite post-quantum roots.

## Repository Map

- `src/BgsCc127Verifier.sol`: `BGS-CC-127` verifier library (`1,332`-byte fixed signatures, `164` `Keccak-256` calls per signature). Framing and codeword decoding run in plain Solidity; inline `memory-safe` Yul is confined to the scratch-only (`0x00..0x3f`) inner hash loops.
- `src/PQGuard.sol`:
  - `PQGuardBase`: per-Safe guard binding `immutable safe`, `immutable fallbackHandler`, and `immutable keyChainId`, storing each signer's `128`-bit root and `32`-bit epoch in one packed storage slot (`PackedSignerKey`), enforcing strict `+1` epoch progression on rotation, and verifying tail-appended `BGS-CC-127` signatures.
  - `PQGuardOnePointThree`, `PQGuardOnePointFourPointOne`, `PQGuardOnePointFive`: version-specific guards pinning canonical `CREATE2`-predicted L1 `Safe` and L2 `SafeL2` singletons, `SafeProxy` runtime codehashes, and allowed fallback handlers.
- `src/PQFallbackHandler.sol`: stateless read-only fallback handlers inheriting Safe's `TokenCallbackHandler` and `ISignatureValidator`. Kept separate from `PQGuard` so Safe's `FallbackManager` cannot forward external calls to `PQGuard.setRoot`. Rejects Safe's `CompatibilityFallbackHandler`, which would otherwise permit ECDSA-only `ERC-1271` forgery.
- `src/SafeLib.sol`: pure-Solidity Safe EIP-712 transaction and message hashing, Safe storage-slot accessors, and `EvmVersionDummy` (pinning compilation to London EVM).
- `test/`: unit tests (`PQGuard.t.sol`) and Rust-to-Solidity cross-verification tests (`PQGuardEndToEnd.t.sol`) running against locally compiled Safe `v1.3.0`, `v1.4.1`, and `v1.5.0` bytecode (`test/fixtures/safe-artifacts.json`) and real Rust-generated signatures (`test/fixtures/pq-vectors.json`).
- `signer/`: `pqguard-signer` Rust library and CLI (`alloy-primitives` with `asm-keccak`, `rayon`, `subtle`, `zeroize`) deriving epoch-scoped local secrets from a `32`-byte master seed, building self-authenticating `16` KB bucket caches, and signing digests for Safe transactions and `ERC-1271` messages.

## Design Highlights

- **Signature encoding:** Append `k ⋅ 1,332` bytes of `BGS-CC-127` signatures directly after Safe's standard `signatures` bytes (including any `v == 0` dynamic contract signature payloads) in Safe's ascending owner address order. Signatories with zero root and deployed non-`0xef` contract owners do not supply post-quantum signatures.
- **EIP-7702 and counterfactual contracts:** Under EIP-3541, deployed contracts cannot start with `0xef`; under EIP-7702, delegated EOAs hold `0xef0100 || target`. Treating all `0xef`-prefixed bytecode as non-contract ensures an attacker cannot bypass post-quantum checks by delegating a compromised EOA to an `ERC-1271` contract and signing with `v == 0`. Counterfactual contracts skip post-quantum verification once deployed if signing via `v == 0` or `v == 1`.
- **Safe v1.5.0 modules:** `PQGuardOnePointFive` implements `ITransactionGuard` only (not `IModuleGuard`), because module transactions carry no owner signatures.
- **Chain-ID changes:** `PQGuardBase` records `keyChainId = block.chainid` at deployment and uses `keyChainId` for all post-quantum key derivation, while Safe's `domainSeparator()` uses the live `block.chainid`. If a network changes its chain ID, enrolled owners keep signing with their existing keys by passing `guard.keyChainId()` to `--chain-id` and computing the Safe digest with the network's current chain ID.

## Building and Testing

### Solidity (Foundry + `solc 0.8.39`, London EVM)

```sh
git submodule update --init --recursive
forge fmt --check
forge build --sizes
forge test -vv
```

### Rust Signer (`signer/`)

```sh
cd signer
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --release
```

## Installing a Guard on a Safe

Deploy guards through the same canonical `CREATE2` factory that deployed the Safe singleton (`0x914d7Fec6aaC8cd542e72Bca78B30650d45643d7` Safe Singleton Factory, `0x4e59b44847b379578588920cA78FbF26c0B4956C` Nick's factory, `0xC0DEb853af168215879d284cc8B4d0A645fA9b0E` ERC-7955, or `0x0000000000000000000000000000000000000012` EIP-7997). All three Safe versions (`v1.3.0`, `v1.4.1`, and `v1.5.0`) follow the same deployment order:

1. Deploy `PQGuardOnePointThree(safe)`, `PQGuardOnePointFourPointOne(safe)`, or `PQGuardOnePointFive(safe)` through the factory. The constructor checks the chain ID bound, EVM version, factory, Safe proxy codehash, and on-chain presence of at least one canonical singleton, then deploys the paired fallback handler at `guard.fallbackHandler()`. Because `safe.masterCopy()` and `safe.isOwner(...)` are deferred out of the constructor, a Safe can pre-deploy a newer guard before migrating its singleton.
2. In one Safe batch (or separate transactions in order):
   - Call `safe.setFallbackHandler(guard.fallbackHandler())` (or `address(0)`, or Safe `v1.5.0`'s canonical `TokenCallbackHandler` if `ERC-1271` is not needed).
   - Call `safe.setGuard(address(guard))`. On Safe `v1.4.1` and `v1.5.0`, Safe validates the configuration through `supportsInterface` during `setGuard`. Safe `v1.3.0` does not call `supportsInterface` (and `PQGuardOnePointThree` omits `IERC165` so Safe `v1.4.1`/`v1.5.0` reject it with `GS300`).
   - Call `guard.setRoot(owner, root, 1)` from the Safe for each owner to enroll. Activating any nonzero root requires `guard` to be installed on `safe` with a supported singleton, an allowed fallback handler, and neither `guard` nor `fallbackHandler` listed as an owner.

If a Safe `v1.3.0` owner installs `PQGuardOnePointThree` while `CompatibilityFallbackHandler` or an unsupported singleton is still configured, `setRoot` and ordinary transactions revert until the owners execute a Safe transaction calling `setFallbackHandler(...)` or `setGuard(address(0))` (both of which pass `checkAfterExecution`).

## Rust Signer CLI (`pqguard-signer`)

Supply the `32`-byte hex master seed via `--seed-env <VAR>` (default `PQGUARD_MASTER_SEED`), `--seed-file <path>`, or `--seed-stdin`.

```sh
# 1. Build the 16 KB bucket root cache and compute the 16-byte root for epoch 1
pqguard-signer build-cache \
  --chain-id "$KEY_CHAIN_ID" --safe "$SAFE" --guard "$GUARD" --signer "$OWNER" \
  --epoch 1 --cache owner-ep1.cache

# 2. Verify a cache file against an on-chain root (< 1 ms)
pqguard-signer verify-cache --cache owner-ep1.cache --expect-root "$ROOT"

# 3. Sign a Safe transaction or ERC-1271 message digest (optionally appending to Safe signatures)
pqguard-signer sign \
  --chain-id "$KEY_CHAIN_ID" --safe "$SAFE" --guard "$GUARD" --signer "$OWNER" \
  --epoch 1 --cache owner-ep1.cache --expect-root "$ROOT" \
  --digest "$DIGEST" --append-to "$SAFE_SIGS"

# 4. Verify a 1,332-byte signature off-chain
pqguard-signer verify \
  --chain-id "$KEY_CHAIN_ID" --safe "$SAFE" --guard "$GUARD" --signer "$OWNER" \
  --epoch 1 --root "$ROOT" --digest "$DIGEST" --signature "$PQ_SIG"
```
