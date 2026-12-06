# pqguard

`pqguard` is a post-quantum transaction guard and `ERC-1271` fallback handler for Safe{Wallet} smart accounts (versions `v1.3.0`, `v1.4.1`, and `v1.5.0`), paired with a Rust off-chain signer.

Every non-contract Safe owner enrolled in the guard must supply a `BGS-CC-127` hash-based few-time signature (Ren and Yu, [ePrint 2026/2502](https://eprint.iacr.org/2026/2502), instantiated over Ethereum `Keccak-256` at `127`-bit query-step security) alongside their standard Safe signature. Because root registration and rotation happen only through Safe transactions (`onlySafe`), an adversary who recovers every owner's ECDSA private key cannot execute transactions, forge `ERC-1271` messages, or overwrite post-quantum roots.

## Repository Map

- `src/BgsCc127Verifier.sol`: `BGS-CC-127` verifier library (`1,332`-byte signatures, `164` `Keccak-256` calls for each signature). Its header comment is the complete definition of the scheme: the key structure, every hash input, and the signature layout. The `162` tree hashes run in inline `memory-safe` assembly that writes only to scratch space (`0x00..0x3f`).
- `src/PQGuard.sol`:
  - `PQGuardBase`: guard for one Safe with `immutable safe`, `immutable fallbackHandler`, and `immutable keyChainId`. It stores each signer's `128`-bit root and `32`-bit epoch in one storage slot (`PackedSignerKey`), requires each new root to raise the epoch by exactly `1`, and verifies the `BGS-CC-127` signatures at the end of Safe's `signatures` bytes.
  - `PQGuardOnePointThree`, `PQGuardOnePointFourPointOne`, `PQGuardOnePointFive`: the guards for each Safe version. Each one fixes the `CREATE2` addresses of that version's `Safe` and `SafeL2` singletons, the accepted `SafeProxy` code hashes, and the accepted fallback handlers.
- `src/PQFallbackHandler.sol`: fallback handlers without state that inherit Safe's `TokenCallbackHandler` and `ISignatureValidator`. A handler answers `ERC-1271` requests by calling both `safe.checkSignatures` and the guard's `verifySignatures`. Each Safe version has its own handler (`PQFallbackHandlerOnePointThree`, `PQFallbackHandlerOnePointFourPointOne`, `PQFallbackHandlerOnePointFive`), which passes to a signatory that is a contract the same bytes as Safe's `CompatibilityFallbackHandler` of that version, so a contract signature is valid under the paired handler exactly when it is valid under Safe's handler. Each handler also has the `simulate` function of Safe's handler, which gas estimation tools call through the Safe. It is a separate contract from the guard so that Safe's `FallbackManager` cannot forward an external call to `PQGuard.setRoot`. The guard accepts no other `ERC-1271` handler: Safe's `CompatibilityFallbackHandler` would accept a message with ECDSA signatures alone.
- `src/SafeLib.sol`: Safe EIP-712 transaction and message hashing, and readers for the Safe's guard, fallback handler, and singleton.
- `test/`: unit tests (`PQGuard.t.sol`) and Rust-to-Solidity cross-verification tests (`PQGuardEndToEnd.t.sol`) running against locally compiled Safe `v1.3.0`, `v1.4.1`, and `v1.5.0` bytecode (`test/fixtures/safe-artifacts.json`) and real Rust-generated signatures (`test/fixtures/pq-vectors.json`).
- `signer/`: `pqguard-signer` Rust library and CLI (`alloy-primitives` with `asm-keccak`, `rayon`, `subtle`, `zeroize`). It derives the secrets of each key from a `32`-byte master seed and the key's chain ID, Safe, guard, signer, and epoch; builds a bucket cache file (about `16` KB of values that are not secret; the signer trusts the file after it checks the file against the root that you pass, so keep the file where only you can write); and signs digests of Safe transactions and `ERC-1271` messages.

## Design Highlights

- **Signature encoding:** The last `k ⋅ 1,332` bytes of Safe's `signatures` argument are the `BGS-CC-127` signatures, in Safe's ascending owner address order. They must not overlap the bytes that Safe reads (the `65`-byte static parts and any `v == 0` contract signature payloads); bytes between the two regions are ignored. A signatory with a zero root supplies no post-quantum signature, and neither does a deployed contract whose code does not start with `0xef` and that signs with `v == 0` or `v == 1`.
- **EIP-7702 and counterfactual contracts:** Under EIP-3541, deployed contracts cannot start with `0xef`; under EIP-7702, delegated EOAs hold `0xef0100 || target`. Treating all `0xef`-prefixed bytecode as non-contract ensures an attacker cannot bypass post-quantum checks by delegating a compromised EOA to an `ERC-1271` contract and signing with `v == 0`. Counterfactual contracts skip post-quantum verification once deployed if signing via `v == 0` or `v == 1`.
- **Safe v1.5.0 modules:** `PQGuardOnePointFive` implements `ITransactionGuard` only (not `IModuleGuard`), because module transactions carry no owner signatures.
- **Chain-ID changes:** `PQGuardBase` records `keyChainId = block.chainid` at deployment and derives every key for `keyChainId`, while Safe's `domainSeparator()` uses the current `block.chainid`. If a network changes its chain ID, enrolled owners keep their keys: they pass `guard.keyChainId()` to `--chain-id` and compute the Safe digest with the network's current chain ID. Every `uint256` chain ID is supported.

## Building and Testing

### Solidity (Foundry + `solc 0.8.39`, London EVM)

```sh
git submodule update --init --recursive
forge fmt --check
forge build --sizes
forge test -vvv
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

1. Deploy `PQGuardOnePointThree(safe)`, `PQGuardOnePointFourPointOne(safe)`, or `PQGuardOnePointFive(safe)` through the factory. The constructor checks the EVM version that the compiler targeted, the factory, the Safe proxy code hash, and that at least one of the version's two singletons exists. It then deploys the paired fallback handler at `guard.fallbackHandler()`. The constructor does not read the Safe's current singleton, so the guard for a newer Safe version can be deployed before the Safe migrates to that version.
2. In one Safe batch (or separate transactions in order):
   - Call `safe.setFallbackHandler(guard.fallbackHandler())` (or `address(0)`, or Safe `v1.5.0`'s canonical `TokenCallbackHandler` if `ERC-1271` is not needed).
   - Call `safe.setGuard(address(guard))`. Safe `v1.4.1` and `v1.5.0` call the guard's `supportsInterface` inside `setGuard`. If the Safe's singleton or fallback handler is not acceptable, that call reverts with `UnexpectedSingleton` or `IncorrectFallbackHandler`, and `setGuard` reverts with the same error. Safe `v1.3.0` does not call `supportsInterface`. `PQGuardOnePointThree` has no such function, so `setGuard` of Safe `v1.4.1` and `v1.5.0` reverts for it (without revert data).
   - Call `guard.setRoot(owner, root, 1)` from the Safe for each owner to enroll. A nonzero root requires `guard` to be installed on `safe`, a supported singleton, and an allowed fallback handler.

If the owners of a Safe `v1.3.0` install `PQGuardOnePointThree` while another fallback handler or an unsupported singleton is configured, `setRoot` and ordinary transactions revert. A Safe transaction that calls `setGuard(address(0))` always passes `checkAfterExecution` and removes the guard. If only the fallback handler is wrong, a Safe transaction that calls `setFallbackHandler(...)` with an allowed handler also passes.

## Rust Signer CLI (`pqguard-signer`)

Supply the `32`-byte hex master seed via `--seed-env <VAR>` (default `PQGUARD_MASTER_SEED`), `--seed-file <path>`, or `--seed-stdin`.

```sh
# 1. Build the key for epoch 1, write its bucket cache file, and print its 16-byte root
pqguard-signer build-cache \
  --chain-id "$KEY_CHAIN_ID" --safe "$SAFE" --guard "$GUARD" --signer "$OWNER" \
  --epoch 1 --cache owner-ep1.cache

# 2. Check a cache file against the root that the guard stores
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
