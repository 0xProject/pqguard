# pqguard

`pqguard` is a post-quantum transaction guard and `ERC-1271` fallback handler for Safe{Wallet} smart accounts (versions `v1.3.0`, `v1.4.1`, and `v1.5.0`), paired with a Rust off-chain signer.

Every Safe owner that is not a contract and has a registered root in the guard supplies a `BGS-CC-127` hash-based few-time signature (Ren and Yu, [ePrint 2026/2502](https://eprint.iacr.org/2026/2502), instantiated over Ethereum `Keccak-256` at `127`-bit query-step security) alongside their standard Safe signature. Each owner enrolls, rotates, or clears their own post-quantum root by calling `guard.setRoot(...)` directly from their own address with a `BGS-CC-127` proof of possession signature under the new root (and an authorizing signature under the current root when rotating or clearing). Because every change to an enrolled root requires a signature under the current post-quantum root, an attacker who recovers every owner's ECDSA private key cannot execute transactions, forge `ERC-1271` messages, or overwrite or clear an enrolled root.

## Repository Map

- `src/BgsCc127Verifier.sol`: `BGS-CC-127` verifier library (`1,716`-byte signatures, `181` `Keccak-256` calls for each signature). Its header comment is the complete definition of the scheme: the key structure, every hash input, and the signature layout. The `179` tree hashes run in inline `memory-safe` assembly that writes only to scratch space (`0x00..0x3f`).
- `src/PQGuard.sol`:
  - `PQGuardBase`: guard for one Safe with `immutable safe`, `immutable fallbackHandler`, and `immutable keyChainId`. It stores each signer's `128`-bit root and `32`-bit epoch in one storage slot (`PackedSignerKey`), requires each new root to raise the epoch by exactly `1`, verifies `BGS-CC-127` signatures over the EIP-712 `setRootDigest` when an owner calls `setRoot` directly, and verifies the `BGS-CC-127` signatures at the end of Safe's `signatures` bytes.
  - `PQGuardOnePointThree`, `PQGuardOnePointFourPointOne`, `PQGuardOnePointFive`: the guards for each Safe version. Each one fixes the `CREATE2` addresses of that version's `Safe` and `SafeL2` singletons, the accepted `SafeProxy` code hashes, and the accepted fallback handlers.
- `src/PQFallbackHandler.sol`: fallback handlers without state that inherit Safe's `TokenCallbackHandler` and `ISignatureValidator`. A handler answers `ERC-1271` requests by calling both `safe.checkSignatures` and the guard's `verifySignatures`. Each Safe version has its own handler (`PQFallbackHandlerOnePointThree`, `PQFallbackHandlerOnePointFourPointOne`, `PQFallbackHandlerOnePointFive`), which passes to a signatory that is a contract the same bytes as Safe's `CompatibilityFallbackHandler` of that version, so a contract signature is valid under the paired handler exactly when it is valid under Safe's handler. Each handler also has the `simulate` function of Safe's handler, which gas estimation tools call through the Safe. It is a separate contract from the guard so that Safe's `FallbackManager` cannot forward an external call to the guard's `onlySafe` hooks (`checkTransaction` and `checkAfterExecution`), and so the guard's bytecode stays focused on signature verification. The guard accepts no other `ERC-1271` handler: Safe's `CompatibilityFallbackHandler` would accept a message with ECDSA signatures alone.
- `src/SafeLib.sol`: Safe EIP-712 transaction and message hashing, and readers for the Safe's guard, fallback handler, and singleton.
- `test/`: unit tests (`PQGuard.t.sol`) and Rust-to-Solidity cross-verification tests (`PQGuardEndToEnd.t.sol`) running against locally compiled Safe `v1.3.0`, `v1.4.1`, and `v1.5.0` bytecode (`test/fixtures/safe-artifacts.json`) and real Rust-generated signatures (`test/fixtures/pq-vectors.json`).
- `signer/`: `pqguard-signer` Rust library and CLI (`alloy-primitives` with `asm-keccak`, `rayon`, `subtle`, `zeroize`). It derives the secrets of each key from a `32`-byte master seed and the key's chain ID, Safe, guard, signer, and epoch; builds a bucket cache file (about `64` KB of values that are not secret; the signer trusts the file after it checks the file against the root that you pass, so keep the file where only you can write); computes EIP-712 `setRoot` digests; and signs digests of Safe transactions, `ERC-1271` messages, and `setRoot` updates.
- `analysis/`: Python scripts (`security_bounds.py` and `verify_bounds.py`) that compute the exact average coverage security of `BGS-CC-127` out to `65,536` signatures and certify the provable upper bound on the probability that an individual key drops below `127` bits at `256` signatures.

## Parameter Choice (`BGS-CC-127`)

`pqguard` uses a standalone `BGS-CC` key (no hypertree, `h = 0`) with `K = 2` independent coordinates, `b = 11` (`2,048` buckets per coordinate), `r = 6` routing layers per bucket, `u = 6` (`64` initial owner trees in layer `0`), `L = 5` (`32` leaves per owner tree), chain capacities `c = (0, 1, 1, 1, 1, 2)`, fixed codeword sum `E = 2` (`N = 11` codewords), and 32-bit rejection threshold `REJECTION_THRESHOLD = 65,536` (`2^16`, so the top `16` bits of the encoder word must be zero).

A standalone key cannot rely on average coverage security alone. In a SPHINCS+ hypertree, a key's forgery probability averages over millions of independent bottom keys. In a standalone key, Safe signatures are public on Ethereum, so an attacker can inspect every deployed key's signature history and target the single weakest key across all deployments. Inside a bucket, signatures that share an owner tree can splice routes and merge codewords across layers; choosing `K = 2` independent coordinates, `2,048` buckets per coordinate, `64` initial owners, `6` layers, and `11` codewords prevents chains of collisions across layers while keeping verification gas, signing time, and key generation time low:

- **Tail security for individual keys at `Q = 256` signatures:** Exact average coverage security is `135.83` bits, and the provable probability that a random key drops below `127` bits after `256` signatures is at most `3.35 × 10^-12` (at most `8.54 × 10^-15` below `125` bits), as certified by `analysis/security_bounds.py`. Across `10^8` deployed key epochs, this keeps the probability of any single key falling below `127` bits well below `1%`, matching the `~10^-11` collision scale of the `88`-bit `publicSeed` at `10^8` keys. Counter exhaustion probability over `256` signatures is below `2^-67,461` (`~2^-67,462`).
- **Graceful degradation past `Q = 256`:** Exact average coverage security remains `133.65` bits at `512` signatures, `131.32` bits at `1,024`, `128.66` bits at `2,048`, `125.44` bits at `4,096`, `121.27` bits at `8,192`, `115.64` bits at `16,384`, `108.06` bits at `32,768`, and `98.23` bits at `65,536`.
- **Verification gas:** Each signature is `1,716` bytes and takes `181` `Keccak-256` calls (`72` chain steps, `107` node combines, `2` message and encoder hashes), with all `11` codewords packed into one `uint256` table and depth `0` unchained. `BgsCc127Verifier.verify` uses `~23.7k` execution gas, giving a marginal verification cost of `109,824` gas under EIP-7976 (`64` gas per calldata byte floor) and `~115.7k` gas under EIP-7976 combined with EIP-7667 (`10×` `KECCAK256` pricing).
- **Signer and key generation speed:** Key generation and epoch rotation require `186,515,455` `Keccak-256` calls (`< 1` minute on a single Cortex-A720 core, `< 15` seconds on four cores) and write a `64` KB bucket cache (`4,096` bucket roots). Signing rebuilds `2` buckets (`91,070` hashes) and performs `~91.8k` expected counter search hashes (`~183k` hashes total, `< 50` ms average on one Cortex-A720 core and `< 15` ms on four cores; a slow message at the 99.9th percentile takes `~726k` hashes).

## Design Highlights

- **Signature encoding:** The last `k ⋅ 1,716` bytes of Safe's `signatures` argument are the `BGS-CC-127` signatures, in Safe's ascending owner address order. They must not overlap the bytes that Safe reads (the `65`-byte static parts and any `v == 0` contract signature payloads); bytes between the two regions are ignored. A signatory with a zero root supplies no post-quantum signature, and neither does a deployed contract whose code does not start with `0xef` and that signs with `v == 0` or `v == 1`.
- **EIP-7702 and counterfactual contracts:** Under EIP-3541, deployed contracts cannot start with `0xef`; under EIP-7702, delegated EOAs hold `0xef0100 || target`. Treating all `0xef`-prefixed bytecode as non-contract ensures an attacker cannot bypass post-quantum checks by delegating a compromised EOA to an `ERC-1271` contract and signing with `v == 0`. Counterfactual contracts skip post-quantum verification once deployed if signing via `v == 0` or `v == 1`.
- **Safe v1.5.0 modules:** `PQGuardOnePointFive` implements `ITransactionGuard` only (not `IModuleGuard`), because module transactions carry no owner signatures.
- **Chain-ID changes:** `PQGuardBase` records `keyChainId = block.chainid` at deployment and derives every key for `keyChainId`, while Safe's `domainSeparator()` and the guard's `domainSeparator()` use the current `block.chainid`. If a network changes its chain ID, enrolled owners keep their keys: they pass `guard.keyChainId()` to `--chain-id` and compute Safe and `setRoot` EIP-712 digests with the network's current chain ID. Every `uint256` chain ID is supported.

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

### Security Analysis (`analysis/`)

```sh
python3 analysis/security_bounds.py
python3 analysis/verify_bounds.py
```

## Installing a Guard on a Safe

Deploy guards through the same canonical `CREATE2` factory that deployed the Safe singleton (`0x914d7Fec6aaC8cd542e72Bca78B30650d45643d7` Safe Singleton Factory, `0x4e59b44847b379578588920cA78FbF26c0B4956C` Nick's factory, `0xC0DEb853af168215879d284cc8B4d0A645fA9b0E` ERC-7955, or `0x0000000000000000000000000000000000000012` EIP-7997). All three Safe versions (`v1.3.0`, `v1.4.1`, and `v1.5.0`) follow the same deployment order:

1. Deploy `PQGuardOnePointThree(safe)`, `PQGuardOnePointFourPointOne(safe)`, or `PQGuardOnePointFive(safe)` through the factory. The constructor checks the EVM version that the compiler targeted, the factory, the Safe proxy code hash, and that at least one of the version's two singletons exists. It then deploys the paired fallback handler at `guard.fallbackHandler()`. The constructor does not read the Safe's current singleton, so the guard for a newer Safe version can be deployed before the Safe migrates to that version.
2. In one Safe batch (or separate transactions in order):
   - Call `safe.setFallbackHandler(guard.fallbackHandler())` (or `address(0)`, or Safe `v1.5.0`'s canonical `TokenCallbackHandler` if `ERC-1271` is not needed).
   - Call `safe.setGuard(address(guard))`. Safe `v1.4.1` and `v1.5.0` call the guard's `supportsInterface` inside `setGuard`. If the Safe's singleton or fallback handler is not acceptable, that call reverts with `UnexpectedSingleton` or `IncorrectFallbackHandler`, and `setGuard` reverts with the same error. Safe `v1.3.0` does not call `supportsInterface`. `PQGuardOnePointThree` has no such function, so `setGuard` of Safe `v1.4.1` and `v1.5.0` reverts for it (without revert data).
3. Each Safe owner that is not a contract builds their epoch `1` key, computes the EIP-712 `setRoot` digest with `pqguard-signer set-root-digest` (or `guard.setRootDigest(...)`), signs that digest with the epoch `1` key, and calls `guard.setRoot(root, 1, newRootSig, "")` from their own address. Every `setRoot` call requires `guard` to be installed on `safe`, a supported singleton, and an allowed fallback handler.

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

# 3. Compute the EIP-712 digest for enrolling, rotating, or clearing a root via guard.setRoot(...)
#    (omit --current-root/--current-epoch for initial enrollment; omit --new-root/--expected-epoch to clear)
pqguard-signer set-root-digest \
  --live-chain-id "$LIVE_CHAIN_ID" --safe "$SAFE" --guard "$GUARD" --signer "$OWNER" \
  --new-root "$ROOT" --expected-epoch 1

# 4. Sign a Safe transaction, ERC-1271 message, or setRoot digest (optionally appending to Safe signatures)
pqguard-signer sign \
  --chain-id "$KEY_CHAIN_ID" --safe "$SAFE" --guard "$GUARD" --signer "$OWNER" \
  --epoch 1 --cache owner-ep1.cache --expect-root "$ROOT" \
  --digest "$DIGEST" --append-to "$SAFE_SIGS"

# 5. Verify a 1,716-byte signature off-chain
pqguard-signer verify \
  --chain-id "$KEY_CHAIN_ID" --safe "$SAFE" --guard "$GUARD" --signer "$OWNER" \
  --epoch 1 --root "$ROOT" --digest "$DIGEST" --signature "$PQ_SIG"
```
