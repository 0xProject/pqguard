## Foundry

**Foundry is a blazing fast, portable and modular toolkit for Ethereum application development written in Rust.**

Foundry consists of:

- **Forge**: Ethereum testing framework (like Truffle, Hardhat and DappTools).
- **Cast**: Swiss army knife for interacting with EVM smart contracts, sending transactions and getting chain data.
- **Anvil**: Local Ethereum node, akin to Ganache, Hardhat Network.
- **Chisel**: Fast, utilitarian, and verbose solidity REPL.

## Documentation

https://book.getfoundry.sh/

## Usage

### Build

```shell
$ forge build
```

### Test

```shell
$ forge test
```

### Format

```shell
$ forge fmt
```

### Gas Snapshots

```shell
$ forge snapshot
```

### Anvil

```shell
$ anvil
```

### Install on Safe 1.3.0

Safe 1.3.0 accepts a guard address before any code exists there. Choose the factory that deployed the Safe implementation and a fresh 32-byte salt. For the Safe Singleton Factory or Nick's deterministic deployment proxy, set `SAFE`, `FACTORY`, and `SALT` in your shell and calculate both addresses with Foundry.

```sh
bytecode=$(forge inspect src/PQGuard.sol:PQGuardOnePointThree bytecode)
arguments=$(cast abi-encode 'constructor(address)' "$SAFE")
init_code=$(cast concat-hex "$bytecode" "$arguments")
guard=$(cast compute-address "$FACTORY" --salt "$SALT" --init-code "$init_code")
handler=$(cast compute-address "$guard" --nonce 1)
```

1. Check that the predicted guard address is empty. The paired handler is the guard's first contract creation. From the Safe, authorize `setFallbackHandler(handler)` followed by `setGuard(guard)`. The owners can sign both calls in one Safe batch. For transaction protection alone, a zero handler is also supported.
2. From a separate account, send a transaction to `FACTORY` with zero value and the data from `cast concat-hex "$SALT" "$init_code"`. Between guard selection and deployment, ordinary owner transactions cannot execute. The factory transaction can still execute independently.
3. Check the guard and handler addresses stored on the Safe. Read `safe()`, `fallbackHandler()`, and `disabled()` on the deployed guard. For a valid installation, the first two return the intended addresses and `disabled()` returns `false`. Register the owners' PQ roots through the Safe. Each registered owner then supplies a PQ signature when participating in the threshold.

If a deployment check fails, the guard emits `Uninstalled()` and `disabled()` returns `true` permanently. This includes deployment before selection, an incompatible handler, or a deployment chain ID of `2^53` or greater. The Safe then uses its ordinary owner signatures. Its owners can restore their handler and set the guard to zero. Use a fresh salt for another attempt. Removing an active 1.3.0 guard through an owner transaction also retires that instance.

Safe 1.4.1 and 1.5.0 use the opposite deployment order. Deploy the matching guard, set the desired supported handler, then call `setGuard` through the Safe. These versions check the deployed guard during installation.

### Sign after a chain ID change

Use the guard's `keyChainId()` for the Rust signer's `--chain-id` argument, including when generating the next epoch's key. Use the network's **current** chain ID to compute the Safe transaction or message digest passed to `--digest`. This lets an enrolled owner sign for the new chain ID with the existing key.

### Cast

```shell
$ cast <subcommand>
```

### Help

```shell
$ forge --help
$ anvil --help
$ cast --help
```
