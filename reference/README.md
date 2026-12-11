# Reference code

This folder holds one working version of the standard. It is optional. A wallet can inherit it, copy from it, or leave it and write the interface's five functions into its own account code.

The standard itself is the interface in [`src/IAccountActors.sol`](../src/IAccountActors.sol) and the rules in [ERC.md](../ERC.md).

## Files

| File | Code lines | What is in it |
|---|---|---|
| [AccountActors.sol](src/AccountActors.sol) | 99 | An abstract contract that implements the interface. It stores rows at the standard slot, logs every write, keeps the last admin and holds the ERC-4337 check. |
| [ActorCheck.sol](src/ActorCheck.sol) | 20 | The signature check as a library with no storage. It says which actor signed a hash. |
| [ActorMigrator.sol](src/ActorMigrator.sol) | 57 | The shared migrate contract. It is deployed once, and an account runs it by `DELEGATECALL`. |
| [AccountActors.t.sol](test/AccountActors.t.sol) | 880 | 28 tests on the ERC-4337 EntryPoint v0.9, with four test wallets. |

## How a wallet can use it

- **Inherit `AccountActors`.** This fits an account that can keep its rows at the standard slot. The account adds three things: it gives the first rows to `_setFirstActors` once, it calls `_validateShared` in its ERC-4337 validation, and it has a way to execute calls. The two accounts in [`implementations/`](../implementations) do this.
- **Use `ActorCheck` alone.** This fits an account that stores rows its own way. It writes the five functions itself and takes the signature check from the library.
- **Call `ActorMigrator` from its own `migrate`.** The shared contract checks the new code, sets it up and switches. An account that holds its code somewhere else calls `prepare` and does the switch itself.

## Tests

From the repo root:

```bash
forge test
```

There are four test wallets. A and B inherit `AccountActors`. C writes the five functions itself and has its own storage layout. D is B behind a proxy that keeps its code in slot 0. The tests create accounts, change keys, import an account into a second wallet and move accounts between the wallets.

Four tests run an EIP-7702 account. No test tool runs `SETSELFDELEGATE` (EIP-7851) yet, so two of them move that account against a stand-in for the instruction.

The code has not been audited.
