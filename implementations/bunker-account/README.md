# Bunker mode account on PACE

This is a bunker mode account built on the PACE rows. It inherits the reference code in [`reference/`](../../reference). It follows `SimpleBunkerModeAccount` of [yoavw/bunker_mode_account](https://github.com/yoavw/bunker_mode_account): every key signs once, and each signature names the key that comes next.

## Why keys sign once

A secp256k1 address is a hash of the public key. The public key itself reaches the chain the first time the key signs. A quantum computer needs the public key to find the private key.

A bunker mode account retires a key in the same operation that reveals its public key. The next key is known by its address only. So the account never depends on a key whose public key is already public. This protects a secp256k1 account today, before it has a post-quantum key.

## How it works

1. **Each active key is an admin row.** The row's id is the key's address. Its authenticator is `RotatingKeyAuthenticator`.
2. **A signature names the next key.** It is `RotatingKeyAuthenticator (20 bytes) ‖ r ‖ s ‖ v ‖ next (20 bytes)`. The key signs `keccak256(userOpHash ‖ next)`, so nobody can swap in another successor.
3. **Validation rotates.** The account checks that the signer is an active key and that `next` was never a key. Then it removes the signer's row, marks the signer as retired and adds a row for `next`. Both row writes are logged with `ActorSet`.
4. **Execution is free.** The operation may make any call.

The rotation happens during validation. A call that reverts during execution does not bring the old key back.

An account usually starts with two keys: the one in use and an emergency key. The emergency key works the same way and is retired when it signs.

## What differs from the original

| | SimpleBunkerModeAccount | This account |
|---|---|---|
| Where `next` is | The first argument of `rotateAndExecute(next, calls)`, which is the only call an operation may make | In the signature. An operation may make any call. |
| What a key signs | `userOpHash`, or its `personal_sign` form | `keccak256(userOpHash ‖ next)`, or its `personal_sign` form |
| Active keys | A mapping in the account | Admin rows, readable by any wallet |
| Retired keys | The same mapping | A mark in the account's own storage |
| Adding and retiring keys | `addKeys`, `retireKeys` | `setActors`. A removed row is retired for good. |
| Changing code | UUPS `upgradeToAndCall` | `migrate` |
| Events | `KeyAuthorized`, `KeyRetired` | `ActorSet` |
| ERC-1271 | Registered hashes only | The same |
| Retiring every key | Possible. The wallet has to avoid it. | Refused. The last admin stays. |

**Why `next` moved into the signature.** PACE asks that an admin's signature is enough, whatever the operation calls. A second wallet can then send from the account and move it without knowing any function that only this account has. With `next` in the call data, that wallet would have to know `rotateAndExecute`.

**What that costs.** The original signs the plain `userOpHash`, which a hardware wallet can show as EIP-712 typed data. Here the key signs a digest of `userOpHash` and `next`, so the device shows a hash. Both forms of signature are accepted: `v` of 27 or 28 for the digest itself, 31 or 32 for its `personal_sign` form.

## What a second wallet does

1. It derives the user's key and searches the `ActorSet` logs for the key's address. The log names the account.
2. It reads the row and sees `RotatingKeyAuthenticator`. It has to know that authenticator's signature format, and it has to supply a fresh `next` that it controls.
3. It sends any operation, signed in that format.
4. If the user wants, it sends one operation that calls `migrate` with its own code. The rows stay in place. Under the new code the active key is an ordinary admin and no longer rotates.

The last test runs these four steps with a wallet that knows nothing about bunker mode.

## Files

| File | Code lines | What is in it |
|---|---|---|
| [BunkerAccount.sol](src/BunkerAccount.sol) | 97 | The account: the rotation in validation, the screen on `setActors`, the retired marks and ERC-1271 by registered hashes. |
| [RotatingKeyAuthenticator.sol](src/RotatingKeyAuthenticator.sol) | 19 | Recovers the signer of `keccak256(hash ‖ next)`. It has no storage and is deployed once. |
| [BunkerAccountFactory.sol](src/BunkerAccountFactory.sol) | 35 | Creates the account as an ERC-1967 proxy at a CREATE2 address that the first keys and a salt fix. |
| [BunkerAccount.t.sol](test/BunkerAccount.t.sol) | 285 | 11 tests on the ERC-4337 EntryPoint v0.9. |

## Tests

From the repo root:

```bash
FOUNDRY_PROFILE=bunker forge test
```

The tests cover the rotation, a call that reverts after it, a successor that is not fresh, a swapped successor, the `personal_sign` form, the emergency key, adding and retiring keys, the last-admin rule, ERC-1271 and the import by a second wallet.

## Limits

- **Only rotating keys can be rows under this code.** `setActors` refuses any other authenticator and any scope but admin. To add a post-quantum key, the account moves to code that accepts one, with `migrate`.
- **An account that arrives with other rows has to add a rotating key.** After a `migrate` into this code, rows of another kind stay in storage and cannot sign here. The arriving wallet adds a rotating key in `setup`. Without one the account is locked.
- **The retired marks stay behind.** They live in this account's own storage. Other code does not read them, so after a move a retired key could be added again.
- **The mempool window stays.** A key's public key is visible while its operation waits to be included, as in the original.
- **The gas of the rotation is not compared with the original.** Validation writes the two rows through a call of the account to itself.
- **The original's native transaction extension is not covered.**
- The code has not been audited.
