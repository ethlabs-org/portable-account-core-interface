# Lean account on PACE

This is an ERC-4337 account with an ECDSA key and a leanSphincs key, built on the PACE rows. It follows the account design of `ethereum/lean-account`: both keys sign every operation, and the ECDSA key can be dropped later so that the account runs on the post-quantum key alone.

The account's own code is 40 lines. Keys, signature checks and the change of code come from the reference code in [`reference/`](../../reference).

## What the account does

- **Two keys by default.** A new account has one admin row that stands for the ECDSA key and the leanSphincs key together. An operation needs both signatures.
- **Dropping ECDSA.** One `setActors` call replaces the two-key row by a row of the leanSphincs key alone. From then on the post-quantum key signs alone. This is the account's move to post-quantum keys, and it changes neither the address nor the code.
- **Rotating a key.** One `setActors` call removes the old row and adds the new one.
- **Changing code.** `migrate` moves the account to another wallet's code. The shared migrate contract does the work.
- **Arriving from another wallet.** A UUPS account can upgrade to this code with `upgradeToAndCall` and give itself its first rows in the same call.

## How the keys become rows

A row lets one actor act alone. To make two keys sign together, the account lists the two as one actor under the all-of authenticator.

| Keys | Row id | Authenticator |
|---|---|---|
| The leanSphincs key alone | `keccak256(public key)`, the public key being 36 bytes | `LeanSphincsAuthenticator` |
| The ECDSA key and the leanSphincs key together | `keccak256(address(1) ‖ owner ‖ LeanSphincsAuthenticator ‖ keccak256(public key))` | `AllOfAuthenticator` |

The factory computes both ids: `hybridActors(owner, pkSeed, pkRoot)` and `leanSphincsActors(pkSeed, pkRoot)`.

## Signatures

Every signature is the standard's format, `authenticator (20 bytes) ‖ data`.

- **The leanSphincs key alone.** The data is the public key (36 bytes) and the signature (5,646 bytes). The key signs the 36-byte message `userOpHash ‖ 0x00000000`.
- **Both keys.** The data holds one part per key, each with a 2-byte length in front: first `address(1) ‖ r ‖ s ‖ v`, then `LeanSphincsAuthenticator ‖ public key ‖ signature`. The order is fixed by the row id.

## Files

| File | Code lines | What is in it |
|---|---|---|
| [LeanActorsAccount.sol](src/LeanActorsAccount.sol) | 40 | The account. It takes its first rows once and runs the shared check on every nonce key. |
| [LeanActorsAccountFactory.sol](src/LeanActorsAccountFactory.sol) | 59 | Creates the account as an ERC-1967 proxy at a CREATE2 address that the first rows fix. |
| [AllOfAuthenticator.sol](src/AllOfAuthenticator.sol) | 20 | Several keys as one actor that signs only when all of them sign. |
| [LeanSphincsAuthenticator.sol](src/LeanSphincsAuthenticator.sol) | 19 | Hands the key and the hash to the leanSphincs verifier of `ethereum/lean-sphincs`. |
| [LeanActorsAccount.t.sol](test/LeanActorsAccount.t.sol) | 367 | 12 tests. |
| [test/fixtures/](test/fixtures) | | One leanSphincs key and signature, and the script that made them. |

Both authenticators have no storage and are deployed once for all accounts.

## Tests

From the repo root:

```bash
FOUNDRY_PROFILE=lean forge test
```

- **Ten tests use a stand-in for the leanSphincs verifier.** They send user operations through the ERC-4337 EntryPoint v0.9 or call the account directly. They cover the first operation that deploys the account, the need for both signatures, dropping ECDSA, rotating the key, the last-admin rule, a move to other code with a setup call, and the refusals. The stand-in is there because a leanSphincs signature takes minutes to make outside the EVM and the hash of an operation is known only inside the test.
- **Two tests run the real verifier**, `LeanSphincs.sol` from `ethereum/lean-sphincs`, on a signature made by that library's reference signer. They call `validateUserOp` with the signed hash. One leanSphincs signature costs 105,858 gas to validate there. An ECDSA signature next to it brings that to 116,856 gas.

To make the fixture again:

```bash
python3 -I implementations/lean-account/test/fixtures/make_fixture.py lib/lean-sphincs/evm implementations/lean-account/test/fixtures/leansphincs.json
```

## Limits

- No test sends a real leanSphincs signature through the EntryPoint. The real verifier is reached through `validateUserOp` only.
- `setActors` does not test that a key can sign for a new row. A row with a wrong id still counts as an admin. A wallet should check a signature from the new key before it removes the old one.
- The factory's `getAddress` returns an address for any list of rows, also for a list that `createAccount` rejects. Its two helpers accept a zero owner and a zero key root.
- An EOA that runs this code through an EIP-7702 delegation cannot use `migrate` while its secp256k1 key is on. It changes code with that key.
- The code has not been audited.
