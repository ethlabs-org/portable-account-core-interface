---
title: Portable Account Core for Ethereum
description: One way for smart accounts to store keys, check signatures and change their code, on any transport
author: TBD
status: Draft
type: Standards Track
category: ERC
created: 2026-12-11
requires: 165, 7201
---

## Abstract

An account keeps its keys as rows in its own storage. It logs every row it writes with one event, checks signatures against the rows in one agreed way, and has one function that replaces its code.

A wallet that holds the user's key can then find the account, send from it and move it to its own code. It needs to know nothing about the wallet that created the account.

The standard names no transport. ERC-4337, EIP-8141 frame transactions and Base's EIP-8430 each reach the same rows and the same check through a short binding.

## Motivation

A seed phrase carries a plain account to any wallet. A smart account does not carry over, for three reasons:

- **Finding it.** The address comes from the first wallet's factory. Another wallet cannot work it out from the key.
- **Signing for it.** The account's code expects the first wallet's signature format.
- **Moving it.** Every implementation replaces its code through a different function.

Post-quantum keys make the third point permanent. Today the secp256k1 key of an EIP-7702 account can always point the account at new code. Once that key is switched off (EIP-7851), only the account's code can replace itself.

Wallets are choosing their post-quantum account code now. If they agree on these three points first, a user can add a post-quantum key and change wallets the same way everywhere.

## Specification

### Rows

An actor is one row: who may act for the account. Most actors are one key. A row has three parts.

| Part | What it is | What it does |
|---|---|---|
| `actorId` | A 32-byte name for the key. The authenticator derives it from the public key. | The account stores the row under this id and logs it in `ActorSet`. It does not store the public key. A wallet that holds the key computes the same id and searches for it. |
| `authenticator` | The contract that verifies signatures of one key type. | It takes a hash and a signature and answers with the id of the key that signed. A signature counts for a row only if the row names the authenticator that verified it. Otherwise any contract could report another key's id. |
| `scope` | A 16-bit number that says what the actor may do. | 0 is an admin. An admin may make any call, key and code changes included. A row with another value is never an admin. The wallet decides what such a row may do, for example as a session key. |

The authenticator fixes how an id is formed:

- **secp256k1** (`address(1)`): the key's address.
- **leanSPHINCS**: the Keccak-256 hash of the 36-byte public key.
- **Several keys that must sign together**: one row. Its id is the hash of the keys' authenticators and ids, in order.

```solidity
struct ActorConfig {
    address authenticator; // address(1) is secp256k1. address(0) is no row
    uint16 scope;          // 0 is an admin
}

struct ActorUpdate {
    bytes32 actorId;       // never 0
    ActorConfig config;    // all zero removes the row
}
```

### Interface

```solidity
interface IAccountActors {
    event ActorSet(bytes32 indexed actorId, address indexed authenticator, uint16 scope);

    function getActorConfig(bytes32 actorId) external view returns (ActorConfig memory);
    function getSignerConfig(bytes32 hash, bytes calldata signature) external view returns (ActorConfig memory);
    function setActors(ActorUpdate[] calldata updates) external;
    function actorStorage() external view returns (bytes32);
    function migrate(address newCode, bytes32[] calldata actorIds, bytes calldata setup) external;
}

interface IAuthenticator {
    function authenticate(bytes32 hash, bytes calldata data) external view returns (bytes32 actorId);
}
```

| Piece | Rule |
|---|---|
| `ActorSet` | The account MUST emit it for every row it writes, the first rows included. A removed row is logged with a zero authenticator. |
| `getActorConfig` | Returns the stored row, or an all-zero row. |
| `getSignerConfig` | Runs the signature check below. Returns the row of the actor that signed `hash`, or an all-zero row. |
| `setActors` | Writes rows. MUST revert unless the caller is the account. MUST revert if no admin would be left. |
| `actorStorage` | Returns an id for the way this code stores rows. Two codes with the same id read and write the same rows. |
| `migrate` | Replaces the account's code. See below. |
| `authenticate` | Returns the id of the key that signed `hash`, or 0. Where a transport validates with account code, that transport's mempool rules apply to this call. |

### Signature check

A signature is `authenticator (20 bytes) || data`. The check takes any 32-byte hash.

1. The account calls `authenticate(hash, data)` on the authenticator and gets an `actorId`. For `address(1)` it runs `ecrecover` itself: `data` is `r || s || v` with a low `s`, and the id is the signer's address.
2. The signature is valid if `actorId` is not 0 and the row of `actorId` names the same authenticator.

### Transports

A transport is the way an action reaches the account: an ERC-4337 user operation, an EIP-8141 frame transaction or a Base EIP-8430 transaction. A binding says how one transport uses the rows and the check. Every binding MUST follow four rules.

1. **The hash covers everything.** The signed hash covers the account, the chain, the transport and the whole action.
2. **An admin's signature is enough.** If an admin signed that hash under the signature check, the action is authorised. The binding puts no condition on what the action calls.
3. **Each signature works once.** The transport or the binding prevents replay.
4. **Keys and code stay with admins.** `setActors` and `migrate` run only as a call from the account to itself, in an action an admin signed. A wallet's own features, such as session keys, MUST NOT reach them.

| Transport | Signed hash | Where the check runs | State |
|---|---|---|---|
| ERC-4337 | `userOpHash` | In `validateUserOp` | Specified here and built |
| EIP-8141 | The frame transaction's signature hash | In the account's VERIFY frame | Outline |
| EIP-8430 | A typed hash of a batch of calls | During execution | Outline |

**ERC-4337.** A user operation on the nonce key `0x4c8ab4910cc5820f0a24f35cc863606f3c11f45d877766e4` is valid if and only if an admin signed `userOpHash`. The signature travels in the operation's `signature` field. Other nonce keys belong to the wallet.

**EIP-8141.** The VERIFY frame calls the account. The account runs the check on the transaction's signature hash and approves if an admin signed. The protocol then makes the calls as the account, so `setActors` and `migrate` need nothing more.

**EIP-8430.** Base's protocol checks secp256k1 signatures itself and runs no account code during validation. A row with another authenticator acts through a signed batch that any sender can carry. A contract checks the signature with `getSignerConfig` during execution, and the account runs the calls. When Base adds the EIP-8130 Keystore, the rows move there and the protocol runs the same authenticators on the same signature bytes.

### Changing code

`migrate(newCode, actorIds, setup)` runs these steps. A revert in any step undoes all of them.

1. Revert unless the caller is the account.
2. If `newCode.actorStorage()` differs from the account's own id, delete every row and keep the list. `actorIds` MUST name every row once, in rising order. Otherwise the rows stay in place.
3. Revert unless `newCode` holds code, is not an EIP-7702 delegation and reports `IAccountActors` through ERC-165.
4. If rows were deleted, run `newCode.setActors(rows)` by `DELEGATECALL`.
5. If `setup` is not empty, run `newCode` with `setup` by `DELEGATECALL`.
6. Replace the account's code.

Steps 4 and 5 run the new code inside the account while the old code is still in place. An EIP-7702 account needs that order. `SETSELFDELEGATE` (EIP-7851) takes effect when the top-level frame ends, and until then a call to the account runs the old code. A proxy can use the same order. A call from `setup` to the account's own address therefore reaches the old code.

**The shared migrate contract.** Steps 3 to 6 are the same for every wallet. One contract, deployed once, holds them. The account runs it by `DELEGATECALL`, so it acts as the account. Steps 1 and 2 stay in the account's code, because only that code knows who may call it and how it stores rows. A wallet MAY use the shared contract or write the steps itself.

Step 6 depends on how the account holds its code.

| The account is | Step 6 |
|---|---|
| An ERC-1967 proxy | Writes the implementation slot. Then asks the account for the interface. That call fails if `newCode` is itself a proxy. |
| An EIP-7702 account with its secp256k1 key off | Runs `SETSELFDELEGATE`. |
| An EIP-7702 account with its secp256k1 key on | Reverts. `SETSELFDELEGATE` would switch the key off for good. This account changes code with its key, in an EIP-7702 authorization. |
| Anything else | Reverts. Such an account runs steps 3 to 5 through the shared contract's `prepare` and replaces its code itself. |

### Standard storage

A wallet MAY use this layout or its own. Code that uses it returns `S` from `actorStorage()`.

| Item | Value |
|---|---|
| `S`, ERC-7201 slot of `accountactors.main` | `0xfd70d183c06ec19cf5ac007748af081ec4f312067fd78305f38f191183671200` |
| Row of `actorId` | Slot `keccak256(abi.encode(actorId, S))`. Authenticator in bits 0 to 159, scope in bits 160 to 175. |
| Counts | Slot `S + 1`. Admin rows in the low 128 bits, all rows in the high 128 bits. |

### How a wallet imports an account

1. It derives the user's key from the seed phrase and works out the key's id.
2. It queries `ActorSet` logs for that id. Each log names an account.
3. It reads `getActorConfig(id)` on each account and reviews the account's other admin rows.
4. It sends actions through a transport the account supports, signed in the shared format. The account still runs the first wallet's code.
5. If the user wants, it sends one action that calls `migrate` with its own code.

## Rationale

- **Rows live in the account.** No shared contract and no fork is needed.
- **Transports are bindings.** The rows and the check name no transport. A new transaction type needs a new binding. Accounts keep their keys and their signature format.
- **Rows match EIP-8130.** A row has the fields of a Keystore row in EIP-8130 without the expiry, and the authenticator interface is the same. Rows can move into that Keystore later unchanged.
- **A key type is a contract.** A new key type needs no account upgrade. Adding a post-quantum key is one `setActors` call in every wallet.
- **Keys do not expire.** A key holds until an admin removes it.
- **Storage is declared.** A wallet can keep its own layout. A move copies rows only when the layouts differ, and a key removed in one wallet stays removed after a move.
- **The move is shared code.** The steps that are easy to get wrong sit in one contract that every wallet can run. A wallet writes only the part that reads its own storage.
- **The last admin stays.** An account cannot lock itself out through `setActors`.

## Security Considerations

- An admin controls the keys and the code. Wallets should show every admin row.
- Anyone can deploy an account that lists another person's key. A wallet MUST check the whole admin set before it treats a found account as the user's.
- An authenticator can keep keys in its own storage. Changes there emit no `ActorSet` and skip the last-admin rule. A wallet finds and reviews only the keys that appear in rows.
- `setActors` does not test that a key can sign for a new row. A wallet should verify a signature from the new key before it removes the old one.
- `migrate` cannot tell good code from code that reports the interface falsely. Such code can strand the account. On a proxy account the shared contract catches a proxy passed as `newCode`. On an EIP-7702 account it cannot, because the switch happens after the call ends. A wallet MUST pass known implementation code.
- `setup` runs the new code inside the account with the account as the caller. It can do anything an admin can.
- `getSignerConfig` binds no account, chain or transport. The hash a binding defines MUST do that. Otherwise a signature made for one transport could be used on another.

## Open points

- **The EIP-8141 and EIP-8430 bindings.** They are outlines. EIP-8141 is still changing. The EIP-8430 binding needs a function through which the account runs a signed batch.
- **Finding the transport.** A wallet needs a way to learn which bindings an account supports.
- **EIP-7851.** It is a draft, and no client or test tool runs `SETSELFDELEGATE` yet. The reference tests run the EIP-7702 path against a stand-in for the instruction.
- **Key derivation.** Two wallets have to derive the same post-quantum key from the same seed phrase.
- **The leanSPHINCS authenticator.** Wallets need one contract and one rule for the id.
- **Message signing.** ERC-1271 is left out of this version.
- **Names.** The ERC-4337 nonce key and the storage id are placeholders.
- **The exit's shape.** A two-argument `setAccountImplementation(newImpl, initData)` has been proposed separately. `migrate` could take that shape if rows never need a copy.

## Reference Implementation

The interface is `src/IAccountActors.sol`, in 20 code lines. The reference code is in `reference/src/`. `ActorCheck.sol` and `AccountActors.sol` hold 119 code lines. `ActorMigrator.sol`, the shared migrate contract, holds 57. 28 tests in `reference/test/` run them on the ERC-4337 EntryPoint v0.9.

A wallet MAY inherit the reference code, copy from it or write the interface's functions into its own account code.

The tests move ERC-1967 proxies, an EIP-7702 account and a proxy that keeps its code in slot 0. Two of them move the EIP-7702 account against a stand-in for `SETSELFDELEGATE`.

`implementations/` holds two accounts built on the reference code: a lean account with an ECDSA key and a leanSphincs key, and a bunker mode account whose keys sign once.

The code has the ERC-4337 binding only. Its nonce key and its validation helper sit in `AccountActors.sol` and would move into a binding file of their own. The rest of the shared code names no transport.
