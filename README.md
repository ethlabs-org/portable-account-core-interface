# Portable Account Core for Ethereum

Portable Account Core for Ethereum (PACE) is a small standard for smart accounts. It fixes how an account stores its keys, how it checks signatures and how it changes its code.

An account keeps a list of rows. Each row lets one key act for the account. Every wallet reads the rows the same way, so a second wallet can find the account from the user's key, sign for it and move it to its own code. The account is then portable between wallets, as a plain account is through its seed phrase.

Post-quantum keys are the main reason to settle this now. Once an account's secp256k1 key is switched off (EIP-7851), only the account's code can replace the account's code. With PACE, a user who holds only a leanSPHINCS key can still take the account to another wallet.

This README goes through the standard piece by piece: what each piece does, who calls it, which rules apply and what to watch for. Where it describes code, that is the reference code in `reference/` as built on 2026-12-11. That code has the ERC-4337 binding only. Points marked **Open** are not solved in it.

## What the standard is

The standard is one interface and a set of rules.

- **The interface** is [src/IAccountActors.sol](src/IAccountActors.sol), 20 lines of code. It has the row, the `ActorSet` event and five functions. The same file has `IAuthenticator`, the one function of a verifier contract.
- **The rules** are in [ERC.md](ERC.md). They cover what an interface file cannot say: when the event is logged, what a signature looks like, that the last admin stays, and the order in which `migrate` works.

A wallet meets the standard by giving its own account code the five functions and following the rules. It does not have to use any other code from this repo.

## Files

| Path | Role | What is in it |
|---|---|---|
| [ERC.md](ERC.md) | Standard | The ERC-style draft. |
| [src/IAccountActors.sol](src/IAccountActors.sol) | Standard | The interface. |
| [reference/src/AccountActors.sol](reference/src/AccountActors.sol) | Reference | An abstract contract that implements the interface. It stores rows at a fixed slot, logs every write, keeps the last admin and holds the ERC-4337 check. A wallet may inherit it. |
| [reference/src/ActorCheck.sol](reference/src/ActorCheck.sol) | Reference | The signature check, as a library with no storage. |
| [reference/src/ActorMigrator.sol](reference/src/ActorMigrator.sol) | Reference | The shared migrate contract. It is deployed once and does the work of `migrate` for any wallet's code. A wallet may call it or write the same steps itself. |
| [reference/test/AccountActors.t.sol](reference/test/AccountActors.t.sol) | Reference | 28 tests on the ERC-4337 EntryPoint v0.9, with four test wallets. |
| [implementations/](implementations) | Example | Two accounts built on the reference code: a lean account with a leanSphincs key, and a bunker mode account. See the last section. |

The reference code is one working version of the rules. It is optional, and so are the examples.

## Run the tests

```bash
git submodule update --init
forge test
FOUNDRY_PROFILE=lean forge test
FOUNDRY_PROFILE=bunker forge test
```

The first run tests the reference code. The other two test the implementations. The libraries in `lib/` are account-abstraction v0.9.0, OpenZeppelin Contracts v5.1.0, forge-std v1.9.5 and lean-sphincs.

This is a draft for discussion. The code has not been audited.

## The pieces

| Piece | Kind | In one line |
|---|---|---|
| The row | Data | Who may act for the account |
| `ActorSet` | Event | Logged for every row the account writes |
| `getActorConfig` | View | Reads one row |
| `getSignerConfig` | View | Says which row signed a hash |
| Transports | Rule | How each transaction type reaches the check |
| `setActors` | Account only | Adds, changes and removes rows |
| `actorStorage` | View | Says how this code stores rows |
| `migrate` | Account only | Replaces the account's code |
| `ActorMigrator` | Shared contract, optional | Does the work of `migrate` for any wallet's code |
| `authenticate` | View, on the verifier | Says which key signed |

## 1. The row

**What it is.** One row per actor. A row has an id, an authenticator and a scope.

- **`actorId`** names the key. The authenticator derives it from the public key.
- **`authenticator`** is the contract that verifies signatures of this key type.
- **`scope`** says what the actor may do. 0 is an admin.

**Watch for**

- **The account stores no public key.** The id stands for it.
- **A zero authenticator means no row.** An all-zero row removes an actor.
- **One row can stand for several keys.** The id is then a hash over those keys. The holder of one of them cannot compute it alone.
- **The same key in two accounts is two rows.** Each has its own scope.
- **Keys do not expire.** A key holds until an admin removes it. A Keystore row in EIP-8130 has an expiry. It stays at zero if rows move there later.
- **There is no retired state.** A removed key can be added again.
- **Other scope values belong to the wallet.** The standard gives them no meaning. They never count as an admin.

## 2. `ActorSet`

**What it does.** The account logs the id, the authenticator and the scope of every row it writes. The id and the authenticator are indexed.

**Who uses it.** A second wallet searches the logs for the id of the user's key. Explorers and security tools read the same logs.

**Rules**

- Every write is logged, the first rows of a new account included.
- A removed row is logged with a zero authenticator.
- A copy during `migrate` logs every row once more.

**Watch for**

- **A log says the key was listed once.** The key may have been removed since. Confirm with `getActorConfig`.
- **Anyone can deploy an account that lists another person's key.** A wallet has to review all admin rows before it shows a found account as the user's.
- **Keys inside a stateful authenticator never appear.** See section 9.

## 3. `getActorConfig`

**What it does.** It returns the row stored under an id, or an all-zero row.

**Who calls it.** A wallet that found an account through a log.

**Watch for**

- **It does not show that the key can sign.** The row may name a wrong id or an authenticator without code.
- **It does not list rows.** The account keeps no list on-chain. The ids come from the logs.

## 4. `getSignerConfig`

**What it does.** It takes a hash and a signature and returns the row of the actor that signed. This is the shared signature check. It takes any 32-byte hash and names no transport.

1. It reads the first 20 bytes of the signature as the authenticator's address.
2. It asks that authenticator which key signed, and gets an id.
3. It returns the row of that id, if the row names the same authenticator. Otherwise it returns an all-zero row.

**Who calls it**

- The account's own validation, under ERC-4337 and EIP-8141.
- A contract that carries a signed batch, under EIP-8430.
- A wallet or an app that wants to test a signature.

**Rules**

- A signature is `authenticator (20 bytes) || data`.
- `address(1)` is secp256k1 and is built in. Its data is `r || s || v` with a low `s`. The id is the signer's address.
- The row has to name the authenticator that verified the signature. Without this, any contract could report another key's id.

**Watch for**

- **It returns the row and judges nothing.** The caller decides what the scope allows.
- **It binds no account, chain or transport.** The hash has to do that. Each binding says which hash is signed.
- **It reverts on some bad input.** A signature shorter than 20 bytes reverts, and so does one that names an address without code. Other bad signatures return an all-zero row.
- **It is a view.** It cannot count uses or retire a key.
- **Open: hardware wallets.** The built-in secp256k1 check accepts a signature over the raw hash only. Hardware wallets often sign the `personal_sign` form, which this check rejects. An authenticator can accept both forms, as the one of the bunker mode account in `implementations/` does.

## 5. Transports

**What a transport is.** It is the way an action reaches the account: an ERC-4337 user operation, an EIP-8141 frame transaction or a Base EIP-8430 transaction. The other pieces in this document name none of them. A binding connects one transport to the rows and the check.

**Rules for every binding**

- The signed hash covers the account, the chain, the transport and the whole action.
- An admin's signature is enough. The binding puts no condition on what the action calls.
- Each signature works once.
- `setActors` and `migrate` run only as a call from the account to itself, in an action an admin signed.

**The three transports**

| Transport | How the check is reached | State |
|---|---|---|
| ERC-4337 | The account checks `userOpHash` in `validateUserOp`, for operations on the shared nonce key | Built |
| EIP-8141 | The account's VERIFY frame checks the transaction's signature hash and approves | Outline |
| EIP-8430 | A contract checks a signed batch during execution, and any sender carries it | Outline |

**Watch for**

- **Why Base differs.** Under EIP-8430 the protocol checks secp256k1 signatures itself and runs no account code during validation. A leanSPHINCS row cannot be checked there, so its batch is checked during execution. Once Base has the EIP-8130 Keystore, the rows move into it and the protocol runs the authenticators.
- **One key signs on several transports.** The hash names the transport, so a signature made for one cannot be used on another.
- **The wallet's own features do not carry over.** A second wallet sees the rows and the shared check. It does not see session keys or modules. Under ERC-4337 those live on other nonce keys.
- **An account that demands a call shape breaks the second rule.** A second wallet could then find the account and still fail to send.
- **Open: the two outlines.** EIP-8141 is still changing. The EIP-8430 binding needs a function through which the account runs a signed batch.
- **Open: a wallet has to learn which transports an account supports.**
- **Open: the ERC-4337 nonce key's value is a placeholder.**

## 6. `setActors`

**What it does.** It writes a batch of rows. Each entry adds, changes or removes one actor.

**Who calls it.** Only the account itself. An admin signs an action that makes the account call it. `migrate` also uses it to hand copied rows to new code.

**Rules**

- An id of 0 is refused.
- The call reverts if no admin would be left. This is judged once, after the whole batch. One batch can therefore replace the last admin.
- Every entry is logged with `ActorSet`.

**Watch for**

- **It does not test the new key.** A row with a wrong id or a dead authenticator still counts as an admin. If it is the only one, the account is locked. A wallet should check a signature from the new key before it removes the old one.
- **All admins are equal.** Any admin can remove any other.
- **The change happens during execution.** If the action's call reverts, the change is undone.
- **Moving to a post-quantum key is this call.** One batch adds the leanSPHINCS row and removes the secp256k1 row.
- **Removing a row does not switch off an EOA's own key.** An EIP-7702 account's secp256k1 key can still send transactions and change the delegation. EIP-7851 switches it off.

## 7. `actorStorage`

**What it does.** It returns an id for the way this code stores rows. Code on the standard layout returns the layout's ERC-7201 slot.

**Who calls it.** `migrate`, to decide whether rows stay in place or get copied.

**Rule.** Two codes that return the same id read and write the same rows and the same two counts.

**Watch for**

- **Nobody checks the claim.** Code that returns the standard id and stores rows elsewhere leaves the account without readable rows after a move.
- **A wallet with its own layout returns its own id.** It then writes its own version of every function in this document.

## 8. `migrate`

**What it does.** It replaces the account's code with `newCode`. The address, the balance and the rows stay.

**Who calls it.** Only the account itself. A second wallet sends one action, through any transport the account supports, that makes the account call it.

**Steps**

1. If `newCode` stores rows another way, the account's code deletes every row and keeps the list. Otherwise the rows stay in place and `actorIds` is not read.
2. It reverts unless `newCode` holds code, is not an EIP-7702 delegation and reports the interface through ERC-165.
3. If rows were taken out, the new code's `setActors` writes them in its own layout. It runs by `DELEGATECALL`, inside the account.
4. If `setup` is not empty, the new code runs it the same way.
5. The account's code is replaced.

A revert in any step undoes all of them.

**Why the switch comes last.** An EIP-7702 account replaces its code with `SETSELFDELEGATE` (EIP-7851). The instruction only records the new delegate. The protocol writes it when the top-level frame ends. Until then a call to the account runs the old code. So the new code cannot be set up by calling the account. It is set up by `DELEGATECALL` while the old code is still in place. A proxy can do the same, so every account uses one order.

**The shared migrate contract.** Steps 2 to 5 are the same for every wallet. `ActorMigrator` holds them and is deployed once. A wallet may use it or write the steps itself. The account runs it by `DELEGATECALL`, so it reads and writes the account's storage and replaces the account's code. A wallet's own code keeps two things: the check that the caller is the account, and step 1, because only that code knows its own layout. In the reference code that is 24 lines, 15 of them the function that takes the rows out.

Step 5 depends on how the account holds its code.

| The account is | What step 5 does |
|---|---|
| An ERC-1967 proxy | It writes the implementation slot. Then it asks the account for the interface. If `newCode` is itself a proxy, that call fails and the move is undone. |
| An EIP-7702 account with its secp256k1 key off | It runs `SETSELFDELEGATE`. Solidity cannot emit that instruction, so the shared contract deploys three bytes of code that run it. |
| An EIP-7702 account with its secp256k1 key on | It reverts. See below. |
| Anything else | It reverts. See below. |

**Rules**

- For a copy, `actorIds` names every row once, in rising order. Rows that are not admins count too. The wallet has the ids from the logs.
- A list that misses a row reverts. A move cannot drop a key.

**Watch for**

- **A copy deletes the old rows.** A later move back to the first wallet's code does not revive an old key.
- **The first wallet's other storage stays behind.** Its session keys and modules stop working. ERC-7779 covers what is left there.
- **State that an authenticator keeps under the account's address stays valid.** The address does not change.
- **The new code has to support the transports the user needs.** A move to code without the ERC-4337 binding ends the account's use through bundlers.
- **`setup` cannot call the account.** A call to the account's address during `setup` reaches the old code, on a proxy too. `setup` is one call into the new code. A wallet that needs several steps gives its code one function that does them.
- **`setup` runs with the account as the caller.** Functions of the new code that only the account may call, such as `setActors`, work inside `setup`.
- **An EIP-7702 account with its secp256k1 key on is refused.** `SETSELFDELEGATE` switches that key off for good, and a move between wallets should not do that as a side effect. This account moves with its key: one EIP-7702 transaction sets the new delegation and calls the account to write its rows. If the two codes store rows differently, the old rows stay behind in the old layout.
- **An account that holds its code elsewhere needs its own switch.** A Safe keeps its code's address in slot 0, for example. Its code calls the shared contract's `prepare`, which runs steps 2 to 4, and then writes its slot itself. Such an account can only move on from code that knows its slot.
- **Open: EIP-7851.** It is a draft, and no client or test tool runs `SETSELFDELEGATE` yet. The reference tests move an EIP-7702 account against a stand-in that records the new delegate, as the instruction does.
- **Open: the check on `newCode`.** It stops a mistyped address, an EIP-7702 delegation and, on a proxy account, another proxy. On an EIP-7702 account it does not stop a proxy address, because the account cannot be asked before the frame ends. Nowhere does it stop code that reports the interface falsely. Either can strand the account.
- **Some accounts cannot change code.** Minimal clones and plain deployed contracts have no exit. An EIP-7702 account can change code from code only once EIP-7851 ships.
- **A smaller exit has been proposed separately.** `setAccountImplementation(newImpl, initData)` is this function without the row copy.

## 9. `authenticate`

**What it does.** It is the one function of an authenticator. It takes a hash and signature data and returns the id of the key that signed, or 0.

**Who calls it.** The account, inside `getSignerConfig`.

**Rules**

- It is a view. It can read storage and cannot write.
- Where a transport validates with account code, that transport's mempool rules reach this call. Under ERC-4337 that is ERC-7562: no clock, and only storage keyed by the account's address. The account does nothing to enforce this.
- A check that runs during execution has no such limits. An authenticator meant for every transport keeps to the strictest rules.

**What fits in an authenticator**

- Any signature scheme: secp256k1, passkeys, leanSPHINCS.
- A fixed group of keys. The all-of authenticator makes two keys sign together as one row. A 2-of-3 authenticator can be built the same way, with an id that is the hash of the members and the threshold.

**What does not fit**

- Rules that need a write, such as a counter, a spent amount or a one-time key.
- Rules that need the time.
- Rules about what the action calls. The authenticator sees the hash only.

**Watch for**

- **A second wallet can sign for a row only if it knows the row's authenticator.** An account whose only admin uses a custom authenticator is hard to import. The standard works best with a short list of well-known authenticators.
- **Mempool rules are relay rules.** An operation that breaks them is still valid on-chain through a private bundler.
- **A stateful authenticator hides keys.** It can keep a member list under the account's address. Changes there emit no `ActorSet` and skip the last-admin rule.
- **A group row has three limits.** Changing a member changes the id. A member cannot find the account from their own key. And the group has to be the admin row itself, because any other admin acts alone.
- **Open: one leanSPHINCS authenticator.** Wallets need the same contract and the same rule for the id.
- **Open: key derivation.** Two wallets have to derive the same post-quantum key from the same seed phrase.

## 10. What the standard leaves to the wallet

- **Creating the account.** The factory, the address and the first rows are the wallet's. Anyone can create an account for a given set of rows.
- **Executing calls.** Under ERC-4337 the account needs an `execute` function, and ERC-7821 fits. Under EIP-8141 and EIP-8430 the protocol makes the calls as the account.
- **Message signing.** ERC-1271 is left out of this version.
- **Its own features.** Session keys, limits, modules and other scope values.
- **How the account holds its code.** A proxy and an EIP-7702 delegation both work, within the limits of section 8.

## Implementations

Two accounts are built on the reference code. Each has its own README.

- **[Lean account](implementations/lean-account).** An ERC-4337 account with an ECDSA key and a leanSphincs key. Both sign every operation, and the ECDSA key can be dropped later. Its own code is 40 lines.
- **[Bunker mode account](implementations/bunker-account).** An ERC-4337 account whose secp256k1 keys each sign once. Every signature names the next key, and the account retires the key that signed.
