// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice The verifier contract of one key type. This is EIP-8130's authenticator.
/// @dev It reads no storage and no clock, because ERC-4337 bundlers reject both during validation.
interface IAuthenticator {
    /// @param hash The 32 bytes that were signed.
    /// @param data The key material and the signature, in the authenticator's own format.
    /// @return actorId The id of the key that signed, or 0 if the signature does not verify.
    function authenticate(bytes32 hash, bytes calldata data) external view returns (bytes32 actorId);
}

/// @notice One key of an account. The fields are those of a Keystore row in EIP-8130, without
///         the expiry: a key holds until the account removes it.
struct ActorConfig {
    address authenticator; // the verifier contract, or address(1) for secp256k1. address(0) is no row
    uint16 scope; // 0 is an admin
}

/// @dev An all-zero config removes the key.
struct ActorUpdate {
    bytes32 actorId;
    ActorConfig config;
}

/// @notice An account that keeps its keys as rows in its own storage, says how it stores them and
///         checks signatures against them in one agreed way.
interface IAccountActors {
    /// @notice The account emits this for every row it writes, the first rows included. A removed
    ///         key is logged with a zero authenticator.
    event ActorSet(bytes32 indexed actorId, address indexed authenticator, uint16 scope);

    /// @notice A key's row as it is stored. All zero when the account has no such key.
    function getActorConfig(bytes32 actorId) external view returns (ActorConfig memory);

    /// @notice Rule 1, the check. The row of the key that signed `hash`, or an all-zero row.
    ///         `signature` is authenticator (20 bytes) || data.
    function getSignerConfig(bytes32 hash, bytes calldata signature) external view returns (ActorConfig memory);

    /// @notice Writes rows. Only the account itself may call it. It reverts when the account would
    ///         be left without an admin.
    function setActors(ActorUpdate[] calldata updates) external;

    /// @notice An id for the way this code stores the rows: where they sit and how they are packed.
    ///         Two codes that return the same id read and write the same rows.
    function actorStorage() external view returns (bytes32);

    /// @notice Sets `newCode` up inside the account and then replaces the account's code with it.
    ///         Only the account itself may call it. `newCode` has to report this interface.
    /// @dev If `newCode` stores rows the same way, the rows stay in place and `actorIds` is not
    ///      read. If it stores them another way, the old code deletes its rows and hands them to
    ///      the new code's `setActors`. `actorIds` then has to name every row once, in rising
    ///      order. A list that leaves a row out reverts.
    ///      The new code runs `setActors` and then `setup` by DELEGATECALL, before the switch.
    ///      A call from `setup` to the account's address still reaches the old code.
    function migrate(address newCode, bytes32[] calldata actorIds, bytes calldata setup) external;
}
