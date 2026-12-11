// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC165} from "@openzeppelin/contracts/utils/introspection/IERC165.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {ActorConfig, ActorUpdate, IAccountActors} from "pace/IAccountActors.sol";
import {ActorCheck} from "./ActorCheck.sol";
import {ActorMigrator} from "./ActorMigrator.sol";

/// @title AccountActors
/// @notice Reference code for IAccountActors, with the standard way to store the rows. It is
///         optional: a wallet's account can inherit it, or the wallet builds the interface's
///         functions into its own code. It holds the three rules.
///
///         Rule 1, the check: a signature is authenticator (20 bytes) || data. The authenticator
///         says which key signed, and the key's row has to name that authenticator.
///         Rule 2, admin: a user operation on the shared nonce key is valid when an admin row
///         signed it, whatever it calls. Keys and code change only in a call from the account.
///         Rule 3, storage: the code says how it stores the rows. A move to code that stores them
///         the same way leaves them in place. A move to other code copies them.
///
/// @dev A wallet that inherits it adds its own code around this: its ERC-4337 plumbing and its
///      features.
abstract contract AccountActors is IAccountActors, IERC165 {
    /// @notice The shared migrate contract this code hands a move to.
    address public immutable migrator;

    /// @custom:storage-location erc7201:accountactors.main
    struct ActorsStorage {
        mapping(bytes32 actorId => ActorConfig) actors;
        uint128 admins; // admin rows
        uint128 total; // rows with an authenticator
    }

    /// @dev keccak256(abi.encode(uint256(keccak256("accountactors.main")) - 1)) & ~bytes32(uint256(0xff))
    ///      This slot is also the id of the standard way to store the rows.
    bytes32 internal constant ACTORS_SLOT = 0xfd70d183c06ec19cf5ac007748af081ec4f312067fd78305f38f191183671200;

    /// @dev The ERC-4337 nonce key that selects the shared check. It is the first 24 bytes of
    ///      keccak256("accountactors.shared").
    uint192 internal constant SHARED_NONCE_KEY = 0x4c8ab4910cc5820f0a24f35cc863606f3c11f45d877766e4;

    error OnlySelf();
    error NoActorId();
    error NoAdminLeft();
    error AlreadySetUp();
    error IncompleteActorList();

    constructor(address aMigrator) {
        migrator = aMigrator;
    }

    function getActorConfig(bytes32 actorId) public view returns (ActorConfig memory) {
        return _actors().actors[actorId];
    }

    function getSignerConfig(bytes32 hash, bytes calldata signature) public view returns (ActorConfig memory signer) {
        (address authenticator, bytes32 actorId) = ActorCheck.signer(hash, signature);
        ActorConfig memory row = _actors().actors[actorId];
        if (actorId != 0 && row.authenticator == authenticator) signer = row;
    }

    function setActors(ActorUpdate[] calldata updates) external virtual {
        if (msg.sender != address(this)) revert OnlySelf();
        _setActors(updates);
    }

    function actorStorage() external pure returns (bytes32) {
        return ACTORS_SLOT;
    }

    function migrate(address newCode, bytes32[] calldata actorIds, bytes calldata setup) external {
        if (msg.sender != address(this)) revert OnlySelf();
        // If the new code stores rows another way, take them out here. It gets them from the
        // shared migrate contract.
        ActorUpdate[] memory rows;
        if (IAccountActors(newCode).actorStorage() != ACTORS_SLOT) rows = _takeActors(actorIds);
        _migrate(newCode, rows, setup);
    }

    function supportsInterface(bytes4 id) public view virtual returns (bool) {
        return id == type(IAccountActors).interfaceId || id == type(IERC165).interfaceId;
    }

    /// @dev The ERC-4337 validation data for a user operation on the shared nonce key: 0 when an
    ///      admin row signed it, and 1 when none did.
    function _validateShared(bytes32 userOpHash, bytes calldata signature) internal view returns (uint256) {
        return _isAdmin(getSignerConfig(userOpHash, signature)) ? 0 : 1;
    }

    /// @dev The first rows of an account that has none.
    function _setFirstActors(ActorUpdate[] calldata updates) internal {
        if (_actors().admins != 0) revert AlreadySetUp();
        _setActors(updates);
    }

    /// @dev Writes the rows and keeps the two counts. The admin count is judged once, after the
    ///      whole batch, so one batch can remove the last admin and add another, in either order.
    function _setActors(ActorUpdate[] calldata updates) internal {
        ActorsStorage storage $ = _actors();
        (uint256 admins, uint256 total) = ($.admins, $.total);
        for (uint256 i; i < updates.length; ++i) {
            bytes32 actorId = updates[i].actorId;
            ActorConfig calldata config = updates[i].config;
            if (actorId == 0) revert NoActorId();
            ActorConfig memory old = $.actors[actorId];
            if (old.authenticator != address(0)) --total;
            if (config.authenticator != address(0)) ++total;
            if (_isAdmin(old)) --admins;
            if (_isAdmin(config)) ++admins;
            $.actors[actorId] = config;
            emit ActorSet(actorId, config.authenticator, config.scope);
        }
        if (admins == 0) revert NoAdminLeft();
        ($.admins, $.total) = (uint128(admins), uint128(total));
    }

    /// @dev Reads every row, deletes it here and returns it. `actorIds` has to name every row
    ///      once, in rising order, so no row is left behind and none is taken twice.
    function _takeActors(bytes32[] calldata actorIds) private returns (ActorUpdate[] memory rows) {
        ActorsStorage storage $ = _actors();
        if (actorIds.length != $.total) revert IncompleteActorList();
        rows = new ActorUpdate[](actorIds.length);
        bytes32 last;
        for (uint256 i; i < actorIds.length; ++i) {
            bytes32 actorId = actorIds[i];
            ActorConfig memory row = $.actors[actorId];
            if (actorId <= last || row.authenticator == address(0)) revert IncompleteActorList();
            rows[i] = ActorUpdate(actorId, row);
            delete $.actors[actorId];
            last = actorId;
        }
        ($.admins, $.total) = (0, 0);
    }

    /// @dev Hands the move to the shared migrate contract, which checks `newCode`, sets it up and
    ///      switches the account's code. It knows ERC-1967 proxies and EIP-7702 accounts. An
    ///      account that holds its code elsewhere overrides this: it calls `prepare` there and
    ///      then switches its code itself.
    function _migrate(address newCode, ActorUpdate[] memory rows, bytes calldata setup) internal virtual {
        Address.functionDelegateCall(migrator, abi.encodeCall(ActorMigrator.migrate, (newCode, rows, setup)));
    }

    /// @dev Whether a row is an admin: a row with an authenticator and scope 0.
    function _isAdmin(ActorConfig memory config) private pure returns (bool) {
        return config.authenticator != address(0) && config.scope == 0;
    }

    function _actors() private pure returns (ActorsStorage storage $) {
        assembly {
            $.slot := ACTORS_SLOT
        }
    }
}
