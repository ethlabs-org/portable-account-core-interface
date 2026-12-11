// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BaseAccount} from "@account-abstraction/contracts/core/BaseAccount.sol";
import {SIG_VALIDATION_FAILED, SIG_VALIDATION_SUCCESS} from "@account-abstraction/contracts/core/Helpers.sol";
import {IEntryPoint} from "@account-abstraction/contracts/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "@account-abstraction/contracts/interfaces/PackedUserOperation.sol";
import {TokenCallbackHandler} from "@account-abstraction/contracts/accounts/callback/TokenCallbackHandler.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {IERC721Receiver} from "@openzeppelin/contracts/token/ERC721/IERC721Receiver.sol";
import {IERC1155Receiver} from "@openzeppelin/contracts/token/ERC1155/IERC1155Receiver.sol";
import {ActorConfig, ActorUpdate} from "pace/IAccountActors.sol";
import {ActorCheck} from "pace-reference/ActorCheck.sol";
import {AccountActors} from "pace-reference/AccountActors.sol";

/// @title BunkerAccount
/// @notice A bunker mode account on actor rows (IAccountActors). Every key signs once. When the account
///         accepts a signature it retires the key that signed and activates the successor the signature
///         names. A key's public key is therefore on chain only after the key has stopped working.
///
///         Each active key is an admin row under one authenticator, RotatingKeyAuthenticator. A retired key
///         is remembered in this account's own storage and can never be a row again.
///
/// @dev The rotation happens during validation, so a revert in the operation's call does not undo it.
///      Adding and retiring further keys is `setActors`, and changing code is `migrate`. Both are calls of
///      the account to itself. `execute` and `executeBatch` (BaseAccount) are open to the EntryPoint only.
contract BunkerAccount is BaseAccount, TokenCallbackHandler, AccountActors, IERC1271 {
    /// @custom:storage-location erc7201:bunkeraccount.main
    struct BunkerStorage {
        mapping(bytes32 actorId => bool) retired;
        mapping(bytes32 hash => bool) signed;
    }

    // keccak256(abi.encode(uint256(keccak256("bunkeraccount.main")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant BUNKER_SLOT = 0x9f26c412dd4f025c32acefd3912cd84f54dfbaecd3ac527b81fc70b6cc5be300;

    IEntryPoint private immutable ENTRY_POINT;
    /// @notice The authenticator of every key of this account.
    address public immutable rotatingKeys;

    event HashSigned(bytes32 indexed hash);

    /// @notice The first keys are given to a proxy as it is made, and to an account by itself.
    error NotInitializer();
    /// @notice The row is not a rotating admin key, or its key is retired.
    error InvalidKey(bytes32 actorId);

    constructor(IEntryPoint entryPoint_, address migrator_, address rotatingKeys_) AccountActors(migrator_) {
        ENTRY_POINT = entryPoint_;
        rotatingKeys = rotatingKeys_;
    }

    /// @notice Gives an account its first keys, once. Usually two: the key in use and an emergency key.
    function initialize(ActorUpdate[] calldata keys) external {
        // an account under construction has no code yet
        require(msg.sender == address(this) || address(this).code.length == 0, NotInitializer());
        _screen(keys);
        _setFirstActors(keys);
    }

    function entryPoint() public view override returns (IEntryPoint) {
        return ENTRY_POINT;
    }

    /// @notice Whether the key was retired. A retired key never becomes a row again under this code.
    function retired(bytes32 actorId) external view returns (bool) {
        return _bunker().retired[actorId];
    }

    /// @notice Adds keys and retires keys. A removed row is retired for good.
    function setActors(ActorUpdate[] calldata updates) external override {
        if (msg.sender != address(this)) revert OnlySelf();
        _screen(updates);
        _setActors(updates);
    }

    // ------------------------------------------------------------------ ERC-1271

    /// @notice Registers a hash for ERC-1271. A rotating key signs no off-chain message.
    function addSignedHash(bytes32 hash) external {
        if (msg.sender != address(this)) revert OnlySelf();
        _bunker().signed[hash] = true;
        emit HashSigned(hash);
    }

    /// @dev Registered hashes only. The signature argument is not read.
    function isValidSignature(bytes32 hash, bytes calldata) external view returns (bytes4) {
        return _bunker().signed[hash] ? IERC1271.isValidSignature.selector : bytes4(0xffffffff);
    }

    function supportsInterface(bytes4 id) public view override(AccountActors, TokenCallbackHandler) returns (bool) {
        return AccountActors.supportsInterface(id) || id == type(IERC721Receiver).interfaceId
            || id == type(IERC1155Receiver).interfaceId;
    }

    // ------------------------------------------------------------------ validation

    /// @dev The signature is the shared format: authenticator (20 bytes) || data. The data ends with the
    ///      successor's address. A bad signature, a signer that is not an active key, or a successor that
    ///      was used before gives SIG_VALIDATION_FAILED. Rows change only after the signature is accepted.
    function _validateSignature(PackedUserOperation calldata userOp, bytes32 userOpHash)
        internal
        override
        returns (uint256)
    {
        bytes calldata signature = userOp.signature;
        (address authenticator, bytes32 signer) = ActorCheck.signer(userOpHash, signature);
        if (authenticator != rotatingKeys || signer == 0 || !_active(signer)) return SIG_VALIDATION_FAILED;

        bytes32 next = bytes32(uint256(uint160(bytes20(signature[signature.length - 20:]))));
        if (next == 0 || _bunker().retired[next] || getActorConfig(next).authenticator != address(0)) {
            return SIG_VALIDATION_FAILED;
        }

        ActorUpdate[] memory rotation = new ActorUpdate[](2);
        rotation[0] = ActorUpdate(signer, ActorConfig(address(0), 0));
        rotation[1] = ActorUpdate(next, ActorConfig(rotatingKeys, 0));
        this.setActors(rotation);
        return SIG_VALIDATION_SUCCESS;
    }

    /// @dev A row that is added has to be a rotating admin key that was never retired. A row that is removed
    ///      is retired.
    function _screen(ActorUpdate[] calldata updates) private {
        BunkerStorage storage $ = _bunker();
        for (uint256 i; i < updates.length; ++i) {
            bytes32 actorId = updates[i].actorId;
            ActorConfig calldata config = updates[i].config;
            if (config.authenticator == address(0)) {
                $.retired[actorId] = true;
            } else if (config.authenticator != rotatingKeys || config.scope != 0 || $.retired[actorId]) {
                revert InvalidKey(actorId);
            }
        }
    }

    function _active(bytes32 actorId) private view returns (bool) {
        ActorConfig memory row = getActorConfig(actorId);
        return row.authenticator == rotatingKeys && row.scope == 0;
    }

    function _bunker() private pure returns (BunkerStorage storage $) {
        bytes32 slot = BUNKER_SLOT;
        assembly {
            $.slot := slot
        }
    }

    receive() external payable {}
}
