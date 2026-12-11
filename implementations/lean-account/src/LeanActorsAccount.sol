// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BaseAccount} from "@account-abstraction/contracts/core/BaseAccount.sol";
import {IEntryPoint} from "@account-abstraction/contracts/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "@account-abstraction/contracts/interfaces/PackedUserOperation.sol";
import {TokenCallbackHandler} from "@account-abstraction/contracts/accounts/callback/TokenCallbackHandler.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {IERC721Receiver} from "@openzeppelin/contracts/token/ERC721/IERC721Receiver.sol";
import {IERC1155Receiver} from "@openzeppelin/contracts/token/ERC1155/IERC1155Receiver.sol";
import {ActorUpdate} from "pace/IAccountActors.sol";
import {AccountActors} from "pace-reference/AccountActors.sol";

/// @title LeanActorsAccount
/// @notice An ERC-4337 account whose keys are actor rows (IAccountActors). A user operation is valid when one
///         admin actor has signed its hash. The default account has one actor that stands for an ECDSA key
///         and a leanSphincs key together (AllOfAuthenticator), so an operation needs both signatures.
///
/// @dev Everything that changes the account is a call of the account to itself: `setActors` for its keys and
///      `migrate` for its code. `execute` and `executeBatch` (BaseAccount) are open to the EntryPoint only,
///      and the account has no other way in, so every nonce key runs the shared check. The account has no
///      code of its own for `migrate`: AccountActors hands the move to the shared migrate contract.
contract LeanActorsAccount is BaseAccount, TokenCallbackHandler, AccountActors {
    IEntryPoint private immutable ENTRY_POINT;

    /// @notice The first actors are given to a proxy as it is made, and to an account by itself.
    error NotInitializer();

    /// @param migrator_ The shared migrate contract (ActorMigrator), which does the work of `migrate`.
    constructor(IEntryPoint entryPoint_, address migrator_) AccountActors(migrator_) {
        ENTRY_POINT = entryPoint_;
    }

    /// @notice Gives an account its first actors, once. A proxy takes them as it is made. An account that
    ///         upgrades to this code, or an EOA that delegates to it (EIP-7702), gives them to itself.
    function initialize(ActorUpdate[] calldata actors) external {
        // an account under construction has no code yet
        require(msg.sender == address(this) || address(this).code.length == 0, NotInitializer());
        _setFirstActors(actors);
    }

    function entryPoint() public view override returns (IEntryPoint) {
        return ENTRY_POINT;
    }

    /// @notice What lets a UUPS account (ERC-1822) move to this code with `upgradeToAndCall`.
    function proxiableUUID() external pure returns (bytes32) {
        return ERC1967Utils.IMPLEMENTATION_SLOT;
    }

    function supportsInterface(bytes4 id) public view override(AccountActors, TokenCallbackHandler) returns (bool) {
        return AccountActors.supportsInterface(id) || id == type(IERC721Receiver).interfaceId
            || id == type(IERC1155Receiver).interfaceId;
    }

    function _validateSignature(PackedUserOperation calldata userOp, bytes32 userOpHash)
        internal
        view
        override
        returns (uint256)
    {
        return _validateShared(userOpHash, userOp.signature);
    }

    receive() external payable {}
}
