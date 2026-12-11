// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";
import {ActorConfig, ActorUpdate} from "pace/IAccountActors.sol";
import {BunkerAccount} from "./BunkerAccount.sol";

/// @title BunkerAccountFactory
/// @notice Makes the bunker mode account of a list of first keys and a salt: a proxy (ERC-1967) at an
///         address known before it is made (CREATE2). The address fixes the keys, so anyone may deploy the
///         account and only with those keys.
contract BunkerAccountFactory {
    BunkerAccount public immutable implementation;

    event AccountCreated(address indexed account);

    /// @notice There is no code at the implementation's address.
    error NoCode(address at);

    constructor(BunkerAccount implementation_) {
        require(address(implementation_).code.length != 0, NoCode(address(implementation_)));
        implementation = implementation_;
    }

    /// @notice The account of `keys` and `salt`, made if it is not yet.
    function createAccount(address[] calldata keys, bytes32 salt) external returns (BunkerAccount account) {
        address predicted = getAddress(keys, salt);
        if (predicted.code.length != 0) return BunkerAccount(payable(predicted));
        account = BunkerAccount(payable(address(new ERC1967Proxy{salt: salt}(address(implementation), _init(keys)))));
        emit AccountCreated(address(account));
    }

    /// @notice The address of the account of `keys` and `salt`, made or not.
    function getAddress(address[] calldata keys, bytes32 salt) public view returns (address) {
        bytes memory creationCode =
            abi.encodePacked(type(ERC1967Proxy).creationCode, abi.encode(address(implementation), _init(keys)));
        return Create2.computeAddress(salt, keccak256(creationCode));
    }

    /// @notice The rows of `keys`: each key an admin under the rotating-key authenticator, its id its address.
    function rows(address[] calldata keys) public view returns (ActorUpdate[] memory updates) {
        address authenticator = implementation.rotatingKeys();
        updates = new ActorUpdate[](keys.length);
        for (uint256 i; i < keys.length; ++i) {
            updates[i] = ActorUpdate(bytes32(uint256(uint160(keys[i]))), ActorConfig(authenticator, 0));
        }
    }

    function _init(address[] calldata keys) private view returns (bytes memory) {
        return abi.encodeCall(BunkerAccount.initialize, (rows(keys)));
    }
}
