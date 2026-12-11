// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";
import {ActorConfig, ActorUpdate} from "pace/IAccountActors.sol";
import {ActorCheck} from "pace-reference/ActorCheck.sol";
import {LeanActorsAccount} from "./LeanActorsAccount.sol";

/// @title LeanActorsAccountFactory
/// @notice Makes the account of a list of first actors: a proxy (ERC-1967) at an address known before it is
///         made (CREATE2). The default list is `hybridActors`.
contract LeanActorsAccountFactory {
    LeanActorsAccount public immutable implementation;
    address public immutable allOf;
    address public immutable leanSphincsAuthenticator;

    event AccountCreated(address indexed account);

    /// @notice There is no code at one of the addresses the factory is given.
    error NoCode(address at);

    constructor(LeanActorsAccount implementation_, address allOf_, address leanSphincsAuthenticator_) {
        require(address(implementation_).code.length != 0, NoCode(address(implementation_)));
        require(allOf_.code.length != 0, NoCode(allOf_));
        require(leanSphincsAuthenticator_.code.length != 0, NoCode(leanSphincsAuthenticator_));
        implementation = implementation_;
        allOf = allOf_;
        leanSphincsAuthenticator = leanSphincsAuthenticator_;
    }

    /// @notice The default: one admin actor that stands for the ECDSA key of `owner` and the leanSphincs key
    ///         `pkSeed || pkRoot` together. A user operation of the account carries both signatures.
    function hybridActors(address owner, bytes18 pkSeed, bytes18 pkRoot)
        external
        view
        returns (ActorUpdate[] memory actors)
    {
        bytes32 actorId = keccak256(
            abi.encodePacked(
                ActorCheck.K1_AUTHENTICATOR,
                bytes32(uint256(uint160(owner))),
                leanSphincsAuthenticator,
                keccak256(abi.encodePacked(pkSeed, pkRoot))
            )
        );
        actors = new ActorUpdate[](1);
        actors[0] = ActorUpdate(actorId, ActorConfig(allOf, 0));
    }

    /// @notice An account without ECDSA: the leanSphincs key `pkSeed || pkRoot` as its one admin actor.
    function leanSphincsActors(bytes18 pkSeed, bytes18 pkRoot) external view returns (ActorUpdate[] memory actors) {
        actors = new ActorUpdate[](1);
        actors[0] =
            ActorUpdate(keccak256(abi.encodePacked(pkSeed, pkRoot)), ActorConfig(leanSphincsAuthenticator, 0));
    }

    /// @notice The account of `actors`, made if it is not yet. Anyone may call it: the address fixes the actors.
    function createAccount(ActorUpdate[] calldata actors) external returns (LeanActorsAccount account) {
        address predicted = _predict(actors);
        if (predicted.code.length != 0) return LeanActorsAccount(payable(predicted));
        account = LeanActorsAccount(payable(address(new ERC1967Proxy{salt: 0}(address(implementation), _init(actors)))));
        emit AccountCreated(address(account));
    }

    /// @notice The address of the account of `actors`, made or not.
    function getAddress(ActorUpdate[] calldata actors) external view returns (address) {
        return _predict(actors);
    }

    function _init(ActorUpdate[] calldata actors) private pure returns (bytes memory) {
        return abi.encodeCall(LeanActorsAccount.initialize, (actors));
    }

    function _predict(ActorUpdate[] calldata actors) private view returns (address) {
        bytes memory creationCode =
            abi.encodePacked(type(ERC1967Proxy).creationCode, abi.encode(address(implementation), _init(actors)));
        return Create2.computeAddress(0, keccak256(creationCode));
    }
}
