// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IAuthenticator} from "pace/IAccountActors.sol";
import {ActorCheck} from "pace-reference/ActorCheck.sol";

/// @title AllOfAuthenticator
/// @notice Several keys as one actor, which signs when every one of them has signed. A row lets one actor act
///         alone, so an account that wants two keys on every operation lists the two as one actor. `data` is,
///         for each key,
///
///             length (2 bytes, big-endian) || authenticator (20 bytes) || that authenticator's data
///
///         where the length counts the authenticator and its data. The actor id is the Keccak-256 hash of
///         `authenticator || id` of every key, in their order. The id therefore fixes which keys sign, under
///         which authenticators and in which order.
/// @dev Every key is asked, whether or not an earlier one failed. It has no storage.
contract AllOfAuthenticator is IAuthenticator {
    function authenticate(bytes32 hash, bytes calldata data) external view returns (bytes32) {
        bytes memory keys;
        bool valid = true;
        uint256 at = 0;
        while (at < data.length) {
            if (data.length < at + 22) return 0;
            uint256 end = at + 2 + uint16(bytes2(data[at:at + 2]));
            if (end < at + 22 || data.length < end) return 0;
            (address authenticator, bytes32 actorId) = ActorCheck.signer(hash, data[at + 2:end]);
            if (actorId == 0) valid = false;
            keys = abi.encodePacked(keys, authenticator, actorId);
            at = end;
        }
        return valid && keys.length != 0 ? keccak256(keys) : bytes32(0);
    }
}
