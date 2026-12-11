// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IAuthenticator} from "pace/IAccountActors.sol";

/// @title ActorCheck
/// @notice Reference code for the part of the signature check that does not touch storage: which
///         actor signed. An account can use it whatever way it stores its rows.
library ActorCheck {
    /// @dev The authenticator of a secp256k1 key. The key's id is its address, and its signature
    ///      is r (32) || s (32) || v (1) with a low s.
    address internal constant K1_AUTHENTICATOR = address(1);
    uint256 private constant HALF_ORDER = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    /// @notice Splits `signature` into authenticator (20 bytes) || data and asks the authenticator
    ///         which key signed `hash`.
    /// @return authenticator The authenticator the signature names.
    /// @return actorId The id it reports, or 0 if the signature does not verify.
    function signer(bytes32 hash, bytes calldata signature)
        internal
        view
        returns (address authenticator, bytes32 actorId)
    {
        authenticator = address(bytes20(signature[:20]));
        actorId = authenticator == K1_AUTHENTICATOR
            ? _recover(hash, signature[20:])
            : IAuthenticator(authenticator).authenticate(hash, signature[20:]);
    }

    /// @dev The id of the secp256k1 key that signed, or 0.
    function _recover(bytes32 hash, bytes calldata sig) private pure returns (bytes32) {
        if (sig.length != 65 || uint256(bytes32(sig[32:64])) > HALF_ORDER) return 0;
        return bytes32(uint256(uint160(ecrecover(hash, uint8(sig[64]), bytes32(sig[:32]), bytes32(sig[32:64])))));
    }
}
