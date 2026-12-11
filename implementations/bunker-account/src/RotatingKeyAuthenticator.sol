// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {IAuthenticator} from "pace/IAccountActors.sol";

/// @title RotatingKeyAuthenticator
/// @notice A secp256k1 key that names its successor in every signature. `data` is
///
///             r (32 bytes) || s (32 bytes) || v (1 byte) || next (20 bytes)
///
///         The key signs `keccak256(hash || next)`, so nobody can swap in another successor. The actor id is
///         the signer's address. A bunker mode account retires the signer and activates `next` when it
///         accepts the signature.
/// @dev `v` is 27 or 28 for a signature of the digest itself, and 31 or 32 for a signature of its EIP-191
///      `personal_sign` form, which is what hardware wallets produce. It has no storage.
contract RotatingKeyAuthenticator is IAuthenticator {
    function authenticate(bytes32 hash, bytes calldata data) external pure returns (bytes32) {
        if (data.length != 85) return 0;
        bytes32 digest = keccak256(abi.encodePacked(hash, data[65:]));
        uint8 v = uint8(data[64]);
        if (v == 31 || v == 32) {
            digest = MessageHashUtils.toEthSignedMessageHash(digest);
            v -= 4;
        } else if (v != 27 && v != 28) {
            return 0;
        }
        (address signer, ECDSA.RecoverError err,) = ECDSA.tryRecover(digest, v, bytes32(data[:32]), bytes32(data[32:64]));
        return err == ECDSA.RecoverError.NoError ? bytes32(uint256(uint160(signer))) : bytes32(0);
    }
}
