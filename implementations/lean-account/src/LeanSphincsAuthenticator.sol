// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IAuthenticator} from "pace/IAccountActors.sol";

/// @notice The leanSphincs verifier (ethereum/lean-sphincs, evm/src/LeanSphincs.sol). `P` and `root` are the
///         halves of the 36-byte public key, 18 bytes each at the start of their words. The message is 36
///         bytes: `m0`, then the first 4 bytes of `m1`.
interface ILeanSphincs {
    function verify(bytes32 P, bytes32 root, bytes32 m0, bytes32 m1, bytes calldata sig) external view returns (bool);
}

/// @title LeanSphincsAuthenticator
/// @notice leanSphincs as an authenticator. `data` is the public key (36 bytes: the public seed, then the
///         root) followed by the signature (5,646 bytes) of the 36-byte message `hash || 0x00000000`. The
///         actor id is the Keccak-256 hash of the public key.
/// @dev It has no storage. The verifier answers false to anything that is not a signature.
contract LeanSphincsAuthenticator is IAuthenticator {
    ILeanSphincs public immutable leanSphincs;

    /// @notice There is no code at the address of the leanSphincs verifier.
    error NoLeanSphincs();

    constructor(ILeanSphincs leanSphincs_) {
        require(address(leanSphincs_).code.length != 0, NoLeanSphincs());
        leanSphincs = leanSphincs_;
    }

    function authenticate(bytes32 hash, bytes calldata data) external view returns (bytes32) {
        if (data.length < 36) return 0;
        bytes calldata key = data[:36];
        bool ok = leanSphincs.verify(bytes18(key[:18]), bytes18(key[18:]), hash, 0, data[36:]);
        return ok ? keccak256(key) : bytes32(0);
    }
}
