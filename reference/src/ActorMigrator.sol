// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC165} from "@openzeppelin/contracts/utils/introspection/IERC165.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {ActorUpdate, IAccountActors} from "pace/IAccountActors.sol";

/// @title ActorMigrator
/// @notice Reference code for the shared part of `migrate`. It is deployed once, and an account
///         runs it by DELEGATECALL. It then acts as the account: it writes the account's storage
///         and replaces the account's code. A wallet may use it or write the same steps itself.
///
///         It sets the new code up first and switches last. The new code is run by DELEGATECALL
///         while the old code is still in place. A proxy and an EIP-7702 account can both do that.
///         Under EIP-7851 an EIP-7702 account cannot do it the other way round, because its new
///         delegation takes effect only when the top-level frame ends.
///
/// @dev It does not ask who calls. Only the account's own code can run it as the account, so the
///      account decides who may move it. Written against EIP-7851 as of 2026-12-11.
contract ActorMigrator {
    /// @notice The code that runs SETSELFDELEGATE. Solidity cannot emit that instruction, so the
    ///         account reaches it by DELEGATECALL too.
    address public immutable SELF_DELEGATE;

    address private immutable SELF = address(this);

    /// @dev PUSH0 CALLDATALOAD SETSELFDELEGATE (0xa7), and the eleven bytes that deploy it.
    bytes private constant SELF_DELEGATE_CREATION = hex"625f35a75f526003601df3";

    error OnlyByDelegatecall();
    error NotCode();
    error NotAccountActorsCode();
    error UnknownCodeHolder();
    error Secp256k1KeyStillOn();

    constructor() {
        bytes memory creation = SELF_DELEGATE_CREATION;
        address helper;
        assembly ("memory-safe") {
            helper := create(0, add(creation, 0x20), mload(creation))
        }
        assert(helper != address(0));
        SELF_DELEGATE = helper;
    }

    /// @notice Sets `newCode` up inside the account and then puts it in place of the account's
    ///         code. A revert in any step undoes all of them.
    /// @param rows The rows the old code took out of its storage. Empty when both codes store
    ///        rows the same way.
    /// @param setup A call the new wallet wrote for its own code. Empty for none.
    function migrate(address newCode, ActorUpdate[] calldata rows, bytes calldata setup) external {
        prepare(newCode, rows, setup);
        (bool delegated, bool keyOff) = _delegation(address(this));
        if (delegated) {
            // SETSELFDELEGATE also switches the secp256k1 key off for good. An account whose key
            // is still on changes its code with that key, in an EIP-7702 authorization.
            if (!keyOff) revert Secp256k1KeyStillOn();
            Address.functionDelegateCall(SELF_DELEGATE, abi.encode(newCode));
        } else {
            if (ERC1967Utils.getImplementation() == address(0)) revert UnknownCodeHolder();
            ERC1967Utils.upgradeToAndCall(newCode, "");
            // The proxy now runs the new code. Ask the account itself. If `newCode` is a proxy,
            // this call fails and the move is undone.
            _requireInterface(address(this));
        }
    }

    /// @notice The steps before the switch: checks `newCode`, hands it the rows and runs `setup`.
    ///         An account that holds its code in a place `migrate` does not know calls this and
    ///         then switches its code itself.
    function prepare(address newCode, ActorUpdate[] calldata rows, bytes calldata setup) public {
        if (address(this) == SELF) revert OnlyByDelegatecall();
        (bool delegated,) = _delegation(newCode);
        if (newCode.code.length == 0 || delegated) revert NotCode();
        _requireInterface(newCode);
        if (rows.length != 0) Address.functionDelegateCall(newCode, abi.encodeCall(IAccountActors.setActors, (rows)));
        if (setup.length != 0) Address.functionDelegateCall(newCode, setup);
    }

    function _requireInterface(address where) private view {
        if (!IERC165(where).supportsInterface(type(IAccountActors).interfaceId)) revert NotAccountActorsCode();
    }

    /// @dev Whether `where` holds an EIP-7702 delegation indicator, and whether it is the one
    ///      with the secp256k1 key switched off (0xef0101, EIP-7851).
    /// @dev Virtual for tests only: forge can hold no 0xef0101 account.
    function _delegation(address where) internal view virtual returns (bool delegated, bool keyOff) {
        uint256 head;
        assembly ("memory-safe") {
            mstore(0, 0)
            extcodecopy(where, 29, 0, 3)
            head := mload(0)
        }
        delegated = where.code.length == 23 && head >> 8 == 0xef01;
        keyOff = delegated && head & 0xff == 1;
    }
}
