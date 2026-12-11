// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, Vm} from "forge-std/Test.sol";
import {EntryPoint} from "@account-abstraction/contracts/core/EntryPoint.sol";
import {BaseAccount} from "@account-abstraction/contracts/core/BaseAccount.sol";
import {IEntryPoint} from "@account-abstraction/contracts/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "@account-abstraction/contracts/interfaces/PackedUserOperation.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

import {ActorConfig, ActorUpdate, IAccountActors} from "pace/IAccountActors.sol";
import {AccountActors} from "pace-reference/AccountActors.sol";
import {ActorMigrator} from "pace-reference/ActorMigrator.sol";
import {RotatingKeyAuthenticator} from "../src/RotatingKeyAuthenticator.sol";
import {BunkerAccount} from "../src/BunkerAccount.sol";
import {BunkerAccountFactory} from "../src/BunkerAccountFactory.sol";

/// @dev The account code of a second wallet. It knows the standard and nothing about bunker mode: it runs
///      the shared check and rotates no key.
contract OtherWallet is BaseAccount, AccountActors {
    IEntryPoint private immutable ENTRY_POINT;

    constructor(IEntryPoint entryPoint_, address migrator_) AccountActors(migrator_) {
        ENTRY_POINT = entryPoint_;
    }

    function entryPoint() public view override returns (IEntryPoint) {
        return ENTRY_POINT;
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

contract Counter {
    uint256 public count;

    function hit() external {
        count++;
    }

    function fail() external pure {
        revert("no");
    }
}

contract BunkerAccountTest is Test {
    uint256 constant KEY_1 = 0xB001;
    uint256 constant KEY_2 = 0xB002;
    uint256 constant KEY_3 = 0xB003;
    uint256 constant EMERGENCY = 0xE0E;

    EntryPoint entryPoint;
    ActorMigrator migrator;
    RotatingKeyAuthenticator rotating;
    BunkerAccount implementation;
    BunkerAccountFactory factory;
    Counter counter;
    address payable bundler = payable(makeAddr("bundler"));

    function setUp() public {
        entryPoint = new EntryPoint();
        migrator = new ActorMigrator();
        rotating = new RotatingKeyAuthenticator();
        implementation = new BunkerAccount(IEntryPoint(address(entryPoint)), address(migrator), address(rotating));
        factory = new BunkerAccountFactory(implementation);
        counter = new Counter();
    }

    // ------------------------------------------------------------------ helpers

    function _id(uint256 pk) internal pure returns (bytes32) {
        return bytes32(uint256(uint160(vm.addr(pk))));
    }

    function _keys() internal pure returns (address[] memory keys) {
        keys = new address[](2);
        (keys[0], keys[1]) = (vm.addr(KEY_1), vm.addr(EMERGENCY));
    }

    /// @dev An account with a key in use and an emergency key.
    function _account() internal returns (BunkerAccount account) {
        account = factory.createAccount(_keys(), 0);
        vm.deal(address(account), 10 ether);
    }

    function _op(address sender, bytes memory callData) internal view returns (PackedUserOperation memory op) {
        op.sender = sender;
        op.nonce = entryPoint.getNonce(sender, 0);
        op.callData = callData;
        op.accountGasLimits = bytes32((uint256(3_000_000) << 128) | 1_000_000);
        op.preVerificationGas = 100_000;
        op.gasFees = bytes32((uint256(1 gwei) << 128) | 1 gwei);
    }

    function _hit(address account) internal view returns (PackedUserOperation memory) {
        return _op(account, abi.encodeCall(BaseAccount.execute, (address(counter), 0, abi.encodeCall(Counter.hit, ()))));
    }

    /// @dev A call of the account to itself, which is how its keys and its code change.
    function _selfCall(address account, bytes memory call) internal view returns (PackedUserOperation memory) {
        return _op(account, abi.encodeCall(BaseAccount.execute, (account, 0, call)));
    }

    /// @dev The shared format: authenticator (20 bytes) || data. The data is r || s || v || next, and the key
    ///      signs keccak256(hash || next).
    function _sign(PackedUserOperation memory op, uint256 pk, address next)
        internal
        view
        returns (PackedUserOperation memory)
    {
        bytes32 digest = keccak256(abi.encodePacked(entryPoint.getUserOpHash(op), next));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        op.signature = abi.encodePacked(address(rotating), r, s, v, next);
        return op;
    }

    function _send(PackedUserOperation memory op) internal returns (bool success) {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.recordLogs();
        vm.prank(bundler, bundler);
        entryPoint.handleOps(ops, bundler);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        bool found;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].topics[0] == IEntryPoint.UserOperationEvent.selector) {
                (, success,,) = abi.decode(logs[i].data, (uint256, bool, uint256, uint256));
                found = true;
            }
        }
        require(found, "no UserOperationEvent");
    }

    function _expectSignatureError(PackedUserOperation memory op) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        vm.prank(bundler, bundler);
        entryPoint.handleOps(ops, bundler);
    }

    function _active(address account, uint256 pk) internal view returns (bool) {
        ActorConfig memory row = IAccountActors(account).getActorConfig(_id(pk));
        return row.authenticator == address(rotating) && row.scope == 0;
    }

    function _one(bytes32 id, address authenticator, uint16 scope) internal pure returns (ActorUpdate[] memory updates) {
        updates = new ActorUpdate[](1);
        updates[0] = ActorUpdate(id, ActorConfig(authenticator, scope));
    }

    // ------------------------------------------------------------------ creating the account

    function test_theFactoryMakesTheAccountOfItsKeys() public {
        address predicted = factory.getAddress(_keys(), 0);
        vm.recordLogs();
        BunkerAccount account = _account();
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(address(account), predicted);
        assertEq(address(factory.createAccount(_keys(), 0)), predicted, "the account that exists");
        assertTrue(address(factory.createAccount(_keys(), bytes32(uint256(1)))) != predicted, "another salt");

        // each key is an admin row, and each row was logged
        assertTrue(_active(address(account), KEY_1));
        assertTrue(_active(address(account), EMERGENCY));
        uint256 seen;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].topics[0] == IAccountActors.ActorSet.selector && logs[i].emitter == predicted) ++seen;
        }
        assertEq(seen, 2);
        assertTrue(account.supportsInterface(type(IAccountActors).interfaceId));
    }

    // ------------------------------------------------------------------ the rotation

    function test_everyOperationRetiresItsKeyAndActivatesTheNext() public {
        BunkerAccount account = _account();
        assertTrue(_send(_sign(_hit(address(account)), KEY_1, vm.addr(KEY_2))));
        assertEq(counter.count(), 1);

        assertFalse(_active(address(account), KEY_1));
        assertTrue(account.retired(_id(KEY_1)));
        assertTrue(_active(address(account), KEY_2));
        // the retired mark sits in the account's own ERC-7201 namespace
        bytes32 slot = keccak256(abi.encode(uint256(keccak256("bunkeraccount.main")) - 1)) & ~bytes32(uint256(0xff));
        assertEq(uint256(vm.load(address(account), keccak256(abi.encode(_id(KEY_1), slot)))), 1);

        // the first key signs nothing more, and the second signs once
        _expectSignatureError(_sign(_hit(address(account)), KEY_1, vm.addr(KEY_3)));
        assertTrue(_send(_sign(_hit(address(account)), KEY_2, vm.addr(KEY_3))));
        _expectSignatureError(_sign(_hit(address(account)), KEY_2, vm.addr(0xB004)));
        assertEq(counter.count(), 2);
    }

    function test_theRotationSurvivesACallThatReverts() public {
        BunkerAccount account = _account();
        PackedUserOperation memory op =
            _op(address(account), abi.encodeCall(BaseAccount.execute, (address(counter), 0, abi.encodeCall(Counter.fail, ()))));
        assertFalse(_send(_sign(op, KEY_1, vm.addr(KEY_2))));
        // the key signed, so it is retired, whatever the call did
        assertTrue(account.retired(_id(KEY_1)));
        assertTrue(_active(address(account), KEY_2));
    }

    function test_theSuccessorHasToBeFresh() public {
        BunkerAccount account = _account();
        // no successor, an active key, the signer itself
        _expectSignatureError(_sign(_hit(address(account)), KEY_1, address(0)));
        _expectSignatureError(_sign(_hit(address(account)), KEY_1, vm.addr(EMERGENCY)));
        _expectSignatureError(_sign(_hit(address(account)), KEY_1, vm.addr(KEY_1)));
        // a retired key
        assertTrue(_send(_sign(_hit(address(account)), KEY_1, vm.addr(KEY_2))));
        _expectSignatureError(_sign(_hit(address(account)), KEY_2, vm.addr(KEY_1)));
        assertTrue(_active(address(account), KEY_2));
    }

    function test_theSignatureFixesTheSuccessor() public {
        BunkerAccount account = _account();
        PackedUserOperation memory op = _sign(_hit(address(account)), KEY_1, vm.addr(KEY_2));
        // someone replaces the successor in a signature they saw
        bytes memory signature = op.signature;
        address thief = makeAddr("thief");
        for (uint256 i; i < 20; ++i) {
            signature[signature.length - 20 + i] = bytes20(thief)[i];
        }
        op.signature = signature;
        _expectSignatureError(op);
        // a key the account does not list
        _expectSignatureError(_sign(_hit(address(account)), 0xBAD, vm.addr(KEY_2)));
        assertTrue(_active(address(account), KEY_1));
    }

    /// A hardware wallet signs the `personal_sign` form of the digest. `v` is then 31 or 32.
    function test_aPersonalSignSignatureIsAccepted() public {
        BunkerAccount account = _account();
        PackedUserOperation memory op = _hit(address(account));
        address next = vm.addr(KEY_2);
        bytes32 digest = keccak256(abi.encodePacked(entryPoint.getUserOpHash(op), next));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(KEY_1, MessageHashUtils.toEthSignedMessageHash(digest));
        op.signature = abi.encodePacked(address(rotating), r, s, v + 4, next);
        assertTrue(_send(op));
        assertTrue(_active(address(account), KEY_2));
    }

    function test_theEmergencyKeyActsInPlaceOfTheFirst() public {
        BunkerAccount account = _account();
        assertTrue(_send(_sign(_hit(address(account)), EMERGENCY, vm.addr(KEY_2))));
        assertTrue(account.retired(_id(EMERGENCY)));
        // the first key was not used and still works
        assertTrue(_active(address(account), KEY_1));
        assertTrue(_send(_sign(_hit(address(account)), KEY_1, vm.addr(KEY_3))));
    }

    // ------------------------------------------------------------------ adding and retiring keys

    function test_keysAreAddedAndRetiredThroughSetActors() public {
        BunkerAccount account = _account();
        address a = address(account);

        // add a key
        ActorUpdate[] memory add = _one(_id(0xADD), address(rotating), 0);
        assertTrue(_send(_sign(_selfCall(a, abi.encodeCall(IAccountActors.setActors, (add))), KEY_1, vm.addr(KEY_2))));
        assertTrue(_active(a, 0xADD));

        // retire the emergency key: a removed row is retired for good
        ActorUpdate[] memory remove = _one(_id(EMERGENCY), address(0), 0);
        assertTrue(_send(_sign(_selfCall(a, abi.encodeCall(IAccountActors.setActors, (remove))), KEY_2, vm.addr(KEY_3))));
        assertTrue(account.retired(_id(EMERGENCY)));

        // a retired key is refused, and so is a key that would not rotate or would not be an admin
        ActorUpdate[] memory again = _one(_id(EMERGENCY), address(rotating), 0);
        vm.prank(a);
        vm.expectRevert(abi.encodeWithSelector(BunkerAccount.InvalidKey.selector, _id(EMERGENCY)));
        account.setActors(again);
        ActorUpdate[] memory plain = _one(_id(0xF00), address(1), 0);
        vm.prank(a);
        vm.expectRevert(abi.encodeWithSelector(BunkerAccount.InvalidKey.selector, _id(0xF00)));
        account.setActors(plain);
        ActorUpdate[] memory scoped = _one(_id(0xF00), address(rotating), 1);
        vm.prank(a);
        vm.expectRevert(abi.encodeWithSelector(BunkerAccount.InvalidKey.selector, _id(0xF00)));
        account.setActors(scoped);

        // the last key stays
        ActorUpdate[] memory all = new ActorUpdate[](2);
        all[0] = ActorUpdate(_id(KEY_3), ActorConfig(address(0), 0));
        all[1] = ActorUpdate(_id(0xADD), ActorConfig(address(0), 0));
        vm.prank(a);
        vm.expectRevert(AccountActors.NoAdminLeft.selector);
        account.setActors(all);
    }

    function test_onlyTheAccountChangesItself() public {
        BunkerAccount account = _account();
        ActorUpdate[] memory add = _one(_id(0xADD), address(rotating), 0);
        bytes32[] memory none = new bytes32[](0);

        vm.expectRevert(AccountActors.OnlySelf.selector);
        account.setActors(add);
        vm.expectRevert(AccountActors.OnlySelf.selector);
        account.migrate(address(implementation), none, "");
        vm.expectRevert(AccountActors.OnlySelf.selector);
        account.addSignedHash(bytes32(uint256(1)));
        vm.expectRevert(BunkerAccount.NotInitializer.selector);
        account.initialize(add);
        vm.prank(address(account));
        vm.expectRevert(AccountActors.AlreadySetUp.selector);
        account.initialize(add);
        // `execute` is for the EntryPoint
        vm.expectRevert();
        account.execute(address(counter), 0, "");
    }

    function test_erc1271AcceptsRegisteredHashesOnly() public {
        BunkerAccount account = _account();
        bytes32 hash = keccak256("an order");
        assertEq(account.isValidSignature(hash, ""), bytes4(0xffffffff));
        PackedUserOperation memory op =
            _selfCall(address(account), abi.encodeCall(BunkerAccount.addSignedHash, (hash)));
        assertTrue(_send(_sign(op, KEY_1, vm.addr(KEY_2))));
        assertEq(account.isValidSignature(hash, ""), IERC1271.isValidSignature.selector);
    }

    // ------------------------------------------------------------------ a second wallet

    /// A wallet that knows the standard, and the rotating-key authenticator, takes the account over. It never
    /// calls a function that only this account has.
    function test_aSecondWalletImportsTheAccount() public {
        vm.recordLogs();
        BunkerAccount created = _account();
        Vm.Log[] memory logs = vm.getRecordedLogs();

        // Find. The wallet derives the user's key and searches the logs for its id.
        address account;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].topics[0] == IAccountActors.ActorSet.selector && logs[i].topics[1] == _id(KEY_1)) {
                account = logs[i].emitter;
            }
        }
        assertEq(account, address(created));
        assertEq(IAccountActors(account).getActorConfig(_id(KEY_1)).authenticator, address(rotating));

        // Use. Any call passes: the account puts no condition on what the operation calls.
        assertTrue(_send(_sign(_hit(account), KEY_1, vm.addr(KEY_2))));
        assertEq(counter.count(), 1);

        // Move. One operation puts the second wallet's code in place. The rows stay where they are.
        OtherWallet other = new OtherWallet(IEntryPoint(address(entryPoint)), address(migrator));
        bytes memory move = abi.encodeCall(IAccountActors.migrate, (address(other), new bytes32[](0), ""));
        assertTrue(_send(_sign(_selfCall(account, move), KEY_2, vm.addr(KEY_3))));
        assertEq(address(uint160(uint256(vm.load(account, ERC1967Utils.IMPLEMENTATION_SLOT)))), address(other));
        assertTrue(_active(account, KEY_3));

        // Under the second wallet's code the key is an ordinary admin: it signs again and again.
        assertTrue(_send(_sign(_hit(account), KEY_3, address(0))));
        assertTrue(_send(_sign(_hit(account), KEY_3, address(0))));
        assertEq(counter.count(), 3);
    }
}
