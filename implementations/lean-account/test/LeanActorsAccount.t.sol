// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, Vm} from "forge-std/Test.sol";
import {EntryPoint} from "@account-abstraction/contracts/core/EntryPoint.sol";
import {BaseAccount} from "@account-abstraction/contracts/core/BaseAccount.sol";
import {IEntryPoint} from "@account-abstraction/contracts/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "@account-abstraction/contracts/interfaces/PackedUserOperation.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
import {LeanSphincs} from "lean-sphincs/LeanSphincs.sol";

import {ActorConfig, ActorUpdate, IAccountActors} from "pace/IAccountActors.sol";
import {AccountActors} from "pace-reference/AccountActors.sol";
import {ActorMigrator} from "pace-reference/ActorMigrator.sol";
import {AllOfAuthenticator} from "../src/AllOfAuthenticator.sol";
import {ILeanSphincs, LeanSphincsAuthenticator} from "../src/LeanSphincsAuthenticator.sol";
import {LeanActorsAccount} from "../src/LeanActorsAccount.sol";
import {LeanActorsAccountFactory} from "../src/LeanActorsAccountFactory.sol";

/// @dev Stands in for the leanSphincs verifier in the tests that send user operations. A leanSphincs
///      signature takes minutes to make outside the EVM, and the hash of a user operation is only known
///      inside the test. Here a "signature" is the key's secret and the message. The last two tests run the
///      real verifier on a real signature.
contract StandInLeanSphincs is ILeanSphincs {
    function verify(bytes32 P, bytes32 root, bytes32 m0, bytes32 m1, bytes calldata sig) external pure returns (bool) {
        if (sig.length != 96) return false;
        (bytes32 secret, bytes32 s0, bytes32 s1) = abi.decode(sig, (bytes32, bytes32, bytes32));
        return P == bytes18(keccak256(abi.encode(secret, "seed"))) && root == bytes18(keccak256(abi.encode(secret, "root")))
            && s0 == m0 && s1 == m1;
    }
}

/// @dev A UUPS account of some other wallet, which upgrades when it calls itself.
contract OldAccount is UUPSUpgradeable {
    function _authorizeUpgrade(address) internal view override {
        require(msg.sender == address(this), "only the account");
    }

    receive() external payable {}
}

contract Counter {
    uint256 public count;

    function hit() external {
        count++;
    }
}

contract LeanActorsAccountTest is Test {
    struct PqKey {
        bytes32 secret;
        bytes18 pkSeed;
        bytes18 pkRoot;
    }

    address constant K1 = address(1);
    uint256 constant ALICE_PK = 0xA11CE;

    EntryPoint entryPoint;
    ActorMigrator migrator;
    AllOfAuthenticator allOf;
    LeanSphincsAuthenticator leanAuth;
    LeanActorsAccount implementation;
    LeanActorsAccountFactory factory;
    Counter counter;
    address alice = vm.addr(ALICE_PK);
    address payable bundler = payable(makeAddr("bundler"));
    address payable recipient = payable(makeAddr("recipient"));

    function setUp() public {
        entryPoint = new EntryPoint();
        migrator = new ActorMigrator();
        allOf = new AllOfAuthenticator();
        leanAuth = new LeanSphincsAuthenticator(new StandInLeanSphincs());
        implementation = new LeanActorsAccount(IEntryPoint(address(entryPoint)), address(migrator));
        factory = new LeanActorsAccountFactory(implementation, address(allOf), address(leanAuth));
        counter = new Counter();
    }

    // ------------------------------------------------------------------ keys and signatures

    function _key(string memory name) internal pure returns (PqKey memory key) {
        key.secret = keccak256(bytes(name));
        key.pkSeed = bytes18(keccak256(abi.encode(key.secret, "seed")));
        key.pkRoot = bytes18(keccak256(abi.encode(key.secret, "root")));
    }

    function _pqId(PqKey memory key) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(key.pkSeed, key.pkRoot));
    }

    /// @dev What the leanSphincs authenticator takes: the public key, then the signature.
    function _pqPart(LeanSphincsAuthenticator authenticator, PqKey memory key, bytes32 hash)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(address(authenticator), key.pkSeed, key.pkRoot, abi.encode(key.secret, hash, bytes32(0)));
    }

    function _k1Part(uint256 pk, bytes32 hash) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, hash);
        return abi.encodePacked(K1, r, s, v);
    }

    /// @dev The signature of an account without ECDSA: authenticator || data.
    function _pqSig(PqKey memory key, bytes32 hash) internal view returns (bytes memory) {
        return _pqPart(leanAuth, key, hash);
    }

    /// @dev The signature of the default account: the all-of authenticator, then each key's part with its length.
    function _hybridSig(uint256 pk, PqKey memory key, bytes32 hash) internal view returns (bytes memory) {
        return _allOf(_k1Part(pk, hash), _pqPart(leanAuth, key, hash));
    }

    function _allOf(bytes memory first, bytes memory second) internal view returns (bytes memory) {
        return abi.encodePacked(address(allOf), uint16(first.length), first, uint16(second.length), second);
    }

    // ------------------------------------------------------------------ accounts and operations

    function _account(ActorUpdate[] memory actors) internal returns (LeanActorsAccount account) {
        account = factory.createAccount(actors);
        vm.deal(address(account), 10 ether);
    }

    function _op(address sender, bytes memory initCode, bytes memory callData)
        internal
        view
        returns (PackedUserOperation memory op)
    {
        op.sender = sender;
        op.nonce = entryPoint.getNonce(sender, 0);
        op.initCode = initCode;
        op.callData = callData;
        op.accountGasLimits = bytes32((uint256(3_000_000) << 128) | 1_000_000);
        op.preVerificationGas = 100_000;
        op.gasFees = bytes32((uint256(1 gwei) << 128) | 1 gwei);
    }

    function _pay(address account, uint256 amount) internal view returns (PackedUserOperation memory) {
        return _op(account, "", abi.encodeCall(BaseAccount.execute, (recipient, amount, "")));
    }

    /// @dev A call of the account to itself, which is how its keys and its code change.
    function _selfCall(address account, bytes memory call) internal view returns (PackedUserOperation memory) {
        return _op(account, "", abi.encodeCall(BaseAccount.execute, (account, 0, call)));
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

    function _assertRow(address account, bytes32 actorId, address authenticator) internal view {
        ActorConfig memory row = IAccountActors(account).getActorConfig(actorId);
        assertEq(row.authenticator, authenticator, "the row's authenticator");
        assertEq(row.scope, 0, "the row's scope");
    }

    function _codeOf(address account) internal view returns (address) {
        return address(uint160(uint256(vm.load(account, ERC1967Utils.IMPLEMENTATION_SLOT))));
    }

    function _one(bytes32 id) internal pure returns (bytes32[] memory ids) {
        ids = new bytes32[](1);
        ids[0] = id;
    }

    // ------------------------------------------------------------------ the default account: two keys, one actor

    function test_theDefaultAccountIsDeployedByItsFirstOperation() public {
        PqKey memory key = _key("alice");
        ActorUpdate[] memory actors = factory.hybridActors(alice, key.pkSeed, key.pkRoot);
        address sender = factory.getAddress(actors);
        vm.deal(sender, 10 ether);

        bytes memory initCode = abi.encodePacked(address(factory), abi.encodeCall(factory.createAccount, (actors)));
        PackedUserOperation memory op =
            _op(sender, initCode, abi.encodeCall(BaseAccount.execute, (recipient, 1 ether, "")));
        op.signature = _hybridSig(ALICE_PK, key, entryPoint.getUserOpHash(op));
        assertTrue(_send(op));

        assertEq(recipient.balance, 1 ether);
        assertTrue(sender.code.length != 0);
        _assertRow(sender, actors[0].actorId, address(allOf));
        assertTrue(LeanActorsAccount(payable(sender)).supportsInterface(type(IAccountActors).interfaceId));
        // the factory returns the account that exists
        assertEq(address(factory.createAccount(actors)), sender);
    }

    function test_theDefaultAccountNeedsBothSignatures() public {
        PqKey memory key = _key("alice");
        LeanActorsAccount account = _account(factory.hybridActors(alice, key.pkSeed, key.pkRoot));
        PackedUserOperation memory op = _pay(address(account), 1 ether);
        bytes32 hash = entryPoint.getUserOpHash(op);

        // each key alone, under its own authenticator: the account has no row for it
        op.signature = _k1Part(ALICE_PK, hash);
        _expectSignatureError(op);
        op.signature = _pqSig(key, hash);
        _expectSignatureError(op);
        // another ECDSA key, or another leanSphincs key, next to the right one
        op.signature = _hybridSig(0xB0B, key, hash);
        _expectSignatureError(op);
        op.signature = _hybridSig(ALICE_PK, _key("mallory"), hash);
        _expectSignatureError(op);
        // the two keys in the other order give another id
        op.signature = _allOf(_pqPart(leanAuth, key, hash), _k1Part(ALICE_PK, hash));
        _expectSignatureError(op);
        // a leanSphincs signature of another hash
        op.signature = _allOf(_k1Part(ALICE_PK, hash), _pqPart(leanAuth, key, bytes32(uint256(1))));
        _expectSignatureError(op);

        op.signature = _hybridSig(ALICE_PK, key, hash);
        assertTrue(_send(op));
        assertEq(recipient.balance, 1 ether);
    }

    // ------------------------------------------------------------------ changing keys

    /// One operation replaces the actor of two keys by an actor of the leanSphincs key alone.
    function test_theEcdsaKeyIsDropped() public {
        PqKey memory key = _key("alice");
        ActorUpdate[] memory hybrid = factory.hybridActors(alice, key.pkSeed, key.pkRoot);
        LeanActorsAccount account = _account(hybrid);

        ActorUpdate[] memory change = new ActorUpdate[](2);
        change[0] = ActorUpdate(hybrid[0].actorId, ActorConfig(address(0), 0));
        change[1] = factory.leanSphincsActors(key.pkSeed, key.pkRoot)[0];
        PackedUserOperation memory op = _selfCall(address(account), abi.encodeCall(IAccountActors.setActors, (change)));
        op.signature = _hybridSig(ALICE_PK, key, entryPoint.getUserOpHash(op));
        assertTrue(_send(op));
        _assertRow(address(account), _pqId(key), address(leanAuth));

        // the leanSphincs key now signs alone, and the two keys together open nothing
        op = _pay(address(account), 1 ether);
        op.signature = _hybridSig(ALICE_PK, key, entryPoint.getUserOpHash(op));
        _expectSignatureError(op);
        op.signature = _pqSig(key, entryPoint.getUserOpHash(op));
        assertTrue(_send(op));
        assertEq(recipient.balance, 1 ether);
    }

    function test_theLeanSphincsKeyIsRotated() public {
        PqKey memory key = _key("alice");
        PqKey memory next = _key("alice, second key");
        LeanActorsAccount account = _account(factory.leanSphincsActors(key.pkSeed, key.pkRoot));

        ActorUpdate[] memory change = new ActorUpdate[](2);
        change[0] = ActorUpdate(_pqId(key), ActorConfig(address(0), 0));
        change[1] = factory.leanSphincsActors(next.pkSeed, next.pkRoot)[0];
        PackedUserOperation memory op = _selfCall(address(account), abi.encodeCall(IAccountActors.setActors, (change)));
        op.signature = _pqSig(key, entryPoint.getUserOpHash(op));
        assertTrue(_send(op));

        op = _pay(address(account), 1 ether);
        op.signature = _pqSig(key, entryPoint.getUserOpHash(op));
        _expectSignatureError(op);
        op.signature = _pqSig(next, entryPoint.getUserOpHash(op));
        assertTrue(_send(op));
    }

    function test_theLastAdminStays() public {
        PqKey memory key = _key("alice");
        LeanActorsAccount account = _account(factory.leanSphincsActors(key.pkSeed, key.pkRoot));

        ActorUpdate[] memory remove = new ActorUpdate[](1);
        remove[0] = ActorUpdate(_pqId(key), ActorConfig(address(0), 0));
        PackedUserOperation memory op = _selfCall(address(account), abi.encodeCall(IAccountActors.setActors, (remove)));
        op.signature = _pqSig(key, entryPoint.getUserOpHash(op));
        // the operation is valid, and the call inside it reverts
        assertFalse(_send(op));
        _assertRow(address(account), _pqId(key), address(leanAuth));
    }

    function test_keysAndCodeChangeOnlyThroughTheAccount() public {
        PqKey memory key = _key("alice");
        ActorUpdate[] memory actors = factory.leanSphincsActors(key.pkSeed, key.pkRoot);
        LeanActorsAccount account = _account(actors);
        ActorUpdate[] memory others = factory.leanSphincsActors(_key("mallory").pkSeed, _key("mallory").pkRoot);

        vm.expectRevert(AccountActors.OnlySelf.selector);
        account.setActors(others);
        bytes32[] memory ids = _one(_pqId(key));
        vm.expectRevert(AccountActors.OnlySelf.selector);
        account.migrate(address(implementation), ids, "");
        vm.expectRevert(LeanActorsAccount.NotInitializer.selector);
        account.initialize(others);
        vm.expectRevert(LeanActorsAccount.NotInitializer.selector);
        implementation.initialize(others);
        // the account itself gives its first actors once
        vm.prank(address(account));
        vm.expectRevert(AccountActors.AlreadySetUp.selector);
        account.initialize(others);
        // `execute` is for the EntryPoint
        vm.expectRevert();
        account.execute(recipient, 1 ether, "");
    }

    // ------------------------------------------------------------------ changing code

    function test_theAccountMovesToOtherCode() public {
        PqKey memory key = _key("alice");
        PqKey memory second = _key("alice, second key");
        LeanActorsAccount account = _account(factory.leanSphincsActors(key.pkSeed, key.pkRoot));
        LeanActorsAccount next = new LeanActorsAccount(IEntryPoint(address(entryPoint)), address(migrator));

        // the new code stores rows the same way, so they stay. Its setup adds a second admin.
        bytes memory setup =
            abi.encodeCall(IAccountActors.setActors, (factory.leanSphincsActors(second.pkSeed, second.pkRoot)));
        PackedUserOperation memory op = _selfCall(
            address(account), abi.encodeCall(IAccountActors.migrate, (address(next), _one(_pqId(key)), setup))
        );
        op.signature = _pqSig(key, entryPoint.getUserOpHash(op));
        assertTrue(_send(op));
        assertEq(_codeOf(address(account)), address(next));
        _assertRow(address(account), _pqId(key), address(leanAuth));
        _assertRow(address(account), _pqId(second), address(leanAuth));

        op = _pay(address(account), 1 ether);
        op.signature = _pqSig(second, entryPoint.getUserOpHash(op));
        assertTrue(_send(op));

        // a setup the new code refuses stops the move
        setup = abi.encodeCall(LeanActorsAccount.initialize, (factory.leanSphincsActors(key.pkSeed, key.pkRoot)));
        bytes32[] memory ids = _one(_pqId(key));
        vm.prank(address(account));
        vm.expectRevert(AccountActors.AlreadySetUp.selector);
        account.migrate(address(implementation), ids, setup);
        assertEq(_codeOf(address(account)), address(next));
    }

    function test_migrateRefusesCodeWithoutTheInterfaceAndAnAccountThatIsNoProxy() public {
        PqKey memory key = _key("alice");
        LeanActorsAccount account = _account(factory.leanSphincsActors(key.pkSeed, key.pkRoot));

        bytes32[] memory ids = _one(_pqId(key));
        vm.prank(address(account));
        vm.expectRevert();
        account.migrate(address(counter), ids, "");

        // the code itself is no proxy, so the shared migrate contract finds nothing to switch
        vm.prank(address(implementation));
        vm.expectRevert(ActorMigrator.UnknownCodeHolder.selector);
        implementation.migrate(address(implementation), ids, "");
    }

    /// An EOA that runs this code by an EIP-7702 delegation does not move by `migrate` while its ECDSA key is
    /// on: SETSELFDELEGATE would switch that key off for good. It delegates again with that key.
    /// forge-config: lean.evm_version = "prague"
    function test_migrateRefusesADelegatedAccountWithItsKeyOn() public {
        PqKey memory key = _key("alice");
        ActorUpdate[] memory actors = factory.leanSphincsActors(key.pkSeed, key.pkRoot);
        address eoa = vm.addr(0xE0A);
        vm.etch(eoa, abi.encodePacked(hex"ef0100", address(implementation)));
        vm.prank(eoa);
        LeanActorsAccount(payable(eoa)).initialize(actors);
        _assertRow(eoa, _pqId(key), address(leanAuth));

        LeanActorsAccount next = new LeanActorsAccount(IEntryPoint(address(entryPoint)), address(migrator));
        bytes32[] memory ids = _one(_pqId(key));
        vm.prank(eoa);
        vm.expectRevert(ActorMigrator.Secp256k1KeyStillOn.selector);
        LeanActorsAccount(payable(eoa)).migrate(address(next), ids, "");
    }

    /// An account of another wallet (a UUPS proxy) moves to this code at the same address: it upgrades and
    /// gives itself the actor of its two keys, in one call.
    function test_aUupsAccountMovesToThisCode() public {
        PqKey memory key = _key("alice");
        ActorUpdate[] memory actors = factory.hybridActors(alice, key.pkSeed, key.pkRoot);
        address account = address(new ERC1967Proxy(address(new OldAccount()), ""));
        vm.deal(account, 10 ether);

        vm.expectEmit(account);
        emit IAccountActors.ActorSet(actors[0].actorId, address(allOf), 0);
        vm.prank(account);
        UUPSUpgradeable(account).upgradeToAndCall(
            address(implementation), abi.encodeCall(LeanActorsAccount.initialize, (actors))
        );
        _assertRow(account, actors[0].actorId, address(allOf));

        PackedUserOperation memory op = _pay(account, 1 ether);
        op.signature = _hybridSig(ALICE_PK, key, entryPoint.getUserOpHash(op));
        assertTrue(_send(op));
        assertEq(recipient.balance, 1 ether);
    }

    // ------------------------------------------------------------------ the real leanSphincs verifier

    struct Fixture {
        bytes32 hash;
        bytes18 pkSeed;
        bytes18 pkRoot;
        bytes signature;
        LeanSphincsAuthenticator authenticator;
        LeanActorsAccountFactory factory;
    }

    /// @dev One key and one signature, made by the reference signer of lean-sphincs (evm/sphincs.py) with
    ///      test/fixtures/make_fixture.py. The signed message is `hash || 0x00000000`.
    function _fixture() internal returns (Fixture memory f) {
        string memory json = vm.readFile("implementations/lean-account/test/fixtures/leansphincs.json");
        f.hash = vm.parseJsonBytes32(json, ".hash");
        f.pkSeed = bytes18(vm.parseJsonBytes(json, ".pkSeed"));
        f.pkRoot = bytes18(vm.parseJsonBytes(json, ".pkRoot"));
        f.signature = vm.parseJsonBytes(json, ".signature");
        f.authenticator = new LeanSphincsAuthenticator(ILeanSphincs(address(new LeanSphincs())));
        f.factory = new LeanActorsAccountFactory(implementation, address(allOf), address(f.authenticator));
    }

    /// @dev `validateUserOp` as the EntryPoint calls it. The account reads the sender and the signature of
    ///      the operation and takes the hash as given, so the test can hand it the hash of the fixture.
    function _validate(LeanActorsAccount account, bytes32 hash, bytes memory signature) internal returns (uint256) {
        PackedUserOperation memory op;
        op.sender = address(account);
        op.signature = signature;
        vm.prank(address(entryPoint));
        return account.validateUserOp(op, hash, 0);
    }

    function test_aRealLeanSphincsSignatureIsAccepted() public {
        Fixture memory f = _fixture();
        assertEq(f.signature.length, 5646);
        LeanActorsAccount account = f.factory.createAccount(f.factory.leanSphincsActors(f.pkSeed, f.pkRoot));
        bytes memory signature = abi.encodePacked(address(f.authenticator), f.pkSeed, f.pkRoot, f.signature);

        uint256 gas = gasleft();
        uint256 result = _validate(account, f.hash, signature);
        emit log_named_uint("validateUserOp with one leanSphincs signature: gas", gas - gasleft());
        assertEq(result, 0, "the signature is valid");

        // another hash, and one flipped bit in the signature
        assertEq(_validate(account, bytes32(uint256(f.hash) ^ 1), signature), 1);
        signature[signature.length - 1] ^= 0x01;
        assertEq(_validate(account, f.hash, signature), 1);
    }

    function test_aRealLeanSphincsSignatureNextToAnEcdsaSignature() public {
        Fixture memory f = _fixture();
        LeanActorsAccount account = f.factory.createAccount(f.factory.hybridActors(alice, f.pkSeed, f.pkRoot));
        bytes memory pq = abi.encodePacked(address(f.authenticator), f.pkSeed, f.pkRoot, f.signature);

        uint256 gas = gasleft();
        uint256 result = _validate(account, f.hash, _allOf(_k1Part(ALICE_PK, f.hash), pq));
        emit log_named_uint("validateUserOp with an ECDSA and a leanSphincs signature: gas", gas - gasleft());
        assertEq(result, 0, "both signatures are valid");

        // the leanSphincs signature next to another ECDSA key, and alone
        assertEq(_validate(account, f.hash, _allOf(_k1Part(0xB0B, f.hash), pq)), 1);
        assertEq(_validate(account, f.hash, pq), 1);
    }
}
