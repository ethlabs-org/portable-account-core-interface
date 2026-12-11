// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, Vm} from "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {IERC165} from "@openzeppelin/contracts/utils/introspection/IERC165.sol";
import {EntryPoint} from "@account-abstraction/contracts/core/EntryPoint.sol";
import {BaseAccount} from "@account-abstraction/contracts/core/BaseAccount.sol";
import {IAccount} from "@account-abstraction/contracts/interfaces/IAccount.sol";
import {IEntryPoint} from "@account-abstraction/contracts/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "@account-abstraction/contracts/interfaces/PackedUserOperation.sol";
import {IAuthenticator, ActorConfig, ActorUpdate, IAccountActors} from "../src/IAccountActors.sol";
import {AccountActors} from "../src/AccountActors.sol";
import {ActorCheck} from "../src/ActorCheck.sol";
import {ActorMigrator} from "../src/ActorMigrator.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";

// ---------------------------------------------------------------------- ERC-7821, as both wallets include it

struct Call7821 {
    address to;
    uint256 value;
    bytes data;
}

/// @dev ERC-7821's single batch mode. A call to address(0) goes to the account itself.
abstract contract Execute7821 {
    bytes32 internal constant MODE_BATCH = bytes32(uint256(1) << 248);

    function _mayExecute() internal view virtual returns (bool);

    function execute(bytes32 mode, bytes calldata executionData) external payable {
        require(_mayExecute() && mode == MODE_BATCH, "execute");
        Call7821[] memory calls = abi.decode(executionData, (Call7821[]));
        for (uint256 i; i < calls.length; ++i) {
            address to = calls[i].to == address(0) ? address(this) : calls[i].to;
            (bool ok, bytes memory result) = to.call{value: calls[i].value}(calls[i].data);
            if (!ok) {
                assembly {
                    revert(add(result, 0x20), mload(result))
                }
            }
        }
    }

    function supportsExecutionMode(bytes32 mode) external pure returns (bool) {
        return mode == MODE_BATCH;
    }
}

// ---------------------------------------------------------------------- wallet A's account

/// @dev Built on EF's BaseAccount. Its own feature is a session key, kept in its own storage, that
///      may make one plain call to another contract. On the shared nonce key it runs the shared
///      check. On every other nonce key it runs its own.
contract WalletA is AccountActors, BaseAccount, Execute7821 {
    IEntryPoint private immutable _entryPoint;
    bytes32 private constant SESSION_SLOT = keccak256("walleta.session");

    constructor(IEntryPoint anEntryPoint, address aMigrator) AccountActors(aMigrator) {
        _entryPoint = anEntryPoint;
    }

    receive() external payable {}

    function entryPoint() public view override returns (IEntryPoint) {
        return _entryPoint;
    }

    function initialize(ActorUpdate[] calldata first) external {
        _setFirstActors(first);
    }

    function sessionKey() public view returns (address key) {
        bytes32 slot = SESSION_SLOT;
        assembly {
            key := sload(slot)
        }
    }

    function setSessionKey(address key) external {
        if (msg.sender != address(this)) revert OnlySelf();
        bytes32 slot = SESSION_SLOT;
        assembly {
            sstore(slot, key)
        }
    }

    function _validateSignature(PackedUserOperation calldata userOp, bytes32 userOpHash)
        internal
        view
        override
        returns (uint256)
    {
        if (uint192(userOp.nonce >> 64) == SHARED_NONCE_KEY) {
            return _validateShared(userOpHash, userOp.signature);
        }
        // Wallet A's own way in. It cannot reach the account itself, so it cannot change keys or code.
        bytes calldata callData = userOp.callData;
        bool plain = callData.length >= 36 && bytes4(callData) == BaseAccount.execute.selector
            && address(bytes20(callData[16:36])) != address(this);
        (address signer,,) = ECDSA.tryRecover(userOpHash, userOp.signature);
        return plain && signer != address(0) && signer == sessionKey() ? 0 : 1;
    }

    function _mayExecute() internal view override returns (bool) {
        return msg.sender == address(_entryPoint) || msg.sender == address(this);
    }
}

// ---------------------------------------------------------------------- wallet B's account

/// @dev Written against IAccount directly. It has no session key and no BaseAccount `execute`.
///      Its own code notes when an account arrived. It runs the shared check on every nonce key.
contract WalletB is AccountActors, IAccount, Execute7821 {
    IEntryPoint public immutable entryPoint;
    bytes32 private constant IMPORTED_SLOT = keccak256("walletb.imported");

    constructor(IEntryPoint anEntryPoint, address aMigrator) AccountActors(aMigrator) {
        entryPoint = anEntryPoint;
    }

    receive() external payable {}

    function initialize(ActorUpdate[] calldata first) external {
        _setFirstActors(first);
    }

    function onImport() external {
        if (msg.sender != address(this)) revert OnlySelf();
        bytes32 slot = IMPORTED_SLOT;
        uint256 time = block.timestamp;
        address code = ERC1967Utils.getImplementation();
        assembly {
            sstore(slot, time)
            sstore(add(slot, 1), code)
        }
    }

    /// @dev The ERC-1967 implementation the account held while `onImport` ran.
    function codeAtImport() external view returns (address code) {
        bytes32 slot = IMPORTED_SLOT;
        assembly {
            code := sload(add(slot, 1))
        }
    }

    function importedAt() external view returns (uint256 time) {
        bytes32 slot = IMPORTED_SLOT;
        assembly {
            time := sload(slot)
        }
    }

    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        returns (uint256 validationData)
    {
        require(msg.sender == address(entryPoint), "not the EntryPoint");
        validationData = _validateShared(userOpHash, userOp.signature);
        if (missingAccountFunds != 0) {
            (bool ok,) = msg.sender.call{value: missingAccountFunds}("");
            ok;
        }
    }

    function _mayExecute() internal view override returns (bool) {
        return msg.sender == address(entryPoint) || msg.sender == address(this);
    }
}

// ---------------------------------------------------------------------- wallet C's account

/// @dev Keeps its rows its own way: the verifier in one mapping and the rest of a row in another.
///      It does not include AccountActors. It writes the interface itself, and with it the code
///      that takes rows out when the account leaves. The move itself it hands to the shared
///      migrate contract. It runs the shared check on every nonce key.
contract WalletC is IAccountActors, IERC165, IAccount, Execute7821 {
    struct OwnStorage {
        mapping(bytes32 actorId => address) verifier;
        mapping(bytes32 actorId => uint16) scope;
        uint128 admins;
        uint128 total;
    }

    IEntryPoint public immutable entryPoint;
    address public immutable migrator;
    bytes32 private constant OWN_SLOT = keccak256("walletc.actors");

    error OnlySelf();
    error NoAdminLeft();
    error IncompleteActorList();

    constructor(IEntryPoint anEntryPoint, address aMigrator) {
        entryPoint = anEntryPoint;
        migrator = aMigrator;
    }

    receive() external payable {}

    function actorStorage() external pure returns (bytes32) {
        return OWN_SLOT;
    }

    function getActorConfig(bytes32 actorId) public view returns (ActorConfig memory) {
        OwnStorage storage $ = _own();
        return ActorConfig($.verifier[actorId], $.scope[actorId]);
    }

    function getSignerConfig(bytes32 hash, bytes calldata signature) public view returns (ActorConfig memory signer) {
        (address authenticator, bytes32 actorId) = ActorCheck.signer(hash, signature);
        ActorConfig memory row = getActorConfig(actorId);
        if (actorId != 0 && row.authenticator == authenticator) signer = row;
    }

    function setActors(ActorUpdate[] calldata updates) external {
        if (msg.sender != address(this)) revert OnlySelf();
        OwnStorage storage $ = _own();
        (uint256 admins, uint256 total) = ($.admins, $.total);
        for (uint256 i; i < updates.length; ++i) {
            bytes32 actorId = updates[i].actorId;
            ActorConfig calldata config = updates[i].config;
            require(actorId != 0, "no actor id");
            ActorConfig memory old = getActorConfig(actorId);
            if (old.authenticator != address(0)) --total;
            if (config.authenticator != address(0)) ++total;
            if (_isAdmin(old)) --admins;
            if (_isAdmin(config)) ++admins;
            $.verifier[actorId] = config.authenticator;
            $.scope[actorId] = config.scope;
            emit ActorSet(actorId, config.authenticator, config.scope);
        }
        if (admins == 0) revert NoAdminLeft();
        ($.admins, $.total) = (uint128(admins), uint128(total));
    }

    function migrate(address newCode, bytes32[] calldata actorIds, bytes calldata setup) external {
        if (msg.sender != address(this)) revert OnlySelf();
        ActorUpdate[] memory rows;
        if (IAccountActors(newCode).actorStorage() != OWN_SLOT) rows = _takeActors(actorIds);
        Address.functionDelegateCall(migrator, abi.encodeCall(ActorMigrator.migrate, (newCode, rows, setup)));
    }

    function supportsInterface(bytes4 id) external pure returns (bool) {
        return id == type(IAccountActors).interfaceId || id == type(IERC165).interfaceId;
    }

    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        returns (uint256)
    {
        require(msg.sender == address(entryPoint), "not the EntryPoint");
        if (missingAccountFunds != 0) {
            (bool ok,) = msg.sender.call{value: missingAccountFunds}("");
            ok;
        }
        return _isAdmin(getSignerConfig(userOpHash, userOp.signature)) ? 0 : 1;
    }

    /// @dev The one part that is wallet C's own: every row is read from its two mappings and deleted.
    function _takeActors(bytes32[] calldata actorIds) private returns (ActorUpdate[] memory rows) {
        OwnStorage storage $ = _own();
        if (actorIds.length != $.total) revert IncompleteActorList();
        rows = new ActorUpdate[](actorIds.length);
        bytes32 last;
        for (uint256 i; i < actorIds.length; ++i) {
            bytes32 actorId = actorIds[i];
            ActorConfig memory row = getActorConfig(actorId);
            if (actorId <= last || row.authenticator == address(0)) revert IncompleteActorList();
            rows[i] = ActorUpdate(actorId, row);
            delete $.verifier[actorId];
            delete $.scope[actorId];
            last = actorId;
        }
        ($.admins, $.total) = (0, 0);
    }

    function _isAdmin(ActorConfig memory config) private pure returns (bool) {
        return config.authenticator != address(0) && config.scope == 0;
    }

    function _mayExecute() internal view override returns (bool) {
        return msg.sender == address(entryPoint) || msg.sender == address(this);
    }

    function _own() private pure returns (OwnStorage storage $) {
        bytes32 slot = OWN_SLOT;
        assembly {
            $.slot := slot
        }
    }
}

// ---------------------------------------------------------------------- wallet D's account

/// @dev A proxy that keeps its code's address in slot 0, as a Safe does.
contract SlotZeroProxy {
    constructor(address code, bytes memory init) {
        assembly {
            sstore(0, code)
        }
        (bool ok,) = code.delegatecall(init);
        require(ok, "init");
    }

    receive() external payable {}

    fallback() external payable {
        assembly {
            calldatacopy(0, 0, calldatasize())
            let ok := delegatecall(gas(), sload(0), 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            if iszero(ok) { revert(0, returndatasize()) }
            return(0, returndatasize())
        }
    }
}

/// @dev Wallet D's account sits behind such a proxy. The shared migrate contract does not know
///      slot 0. So wallet D has it check and set up the new code, and then writes the slot itself.
contract WalletD is WalletB {
    constructor(IEntryPoint anEntryPoint, address aMigrator) WalletB(anEntryPoint, aMigrator) {}

    function _migrate(address newCode, ActorUpdate[] memory rows, bytes calldata setup) internal override {
        Address.functionDelegateCall(migrator, abi.encodeCall(ActorMigrator.prepare, (newCode, rows, setup)));
        assembly {
            sstore(0, newCode)
        }
    }
}

// ---------------------------------------------------------------------- SETSELFDELEGATE in forge

/// @dev forge has no SETSELFDELEGATE and can hold no 0xef0101 account. This migrator treats an
///      EIP-7702 account as one whose secp256k1 key is off. The tests put the stand-in below at
///      the address of its SETSELFDELEGATE code.
contract MigratorForDelegatedTests is ActorMigrator {
    function _delegation(address where) internal view override returns (bool delegated, bool keyOff) {
        (delegated,) = super._delegation(where);
        keyOff = delegated;
    }
}

/// @dev Stands in for SETSELFDELEGATE. As the instruction does, it only records the new delegate.
///      The test writes the delegation afterwards, which the protocol does when the top-level
///      frame ends.
contract SelfDelegateStandIn {
    fallback() external {
        bytes32 slot = keccak256("stand-in.pending delegate");
        assembly {
            sstore(slot, calldataload(0))
        }
    }
}

// ---------------------------------------------------------------------- code that should be refused

/// @dev Code that reports the interface and another way to store rows, and then cannot take them.
contract BrokenCode is IERC165 {
    function supportsInterface(bytes4 id) external pure returns (bool) {
        return id == type(IAccountActors).interfaceId || id == type(IERC165).interfaceId;
    }

    function actorStorage() external pure returns (bytes32) {
        return keccak256("broken");
    }

    function setActors(ActorUpdate[] calldata) external pure {
        revert("broken");
    }
}

// ---------------------------------------------------------------------- stand-ins

/// @dev Stands in for the leanSPHINCS authenticator. `data` is abi.encode(actorId, signedHash), and
///      the key "signed" when `signedHash` is the hash.
contract StandInAuthenticator is IAuthenticator {
    function authenticate(bytes32 hash, bytes calldata data) external pure returns (bytes32) {
        (bytes32 id, bytes32 signed) = abi.decode(data, (bytes32, bytes32));
        return signed == hash ? id : bytes32(0);
    }
}

/// @dev Says that one fixed key signed, whatever it is given.
contract LyingAuthenticator is IAuthenticator {
    bytes32 private immutable _id;

    constructor(bytes32 id) {
        _id = id;
    }

    function authenticate(bytes32, bytes calldata) external view returns (bytes32) {
        return _id;
    }
}

contract Target {
    uint256 public count;
    address public last;

    function hit() external payable {
        count++;
        last = msg.sender;
    }
}

/// @dev Code that answers ERC-165 and does not report the interface.
contract OtherCode is IERC165 {
    function supportsInterface(bytes4 id) external pure returns (bool) {
        return id == type(IERC165).interfaceId;
    }
}

/// @dev Code that names the standard storage and does not report the interface.
contract NoInterfaceCode is OtherCode {
    function actorStorage() external pure returns (bytes32) {
        return 0xfd70d183c06ec19cf5ac007748af081ec4f312067fd78305f38f191183671200;
    }
}

// ---------------------------------------------------------------------- tests

contract AccountActorsTest is Test {
    bytes32 constant ACTORS_SLOT = 0xfd70d183c06ec19cf5ac007748af081ec4f312067fd78305f38f191183671200;
    uint192 constant SHARED_NONCE_KEY = 0x4c8ab4910cc5820f0a24f35cc863606f3c11f45d877766e4;
    bytes32 constant IMPLEMENTATION_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
    bytes32 constant MODE_BATCH = bytes32(uint256(1) << 248);
    address constant K1 = address(1);
    uint16 constant ADMIN = 0;

    /// @dev The id of the user's key under the stand-in authenticator.
    bytes32 constant USER_KEY = keccak256("the user's leanSPHINCS key");
    bytes32 constant OTHER_KEY = keccak256("another leanSPHINCS key");
    uint256 constant SECOND_PK = 0xB0B;
    uint256 constant SESSION_PK = 0x5E55;

    EntryPoint entryPoint;
    ActorMigrator migrator;
    WalletA codeA;
    WalletB codeB;
    WalletC codeC;
    StandInAuthenticator lean;
    Target target;
    address payable bundler = payable(makeAddr("bundler"));
    address stranger = makeAddr("stranger");

    /// @dev How many ActorSet events the last user operation left in the logs.
    uint256 actorSetsInLastOp;

    function setUp() public {
        entryPoint = new EntryPoint();
        migrator = new ActorMigrator();
        codeA = new WalletA(IEntryPoint(address(entryPoint)), address(migrator));
        codeB = new WalletB(IEntryPoint(address(entryPoint)), address(migrator));
        codeC = new WalletC(IEntryPoint(address(entryPoint)), address(migrator));
        lean = new StandInAuthenticator();
        target = new Target();
        vm.warp(1_800_000_000);
    }

    // ------------------------------------------------------------------ what wallet A does

    /// @dev Wallet A creates an account whose one admin is the user's key.
    function _createUnderA() internal returns (address account) {
        bytes memory init = abi.encodeCall(WalletA.initialize, (_one(USER_KEY, ActorConfig(address(lean), ADMIN))));
        account = address(new ERC1967Proxy(address(codeA), init));
        vm.deal(account, 10 ether);
    }

    // ------------------------------------------------------------------ what any wallet does, from the ERC alone

    function _one(bytes32 id, ActorConfig memory config) internal pure returns (ActorUpdate[] memory updates) {
        updates = new ActorUpdate[](1);
        updates[0] = ActorUpdate(id, config);
    }

    function _op(address sender, uint192 nonceKey, bytes memory callData)
        internal
        view
        returns (PackedUserOperation memory op)
    {
        op.sender = sender;
        op.nonce = entryPoint.getNonce(sender, nonceKey);
        op.callData = callData;
        op.accountGasLimits = bytes32((uint256(3_000_000) << 128) | 1_000_000);
        op.preVerificationGas = 100_000;
        op.gasFees = bytes32((uint256(1 gwei) << 128) | 1 gwei);
    }

    /// @dev One call through ERC-7821's `execute`. `to` is address(0) for a call to the account.
    function _execute(address to, uint256 value, bytes memory data) internal pure returns (bytes memory) {
        Call7821[] memory calls = new Call7821[](1);
        calls[0] = Call7821(to, value, data);
        return abi.encodeWithSignature("execute(bytes32,bytes)", MODE_BATCH, abi.encode(calls));
    }

    function _hit() internal view returns (bytes memory) {
        return _execute(address(target), 0, abi.encodeCall(Target.hit, ()));
    }

    function _setActors(ActorUpdate[] memory updates) internal pure returns (bytes memory) {
        return _execute(address(0), 0, abi.encodeCall(IAccountActors.setActors, (updates)));
    }

    /// @dev `ids` are the ids of all the account's rows, which a wallet has from the account's logs.
    function _migrate(address newCode, bytes32[] memory ids, bytes memory setup) internal pure returns (bytes memory) {
        return _execute(address(0), 0, abi.encodeCall(IAccountActors.migrate, (newCode, ids, setup)));
    }

    function _none() internal pure returns (bytes32[] memory) {
        return new bytes32[](0);
    }

    function _ids(bytes32 a) internal pure returns (bytes32[] memory ids) {
        ids = new bytes32[](1);
        ids[0] = a;
    }

    function _ids(bytes32 a, bytes32 b) internal pure returns (bytes32[] memory ids) {
        ids = new bytes32[](2);
        (ids[0], ids[1]) = (a, b);
        return _sort(ids);
    }

    function _ids(bytes32 a, bytes32 b, bytes32 c) internal pure returns (bytes32[] memory ids) {
        ids = new bytes32[](3);
        (ids[0], ids[1], ids[2]) = (a, b, c);
        return _sort(ids);
    }

    /// @dev Rising order, as `migrate` wants the ids.
    function _sort(bytes32[] memory ids) internal pure returns (bytes32[] memory) {
        for (uint256 i = 1; i < ids.length; ++i) {
            for (uint256 j = i; j > 0 && ids[j - 1] > ids[j]; --j) {
                (ids[j - 1], ids[j]) = (ids[j], ids[j - 1]);
            }
        }
        return ids;
    }

    function _k1Id(uint256 pk) internal pure returns (bytes32) {
        return bytes32(uint256(uint160(vm.addr(pk))));
    }

    /// @dev The shared format: authenticator (20 bytes) || data.
    function _signLean(PackedUserOperation memory op, bytes32 id) internal view returns (PackedUserOperation memory) {
        op.signature = abi.encodePacked(address(lean), abi.encode(id, entryPoint.getUserOpHash(op)));
        return op;
    }

    function _signK1(PackedUserOperation memory op, uint256 pk) internal view returns (PackedUserOperation memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, entryPoint.getUserOpHash(op));
        op.signature = abi.encodePacked(K1, r, s, v);
        return op;
    }

    /// @dev A user operation on the shared nonce key, signed by the user's key.
    function _shared(address account, bytes memory callData) internal view returns (PackedUserOperation memory) {
        return _signLean(_op(account, SHARED_NONCE_KEY, callData), USER_KEY);
    }

    function _send(PackedUserOperation memory op) internal returns (bool success) {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.recordLogs();
        vm.prank(bundler, bundler);
        entryPoint.handleOps(ops, bundler);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        bool found;
        actorSetsInLastOp = 0;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].topics[0] == IAccountActors.ActorSet.selector) ++actorSetsInLastOp;
            if (logs[i].topics[0] == IEntryPoint.UserOperationEvent.selector) {
                (, success,,) = abi.decode(logs[i].data, (uint256, bool, uint256, uint256));
                found = true;
            }
        }
        require(found, "no UserOperationEvent");
    }

    function _sendExpectingFailedOp(PackedUserOperation memory op, string memory reason) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, reason));
        vm.prank(bundler, bundler);
        entryPoint.handleOps(ops, bundler);
    }

    function _codeOf(address account) internal view returns (address) {
        return address(uint160(uint256(vm.load(account, IMPLEMENTATION_SLOT))));
    }

    function _rowSlot(bytes32 id) internal pure returns (bytes32) {
        return keccak256(abi.encode(id, ACTORS_SLOT));
    }

    /// @dev The two counts of the standard layout share the slot after the rows' mapping.
    function _assertCounts(address account, uint256 admins, uint256 total) internal view {
        uint256 packed = uint256(vm.load(account, bytes32(uint256(ACTORS_SLOT) + 1)));
        assertEq(uint128(packed), admins, "admins");
        assertEq(packed >> 128, total, "rows");
    }

    function _assertKey(address account, bytes32 id, address authenticator, uint16 scope) internal view {
        ActorConfig memory row = IAccountActors(account).getActorConfig(id);
        assertEq(row.authenticator, authenticator, "authenticator");
        assertEq(row.scope, scope, "scope");
    }

    // ------------------------------------------------------------------ rule 3: storage

    function test_theConstantsFollowTheirFormulas() public pure {
        bytes32 slot = keccak256(abi.encode(uint256(keccak256("accountactors.main")) - 1)) & ~bytes32(uint256(0xff));
        assertEq(ACTORS_SLOT, slot);
        assertEq(SHARED_NONCE_KEY, uint192(bytes24(keccak256("accountactors.shared"))));
    }

    function test_aRowIsOneSlotAtTheFixedPlace() public {
        address account = _createUnderA();
        // authenticator in the low 160 bits, then the scope (16 bits).
        assertEq(uint256(vm.load(account, _rowSlot(USER_KEY))), uint256(uint160(address(lean))));
        _assertCounts(account, 1, 1);

        ActorConfig memory operator = ActorConfig(K1, 3);
        assertTrue(_send(_shared(account, _setActors(_one(OTHER_KEY, operator)))));
        uint256 packed = uint256(uint160(K1)) | (uint256(3) << 160);
        assertEq(uint256(vm.load(account, _rowSlot(OTHER_KEY))), packed);
        _assertCounts(account, 1, 2);
    }

    // ------------------------------------------------------------------ rule 3: the same storage, or a copy

    function test_theSameStorageMovesWithoutACopy() public {
        address account = _createUnderA();
        bytes32 row = vm.load(account, _rowSlot(USER_KEY));
        assertEq(IAccountActors(address(codeA)).actorStorage(), IAccountActors(address(codeB)).actorStorage());
        assertEq(IAccountActors(account).actorStorage(), ACTORS_SLOT);

        // The list of ids is not read, so it may be empty.
        assertTrue(_send(_shared(account, _migrate(address(codeB), _none(), ""))));
        assertEq(_codeOf(account), address(codeB));
        assertEq(actorSetsInLastOp, 0, "no row was written");
        assertEq(vm.load(account, _rowSlot(USER_KEY)), row);
        _assertCounts(account, 1, 1);
    }

    function test_anotherStorageGetsACopyOfEveryKey() public {
        address account = _createUnderA();
        bytes32 second = _k1Id(SECOND_PK);
        ActorUpdate[] memory more = new ActorUpdate[](2);
        more[0] = ActorUpdate(OTHER_KEY, ActorConfig(address(lean), ADMIN));
        more[1] = ActorUpdate(second, ActorConfig(K1, 3));
        assertTrue(_send(_shared(account, _setActors(more))));

        bytes32[] memory ids = _ids(USER_KEY, OTHER_KEY, second);
        bytes32[] memory before = new bytes32[](3);
        for (uint256 i; i < 3; ++i) {
            before[i] = vm.load(account, _rowSlot(ids[i]));
        }
        assertTrue(IAccountActors(address(codeC)).actorStorage() != ACTORS_SLOT);

        // To wallet C, which keeps rows its own way. One user operation moves the code and the rows.
        assertTrue(_send(_shared(account, _migrate(address(codeC), ids, ""))));
        assertEq(_codeOf(account), address(codeC));
        assertEq(actorSetsInLastOp, 3, "wallet C's code logged the rows it wrote");
        for (uint256 i; i < 3; ++i) {
            assertEq(vm.load(account, _rowSlot(ids[i])), bytes32(0), "the old copy is gone");
        }
        _assertCounts(account, 0, 0);
        _assertKey(account, USER_KEY, address(lean), ADMIN);
        _assertKey(account, OTHER_KEY, address(lean), ADMIN);
        _assertKey(account, second, K1, 3);
        assertTrue(_send(_shared(account, _hit())));

        // Back to wallet A. Wallet C's code copies the rows out of its own layout and deletes them.
        assertTrue(_send(_shared(account, _migrate(address(codeA), ids, ""))));
        assertEq(_codeOf(account), address(codeA));
        for (uint256 i; i < 3; ++i) {
            assertEq(vm.load(account, _rowSlot(ids[i])), before[i], "the same row as before");
            bytes32 slotInC = keccak256(abi.encode(ids[i], keccak256("walletc.actors")));
            assertEq(vm.load(account, slotInC), bytes32(0), "wallet C's copy is gone");
        }
        _assertCounts(account, 2, 3);
        assertTrue(_send(_shared(account, _hit())));
        assertEq(target.count(), 2);
    }

    function test_aCopyNeedsEveryKey() public {
        address account = _createUnderA();
        assertTrue(_send(_shared(account, _setActors(_one(OTHER_KEY, ActorConfig(address(lean), ADMIN))))));
        bytes32[] memory ids = _ids(USER_KEY, OTHER_KEY);

        // One key left out.
        assertFalse(_send(_shared(account, _migrate(address(codeC), _ids(USER_KEY), ""))));
        // One key twice.
        bytes32[] memory wrong = new bytes32[](2);
        (wrong[0], wrong[1]) = (USER_KEY, USER_KEY);
        assertFalse(_send(_shared(account, _migrate(address(codeC), wrong, ""))));
        // A key the account does not have.
        assertFalse(_send(_shared(account, _migrate(address(codeC), _ids(USER_KEY, keccak256("unknown")), ""))));
        // The wrong order.
        (wrong[0], wrong[1]) = (ids[1], ids[0]);
        assertFalse(_send(_shared(account, _migrate(address(codeC), wrong, ""))));

        assertEq(_codeOf(account), address(codeA));
        _assertCounts(account, 2, 2);

        // The whole list passes. `setup` runs in wallet C's code after the copy, here to add a key.
        // The shared migrate contract runs it by DELEGATECALL, before the code is switched.
        bytes32 second = _k1Id(SECOND_PK);
        bytes memory setup = abi.encodeCall(IAccountActors.setActors, (_one(second, ActorConfig(K1, ADMIN))));
        assertTrue(_send(_shared(account, _migrate(address(codeC), ids, setup))));
        assertEq(_codeOf(account), address(codeC));
        _assertKey(account, OTHER_KEY, address(lean), ADMIN);
        _assertKey(account, second, K1, ADMIN);
    }

    function test_aFailedCopyChangesNothing() public {
        address account = _createUnderA();
        bytes32 row = vm.load(account, _rowSlot(USER_KEY));
        BrokenCode broken = new BrokenCode();

        assertFalse(_send(_shared(account, _migrate(address(broken), _ids(USER_KEY), ""))));
        assertEq(_codeOf(account), address(codeA));
        assertEq(vm.load(account, _rowSlot(USER_KEY)), row);
        _assertCounts(account, 1, 1);
        assertTrue(_send(_shared(account, _hit())));
    }

    function test_aKeyRemovedUnderCStaysRemovedUnderA() public {
        address account = _createUnderA();
        assertTrue(_send(_shared(account, _setActors(_one(OTHER_KEY, ActorConfig(address(lean), ADMIN))))));

        // The account moves to wallet C, and the user removes the second key there.
        assertTrue(_send(_shared(account, _migrate(address(codeC), _ids(USER_KEY, OTHER_KEY), ""))));
        assertTrue(_send(_shared(account, _setActors(_one(OTHER_KEY, ActorConfig(address(0), 0))))));

        // Back under wallet A's code. A's copy was deleted when the account left, so the key does
        // not come back.
        assertTrue(_send(_shared(account, _migrate(address(codeA), _ids(USER_KEY), ""))));
        _sendExpectingFailedOp(_signLean(_op(account, SHARED_NONCE_KEY, _hit()), OTHER_KEY), "AA24 signature error");
        assertTrue(_send(_shared(account, _hit())));
        _assertCounts(account, 1, 1);
    }

    // ------------------------------------------------------------------ the import

    function test_walletBImportsAnAccountItDidNotCreate() public {
        vm.recordLogs();
        address created = _createUnderA();
        Vm.Log[] memory logs = vm.getRecordedLogs();

        // Find. Wallet B knows the key's id. It searches the logs of all contracts for it.
        address account;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].topics[0] == IAccountActors.ActorSet.selector && logs[i].topics[1] == USER_KEY) {
                account = logs[i].emitter;
            }
        }
        assertEq(account, created);

        // Confirm. The row is read from storage, with no call into wallet A's code.
        bytes32 row = vm.load(account, _rowSlot(USER_KEY));
        assertEq(uint256(row), uint256(uint160(address(lean))));
        assertTrue(IERC165(account).supportsInterface(type(IAccountActors).interfaceId));
        assertEq(_codeOf(account), address(codeA));

        // Use. The account still runs wallet A's code.
        assertTrue(_send(_shared(account, _hit())));
        assertEq(target.count(), 1);
        assertEq(target.last(), account);

        // Move. One user operation puts wallet B's code in place and runs B's setup. Wallet B passes
        // the ids of all the account's rows, which it has from the account's logs. It does not
        // have to know whether wallet A's code stores rows the same way.
        bytes memory setup = abi.encodeCall(WalletB.onImport, ());
        assertTrue(_send(_shared(account, _migrate(address(codeB), _ids(USER_KEY), setup))));
        assertEq(_codeOf(account), address(codeB));
        assertEq(WalletB(payable(account)).importedAt(), block.timestamp);

        // The key was not registered again. It is the same row in the same slot.
        assertEq(vm.load(account, _rowSlot(USER_KEY)), row);
        _assertKey(account, USER_KEY, address(lean), ADMIN);

        // Wallet B's code accepts the key, on the shared nonce key and on its own.
        assertTrue(_send(_shared(account, _hit())));
        assertTrue(_send(_signLean(_op(account, 0, _hit()), USER_KEY)));
        assertEq(target.count(), 3);

        // Wallet A's own functions are gone.
        (bool ok,) = account.call(abi.encodeCall(WalletA.sessionKey, ()));
        assertFalse(ok);
    }

    // ------------------------------------------------------------------ rule 1: the check

    function test_theSharedNonceKeySelectsTheCheck() public {
        address account = _createUnderA();
        // On another nonce key wallet A's code runs its own check, which does not know the format.
        _sendExpectingFailedOp(_signLean(_op(account, 0, _hit()), USER_KEY), "AA24 signature error");
        assertTrue(_send(_shared(account, _hit())));
    }

    function test_theRowHasToNameTheAuthenticator() public {
        address account = _createUnderA();
        // An authenticator that claims the user's key signed. The row names another authenticator.
        LyingAuthenticator liar = new LyingAuthenticator(USER_KEY);
        PackedUserOperation memory op = _op(account, SHARED_NONCE_KEY, _hit());
        op.signature = abi.encodePacked(address(liar), bytes32(0));
        _sendExpectingFailedOp(op, "AA24 signature error");

        // A key the account does not list, and a signature over another hash.
        _sendExpectingFailedOp(_signLean(_op(account, SHARED_NONCE_KEY, _hit()), OTHER_KEY), "AA24 signature error");
        op.signature = abi.encodePacked(address(lean), abi.encode(USER_KEY, bytes32(uint256(1))));
        _sendExpectingFailedOp(op, "AA24 signature error");
        _sendExpectingFailedOp(_signK1(_op(account, SHARED_NONCE_KEY, _hit()), SECOND_PK), "AA24 signature error");

        ActorConfig memory viaGetter = IAccountActors(account)
            .getSignerConfig(
                bytes32(uint256(7)), abi.encodePacked(address(lean), abi.encode(USER_KEY, bytes32(uint256(7))))
            );
        assertEq(viaGetter.authenticator, address(lean));
    }

    // ------------------------------------------------------------------ rule 2: admin

    function test_onlyAnAdminRowPasses() public {
        address account = _createUnderA();
        bytes32 second = bytes32(uint256(uint160(vm.addr(SECOND_PK))));

        // A row with another scope does not pass the shared check.
        assertTrue(_send(_shared(account, _setActors(_one(second, ActorConfig(K1, 1))))));
        _sendExpectingFailedOp(_signK1(_op(account, SHARED_NONCE_KEY, _hit()), SECOND_PK), "AA24 signature error");

        // As an admin it passes, and it may change keys.
        assertTrue(_send(_shared(account, _setActors(_one(second, ActorConfig(K1, ADMIN))))));
        ActorUpdate[] memory add = _one(OTHER_KEY, ActorConfig(address(lean), ADMIN));
        assertTrue(_send(_signK1(_op(account, SHARED_NONCE_KEY, _setActors(add)), SECOND_PK)));
        _assertKey(account, OTHER_KEY, address(lean), ADMIN);
    }

    function test_onlyTheAccountChangesKeysOrCode() public {
        address account = _createUnderA();
        ActorUpdate[] memory mine = _one(OTHER_KEY, ActorConfig(address(lean), ADMIN));

        vm.expectRevert(AccountActors.OnlySelf.selector);
        IAccountActors(account).setActors(mine);
        vm.expectRevert(AccountActors.OnlySelf.selector);
        IAccountActors(account).migrate(address(codeB), _none(), "");
        vm.prank(address(entryPoint));
        vm.expectRevert(AccountActors.OnlySelf.selector);
        IAccountActors(account).setActors(mine);
        // The first rows are given once.
        vm.expectRevert(AccountActors.AlreadySetUp.selector);
        WalletA(payable(account)).initialize(mine);
    }

    function test_aWalletsOwnWayInCannotReachKeysOrCode() public {
        address account = _createUnderA();
        address session = vm.addr(SESSION_PK);
        assertTrue(_send(_shared(account, _execute(address(0), 0, abi.encodeCall(WalletA.setSessionKey, (session))))));

        // The session key makes a plain call, in wallet A's own format, on nonce key 0.
        bytes memory plain = abi.encodeCall(BaseAccount.execute, (address(target), 0, abi.encodeCall(Target.hit, ())));
        assertTrue(_send(_signSession(_op(account, 0, plain))));
        assertEq(target.count(), 1);

        // It cannot call the account, through either execute function.
        ActorUpdate[] memory mine = _one(OTHER_KEY, ActorConfig(address(lean), ADMIN));
        bytes memory toSelf =
            abi.encodeCall(BaseAccount.execute, (account, 0, abi.encodeCall(IAccountActors.setActors, (mine))));
        _sendExpectingFailedOp(_signSession(_op(account, 0, toSelf)), "AA24 signature error");
        _sendExpectingFailedOp(_signSession(_op(account, 0, _setActors(mine))), "AA24 signature error");
        _sendExpectingFailedOp(
            _signSession(_op(account, 0, _migrate(address(codeB), _none(), ""))), "AA24 signature error"
        );
        _assertKey(account, OTHER_KEY, address(0), 0);

        // After the move to wallet B the session key opens nothing. B reads the first 20 bytes of
        // the signature as an authenticator. No contract is there, so validation reverts.
        assertTrue(_send(_shared(account, _migrate(address(codeB), _none(), ""))));
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = _signSession(_op(account, 0, _hit()));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOpWithRevert.selector, 0, "AA23 reverted", ""));
        vm.prank(bundler, bundler);
        entryPoint.handleOps(ops, bundler);
        assertEq(target.count(), 1);
    }

    function _signSession(PackedUserOperation memory op) internal view returns (PackedUserOperation memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SESSION_PK, entryPoint.getUserOpHash(op));
        op.signature = abi.encodePacked(r, s, v);
        return op;
    }

    // ------------------------------------------------------------------ the last admin

    function test_theLastAdminStays() public {
        address account = _createUnderA();
        // Removing the only admin reverts inside the user operation.
        assertFalse(_send(_shared(account, _setActors(_one(USER_KEY, ActorConfig(address(0), 0))))));
        _assertKey(account, USER_KEY, address(lean), ADMIN);
        // So does giving it another scope.
        assertFalse(_send(_shared(account, _setActors(_one(USER_KEY, ActorConfig(address(lean), 1))))));
        // No row goes under the id 0, because that id never signs.
        assertFalse(_send(_shared(account, _setActors(_one(bytes32(0), ActorConfig(address(lean), ADMIN))))));

        // One batch that removes it and adds another admin passes.
        ActorUpdate[] memory swap = new ActorUpdate[](2);
        swap[0] = ActorUpdate(USER_KEY, ActorConfig(address(0), 0));
        swap[1] = ActorUpdate(OTHER_KEY, ActorConfig(address(lean), ADMIN));
        assertTrue(_send(_shared(account, _setActors(swap))));
        _sendExpectingFailedOp(_shared(account, _hit()), "AA24 signature error");
        assertTrue(_send(_signLean(_op(account, SHARED_NONCE_KEY, _hit()), OTHER_KEY)));
    }

    // ------------------------------------------------------------------ the move

    function test_migrateRefusesCodeWithoutTheInterface() public {
        address account = _createUnderA();
        OtherCode other = new OtherCode();
        assertFalse(_send(_shared(account, _migrate(address(other), _none(), ""))));
        // This one gets as far as the shared migrate contract, which asks for the interface.
        address half = address(new NoInterfaceCode());
        assertFalse(_send(_shared(account, _migrate(half, _none(), ""))));
        vm.prank(account);
        vm.expectRevert(ActorMigrator.NotAccountActorsCode.selector);
        IAccountActors(account).migrate(half, _none(), "");
        assertFalse(_send(_shared(account, _migrate(address(target), _none(), ""))));
        assertFalse(_send(_shared(account, _migrate(makeAddr("no code"), _none(), ""))));
        assertEq(_codeOf(account), address(codeA));
        assertTrue(_send(_shared(account, _hit())));
    }

    function test_aKeyRemovedUnderBStaysRemovedUnderA() public {
        address account = _createUnderA();
        assertTrue(_send(_shared(account, _setActors(_one(OTHER_KEY, ActorConfig(address(lean), ADMIN))))));
        assertTrue(_send(_signLean(_op(account, SHARED_NONCE_KEY, _hit()), OTHER_KEY)));

        // The account moves to wallet B, and the user removes the second key there.
        assertTrue(_send(_shared(account, _migrate(address(codeB), _none(), ""))));
        assertTrue(_send(_shared(account, _setActors(_one(OTHER_KEY, ActorConfig(address(0), 0))))));

        // Back under wallet A's code the key is still gone, because both read the same rows.
        assertTrue(_send(_shared(account, _migrate(address(codeA), _none(), ""))));
        assertEq(_codeOf(account), address(codeA));
        _sendExpectingFailedOp(_signLean(_op(account, SHARED_NONCE_KEY, _hit()), OTHER_KEY), "AA24 signature error");
        assertTrue(_send(_shared(account, _hit())));
        _assertCounts(account, 1, 1);
    }

    // ------------------------------------------------------------------ the shared migrate contract

    function test_theMigratorRunsOnlyAsAnAccount() public {
        ActorUpdate[] memory none = new ActorUpdate[](0);
        vm.expectRevert(ActorMigrator.OnlyByDelegatecall.selector);
        migrator.migrate(address(codeB), none, "");
        vm.expectRevert(ActorMigrator.OnlyByDelegatecall.selector);
        migrator.prepare(address(codeB), none, "");
        // The three bytes that run SETSELFDELEGATE: PUSH0 CALLDATALOAD 0xa7.
        assertEq(migrator.SELF_DELEGATE().code, hex"5f35a7");
    }

    function test_setupRunsInTheNewCodeBeforeTheSwitch() public {
        address account = _createUnderA();
        // Wallet B's setup notes which code the account held while it ran.
        assertTrue(_send(_shared(account, _migrate(address(codeB), _none(), abi.encodeCall(WalletB.onImport, ())))));
        assertEq(WalletB(payable(account)).codeAtImport(), address(codeA));
        assertEq(_codeOf(account), address(codeB));
    }

    function test_aFailedSetupChangesNothing() public {
        address account = _createUnderA();
        bytes32 row = vm.load(account, _rowSlot(USER_KEY));
        // A setup that wallet C's code does not have, after a copy into C's layout.
        bytes memory setup = abi.encodeCall(WalletB.onImport, ());
        assertFalse(_send(_shared(account, _migrate(address(codeC), _ids(USER_KEY), setup))));
        assertEq(_codeOf(account), address(codeA));
        assertEq(vm.load(account, _rowSlot(USER_KEY)), row);
        _assertCounts(account, 1, 1);
        assertTrue(_send(_shared(account, _hit())));
    }

    function test_aProxyIsNoCodeToMoveTo() public {
        address account = _createUnderA();
        // Another user's account. Its address answers for the interface through its own code.
        bytes memory init = abi.encodeCall(WalletB.initialize, (_one(OTHER_KEY, ActorConfig(address(lean), ADMIN))));
        address other = address(new ERC1967Proxy(address(codeB), init));
        assertTrue(IERC165(other).supportsInterface(type(IAccountActors).interfaceId));

        // With that address in its slot the account would call itself in a loop. The shared
        // migrate contract asks the account after the switch, gets no answer and undoes the move.
        assertFalse(_send(_shared(account, _migrate(other, _none(), ""))));
        assertEq(_codeOf(account), address(codeA));
        assertTrue(_send(_shared(account, _hit())));
    }

    function test_anAccountThatHoldsItsCodeNowhereKnownIsRefused() public {
        // Wallet A's code used as an account directly, behind no proxy.
        WalletA plain = new WalletA(IEntryPoint(address(entryPoint)), address(migrator));
        plain.initialize(_one(USER_KEY, ActorConfig(address(lean), ADMIN)));
        vm.prank(address(plain));
        vm.expectRevert(ActorMigrator.UnknownCodeHolder.selector);
        plain.migrate(address(codeB), _none(), "");
    }

    // ------------------------------------------------------------------ an account with its own code slot

    function _createUnderD(WalletD code) internal returns (address account) {
        bytes memory init = abi.encodeCall(WalletB.initialize, (_one(USER_KEY, ActorConfig(address(lean), ADMIN))));
        account = address(new SlotZeroProxy(address(code), init));
        vm.deal(account, 10 ether);
    }

    function _slotZero(address account) internal view returns (address) {
        return address(uint160(uint256(vm.load(account, 0))));
    }

    function test_anAccountWithItsOwnCodeSlotMoves() public {
        WalletD codeD = new WalletD(IEntryPoint(address(entryPoint)), address(migrator));
        WalletD nextD = new WalletD(IEntryPoint(address(entryPoint)), address(migrator));
        address account = _createUnderD(codeD);
        assertTrue(_send(_shared(account, _hit())));

        // The shared contract checks the new code and runs its setup. Wallet D's code writes slot 0.
        assertTrue(_send(_shared(account, _migrate(address(nextD), _none(), abi.encodeCall(WalletB.onImport, ())))));
        assertEq(_slotZero(account), address(nextD));
        assertEq(WalletB(payable(account)).importedAt(), block.timestamp);
        assertTrue(_send(_shared(account, _hit())));

        // The checks are the shared ones, and a copy works as for any account.
        assertFalse(_send(_shared(account, _migrate(address(new NoInterfaceCode()), _none(), ""))));
        assertEq(_slotZero(account), address(nextD));
    }

    function test_anAccountWithItsOwnCodeSlotNeedsCodeThatKnowsIt() public {
        WalletD codeD = new WalletD(IEntryPoint(address(entryPoint)), address(migrator));
        address account = _createUnderD(codeD);

        // Wallet B's code relies on the shared switch. The account moves to it and works.
        assertTrue(_send(_shared(account, _migrate(address(codeB), _none(), ""))));
        assertEq(_slotZero(account), address(codeB));
        assertTrue(_send(_shared(account, _hit())));

        // From there it cannot move again: the shared switch finds no ERC-1967 proxy.
        vm.prank(account);
        vm.expectRevert(ActorMigrator.UnknownCodeHolder.selector);
        IAccountActors(account).migrate(address(codeD), _none(), "");
    }

    // ------------------------------------------------------------------ an EIP-7702 account

    uint256 constant EOA_PK = 0xE0A;
    bytes32 constant PENDING_SLOT = keccak256("stand-in.pending delegate");

    WalletA delegateA;
    WalletB delegateB;
    WalletC delegateC;

    /// @dev Wallet codes that use the migrator with the stand-in for SETSELFDELEGATE.
    function _deployForDelegatedTests() internal {
        MigratorForDelegatedTests standIn = new MigratorForDelegatedTests();
        vm.etch(standIn.SELF_DELEGATE(), address(new SelfDelegateStandIn()).code);
        delegateA = new WalletA(IEntryPoint(address(entryPoint)), address(standIn));
        delegateB = new WalletB(IEntryPoint(address(entryPoint)), address(standIn));
        delegateC = new WalletC(IEntryPoint(address(entryPoint)), address(standIn));
    }

    /// @dev An EOA that points at `code` with an EIP-7702 delegation, with the user's key as admin.
    function _delegateTo(WalletA code) internal returns (address account) {
        account = vm.addr(EOA_PK);
        vm.etch(account, abi.encodePacked(hex"ef0100", address(code)));
        WalletA(payable(account)).initialize(_one(USER_KEY, ActorConfig(address(lean), ADMIN)));
        vm.deal(account, 10 ether);
    }

    /// @dev What the protocol does when the top-level frame ends: it writes the recorded delegation.
    function _endOfTopLevelFrame(address account) internal {
        address pending = address(uint160(uint256(vm.load(account, PENDING_SLOT))));
        vm.etch(account, abi.encodePacked(hex"ef0100", pending));
    }

    /// forge-config: default.evm_version = "prague"
    function test_aDelegatedAccountMovesWithTheSameStorage() public {
        _deployForDelegatedTests();
        address account = _delegateTo(delegateA);
        bytes32 row = vm.load(account, _rowSlot(USER_KEY));
        assertTrue(_send(_shared(account, _hit())));

        bytes memory setup = abi.encodeCall(WalletB.onImport, ());
        assertTrue(_send(_shared(account, _migrate(address(delegateB), _none(), setup))));

        // The frame has not ended. The account still holds wallet A's code, and the new delegate
        // is only recorded. Wallet B's setup has already run inside the account.
        assertEq(account.code, abi.encodePacked(hex"ef0100", address(delegateA)));
        assertEq(address(uint160(uint256(vm.load(account, PENDING_SLOT)))), address(delegateB));
        assertEq(uint256(vm.load(account, keccak256("walletb.imported"))), block.timestamp);

        _endOfTopLevelFrame(account);
        assertEq(WalletB(payable(account)).importedAt(), block.timestamp);
        assertEq(vm.load(account, _rowSlot(USER_KEY)), row);
        assertTrue(_send(_shared(account, _hit())));
        assertEq(target.count(), 2);
        (bool ok,) = account.call(abi.encodeCall(WalletA.sessionKey, ()));
        assertFalse(ok);
    }

    /// forge-config: default.evm_version = "prague"
    function test_aDelegatedAccountMovesWithACopy() public {
        _deployForDelegatedTests();
        address account = _delegateTo(delegateA);
        bytes32 slotInC = keccak256(abi.encode(USER_KEY, keccak256("walletc.actors")));

        assertTrue(_send(_shared(account, _migrate(address(delegateC), _ids(USER_KEY), ""))));

        // The frame has not ended and wallet A's code is still in place. The row already sits in
        // wallet C's layout, because C's code wrote it by DELEGATECALL. A call to the account
        // would have reached A's code and written the row back into A's layout.
        assertEq(account.code, abi.encodePacked(hex"ef0100", address(delegateA)));
        assertEq(vm.load(account, _rowSlot(USER_KEY)), bytes32(0), "gone from wallet A's layout");
        assertEq(uint256(vm.load(account, slotInC)), uint256(uint160(address(lean))), "in wallet C's layout");
        _assertCounts(account, 0, 0);

        _endOfTopLevelFrame(account);
        _assertKey(account, USER_KEY, address(lean), ADMIN);
        assertTrue(_send(_shared(account, _hit())));
    }

    /// forge-config: default.evm_version = "prague"
    function test_aDelegatedAccountWithItsKeyOnIsRefused() public {
        // The real migrator. forge's delegation is 0xef0100, the one with the secp256k1 key on.
        address account = _delegateTo(codeA);
        bytes memory setup = abi.encodeCall(WalletB.onImport, ());
        assertFalse(_send(_shared(account, _migrate(address(codeB), _none(), setup))));
        assertEq(account.code, abi.encodePacked(hex"ef0100", address(codeA)));
        assertEq(vm.load(account, keccak256("walletb.imported")), bytes32(0), "the setup was undone");
        assertTrue(_send(_shared(account, _hit())));

        vm.prank(account);
        vm.expectRevert(ActorMigrator.Secp256k1KeyStillOn.selector);
        IAccountActors(account).migrate(address(codeB), _none(), "");
    }

    /// forge-config: default.evm_version = "prague"
    function test_aDelegationIsNoCodeToMoveTo() public {
        address account = _createUnderA();
        // Another user's EIP-7702 account, which runs wallet B's code and answers for it.
        address other = vm.addr(0xB0B0);
        vm.etch(other, abi.encodePacked(hex"ef0100", address(codeB)));
        assertEq(IAccountActors(other).actorStorage(), ACTORS_SLOT);

        vm.prank(account);
        vm.expectRevert(ActorMigrator.NotCode.selector);
        IAccountActors(account).migrate(other, _none(), "");
    }

    // ------------------------------------------------------------------ the event

    function test_everyRowWriteIsLogged() public {
        address account = _createUnderA();
        ActorUpdate[] memory updates = new ActorUpdate[](2);
        updates[0] = ActorUpdate(OTHER_KEY, ActorConfig(K1, 3));
        updates[1] = ActorUpdate(OTHER_KEY, ActorConfig(address(0), 0));

        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = _shared(account, _setActors(updates));
        vm.recordLogs();
        vm.prank(bundler, bundler);
        entryPoint.handleOps(ops, bundler);
        Vm.Log[] memory logs = vm.getRecordedLogs();

        uint256 seen;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].topics[0] != IAccountActors.ActorSet.selector) continue;
            assertEq(logs[i].emitter, account);
            assertEq(logs[i].topics[1], OTHER_KEY);
            uint16 scope = abi.decode(logs[i].data, (uint16));
            if (seen == 0) {
                assertEq(logs[i].topics[2], bytes32(uint256(uint160(K1))));
                assertEq(scope, 3);
            } else {
                assertEq(logs[i].topics[2], bytes32(0));
                assertEq(scope, 0);
            }
            ++seen;
        }
        assertEq(seen, 2);
    }
}
