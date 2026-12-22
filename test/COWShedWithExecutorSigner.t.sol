// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.25;

import {BaseTest} from "./BaseTest.sol";
import {Vm} from "forge-std/Test.sol";
import {IERC20} from "openzeppelin-contracts/contracts/token/ERC20/IERC20.sol";
import {COWShed, Call} from "src/COWShed.sol";
import {COWShedExecutorFactory} from "src/COWShedExecutorFactory.sol";
import {COWShedFactory} from "src/COWShedFactory.sol";
import {COWShedProxy} from "src/COWShedProxy.sol";
import {COWShedWithExecutorSigner, ICowSettlement} from "src/COWShedWithExecutorSigner.sol";
import {IERC1271} from "src/IERC1271.sol";
import {LibAuthenticatedHooks} from "src/LibAuthenticatedHooks.sol";
import {LibCowOrder} from "src/LibCowOrder.sol";

/// @dev Minimal trusted-executor stand-in: acts as an EIP-1271 authority (blesses digests)
///      and can be pranked as the caller of `trustedExecuteHooks`.
contract MockExecutor is IERC1271 {
    mapping(bytes32 => bool) public blessed;

    function bless(bytes32 hash, bool ok) external {
        blessed[hash] = ok;
    }

    function isValidSignature(bytes32 hash, bytes calldata) external view override returns (bytes4) {
        return blessed[hash] ? LibAuthenticatedHooks.MAGIC_VALUE_1271 : bytes4(0);
    }
}

/// @dev Reports the domain separator the real GPv2 settlement would, built from its own address.
contract MockSettlement is ICowSettlement {
    function domainSeparator() external view override returns (bytes32) {
        return keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("Gnosis Protocol"),
                keccak256("v2"),
                block.chainid,
                address(this)
            )
        );
    }
}

contract COWShedWithExecutorSignerTest is BaseTest {
    COWShed executorSignerImpl;
    COWShedExecutorFactory executorFactory;
    MockExecutor executor;

    bytes32 constant SALT_A = bytes32(uint256(1));
    bytes32 constant SALT_B = bytes32(uint256(2));
    address constant COW_SETTLEMENT = 0x9008D19f58AAbD9eD0D60971565AA8510560ab41;

    function setUp() public override {
        super.setUp();

        // stand-in for the settlement contract, which only needs to report its domain separator
        vm.etch(COW_SETTLEMENT, address(new MockSettlement()).code);

        executorSignerImpl = new COWShedWithExecutorSigner(ICowSettlement(COW_SETTLEMENT));
        executorFactory = new COWShedExecutorFactory(address(executorSignerImpl));
        executor = new MockExecutor();
    }

    // --- address binding ---------------------------------------------------

    function testDeploysAtPredictedAddressWithExecutor() external {
        address predicted = executorFactory.proxyOf(user.addr, address(executor), SALT_A);
        assertEq(predicted.code.length, 0, "already deployed");

        address deployed = executorFactory.initializeProxy(user.addr, address(executor), SALT_A);
        assertEq(deployed, predicted, "deployed at unexpected address");
        assertGt(deployed.code.length, 0, "not deployed");

        // preconfigured executor is set, owner (admin) is preserved
        assertEq(COWShed(payable(deployed)).trustedExecutor(), address(executor), "executor not preconfigured");
        assertEq(executorFactory.ownerOf(deployed), user.addr, "ownerOf not recorded");
        vm.prank(deployed);
        assertEq(COWShedProxy(payable(deployed)).admin(), user.addr, "admin should be the owner");
    }

    function testAddressCommitsToExecutorAndSalt() external {
        address a = executorFactory.proxyOf(user.addr, address(executor), SALT_A);
        // different salt -> different shed for the same (owner, executor)
        address b = executorFactory.proxyOf(user.addr, address(executor), SALT_B);
        // different executor -> different address (grief-free)
        address c = executorFactory.proxyOf(user.addr, makeAddr("otherExecutor"), SALT_A);
        // legacy per-owner path is distinct from any preconfigured address
        address legacy = executorFactory.proxyOf(user.addr);

        assertTrue(a != b, "salt should change address");
        assertTrue(a != c, "executor should change address");
        assertTrue(a != legacy && b != legacy && c != legacy, "should differ from legacy path");
    }

    function testInitializeProxyIsIdempotent() external {
        address first = executorFactory.initializeProxy(user.addr, address(executor), SALT_A);
        address second = executorFactory.initializeProxy(user.addr, address(executor), SALT_A);
        assertEq(first, second, "should return the same proxy");
    }

    // --- executor powers ---------------------------------------------------

    function testPreconfiguredExecutorCanTrustedExecute() external {
        address proxy = executorFactory.initializeProxy(user.addr, address(executor), SALT_A);
        vm.deal(proxy, 1 ether);

        Call[] memory calls = new Call[](1);
        calls[0] = Call({
            target: makeAddr("sink"), value: 0.1 ether, callData: hex"", allowFailure: false, isDelegateCall: false
        });

        vm.prank(address(executor));
        COWShed(payable(proxy)).trustedExecuteHooks(calls);
        assertEq(makeAddr("sink").balance, 0.1 ether, "executor call did not run");
    }

    function testRandomCallerCannotTrustedExecute() external {
        address proxy = executorFactory.initializeProxy(user.addr, address(executor), SALT_A);
        Call[] memory calls = new Call[](0);

        vm.expectRevert(COWShed.OnlyTrustedRole.selector);
        vm.prank(makeAddr("randomCaller"));
        COWShed(payable(proxy)).trustedExecuteHooks(calls);
    }

    function testOwnerCanExecuteHooksWithSignature() external {
        address proxy = executorFactory.initializeProxy(user.addr, address(executor), SALT_A);
        vm.deal(proxy, 1 ether);

        address sink = makeAddr("sink");
        Call[] memory calls = new Call[](1);
        calls[0] = Call({target: sink, value: 0.2 ether, callData: hex"", allowFailure: false, isDelegateCall: false});

        bytes32 nonce = "1";
        bytes memory sig = _signForShed(proxy, calls, nonce, _deadline());
        COWShed(payable(proxy)).executeHooks(calls, nonce, _deadline(), sig);
        assertEq(sink.balance, 0.2 ether, "owner-signed hook did not run");
    }

    function testOwnerCanSwapExecutor() external {
        address proxy = executorFactory.initializeProxy(user.addr, address(executor), SALT_A);
        address newExecutor = makeAddr("newExecutor");

        Call[] memory calls = new Call[](1);
        calls[0] = Call({
            target: proxy,
            value: 0,
            callData: abi.encodeCall(COWShed.updateTrustedExecutor, (newExecutor)),
            allowFailure: false,
            isDelegateCall: false
        });
        bytes32 nonce = "swap";
        bytes memory sig = _signForShed(proxy, calls, nonce, _deadline());
        COWShed(payable(proxy)).executeHooks(calls, nonce, _deadline(), sig);

        assertEq(COWShed(payable(proxy)).trustedExecutor(), newExecutor, "executor not swapped");
    }

    // --- factory.executeHooks ----------------------------------------------

    function testFactoryExecuteHooksDeploysAndExecutes() external {
        address proxy = executorFactory.proxyOf(user.addr, address(executor), SALT_A);
        assertEq(proxy.code.length, 0, "already deployed");
        vm.deal(proxy, 1 ether);

        address sink = makeAddr("sink");
        Call[] memory calls = new Call[](1);
        calls[0] = Call({target: sink, value: 0.3 ether, callData: hex"", allowFailure: false, isDelegateCall: false});

        bytes32 nonce = "factory-1";
        bytes memory sig = _signForUndeployedShed(proxy, calls, nonce, _deadline());
        executorFactory.executeHooks(calls, nonce, _deadline(), user.addr, address(executor), SALT_A, sig);

        assertGt(proxy.code.length, 0, "proxy not deployed");
        assertEq(COWShed(payable(proxy)).trustedExecutor(), address(executor), "executor not preconfigured");
        assertEq(sink.balance, 0.3 ether, "hook did not run");
        assertTrue(COWShed(payable(proxy)).nonces(nonce), "nonce not consumed");
    }

    function testFactoryExecuteHooksOnExistingProxy() external {
        address proxy = executorFactory.initializeProxy(user.addr, address(executor), SALT_A);
        vm.deal(proxy, 1 ether);

        address sink = makeAddr("sink");
        Call[] memory calls = new Call[](1);
        calls[0] = Call({target: sink, value: 0.3 ether, callData: hex"", allowFailure: false, isDelegateCall: false});

        bytes32 nonce = "factory-2";
        bytes memory sig = _signForShed(proxy, calls, nonce, _deadline());
        executorFactory.executeHooks(calls, nonce, _deadline(), user.addr, address(executor), SALT_A, sig);

        assertEq(sink.balance, 0.3 ether, "hook did not run");
    }

    function testFactoryExecuteHooksRejectsSignatureForAnotherShed() external {
        // the owner signs for the shed at SALT_A...
        address shedA = executorFactory.proxyOf(user.addr, address(executor), SALT_A);
        Call[] memory calls = new Call[](0);
        bytes32 nonce = "factory-3";
        bytes memory sig = _signForUndeployedShed(shedA, calls, nonce, _deadline());

        // ...which is not valid on the shed with another salt
        vm.expectRevert(COWShed.InvalidSignature.selector);
        executorFactory.executeHooks(calls, nonce, _deadline(), user.addr, address(executor), SALT_B, sig);

        // ...nor on the shed with another executor
        vm.expectRevert(COWShed.InvalidSignature.selector);
        executorFactory.executeHooks(calls, nonce, _deadline(), user.addr, makeAddr("otherExecutor"), SALT_A, sig);
    }

    function testFactoryExecuteHooksRejectsNonOwnerSignature() external {
        Vm.Wallet memory attacker = vm.createWallet("attacker");
        address proxy = executorFactory.proxyOf(user.addr, address(executor), SALT_A);
        Call[] memory calls = new Call[](0);
        bytes32 nonce = "factory-4";

        bytes32 digest = cproxy.hashToSign(calls, nonce, _deadline(), _computeDomainSeparatorForProxy(proxy));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(attacker.privateKey, digest);

        vm.expectRevert(COWShed.InvalidSignature.selector);
        executorFactory.executeHooks(
            calls, nonce, _deadline(), user.addr, address(executor), SALT_A, abi.encodePacked(r, s, v)
        );
    }

    function testInitializeProxyEmitsExecutorAndSalt() external {
        address proxy = executorFactory.proxyOf(user.addr, address(executor), SALT_A);

        vm.expectEmit(address(executorFactory));
        emit COWShedFactory.COWShedBuilt(user.addr, proxy);
        vm.expectEmit(address(executorFactory));
        emit COWShedExecutorFactory.COWShedBuiltWithExecutor(user.addr, proxy, address(executor), SALT_A);
        executorFactory.initializeProxy(user.addr, address(executor), SALT_A);
    }

    // --- EIP-1271 delegation ----------------------------------------------

    function testIsValidSignatureDelegatesToExecutor() external {
        address proxy = executorFactory.initializeProxy(user.addr, address(executor), SALT_A);
        bytes32 orderDigest = keccak256("some order digest");
        bytes32 approvalHash = COWShedWithExecutorSigner(payable(proxy)).executorApprovalHash(orderDigest);

        // not blessed yet
        assertEq(IERC1271(proxy).isValidSignature(orderDigest, hex""), bytes4(0), "should not be valid");

        // executor blesses the digest for this shed -> shed reports it valid
        executor.bless(approvalHash, true);
        assertEq(
            IERC1271(proxy).isValidSignature(orderDigest, hex""),
            LibAuthenticatedHooks.MAGIC_VALUE_1271,
            "should be valid once blessed"
        );

        // revoked -> invalid again
        executor.bless(approvalHash, false);
        assertEq(IERC1271(proxy).isValidSignature(orderDigest, hex""), bytes4(0), "should be invalid after revoke");
    }

    function testExecutorApprovalDoesNotReplayAcrossSheds() external {
        // two sheds sharing the same executor
        address shedA = executorFactory.initializeProxy(user.addr, address(executor), SALT_A);
        address shedB = executorFactory.initializeProxy(user.addr, address(executor), SALT_B);
        bytes32 orderDigest = keccak256("some order digest");

        // the executor approves the order for shed A only
        executor.bless(COWShedWithExecutorSigner(payable(shedA)).executorApprovalHash(orderDigest), true);

        assertEq(
            IERC1271(shedA).isValidSignature(orderDigest, hex""),
            LibAuthenticatedHooks.MAGIC_VALUE_1271,
            "shed A should accept the order"
        );
        assertEq(IERC1271(shedB).isValidSignature(orderDigest, hex""), bytes4(0), "shed B must reject the order");
    }

    function testExecutorApprovalOfRawDigestIsNotEnough() external {
        address proxy = executorFactory.initializeProxy(user.addr, address(executor), SALT_A);
        bytes32 orderDigest = keccak256("some order digest");

        // approving the bare order digest says nothing about which shed it is for
        executor.bless(orderDigest, true);

        assertEq(IERC1271(proxy).isValidSignature(orderDigest, hex""), bytes4(0), "raw digest must not be enough");
    }

    function testExecutorApprovalHashIsBoundToShedDomain() external {
        address proxy = executorFactory.initializeProxy(user.addr, address(executor), SALT_A);
        bytes32 orderDigest = keccak256("some order digest");

        bytes32 structHash = keccak256(abi.encode(keccak256("ExecutorApproval(bytes32 hash)"), orderDigest));
        bytes32 expected =
            keccak256(abi.encodePacked("\x19\x01", COWShed(payable(proxy)).domainSeparator(), structHash));

        assertEq(COWShedWithExecutorSigner(payable(proxy)).executorApprovalHash(orderDigest), expected);
    }

    // --- owner-signed orders -----------------------------------------------

    function testAcceptsOwnerSignedOrderWhenNoExecutorContract() external {
        // executor is an EOA (no code) -> shed verifies the owner's signature over the order
        address eoaExecutor = makeAddr("eoaExecutor");
        address proxy = executorFactory.initializeProxy(user.addr, eoaExecutor, SALT_A);

        LibCowOrder.Data memory order = _buildOrder(user.addr);
        bytes32 cowDigest = _cowDigest(proxy, order);
        bytes memory sig = abi.encode(order, _signOrder(proxy, order, user.privateKey));

        assertEq(
            IERC1271(proxy).isValidSignature(cowDigest, sig),
            LibAuthenticatedHooks.MAGIC_VALUE_1271,
            "owner-signed order should be accepted"
        );
    }

    function testRejectsOrderNotMatchingHash() external {
        // the order in the blob must reconstruct to the exact digest CoW passes
        address proxy = executorFactory.initializeProxy(user.addr, address(0), SALT_A);

        LibCowOrder.Data memory order = _buildOrder(user.addr);
        bytes memory sig = abi.encode(order, _signOrder(proxy, order, user.privateKey));

        assertEq(
            IERC1271(proxy).isValidSignature(keccak256("a different order digest"), sig),
            bytes4(0),
            "order must match the settled digest"
        );
    }

    function testRejectsRawGpv2SignatureReplay() external {
        // A signature over the raw GPv2 order digest (what the owner's EOA would sign for a
        // direct CoW order) must NOT validate for the shed - this is the replay vector.
        address proxy = executorFactory.initializeProxy(user.addr, address(0), SALT_A);

        LibCowOrder.Data memory order = _buildOrder(user.addr);
        bytes32 cowDigest = _cowDigest(proxy, order);
        // owner signs the raw GPv2 digest, not the shed-bound order hash
        bytes memory sig = abi.encode(order, _signHash(cowDigest, user.privateKey));

        assertEq(
            IERC1271(proxy).isValidSignature(cowDigest, sig),
            bytes4(0),
            "raw GPv2 signature must not be replayable to the shed"
        );
    }

    function testOrderSignatureDoesNotReplayAcrossSheds() external {
        // Two sheds for the same owner (different salt) -> different domain separators.
        address proxyA = executorFactory.initializeProxy(user.addr, address(0), SALT_A);
        address proxyB = executorFactory.initializeProxy(user.addr, address(0), SALT_B);

        LibCowOrder.Data memory order = _buildOrder(user.addr);
        bytes32 cowDigest = _cowDigest(proxyA, order); // same GPv2 digest regardless of shed
        bytes memory sigForA = abi.encode(order, _signOrder(proxyA, order, user.privateKey));

        assertEq(
            IERC1271(proxyA).isValidSignature(cowDigest, sigForA),
            LibAuthenticatedHooks.MAGIC_VALUE_1271,
            "signature should be valid on the shed it was bound to"
        );
        assertEq(
            IERC1271(proxyB).isValidSignature(cowDigest, sigForA),
            bytes4(0),
            "signature bound to shed A must not validate on shed B"
        );
    }

    function testRejectsNonOwnerOrderSignature() external {
        address proxy = executorFactory.initializeProxy(user.addr, address(0), SALT_A);

        Vm.Wallet memory stranger = vm.createWallet("stranger");
        LibCowOrder.Data memory order = _buildOrder(user.addr);
        bytes32 cowDigest = _cowDigest(proxy, order);
        bytes memory sig = abi.encode(order, _signOrder(proxy, order, stranger.privateKey));

        assertEq(IERC1271(proxy).isValidSignature(cowDigest, sig), bytes4(0), "non-owner signature should be rejected");
    }

    function testRejectsMalformedInnerSignature() external {
        address proxy = executorFactory.initializeProxy(user.addr, address(0), SALT_A);

        LibCowOrder.Data memory order = _buildOrder(user.addr);
        bytes32 cowDigest = _cowDigest(proxy, order);
        // well-formed blob, but the owner signature is garbage -> tryRecover yields 0, no revert
        bytes memory sig = abi.encode(order, hex"deadbeef");

        assertEq(IERC1271(proxy).isValidSignature(cowDigest, sig), bytes4(0), "malformed inner sig should reject");
    }

    function testMalformedOuterSignatureReverts() external {
        address proxy = executorFactory.initializeProxy(user.addr, address(0), SALT_A);

        // not an `abi.encode(GPv2Order, ownerSig)`: decoding is strict, so this reverts rather
        // than returning `bytes4(0)`
        vm.expectRevert();
        IERC1271(proxy).isValidSignature(keccak256("order"), hex"deadbeef");
    }

    function testCowDomainSeparatorIsReadFromSettlement() external {
        address proxy = executorFactory.initializeProxy(user.addr, address(0), SALT_A);
        bytes32 reported = keccak256("domain separator reported by the settlement");
        vm.mockCall(COW_SETTLEMENT, abi.encodeCall(ICowSettlement.domainSeparator, ()), abi.encode(reported));

        assertEq(COWShedWithExecutorSigner(payable(proxy)).cowDomainSeparator(), reported);
    }

    function testExecutorContractIsAuthoritativeOverOwnerOrder() external {
        // when an executor contract is configured, a valid owner-signed order is NOT accepted
        // unless the executor itself validates it
        address proxy = executorFactory.initializeProxy(user.addr, address(executor), SALT_A);

        LibCowOrder.Data memory order = _buildOrder(user.addr);
        bytes32 cowDigest = _cowDigest(proxy, order);
        bytes memory sig = abi.encode(order, _signOrder(proxy, order, user.privateKey));

        assertEq(
            IERC1271(proxy).isValidSignature(cowDigest, sig),
            bytes4(0),
            "owner-signed order must not bypass a configured executor contract"
        );
    }

    // --- helpers -----------------------------------------------------------

    function _signHash(bytes32 hash, uint256 privateKey) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(privateKey, hash);
        return abi.encodePacked(r, s, v);
    }

    function _buildOrder(address receiver) internal returns (LibCowOrder.Data memory order) {
        order = LibCowOrder.Data({
            sellToken: IERC20(makeAddr("sellToken")),
            buyToken: IERC20(makeAddr("buyToken")),
            receiver: receiver,
            sellAmount: 1 ether,
            buyAmount: 2 ether,
            validTo: uint32(block.timestamp + 1 hours),
            appData: keccak256("appData"),
            feeAmount: 0,
            kind: keccak256("sell"),
            partiallyFillable: false,
            sellTokenBalance: keccak256("erc20"),
            buyTokenBalance: keccak256("erc20")
        });
    }

    /// @dev The GPv2 order digest CoW settlement would pass to `isValidSignature`.
    function _cowDigest(address proxy, LibCowOrder.Data memory order) internal view returns (bytes32) {
        bytes32 cowDs = COWShedWithExecutorSigner(payable(proxy)).cowDomainSeparator();
        return LibCowOrder.hash(order, cowDs);
    }

    /// @dev Sign the shed-bound order hash (as an integration would off-chain).
    function _signOrder(address proxy, LibCowOrder.Data memory order, uint256 privateKey)
        internal
        view
        returns (bytes memory)
    {
        bytes32 bound = COWShedWithExecutorSigner(payable(proxy)).orderSignedHash(order);
        return _signHash(bound, privateKey);
    }

    /// @dev Same as `_signForShed` for a shed that is not deployed yet.
    function _signForUndeployedShed(address proxy, Call[] memory calls, bytes32 nonce, uint256 deadline)
        internal
        view
        returns (bytes memory)
    {
        bytes32 digest = cproxy.hashToSign(calls, nonce, deadline, _computeDomainSeparatorForProxy(proxy));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(user.privateKey, digest);
        return abi.encodePacked(r, s, v);
    }

    function _signForShed(address proxy, Call[] memory calls, bytes32 nonce, uint256 deadline)
        internal
        view
        returns (bytes memory)
    {
        bytes32 domainSeparator = COWShed(payable(proxy)).domainSeparator();
        bytes32 digest = cproxy.hashToSign(calls, nonce, deadline, domainSeparator);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(user.privateKey, digest);
        return abi.encodePacked(r, s, v);
    }
}
