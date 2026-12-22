// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.25;

import {COWShed} from "./COWShed.sol";
import {IERC1271} from "./IERC1271.sol";
import {LibAuthenticatedHooks} from "./LibAuthenticatedHooks.sol";
import {LibCowOrder} from "./LibCowOrder.sol";
import {ECDSA} from "solady/utils/ECDSA.sol";

/// @dev The part of the GPv2 settlement contract this shed relies on.
interface ICowSettlement {
    function domainSeparator() external view returns (bytes32);
}

/// @title COWShedWithExecutorSigner
/// @notice A COWShed variant that is itself an EIP-1271 signer for CoW Protocol orders. When a
///         trusted executor contract is configured it delegates signature validity to it;
///         otherwise it verifies the owner's own signature over the full, human-readable order,
///         bound to this shed.
/// @dev Intended for setups where a manager/wrapper contract (the trusted executor) drives the
///      shed and decides which digests the shed will "sign" on-chain (e.g. by blessing a
///      settlement digest in transient storage), without the owner having to sign every order.
///      When no executor contract is set, the shed behaves as an owner-signed smart account: the
///      owner signs the CoW order (so a wallet shows the real order fields) under the shed's own
///      domain separator, and the order is carried in the EIP-1271 signature blob and checked to
///      reconstruct to exactly the digest CoW is settling. Both digests reuse `LibCowOrder`'s
///      canonical GPv2 `Order` type, differing only in the EIP-712 domain separator.
contract COWShedWithExecutorSigner is COWShed, IERC1271 {
    /// @notice GPv2 settlement contract whose domain separator CoW order digests are built under.
    ICowSettlement public immutable COW_SETTLEMENT;

    /// @dev EIP-712 type of the message the executor is asked to approve.
    bytes32 internal constant EXECUTOR_APPROVAL_TYPE_HASH = keccak256("ExecutorApproval(bytes32 hash)");

    constructor(ICowSettlement cowSettlement) {
        COW_SETTLEMENT = cowSettlement;
    }

    /// @inheritdoc IERC1271
    /// @dev When a trusted executor *contract* is set, asks its `isValidSignature` about
    ///      `executorApprovalHash(hash)` and lets it be authoritative. The executor is not asked
    ///      about `hash` itself: an order digest does not include the order's owner, so one
    ///      executor serving several sheds would otherwise approve the same order for all of
    ///      them at once. When no executor contract is set (unset or an EOA, neither of
    ///      which can implement EIP-1271), the `signature` must be `abi.encode(GPv2Order, ownerSig)`:
    ///      the order is reconstructed and required to hash (under the GPv2 domain separator) to
    ///      exactly `hash`, and `ownerSig` must be the owner's signature over the same order under
    ///      this shed's domain separator. Binding to the shed's domain separator prevents the
    ///      signature from being replayed to the owner's EOA (which signs under the GPv2 domain)
    ///      or to any other shed the owner controls. Returns `bytes4(0)` otherwise.
    ///
    ///      Decoding the owner path is strict: a `signature` that is not a valid
    ///      `abi.encode(GPv2Order, ownerSig)` reverts instead of returning `bytes4(0)`. Either
    ///      way the order is rejected, since the settlement only accepts the magic value. A
    ///      well-formed payload carrying a malformed `ownerSig` does not revert and returns
    ///      `bytes4(0)`.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view override returns (bytes4) {
        address executor = _state().trustedExecutor;
        if (executor.code.length != 0) {
            return IERC1271(executor).isValidSignature(executorApprovalHash(hash), signature);
        }

        // No executor contract configured: verify the owner's signature over the full order.
        (LibCowOrder.Data memory order, bytes memory ownerSignature) = abi.decode(signature, (LibCowOrder.Data, bytes));

        // The provided order must be exactly the order CoW is settling...
        if (LibCowOrder.hash(order, cowDomainSeparator()) != hash) {
            return bytes4(0);
        }

        // ...and the owner must have signed that same order under THIS shed's domain separator.
        // `tryRecover` returns address(0) for malformed signatures (never reverts).
        address recovered = ECDSA.tryRecover(orderSignedHash(order), ownerSignature);
        if (recovered != address(0) && recovered == _admin()) {
            return LibAuthenticatedHooks.MAGIC_VALUE_1271;
        }
        return bytes4(0);
    }

    /// @notice The digest the trusted executor must approve for this shed to sign `hash`.
    /// @dev `hash` wrapped in this shed's EIP-712 domain, which commits to the chain and to this
    ///      shed's address. An approval is therefore valid for one shed only, whatever the
    ///      executor's own policy is. Exposed so executors and integrations can compute it.
    /// @param hash The digest the shed is asked to sign, e.g. a CoW order digest.
    function executorApprovalHash(bytes32 hash) public view returns (bytes32) {
        bytes32 structHash = keccak256(abi.encode(EXECUTOR_APPROVAL_TYPE_HASH, hash));
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
    }

    /// @notice The GPv2 domain separator that CoW order digests are computed under.
    /// @dev Read from the settlement contract itself rather than rebuilt here, so it cannot
    ///      drift from the one orders are actually settled under.
    function cowDomainSeparator() public view returns (bytes32) {
        return COW_SETTLEMENT.domainSeparator();
    }

    /// @notice The digest the owner signs to authorize `order` for this shed via EIP-1271: the
    ///         CoW order hashed under the shed's own domain separator (reusing `LibCowOrder`'s
    ///         canonical GPv2 `Order` type). Exposed so integrations can build the signature
    ///         off-chain.
    /// @param order The GPv2 order the owner is authorizing.
    function orderSignedHash(LibCowOrder.Data memory order) public view returns (bytes32) {
        return LibCowOrder.hash(order, domainSeparator());
    }
}
