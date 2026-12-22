// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.25;

import {COWShed} from "./COWShed.sol";
import {IERC1271} from "./IERC1271.sol";

/// @title COWShedWithExecutorSigner
/// @notice A COWShed variant that is itself an EIP-1271 signer, delegating order
///         signature validity to the shed's trusted executor.
/// @dev Intended for setups where a manager/wrapper contract (the trusted executor)
///      drives the shed and decides which digests the shed will "sign" on-chain
///      (e.g. by blessing a digest in transient storage), without the owner having
///      to sign every order. The executor implements the full policy; the shed only
///      binds the request to itself and forwards it.
contract COWShedWithExecutorSigner is COWShed, IERC1271 {
    /// @dev EIP-712 type of the message the executor is asked to approve.
    bytes32 internal constant EXECUTOR_APPROVAL_TYPE_HASH = keccak256("ExecutorApproval(bytes32 hash)");

    /// @inheritdoc IERC1271
    /// @dev Asks the trusted executor's `isValidSignature` about `executorApprovalHash(hash)`,
    ///      not about `hash` itself. An order digest does not include the order's owner, so one
    ///      executor serving several sheds would otherwise approve the same order for all of
    ///      them at once. See `executorApprovalHash`.
    ///
    ///      Fails closed (returns `bytes4(0)`) when the executor is unset or an EOA, since an
    ///      EOA cannot implement EIP-1271. The executor may implement any policy it likes,
    ///      including an owner-signature fallback.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view override returns (bytes4) {
        address executor = _state().trustedExecutor;
        if (executor.code.length == 0) {
            return bytes4(0);
        }
        return IERC1271(executor).isValidSignature(executorApprovalHash(hash), signature);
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
}
