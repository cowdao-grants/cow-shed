// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.25;

/// @title ICOWShedSetup
/// @notice Callback invoked by `COWShedExecutorFactory` immediately after a shed is deployed and
///         initialized, to perform one-time setup (register the shed with a manager, deploy/kick
///         the trusted executor, ...) in the same transaction as the deployment.
/// @dev The factory commits `(setupTarget, setupData)` into the shed's CREATE2 address and then
///      calls `setup(shed, owner, setupData)` on the target. The `shed` address is supplied at
///      call time on purpose: it cannot be embedded in `setupData`, since `setupData` is committed
///      into that very address (a circular dependency). The target is typically the shed's trusted
///      executor, which - being trusted - can act as the shed via `trustedExecuteHooks`.
///
///      The factory calls `setup` exactly once per shed, when it deploys it. The factory cannot
///      stop anyone else from calling the target, so the target has to protect itself:
///      - Only the factory. `setup` must reject callers other than the factory it trusts.
///        Otherwise anyone can call it directly with a `shed`, `owner` and `setupData` of their
///        choice, at any time.
///      - Once per shed. A call from the factory is already unique per shed, since the factory
///        only calls on first deployment. A target that also relies on this elsewhere should
///        record the sheds it has set up rather than assume it.
///      - `owner` gave no consent. Anyone can ask the factory to deploy a shed for any owner
///        with any setup data. A call from the factory proves that `shed` was deployed for
///        `owner` with exactly this `setupData`, and nothing about who asked for it. The target
///        must not let the call move or approve anything that is not the shed's own.
interface ICOWShedSetup {
    /// @param shed      The freshly deployed shed proxy.
    /// @param owner     The shed owner/admin.
    /// @param setupData Arbitrary data committed into the shed address (e.g. a leverage intent).
    function setup(address shed, address owner, bytes calldata setupData) external;
}
