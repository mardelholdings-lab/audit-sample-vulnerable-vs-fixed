// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title VulnerableVault — INTENTIONALLY VULNERABLE. DO NOT USE IN PRODUCTION.
/// @notice Educational audit sample. This contract deliberately contains four
///         classic smart-contract flaws so they can be exploited in tests and
///         compared against FixedVault.sol:
///           F-01  Reentrancy in withdraw() (interaction before effect)
///           F-02  Broken deposit accounting (credits `amount`, ignores msg.value)
///           F-03  Missing access control on sweepBonusPool()
///           F-04  tx.origin used for authorization in adminRescue()
contract VulnerableVault {
    address public owner;
    mapping(address => uint256) public balances;
    uint256 public bonusPool;

    constructor() {
        owner = msg.sender;
    }

    /// @notice FLAW F-02: the credited amount is whatever the caller CLAIMS to
    ///         have deposited. `amount` is never checked against `msg.value`,
    ///         so an attacker can credit themselves any balance for free and
    ///         then withdraw real funds deposited by honest users.
    function deposit(uint256 amount) external payable {
        balances[msg.sender] += amount;
    }

    /// @notice Anyone may fund the bonus pool (e.g. protocol fees accrue here).
    function fundBonusPool() external payable {
        bonusPool += msg.value;
    }

    /// @notice FLAW F-01: the external call happens BEFORE the balance is
    ///         cleared. A malicious receiver re-enters withdraw() from its
    ///         receive() hook while its recorded balance is still intact and
    ///         drains the vault one stake at a time (the DAO pattern).
    function withdraw() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "nothing to withdraw");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");
        balances[msg.sender] = 0; // effect applied far too late
    }

    /// @notice FLAW F-03: intended as an owner-only fee sweep, but there is no
    ///         access control at all. Anyone can call it and take the pool.
    function sweepBonusPool() external {
        uint256 amount = bonusPool;
        bonusPool = 0;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");
    }

    /// @notice FLAW F-04: authorization is based on tx.origin instead of
    ///         msg.sender. If the owner is tricked into calling ANY attacker
    ///         contract, that contract can call adminRescue() in the same
    ///         transaction — tx.origin is still the owner — and drain the vault.
    function adminRescue(address payable to) external {
        require(tx.origin == owner, "not owner");
        (bool ok, ) = to.call{value: address(this).balance}("");
        require(ok, "transfer failed");
    }
}
