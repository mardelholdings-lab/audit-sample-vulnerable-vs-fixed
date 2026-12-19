// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title FixedVault — the remediated version of VulnerableVault.
/// @notice Same external interface, with every finding from AUDIT-REPORT.md fixed:
///           F-01  withdraw() follows checks-effects-interactions AND is
///                 protected by a reentrancy guard (defense in depth).
///           F-02  deposit() credits exactly msg.value; a claimed `amount`
///                 that does not match the value sent reverts.
///           F-03  sweepBonusPool() is restricted with onlyOwner (msg.sender).
///           F-04  adminRescue() authorizes on msg.sender (onlyOwner), never
///                 tx.origin, so a phishing intermediary cannot impersonate
///                 the owner.
contract FixedVault {
    address public owner;
    mapping(address => uint256) public balances;
    uint256 public bonusPool;

    bool private _locked;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    modifier nonReentrant() {
        require(!_locked, "reentrant call");
        _locked = true;
        _;
        _locked = false;
    }

    constructor() {
        owner = msg.sender;
    }

    /// @notice FIX F-02: credit is tied to the value actually received.
    function deposit(uint256 amount) external payable {
        require(amount > 0, "zero deposit");
        require(amount == msg.value, "amount must equal msg.value");
        balances[msg.sender] += amount;
    }

    /// @notice Anyone may fund the bonus pool (e.g. protocol fees accrue here).
    function fundBonusPool() external payable {
        bonusPool += msg.value;
    }

    /// @notice FIX F-01: state is updated BEFORE the external call, and the
    ///         function is non-reentrant, so a receiver hook cannot re-enter.
    function withdraw() external nonReentrant {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "nothing to withdraw");
        balances[msg.sender] = 0; // effect first
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");
    }

    /// @notice FIX F-03: only the owner can sweep the bonus pool.
    function sweepBonusPool() external onlyOwner nonReentrant {
        uint256 amount = bonusPool;
        bonusPool = 0;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");
    }

    /// @notice FIX F-04: authorization uses msg.sender. An intermediary
    ///         contract calling this function is not the owner and reverts.
    ///         (In production this power should additionally sit behind a
    ///         multisig and a timelock — see AUDIT-REPORT.md.)
    function adminRescue(address payable to) external onlyOwner nonReentrant {
        (bool ok, ) = to.call{value: address(this).balance}("");
        require(ok, "transfer failed");
    }
}
