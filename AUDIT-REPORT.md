# Sample Security Audit Report — VulnerableVault

**Project:** audit-sample-vulnerable-vs-fixed (portfolio sample)
**Auditor:** Mardel Holdings — Smart Contract Security
**Date:** December 19, 2026
**Compiler:** Solidity 0.8.20
**Status:** Final — all findings remediated in `FixedVault.sol` and verified by executable proofs of concept

> **Important:** This is a *sample* audit produced for portfolio and educational
> purposes. `VulnerableVault.sol` was written to be vulnerable on purpose; every
> flaw below is deliberate, labeled in the source, and demonstrated by a working
> exploit. It is not an audit of any production system, and neither contract in
> this repository should be deployed with real funds.

---

## 1. Scope

| File | Description |
|---|---|
| `contracts/VulnerableVault.sol` | ETH vault under review: user deposits/withdrawals, a fee/bonus pool with an owner sweep, and an owner emergency-rescue function |
| `contracts/FixedVault.sol` | Remediated version of the same vault (identical external interface) |
| `contracts/Attacker.sol` | Proof-of-concept exploit contracts (reviewed as test artifacts, not deliverables) |

In scope: all external/public functions, ETH flows, access control, and
accounting invariants of the vault. Out of scope: front-end code, deployment
infrastructure, and any token other than native ETH (the vault is ETH-only).

## 2. Methodology

1. **Manual line-by-line review** of the vault against the standard weakness
   classes (SWC registry): reentrancy (SWC-107), unprotected value withdrawal /
   missing access control (SWC-105), tx.origin authorization (SWC-115), and
   accounting/validation errors on payable entry points.
2. **Invariant analysis** — the vault's core invariant is
   `sum(balances) + bonusPool <= address(this).balance`, with equality expected
   absent forced ETH transfers. Each finding below breaks or bypasses it.
3. **Executable proofs of concept** — every finding was confirmed with a
   working exploit against a local chain (Ganache, ethers v6) before being
   reported, and re-run against the fixed contract to confirm remediation.
   See `test/run-tests.js` and `TEST-REPORT.md` (**27/27 checks pass**).

## 3. Summary of Findings

| ID | Severity | Title | Location | Status |
|---|---|---|---|---|
| F-01 | **Critical** | Reentrancy in `withdraw()` drains the vault | `VulnerableVault.sol:38–44` | Fixed |
| F-02 | **Critical** | Deposit accounting credits unbacked balances (arbitrary `amount`, `msg.value` ignored) | `VulnerableVault.sol:25–27` | Fixed |
| F-03 | **High** | Missing access control on `sweepBonusPool()` — anyone can take the fee pool | `VulnerableVault.sol:48–53` | Fixed |
| F-04 | **High** | `tx.origin` used for authorization in `adminRescue()` — phishing drains the vault | `VulnerableVault.sol:59–64` | Fixed |

No Medium, Low, or Informational findings are reported in this sample; the
sample intentionally concentrates on the four classes above.

---

## 4. Findings

### F-01 — Critical — Reentrancy in `withdraw()`

**Location:** `contracts/VulnerableVault.sol`, `withdraw()` (lines 38–44)

**Description.** `withdraw()` sends ETH to the caller with a low-level `call`
*before* clearing the caller's recorded balance:

```solidity
(bool ok, ) = msg.sender.call{value: amount}("");
require(ok, "transfer failed");
balances[msg.sender] = 0; // effect applied far too late
```

This violates checks-effects-interactions. A malicious receiver re-enters
`withdraw()` from its `receive()` hook while its balance is still recorded in
full, withdrawing its stake repeatedly until the vault is empty — the pattern
behind the 2016 DAO exploit.

**Impact.** Total loss of all user deposits. Any depositor can be drained by
any other depositor who stakes a small amount through an attack contract.

**Proof of concept.** `ReentrancyAttacker` (`contracts/Attacker.sol`):
deposits 1 ETH into a vault holding 9 ETH of victim funds and re-enters on
every receive. Result: the attacker contract holds **10 ETH**, the vault holds
**0 ETH**, while the victim's recorded balance still reads 9 ETH — claims on
funds that no longer exist.

**Recommendation.** Apply effects before interactions (zero the balance
before the external call) and add a reentrancy guard as defense in depth.

**Remediation.** `FixedVault.withdraw()` zeroes the balance before the call
and is `nonReentrant`. Verified: the same attacker recovers only its own
1 ETH stake; the victim's 9 ETH is untouched.

---

### F-02 — Critical — Unbacked deposit credit (broken accounting)

**Location:** `contracts/VulnerableVault.sol`, `deposit(uint256)` (lines 25–27)

**Description.** `deposit()` credits the caller with the `amount` argument
without ever comparing it to `msg.value`:

```solidity
function deposit(uint256 amount) external payable {
    balances[msg.sender] += amount;
}
```

The internal ledger can therefore be inflated arbitrarily at zero cost,
breaking the vault's core invariant (`sum(balances) <= contract balance`).

**Impact.** Total loss of honest deposits. An attacker mints themselves a
credit equal to the vault's balance and withdraws real ETH deposited by
others — no capital, no timing, no special access required.

**Proof of concept.** Against a vault holding a victim's 5 ETH, an attacker
calls `deposit(5 ether)` with **0 wei** attached, is credited 5 ETH, and
calls `withdraw()` to take the victim's real 5 ETH. Vault ends empty.

**Recommendation.** Credit exactly the value received (`balances[msg.sender]
+= msg.value`), or require `amount == msg.value` when an explicit amount
parameter is part of the interface. Reject zero-value deposits.

**Remediation.** `FixedVault.deposit()` requires `amount == msg.value` and
`amount > 0`. Verified: mismatched and zero deposits revert; no credit is
issued.

---

### F-03 — High — Missing access control on `sweepBonusPool()`

**Location:** `contracts/VulnerableVault.sol`, `sweepBonusPool()` (lines 48–53)

**Description.** `sweepBonusPool()` is documented as an owner fee sweep but
has no authorization check of any kind. Any externally owned account or
contract can call it and receive the entire bonus pool.

**Impact.** Direct theft of accumulated protocol fees/rewards by the first
caller to notice. Loss is capped at the pool balance (user deposits are not
directly reachable through this function), hence High rather than Critical.

**Proof of concept.** Owner funds the pool with 2 ETH; a random unrelated
account calls `sweepBonusPool()` and receives the full 2 ETH.

**Recommendation.** Restrict privileged functions with an `onlyOwner` check
based on `msg.sender` (in production, an audited access-control library and
a multisig owner).

**Remediation.** `FixedVault.sweepBonusPool()` is `onlyOwner` and
`nonReentrant`. Verified: non-owner calls revert and the pool stays intact;
the owner's sweep succeeds.

---

### F-04 — High — `tx.origin` authorization in `adminRescue()`

**Location:** `contracts/VulnerableVault.sol`, `adminRescue(address)` (lines 59–64)

**Description.** The emergency function that can move the vault's *entire*
balance authorizes with `require(tx.origin == owner)`. `tx.origin` is the
externally owned account that started the transaction — it remains the owner
even when the immediate caller (`msg.sender`) is an attacker's contract.
Authorization must be based on `msg.sender`, never `tx.origin` (SWC-115).

**Impact.** Phishing-based total drain. If the owner is lured into calling
any attacker contract (a fake "claim your airdrop" page is enough), that
contract can call `adminRescue()` inside the same transaction and pass the
check, emptying the vault to an address of the attacker's choice. Severity
is High rather than Critical because exploitation requires one owner
interaction; the blast radius, however, is the full vault balance.

**Proof of concept.** `PhishingAttacker.claimAirdrop()` calls
`vault.adminRescue(thief)`. When the *owner* is tricked into calling it, the
vault's 3 ETH of user deposits is transferred to the thief and the vault is
left empty.

**Recommendation.** Authorize on `msg.sender` (`onlyOwner`). For a function
this powerful, production systems should additionally require a multisig and
a timelock so a single compromised or deceived key cannot move funds
instantly.

**Remediation.** `FixedVault.adminRescue()` is `onlyOwner` (msg.sender-based)
and `nonReentrant`. Verified: the identical phishing call reverts with the
funds intact, while the owner calling `adminRescue()` directly still works.

---

## 5. Conclusion

All four findings were confirmed with executable exploits and remediated in
`FixedVault.sol`, which preserves the original external interface. The test
suite demonstrates both directions: **every exploit succeeds against the
vulnerable contract and fails against the fixed contract**, and the honest
deposit/withdraw/sweep/rescue flows work as intended (**27/27 checks pass** —
see `TEST-REPORT.md`).

Even the fixed contract in this repository is a teaching artifact, not
production code: before any real deployment, obtain an independent audit,
place owner keys in a multisig, and put administrative actions behind a
timelock.
