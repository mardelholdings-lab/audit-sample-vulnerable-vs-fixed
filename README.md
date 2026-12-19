# Audit Sample — Vulnerable vs. Fixed Vault

A portfolio-grade **smart contract security audit sample**: one intentionally
vulnerable ETH vault, working exploit contracts for every flaw, a professional
audit report, and a remediated version of the same vault — with an executable
test suite that proves each exploit **succeeds against the vulnerable contract
and fails against the fixed one**.

> ⚠️ **Educational material only.** `VulnerableVault.sol` is vulnerable **on
> purpose** — every flaw is deliberate and labeled in the source. Neither
> contract is audited production code, and neither should ever hold real
> funds. Do not deploy the vulnerable contract anywhere, including testnets
> with any value attached.

## What's inside

| File | What it is |
|---|---|
| `contracts/VulnerableVault.sol` | ETH staking/vault contract with 4 classic, clearly-present flaws |
| `contracts/Attacker.sol` | Exploit PoCs: `ReentrancyAttacker` (F-01) and `PhishingAttacker` (F-04); F-02/F-03 are exploited by direct calls in the tests |
| `contracts/FixedVault.sol` | The same vault, same interface, all four flaws fixed |
| `AUDIT-REPORT.md` | The sample audit: scope, methodology, findings table, per-finding PoC summaries and remediations |
| `test/run-tests.js` | Executable proof — compiles with solc 0.8.20, deploys to local Ganache, runs 27 checks |
| `TEST-REPORT.md` | The recorded test result |

## The four findings

| ID | Severity | Flaw | Fix |
|---|---|---|---|
| F-01 | Critical | **Reentrancy** — `withdraw()` sends ETH before clearing the balance (DAO pattern) | Checks-effects-interactions + reentrancy guard |
| F-02 | Critical | **Broken deposit accounting** — `deposit(amount)` credits the claimed amount, ignoring `msg.value` | Credit tied to `msg.value`; mismatches revert |
| F-03 | High | **Missing access control** — anyone can call `sweepBonusPool()` and take the fee pool | `onlyOwner` (msg.sender) |
| F-04 | High | **`tx.origin` authorization** — `adminRescue()` can be triggered through a phishing contract while the owner is `tx.origin` | Authorize on `msg.sender`, never `tx.origin` |

## Run the proofs

```bash
npm install
npm test
```

Expected result: **27 passed, 0 failed** — exploits drain the vulnerable
vault (10 ETH taken for a 1 ETH stake; a 5 ETH credit created from 0 wei; a
2 ETH pool swept by a stranger; 3 ETH phished via `tx.origin`), and every
one of them is blocked on the fixed vault while honest deposit / withdraw /
sweep / rescue flows keep working.

## Honest limitations

- Sample scope: one small ETH-only vault, four textbook weakness classes.
  Real audits cover larger surfaces (upgradeability, oracle manipulation,
  MEV, cross-contract interactions, economic attacks) and use additional
  tooling (fuzzing, invariant testing, static analysis).
- `FixedVault` is a remediation *demonstration*, not production code: a real
  deployment would still need an independent audit, multisig ownership, and
  a timelock on administrative functions.

## Author

Mardel Holdings — Solidity / smart-contract security portfolio.
Part of a public portfolio series; see the profile for companion contract
packs and other builds.
