# Test Report — audit-sample-vulnerable-vs-fixed

**Date:** December 19, 2026
**Toolchain:** solc 0.8.20 · Ganache (local chain) · ethers v6 · Node
**Command:** `npm install && npm test` (`node test/run-tests.js`)
**Result: 27 passed, 0 failed** ✅

## What was proven

### VulnerableVault — every exploit SUCCEEDS (10 checks)
- **F-01 Reentrancy:** attacker staked 1 ETH and drained the whole vault —
  attacker contract ended with **10 ETH**, vault at **0 ETH**, victim's
  recorded 9 ETH balance left as an unpayable claim.
- **F-02 Broken deposit accounting:** a `deposit(5 ETH)` call with **0 wei**
  sent was credited in full; the attacker then withdrew the victim's real
  5 ETH, emptying the vault.
- **F-03 Missing access control:** a random non-owner account swept the
  **2 ETH** bonus pool; pool balance went to zero.
- **F-04 tx.origin phishing:** the owner was lured into calling the phishing
  contract's `claimAirdrop()`; `adminRescue()` passed its `tx.origin` check
  and sent the vault's **3 ETH** to the thief.

### FixedVault — every exploit FAILS, honest flows WORK (17 checks)
- **F-01:** the same reentrancy attacker recovered **only its own 1 ETH
  stake**; the victim's 9 ETH remained in the vault.
- **F-02:** deposits with mismatched `amount`/`msg.value` revert (claimed
  5 ETH / sent 0; zero deposit; claimed 1 ETH / sent 2 ETH); no credit issued.
- **F-03:** non-owner sweep reverts and the pool stays intact; the owner's
  sweep succeeds and pays out the full 2 ETH.
- **F-04:** the identical phishing call reverts (`msg.sender` is the phishing
  contract, not the owner); vault funds intact; the owner calling
  `adminRescue()` directly still works.
- **Normal flow:** deposit credits exactly the amount sent; withdraw returns
  the full balance and clears the ledger; repeat/empty withdraws revert.

## Raw result line

```
RESULT: 27 passed, 0 failed
```
