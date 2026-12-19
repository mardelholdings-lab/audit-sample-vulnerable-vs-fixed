// Audit Sample — executable test suite
// Compiles VulnerableVault, FixedVault and the attacker contracts with
// solc 0.8.20, deploys them to a local Ganache chain, and proves:
//   * every exploit SUCCEEDS against VulnerableVault
//   * every exploit FAILS  against FixedVault
//   * normal deposit/withdraw flows work on FixedVault
// Run: npm install && npm test
const fs = require("fs");
const path = require("path");
const solc = require("solc");
const ganache = require("ganache");
const { ethers } = require("ethers");

const ROOT = path.join(__dirname, "..");
let passed = 0, failed = 0;
function check(name, cond) {
  if (cond) { passed++; console.log("  PASS", name); }
  else { failed++; console.log("  FAIL", name); }
}
async function expectRevert(name, promise) {
  try { await promise; check(name + " (reverts)", false); }
  catch { check(name + " (reverts)", true); }
}

function compile() {
  const files = ["VulnerableVault.sol", "FixedVault.sol", "Attacker.sol"];
  const sources = {};
  for (const f of files) sources[f] = { content: fs.readFileSync(path.join(ROOT, "contracts", f), "utf8") };
  const input = { language: "Solidity", sources,
    settings: { outputSelection: { "*": { "*": ["abi", "evm.bytecode"] } } } };
  const out = JSON.parse(solc.compile(JSON.stringify(input)));
  const errors = (out.errors || []).filter(e => e.severity === "error");
  if (errors.length) throw new Error(errors.map(e => e.formattedMessage).join("\n"));
  const artifacts = {};
  for (const f in out.contracts) for (const c in out.contracts[f])
    if (out.contracts[f][c].evm.bytecode.object) artifacts[c] = out.contracts[f][c];
  return artifacts;
}

async function main() {
  const art = compile();
  console.log("Compiled:", Object.keys(art).join(", "));
  const server = ganache.server({ logging: { quiet: true } });
  await server.listen(0);
  const port = server.address().port;
  // cacheTimeout -1: ethers otherwise serves stale getBalance/estimate results
  // against an instant-mining local chain, which breaks balance assertions.
  const provider = new ethers.JsonRpcProvider(`http://127.0.0.1:${port}`, undefined, { cacheTimeout: -1 });
  const [owner, victim, attacker, thief, rando] = await Promise.all(
    [0,1,2,3,4].map(i => provider.getSigner(i)));
  const ETH = n => ethers.parseEther(String(n));
  const bal = async a => BigInt(await provider.send("eth_getBalance",
    [typeof a === "string" ? a : await a.getAddress(), "latest"]));
  // EOA balance delta net of gas: sender pays gas, so allow a small tolerance.
  const gainedAbout = (delta, amount) => delta <= amount && delta > amount - ETH(0.01);

  async function deploy(name, signer, args = []) {
    const f = new ethers.ContractFactory(art[name].abi, art[name].evm.bytecode.object, signer);
    const c = await f.deploy(...args); await c.waitForDeployment(); return c;
  }

  console.log("\n=== VULNERABLE VAULT — every exploit should SUCCEED ===");

  console.log("\nF-01 Reentrancy (VulnerableVault)");
  {
    const vault = await deploy("VulnerableVault", owner);
    await (await vault.connect(victim).deposit(ETH(9), { value: ETH(9) })).wait();
    const atk = await deploy("ReentrancyAttacker", attacker, [await vault.getAddress()]);
    await (await atk.connect(attacker).attack({ value: ETH(1), gasLimit: 3000000 })).wait();
    check("attacker drained the whole vault (10 ETH for a 1 ETH stake)",
      (await bal(await atk.getAddress())) === ETH(10));
    check("vault left empty", (await bal(await vault.getAddress())) === 0n);
    check("victim's 9 ETH is gone from the vault",
      (await vault.balances(await victim.getAddress())) === ETH(9) && (await bal(await vault.getAddress())) === 0n);
  }

  console.log("\nF-02 Broken deposit accounting (VulnerableVault)");
  {
    const vault = await deploy("VulnerableVault", owner);
    await (await vault.connect(victim).deposit(ETH(5), { value: ETH(5) })).wait();
    // Attacker deposits NOTHING but claims a 5 ETH credit.
    await (await vault.connect(attacker).deposit(ETH(5), { value: 0 })).wait();
    check("zero-value deposit still credited 5 ETH",
      (await vault.balances(await attacker.getAddress())) === ETH(5));
    const before = await bal(attacker);
    await (await vault.connect(attacker).withdraw()).wait();
    check("attacker withdrew the victim's real 5 ETH",
      gainedAbout((await bal(attacker)) - before, ETH(5)));
    check("vault drained by fake credit", (await bal(await vault.getAddress())) === 0n);
  }

  console.log("\nF-03 Missing access control on sweep (VulnerableVault)");
  {
    const vault = await deploy("VulnerableVault", owner);
    await (await vault.connect(owner).fundBonusPool({ value: ETH(2) })).wait();
    const before = await bal(rando);
    await (await vault.connect(rando).sweepBonusPool()).wait(); // rando is NOT the owner
    check("random non-owner swept the 2 ETH bonus pool",
      gainedAbout((await bal(rando)) - before, ETH(2)));
    check("bonus pool emptied", (await vault.bonusPool()) === 0n);
  }

  console.log("\nF-04 tx.origin phishing (VulnerableVault)");
  {
    const vault = await deploy("VulnerableVault", owner);
    await (await vault.connect(victim).deposit(ETH(3), { value: ETH(3) })).wait();
    const phish = await deploy("PhishingAttacker", attacker,
      [await vault.getAddress(), await thief.getAddress()]);
    const before = await bal(thief);
    // The OWNER is lured into calling the attacker's "claimAirdrop".
    // tx.origin == owner, so the vault's admin check passes.
    await (await phish.connect(owner).claimAirdrop()).wait();
    check("phishing contract drained the vault to the thief",
      (await bal(thief)) - before === ETH(3));
    check("vault left empty after adminRescue", (await bal(await vault.getAddress())) === 0n);
  }

  console.log("\n=== FIXED VAULT — every exploit should FAIL, honest flows should WORK ===");

  console.log("\nF-01 Reentrancy (FixedVault)");
  {
    const vault = await deploy("FixedVault", owner);
    await (await vault.connect(victim).deposit(ETH(9), { value: ETH(9) })).wait();
    const atk = await deploy("ReentrancyAttacker", attacker, [await vault.getAddress()]);
    await (await atk.connect(attacker).attack({ value: ETH(1), gasLimit: 3000000 })).wait();
    check("attacker got back ONLY its own 1 ETH stake",
      (await bal(await atk.getAddress())) === ETH(1));
    check("victim's 9 ETH untouched in the vault",
      (await bal(await vault.getAddress())) === ETH(9));
  }

  console.log("\nF-02 Deposit accounting (FixedVault)");
  {
    const vault = await deploy("FixedVault", owner);
    await expectRevert("deposit claiming 5 ETH with 0 value sent",
      vault.connect(attacker).deposit(ETH(5), { value: 0 }));
    await expectRevert("zero deposit", vault.connect(attacker).deposit(0, { value: 0 }));
    await expectRevert("deposit amount below value sent",
      vault.connect(attacker).deposit(ETH(1), { value: ETH(2) }));
    check("no credit was issued", (await vault.balances(await attacker.getAddress())) === 0n);
  }

  console.log("\nNormal deposit / withdraw flow (FixedVault)");
  {
    const vault = await deploy("FixedVault", owner);
    await (await vault.connect(victim).deposit(ETH(4), { value: ETH(4) })).wait();
    check("deposit credited exactly 4 ETH",
      (await vault.balances(await victim.getAddress())) === ETH(4));
    const before = await bal(victim);
    await (await vault.connect(victim).withdraw()).wait();
    check("withdraw returned the full 4 ETH",
      gainedAbout((await bal(victim)) - before, ETH(4)));
    check("balance cleared after withdraw",
      (await vault.balances(await victim.getAddress())) === 0n);
    await expectRevert("second withdraw with empty balance", vault.connect(victim).withdraw());
    await expectRevert("withdraw with no deposit at all", vault.connect(rando).withdraw());
  }

  console.log("\nF-03 Sweep access control (FixedVault)");
  {
    const vault = await deploy("FixedVault", owner);
    await (await vault.connect(owner).fundBonusPool({ value: ETH(2) })).wait();
    await expectRevert("non-owner sweep", vault.connect(rando).sweepBonusPool());
    check("bonus pool intact after blocked sweep", (await vault.bonusPool()) === ETH(2));
    const before = await bal(owner);
    await (await vault.connect(owner).sweepBonusPool()).wait();
    check("owner sweep received the 2 ETH pool",
      gainedAbout((await bal(owner)) - before, ETH(2)));
  }

  console.log("\nF-04 tx.origin phishing (FixedVault)");
  {
    const vault = await deploy("FixedVault", owner);
    await (await vault.connect(victim).deposit(ETH(3), { value: ETH(3) })).wait();
    const phish = await deploy("PhishingAttacker", attacker,
      [await vault.getAddress(), await thief.getAddress()]);
    // Owner is lured into the same call — but adminRescue now checks
    // msg.sender (the phishing contract), not tx.origin, so it reverts.
    await expectRevert("owner lured into phishing call", phish.connect(owner).claimAirdrop());
    check("vault funds intact after phishing attempt",
      (await bal(await vault.getAddress())) === ETH(3));
    // The legitimate owner path still works when called directly.
    const before = await bal(thief);
    await (await vault.connect(owner).adminRescue(await thief.getAddress())).wait();
    check("owner calling adminRescue directly still works",
      (await bal(thief)) - before === ETH(3));
  }

  await server.close();
  console.log(`\nRESULT: ${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
}
main().catch(e => { console.error(e); process.exit(1); });
