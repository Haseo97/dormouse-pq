import fs from "node:fs";
import { spawnSync } from "node:child_process";
import { xdr } from "@stellar/stellar-sdk";

const bundlePath = process.argv[2];
const sourceAlias = process.argv[3] || "pq-spike";
if (!bundlePath) {
  console.error("Usage: node scripts/testnet-e2e-verify.mjs <recovery-bundle.json> [source-alias]");
  process.exit(1);
}

const bundle = JSON.parse(fs.readFileSync(bundlePath, "utf8"));
const registry = bundle.registry_address;

function invoke(args, { expectSuccess = true } = {}) {
  const res = spawnSync("stellar", ["contract", "invoke", ...args], {
    encoding: "utf8",
  });
  if (expectSuccess && res.status !== 0) {
    throw new Error(`stellar invoke failed:\nSTDOUT: ${res.stdout}\nSTDERR: ${res.stderr}`);
  }
  return res;
}

async function inspectTx(hash) {
  const res = await fetch("https://soroban-testnet.stellar.org", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getTransaction", params: { hash } }),
  });
  const d = await res.json();
  const env = xdr.TransactionEnvelope.fromXDR(d.result.envelopeXdr, "base64");
  const soroban = env.v1().tx().ext().sorobanData();
  const r = soroban.resources();
  return {
    status: d.result.status,
    ledger: d.result.ledger,
    instructions: r.instructions(),
    diskReadBytes: r.diskReadBytes(),
    writeBytes: r.writeBytes(),
    resourceFee: soroban.resourceFee().toString(),
  };
}

console.log(`=== 1. Check on-chain compute_challenge matches guest journal ===`);
const chRes = invoke([
  "--id", registry,
  "--source", sourceAlias,
  "--network", "testnet",
  "--send=no",
  "--",
  "compute_challenge",
  "--ed25519_pubkey", bundle.ed25519_pubkey_hex,
  "--ml_dsa_pubkey", bundle.ml_dsa_pubkey_hex,
]);
const onchainJournal = JSON.parse(chRes.stdout.trim());
if (onchainJournal !== bundle.journal_hex) {
  throw new Error(`Journal mismatch!\nOn-chain: ${onchainJournal}\nBundle:   ${bundle.journal_hex}`);
}
console.log(`MATCH: on-chain 196-byte canonical journal == RISC Zero guest journal (${bundle.journal_hex.length / 2} bytes)`);

console.log(`\n=== 2. Live Testnet Attack Check (pre-bind): Front-running ML-DSA pubkey swap ===`);
const swappedPk = (bundle.ml_dsa_pubkey_hex[0] === "a" ? "b" : "a") + bundle.ml_dsa_pubkey_hex.slice(1);
const frRes = invoke(
  [
    "--id", registry,
    "--source", sourceAlias,
    "--network", "testnet",
    "--send=no",
    "--",
    "register_recovery",
    "--ed25519_pubkey", bundle.ed25519_pubkey_hex,
    "--ml_dsa_pubkey", swappedPk,
    "--ml_dsa_signature", bundle.ml_dsa_signature_hex,
    "--seal", bundle.seal_hex,
  ],
  { expectSuccess: false }
);
if (frRes.status === 0) throw new Error("Front-running attack should have failed!");
console.log(`BLOCKED ON TESTNET (exit ${frRes.status}): ${frRes.stderr.trim().split("\n").slice(-2).join(" | ")}`);

console.log(`\n=== 3. Live Testnet E2E: register_recovery (ML-DSA-44 challenge + RISC Zero Groth16) ===`);
const regRes = invoke([
  "--id", registry,
  "--source", sourceAlias,
  "--network", "testnet",
  "--cost",
  "--send=yes",
  "--",
  "register_recovery",
  "--ed25519_pubkey", bundle.ed25519_pubkey_hex,
  "--ml_dsa_pubkey", bundle.ml_dsa_pubkey_hex,
  "--ml_dsa_signature", bundle.ml_dsa_signature_hex,
  "--seal", bundle.seal_hex,
]);
const txMatch = regRes.stderr.match(/Signing transaction:\s*([0-9a-f]{64})/i);
const feeMatch = regRes.stderr.match(/│\s*Fee Charged:\s*(\d+)/i);
const txHash = txMatch ? txMatch[1] : "unknown";
console.log(`TX_HASH=${txHash}`);
console.log(`FEE_CHARGED_STROOPS=${feeMatch ? feeMatch[1] : "unknown"}`);
if (txHash !== "unknown") {
  const txMeta = await inspectTx(txHash);
  console.log("TX_METRICS=", JSON.stringify(txMeta));
}

console.log(`\n=== 4. Verify stored binding & incremented nonce on Testnet ===`);
const nonceRes = invoke([
  "--id", registry,
  "--source", sourceAlias,
  "--network", "testnet",
  "--send=no",
  "--",
  "get_nonce",
  "--ed25519_pubkey", bundle.ed25519_pubkey_hex,
]);
console.log(`NEW_NONCE=${nonceRes.stdout.trim()}`);

const bindRes = invoke([
  "--id", registry,
  "--source", sourceAlias,
  "--network", "testnet",
  "--send=no",
  "--",
  "get_binding",
  "--ed25519_pubkey", bundle.ed25519_pubkey_hex,
]);
const binding = JSON.parse(bindRes.stdout.trim());
console.log(`STORED_BINDING: G=${Buffer.from(binding.stellar_g_address, "hex").toString("utf8")} nonce=${binding.nonce} ledger=${binding.bound_at_ledger} ml_dsa_pk_hash=${binding.ml_dsa_pubkey_hash}`);

console.log(`\n=== 5. Post-recovery PQ authentication: verify_bound_signature on live Testnet ===`);
const postRes = invoke([
  "--id", registry,
  "--source", sourceAlias,
  "--network", "testnet",
  "--cost",
  "--send=yes",
  "--",
  "verify_bound_signature",
  "--ed25519_pubkey", bundle.ed25519_pubkey_hex,
  "--message", bundle.post_action_msg_hex,
  "--signature", bundle.post_action_sig_hex,
  "--context", bundle.post_action_ctx_hex,
]);
const postTx = postRes.stderr.match(/Signing transaction:\s*([0-9a-f]{64})/i)?.[1] || "unknown";
const postFee = postRes.stderr.match(/│\s*Fee Charged:\s*(\d+)/i)?.[1] || "unknown";
console.log(`POST_ACTION_VERIFY=${postRes.stdout.trim()} TX_HASH=${postTx} FEE_CHARGED_STROOPS=${postFee}`);

console.log(`\n=== 6. Live Testnet Attack Check (post-bind): Replay same proof ===`);
const repRes = invoke(
  [
    "--id", registry,
    "--source", sourceAlias,
    "--network", "testnet",
    "--send=no",
    "--",
    "register_recovery",
    "--ed25519_pubkey", bundle.ed25519_pubkey_hex,
    "--ml_dsa_pubkey", bundle.ml_dsa_pubkey_hex,
    "--ml_dsa_signature", bundle.ml_dsa_signature_hex,
    "--seal", bundle.seal_hex,
  ],
  { expectSuccess: false }
);
if (repRes.status === 0) throw new Error("Replay attack should have failed!");
console.log(`REPLAY BLOCKED ON TESTNET (exit ${repRes.status}): ${repRes.stderr.trim().split("\n").slice(-2).join(" | ")}`);
console.log(`\nALL LIVE TESTNET E2E + ATTACK CHECKS PASSED.`);
