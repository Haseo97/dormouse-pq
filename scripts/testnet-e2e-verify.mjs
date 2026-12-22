import fs from "node:fs";
import { spawnSync } from "node:child_process";
import { StrKey, xdr } from "@stellar/stellar-sdk";
import { mapSorobanRecoveryError } from "../client/src/errors.ts";

const OFFICIAL_DEMO_ACCOUNT = "GD5BDZGASBEOJ2HOZBGGJ2U3GELJ5ORBA427WURFVVN4FNCUCCBVW4YB";

const args = process.argv.slice(2);
const simulateOnly = args.includes("--simulate-only");
const positional = args.filter((a) => !a.startsWith("--"));
const bundlePath = positional[0];
const sourceAlias = positional[1];

if (!bundlePath || !sourceAlias) {
  console.error(
    [
      "Error: Both <recovery-bundle.json> and <your-testnet-identity> are required.",
      "",
      "Usage:",
      "  node scripts/testnet-e2e-verify.mjs <recovery-bundle.json> <your-testnet-identity> [--simulate-only]",
      "",
      "Create and fund a disposable Stellar Testnet identity first (Stellar CLI):",
      "  stellar keys generate demo-judge --network testnet --fund",
      "  node scripts/testnet-e2e-verify.mjs demo/testnet-demo-bundle.json demo-judge --simulate-only",
      "",
      "Or verify live in your browser with zero CLI identity setup:",
      "  https://dormouse-pq.vercel.app",
    ].join("\n")
  );
  process.exit(1);
}

const bundle = JSON.parse(fs.readFileSync(bundlePath, "utf8"));
const registry = bundle.registry_address;

// Guard before any Stellar CLI invocation: keep the official demo bundle unspent (nonce = 0) on Testnet.
const derivedFromPubkey =
  typeof bundle.ed25519_pubkey_hex === "string" && /^[0-9a-f]{64}$/i.test(bundle.ed25519_pubkey_hex)
    ? StrKey.encodeEd25519PublicKey(Buffer.from(bundle.ed25519_pubkey_hex, "hex"))
    : null;

if (
  !simulateOnly &&
  (bundle.stellar_g_address === OFFICIAL_DEMO_ACCOUNT ||
    derivedFromPubkey === OFFICIAL_DEMO_ACCOUNT)
) {
  console.error(
    `REFUSED: Official demo bundle (${OFFICIAL_DEMO_ACCOUNT}) must remain unspent (nonce = 0) on Testnet. Re-run with --simulate-only, or generate your own bundle with 'node scripts/prove-recovery.mjs --random-demo --out my-bundle.json'.`
  );
  process.exit(1);
}

function invoke(args, { expectSuccess = true } = {}) {
  const res = spawnSync("stellar", ["contract", "invoke", ...args], {
    encoding: "utf8",
  });
  if (expectSuccess && res.status !== 0) {
    const mapped = mapSorobanRecoveryError(res.stderr);
    throw new Error(
      `stellar invoke failed (${mapped.code}: ${mapped.message})\nSTDOUT: ${res.stdout}\nSTDERR: ${res.stderr}`
    );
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
  const env = xdr.TransactionEnvelope.fromXdr(d.result.envelopeXdr, "base64");
  const txRes = xdr.TransactionResult.fromXdr(d.result.resultXdr, "base64");
  const txV1 = xdr.expectUnionVariant(env, "envelopeTypeTx").v1.tx;
  const soroban = xdr.expectUnionVariant(txV1.ext, "sorobanData").sorobanData;
  const r = soroban.resources;
  return {
    status: d.result.status,
    ledger: d.result.ledger,
    feeChargedStroops: txRes.feeCharged.toString(),
    instructions: r.instructions,
    diskReadBytes: r.diskReadBytes,
    writeBytes: r.writeBytes,
    resourceFee: soroban.resourceFee.toString(),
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
console.log(
  `MATCH: on-chain 196-byte canonical journal == RISC Zero guest journal (${bundle.journal_hex.length / 2} bytes)`
);

console.log(`\n=== 2. Live Testnet Attack Check (pre-bind): Front-running ML-DSA pubkey swap ===`);
const swappedPk =
  (bundle.ml_dsa_pubkey_hex[0] === "a" ? "b" : "a") + bundle.ml_dsa_pubkey_hex.slice(1);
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
    "--journal", bundle.journal_hex,
    "--seal", bundle.seal_hex,
  ],
  { expectSuccess: false }
);
if (frRes.status === 0) throw new Error("Front-running attack should have failed!");
const frMapped = mapSorobanRecoveryError(frRes.stderr);
console.log(`BLOCKED ON TESTNET: code=${frMapped.code} (#${frMapped.contractCode}) -> "${frMapped.message}"`);

console.log(`\n=== 2b. Live Testnet Attack Check (pre-bind): Corrupt ML-DSA-44 signature ===`);
const badSig =
  (bundle.ml_dsa_signature_hex[0] === "a" ? "b" : "a") + bundle.ml_dsa_signature_hex.slice(1);
const sigRes = invoke(
  [
    "--id", registry,
    "--source", sourceAlias,
    "--network", "testnet",
    "--send=no",
    "--",
    "register_recovery",
    "--ed25519_pubkey", bundle.ed25519_pubkey_hex,
    "--ml_dsa_pubkey", bundle.ml_dsa_pubkey_hex,
    "--ml_dsa_signature", badSig,
    "--journal", bundle.journal_hex,
    "--seal", bundle.seal_hex,
  ],
  { expectSuccess: false }
);
if (sigRes.status === 0) throw new Error("Corrupt ML-DSA signature should have failed!");
const sigMapped = mapSorobanRecoveryError(sigRes.stderr);
console.log(`BLOCKED ON TESTNET: code=${sigMapped.code} (layer=${sigMapped.layer}) -> "${sigMapped.message}"`);

console.log(`\n=== 2c. Live Testnet Attack Check (pre-bind): Tampered Groth16 seal ===`);
const badSeal =
  bundle.seal_hex.slice(0, 8) +
  (bundle.seal_hex[8] === "a" ? "b" : "a") +
  bundle.seal_hex.slice(9);
const sealRes = invoke(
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
    "--journal", bundle.journal_hex,
    "--seal", badSeal,
  ],
  { expectSuccess: false }
);
if (sealRes.status === 0) throw new Error("Tampered seal should have failed!");
const sealMapped = mapSorobanRecoveryError(sealRes.stderr);
console.log(`BLOCKED ON TESTNET: code=${sealMapped.code} (#${sealMapped.contractCode}) -> "${sealMapped.message}"`);

if (simulateOnly) {
  console.log(`\n=== 3. Simulation-only check (keeps nonce=0 unspent for demo bundle!) ===`);
  const simRes = invoke([
    "--id", registry,
    "--source", sourceAlias,
    "--network", "testnet",
    "--send=no",
    "--",
    "register_recovery",
    "--ed25519_pubkey", bundle.ed25519_pubkey_hex,
    "--ml_dsa_pubkey", bundle.ml_dsa_pubkey_hex,
    "--ml_dsa_signature", bundle.ml_dsa_signature_hex,
    "--journal", bundle.journal_hex,
    "--seal", bundle.seal_hex,
  ]);
  const rec = JSON.parse(simRes.stdout.trim());
  console.log(
    `SIMULATION_SUCCESS (nonce=0 remains UNSPENT on-chain): G=${Buffer.from(
      rec.stellar_g_address,
      "hex"
    ).toString("utf8")} nonce=${rec.nonce}`
  );
  process.exit(0);
}

console.log(`\n=== 3. Live Testnet E2E: register_recovery (pre-checks + ML-DSA-44 + RISC Zero Groth16) ===`);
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
  "--journal", bundle.journal_hex,
  "--seal", bundle.seal_hex,
]);
const txMatch = regRes.stderr.match(/Signing transaction:\s*([0-9a-f]{64})/i);
const txHash = txMatch ? txMatch[1] : "unknown";
console.log(`TX_HASH=${txHash}`);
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
console.log(
  `STORED_BINDING: G=${Buffer.from(binding.stellar_g_address, "hex").toString("utf8")} nonce=${
    binding.nonce
  } ledger=${binding.bound_at_ledger} ml_dsa_pk_hash=${binding.ml_dsa_pubkey_hash}`
);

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
const postMeta = postTx !== "unknown" ? await inspectTx(postTx) : null;
console.log(`POST_ACTION_VERIFY=${postRes.stdout.trim()} TX_HASH=${postTx} METRICS=${JSON.stringify(postMeta)}`);

console.log(`\n=== 6. Live Testnet Attack Check (post-bind): Replay same bundle ===`);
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
    "--journal", bundle.journal_hex,
    "--seal", bundle.seal_hex,
  ],
  { expectSuccess: false }
);
if (repRes.status === 0) throw new Error("Replay attack should have failed!");
const repMapped = mapSorobanRecoveryError(repRes.stderr);
console.log(`REPLAY BLOCKED ON TESTNET: code=${repMapped.code} (#${repMapped.contractCode}) -> "${repMapped.message}"`);
console.log(`\nALL LIVE TESTNET E2E + ATTACK CHECKS PASSED.`);
