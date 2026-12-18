import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Networks } from "@stellar/stellar-sdk";
import {
  EXPLORER_TX_BASE,
  PINNED_IMAGE_ID,
  REGISTRY_V2_CONTRACT,
  VERIFIER_V32_CONTRACT,
} from "../src/data/recordedEvidence.ts";
import { buildProofRecord, decodeCanonicalJournal } from "../src/lib/proofRecord.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const demoBundle = JSON.parse(
  fs.readFileSync(path.resolve(__dirname, "../../demo/testnet-demo-bundle.json"), "utf8")
);

test("decodeCanonicalJournal decodes all 196-byte fields accurately", () => {
  const decoded = decodeCanonicalJournal(demoBundle.journal_hex);
  assert.equal(decoded.version, 1);
  assert.equal(decoded.ed25519_pubkey_hex, demoBundle.ed25519_pubkey_hex);
  assert.equal(decoded.stellar_g_address, demoBundle.stellar_g_address);
  assert.equal(decoded.ml_dsa_pubkey_hash_hex, demoBundle.ml_dsa_pubkey_hash_hex);
  assert.equal(decoded.network_id_hex, demoBundle.network_id_hex);
  assert.equal(decoded.registry_id_hex, demoBundle.registry_id_hex);
  assert.equal(decoded.nonce, demoBundle.nonce);
});

test("buildProofRecord builds dormouse-proof-record/1 for Simulate and Submit", () => {
  const journal = decodeCanonicalJournal(demoBundle.journal_hex);

  const simRec = buildProofRecord({
    action: "register_recovery_simulate",
    journal,
    result: "SIMULATION_PASSED",
    ledger: 6318732,
    cpuInstructions: 37154252,
    feeStroops: 1405143,
    timestampUtc: "2026-12-19T00:00:00.000Z",
  });
  assert.equal(simRec.schema, "dormouse-proof-record/1");
  assert.equal(simRec.network, Networks.TESTNET);
  assert.equal(simRec.registry_id, REGISTRY_V2_CONTRACT);
  assert.equal(simRec.verifier_id, VERIFIER_V32_CONTRACT);
  assert.equal(simRec.image_id, PINNED_IMAGE_ID);
  assert.equal(simRec.tx_hash, null);
  assert.equal(simRec.explorer_url, null);
  assert.equal(simRec.cpu_instructions, 37154252);
  assert.equal(simRec.fee_stroops, 1405143);

  const txHash = "2b7fc90cd8ac53dea8a98a2c37c32e3af18590ee779407bb030ac6df4f317675";
  const subRec = buildProofRecord({
    action: "register_recovery_submit",
    journal,
    result: "SUBMITTED_SUCCESS",
    txHash,
    ledger: 6293375,
    cpuInstructions: 37154252,
    feeStroops: 963404,
    timestampUtc: "2026-12-19T00:00:00.000Z",
  });
  assert.equal(subRec.tx_hash, txHash);
  assert.equal(subRec.explorer_url, `${EXPLORER_TX_BASE}${txHash}`);
});
