import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Networks } from "@stellar/stellar-sdk";
import { REGISTRY_V2_CONTRACT } from "../src/data/recordedEvidence.ts";
import { MAX_BUNDLE_FILE_BYTES, validateRecoveryBundle } from "../src/lib/validateBundle.ts";
import { evaluateBundleSubmitPolicy } from "../src/lib/bundlePolicy.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const demoBundlePath = path.resolve(__dirname, "../../demo/testnet-demo-bundle.json");
const demoBundleRaw = JSON.parse(fs.readFileSync(demoBundlePath, "utf8"));

test("accepts the official demo bundle and pins registry + testnet passphrase", () => {
  const size = Buffer.byteLength(fs.readFileSync(demoBundlePath, "utf8"), "utf8");
  assert.ok(size <= MAX_BUNDLE_FILE_BYTES);

  const validated = validateRecoveryBundle(demoBundleRaw);
  assert.equal(validated.registry_address, REGISTRY_V2_CONTRACT);
  assert.equal(validated.network_passphrase, Networks.TESTNET);
  assert.equal(validated.nonce, 0);
});

test("rejects bundles targeting a different registry contract", () => {
  assert.throws(
    () =>
      validateRecoveryBundle({
        ...demoBundleRaw,
        registry_address: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4",
      }),
    new RegExp(`This demo only verifies against Registry v2 ${REGISTRY_V2_CONTRACT}`)
  );
});

test("rejects Mainnet network_passphrase", () => {
  assert.throws(
    () =>
      validateRecoveryBundle({
        ...demoBundleRaw,
        network_passphrase: Networks.PUBLIC,
      }),
    /Stellar Testnet/
  );
});

test("rejects invalid stellar_g_address and negative nonce", () => {
  assert.throws(
    () => validateRecoveryBundle({ ...demoBundleRaw, stellar_g_address: "GINVALID" }),
    /stellar_g_address/
  );
  assert.throws(
    () => validateRecoveryBundle({ ...demoBundleRaw, nonce: -1 }),
    /nonce/
  );
});

test("rejects wrong byte length or non-hex in required *_hex fields", () => {
  assert.throws(
    () => validateRecoveryBundle({ ...demoBundleRaw, seal_hex: "aa".repeat(100) }),
    /seal_hex.*260 bytes/
  );
  assert.throws(
    () => validateRecoveryBundle({ ...demoBundleRaw, ed25519_pubkey_hex: "zz".repeat(32) }),
    /ed25519_pubkey_hex.*valid even-length hex/
  );
});

test("all 5 judge bundles pass size + schema validation, have unique addresses, and allow submit only while unspent", () => {
  const seenAddresses = new Set([demoBundleRaw.stellar_g_address]);

  for (let i = 1; i <= 5; i++) {
    const filePath = path.resolve(__dirname, `../../demo/judge-bundles/judge-${i}.json`);
    const rawText = fs.readFileSync(filePath, "utf8");
    assert.ok(
      Buffer.byteLength(rawText, "utf8") <= MAX_BUNDLE_FILE_BYTES,
      `judge-${i}.json exceeds 64 KB`
    );

    const validated = validateRecoveryBundle(JSON.parse(rawText));
    assert.equal(validated.registry_address, REGISTRY_V2_CONTRACT);
    assert.equal(validated.network_passphrase, Networks.TESTNET);
    assert.equal(validated.nonce, 0);
    assert.equal(
      seenAddresses.has(validated.stellar_g_address),
      false,
      `duplicate address on judge-${i}.json`
    );
    seenAddresses.add(validated.stellar_g_address);

    const availablePolicy = evaluateBundleSubmitPolicy({
      sourceKind: "judge_bundle",
      bundleAddress: validated.stellar_g_address,
      officialDemoAddress: demoBundleRaw.stellar_g_address,
      bundleNonce: validated.nonce,
      onChainNonce: 0,
    });
    assert.equal(availablePolicy.canSubmitForReal, true);
    assert.equal(availablePolicy.submitMode, "submit");

    const consumedPolicy = evaluateBundleSubmitPolicy({
      sourceKind: "judge_bundle",
      bundleAddress: validated.stellar_g_address,
      officialDemoAddress: demoBundleRaw.stellar_g_address,
      bundleNonce: validated.nonce,
      onChainNonce: 1,
    });
    assert.equal(consumedPolicy.canSubmitForReal, false);
    assert.equal(consumedPolicy.bundleAlreadyConsumed, true);
    assert.equal(consumedPolicy.submitMode, "replay_test");
  }
});

test("rejects an official demo file relabelled with another account or nonce", () => {
  const judge = JSON.parse(
    fs.readFileSync(path.resolve(__dirname, "../../demo/judge-bundles/judge-1.json"), "utf8")
  );
  assert.throws(
    () => validateRecoveryBundle({ ...demoBundleRaw, stellar_g_address: judge.stellar_g_address }),
    /must describe the same account/
  );
  assert.throws(
    () => validateRecoveryBundle({ ...demoBundleRaw, ed25519_pubkey_hex: judge.ed25519_pubkey_hex }),
    /must describe the same account/
  );
  assert.throws(() => validateRecoveryBundle({ ...demoBundleRaw, nonce: 1 }), /journal nonce/);
});
