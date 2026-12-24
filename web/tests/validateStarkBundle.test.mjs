import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { MAX_STARK_BUNDLE_FILE_BYTES, validateStarkBundle } from "../src/lib/validateStarkBundle.ts";

const demoDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../demo");
const read = (rel) => fs.readFileSync(path.join(demoDir, rel), "utf8");
const demo = JSON.parse(read("stark-demo-bundle.json"));
const groth16 = JSON.parse(read("testnet-demo-bundle.json"));

test("the STARK demo and every spare are valid, unspent-format, and use different accounts", () => {
  const files = ["stark-demo-bundle.json", 1, 2, 3].map((f) =>
    typeof f === "number" ? `stark-spares/stark-spare-${f}.json` : f
  );
  const accounts = new Set();
  for (const file of files) {
    const text = read(file);
    assert.ok(Buffer.byteLength(text) <= MAX_STARK_BUNDLE_FILE_BYTES, file);
    const bundle = validateStarkBundle(JSON.parse(text));
    assert.equal(bundle.nonce, 0, file);
    assert.equal(bundle.proof_system, demo.proof_system, file);
    accounts.add(bundle.stellar_g_address);
  }
  assert.equal(accounts.size, files.length);
});

test("rejects Groth16 bundles, other networks, and mixed accounts", () => {
  assert.throws(() => validateStarkBundle(groth16), /only simulates against StarkRecoveryContract/);
  assert.throws(
    () => validateStarkBundle({ ...demo, network_passphrase: "Public Global Stellar Network ; September 2015" }),
    /only accepts Stellar Testnet/
  );
  assert.throws(
    () => validateStarkBundle({ ...demo, stellar_g_address: groth16.stellar_g_address }),
    /must describe the same account/
  );
  assert.throws(() => validateStarkBundle({ ...demo, scalar_hex: "00" }), /exactly 32 bytes/);
});
