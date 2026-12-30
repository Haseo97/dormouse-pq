import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  EARLIER_SCALAR_BUNDLE_ERROR,
  MAX_STARK_BUNDLE_FILE_BYTES,
  validateStarkBundle,
} from "../src/lib/validateStarkBundle.ts";

const demoDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../demo");
const read = (rel) => fs.readFileSync(path.join(demoDir, rel), "utf8");
const demo = JSON.parse(read("stark-demo-bundle.json"));
const groth16 = JSON.parse(read("testnet-demo-bundle.json"));

test("the STARK demo and every spare are valid, unspent-format, have no scalar_hex, and use different accounts", () => {
  const files = ["stark-demo-bundle.json", 1, 2, 3].map((f) =>
    typeof f === "number" ? `stark-spares/stark-spare-${f}.json` : f
  );
  const accounts = new Set();
  for (const file of files) {
    const text = read(file);
    assert.ok(Buffer.byteLength(text) <= MAX_STARK_BUNDLE_FILE_BYTES, file);
    const parsed = JSON.parse(text);
    assert.equal(Object.prototype.hasOwnProperty.call(parsed, "scalar_hex"), false, file);
    const bundle = validateStarkBundle(parsed);
    assert.equal(bundle.nonce, 0, file);
    assert.equal(bundle.proof_system, demo.proof_system, file);
    accounts.add(bundle.stellar_g_address);
  }
  assert.equal(accounts.size, files.length);
});

test("refuses bundles containing scalar_hex before all other checks with the exact message", () => {
  assert.throws(
    () => validateStarkBundle({ ...demo, scalar_hex: "00".repeat(32) }),
    (err) => err instanceof Error && err.message === EARLIER_SCALAR_BUNDLE_ERROR
  );
  // Even an earlier-version bundle pointing at the old registry contract must fail with the scalar refusal message first.
  assert.throws(
    () =>
      validateStarkBundle({
        ...demo,
        registry_address: "CCVH7R24JTXYPOYLXK6ZYJ2IPECX53D2LJ3RX3STW7HW7SB5NGPAXPUI",
        scalar_hex: "11".repeat(32),
      }),
    (err) => err instanceof Error && err.message === EARLIER_SCALAR_BUNDLE_ERROR
  );
});

test("rejects Groth16 bundles, other networks, and mixed accounts", () => {
  assert.throws(() => validateStarkBundle(groth16), /only simulates against StarkHiddenRecoveryContract/);
  assert.throws(
    () => validateStarkBundle({ ...demo, network_passphrase: "Public Global Stellar Network ; September 2015" }),
    /only accepts Stellar Testnet/
  );
  assert.throws(
    () => validateStarkBundle({ ...demo, stellar_g_address: groth16.stellar_g_address }),
    /must describe the same account/
  );
});
