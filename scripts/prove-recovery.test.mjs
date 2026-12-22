import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Readable } from "node:stream";
import { deriveSep5Keypair } from "./sep5.mjs";
import {
  assertNotMainnetAccount,
  assertPqKeyOutDoesNotExist,
  assertSafeNetworkPassphrase,
  MAINNET_PASSPHRASE,
  parseArgs,
  resolveKeypairFromOpts,
  resolvePqKeyOutPath,
  TESTNET_PASSPHRASE,
  warnIfPqKeyNotGitignored,
} from "./prove-recovery.mjs";

test("SEP-0005 official Test Vector 1 (m/44'/148'/0') matches byte-for-byte", () => {
  // Public SEP-0005 Test Vector 1 (m/44'/148'/0'), not a real key.
  // Source: https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0005.md
  const mnemonic = "illness spike retreat truth genius clock brain pass fit cave bargain toe";
  const kp = deriveSep5Keypair(mnemonic, 0);
  assert.equal(
    kp.publicKey(),
    "GDRXE2BQUC3AZNPVFSCEZ76NJ3WWL25FYFK6RGZGIEKWE4SOOHSUJUJ6"
  );
  assert.equal(
    kp.secret(),
    "SBGWSG6BTNCKCOB3DIFBGCVMUPQFYPA2G4O34RMTB343OYPXU5DJDVMN"
  );
});

test("assertSafeNetworkPassphrase rejects Mainnet and allows Testnet", () => {
  assert.doesNotThrow(() => assertSafeNetworkPassphrase(TESTNET_PASSPHRASE));
  assert.throws(() => assertSafeNetworkPassphrase(MAINNET_PASSPHRASE), /REFUSED.*Mainnet/i);

  const parsedMainnet = parseArgs(["--network-passphrase", MAINNET_PASSPHRASE]);
  assert.throws(
    () => assertSafeNetworkPassphrase(parsedMainnet.networkPassphrase),
    /REFUSED.*Mainnet/i
  );
});

test("assertNotMainnetAccount refuses funded Mainnet account (HTTP 200)", async () => {
  const fakeFetch200 = async () => ({
    status: 200,
    json: async () => ({ balances: [{ asset_type: "native", balance: "123.4500000" }] }),
  });
  await assert.rejects(
    () =>
      assertNotMainnetAccount("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN7", {
        fetchImpl: fakeFetch200,
      }),
    /REFUSED.*EXISTS ON STELLAR MAINNET.*123\.4500000/i
  );
});

test("assertNotMainnetAccount allows nonexistent Mainnet account (HTTP 404)", async () => {
  const fakeFetch404 = async () => ({ status: 404 });
  const res = await assertNotMainnetAccount(
    "GBPCPCZSPHY45S4KLLRRHBWM7HX62DWSQ4A54GZNIKHYBJV7Q4GV67AS",
    { fetchImpl: fakeFetch404 }
  );
  assert.deepEqual(res, { checked: true, existsOnMainnet: false });
});

test("assertNotMainnetAccount refuses offline unless --allow-offline-check is passed", async () => {
  const fakeOffline = async () => {
    throw new Error("ECONNREFUSED");
  };
  await assert.rejects(
    () =>
      assertNotMainnetAccount("GBPCPCZSPHY45S4KLLRRHBWM7HX62DWSQ4A54GZNIKHYBJV7Q4GV67AS", {
        fetchImpl: fakeOffline,
      }),
    /REFUSED.*Could not reach Mainnet Horizon/i
  );
  const res = await assertNotMainnetAccount(
    "GBPCPCZSPHY45S4KLLRRHBWM7HX62DWSQ4A54GZNIKHYBJV7Q4GV67AS",
    { fetchImpl: fakeOffline, allowOffline: true }
  );
  assert.deepEqual(res, { checked: false, existsOnMainnet: false });
});

test("resolvePqKeyOutPath derives default .pq-key.json, supports custom path, and refuses existing file", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "dormouse-pq-key-test-"));
  try {
    const outJson = path.join(tmpDir, "my-bundle.json");
    assert.equal(resolvePqKeyOutPath(outJson), path.join(tmpDir, "my-bundle.pq-key.json"));

    const outNoExt = path.join(tmpDir, "my-bundle");
    assert.equal(resolvePqKeyOutPath(outNoExt), path.join(tmpDir, "my-bundle.pq-key.json"));

    const custom = path.join(tmpDir, "keys", "custom-key.pq-key.json");
    assert.equal(resolvePqKeyOutPath(outJson, custom), path.resolve(custom));

    // Non-existent path passes
    assert.doesNotThrow(() => assertPqKeyOutDoesNotExist(path.join(tmpDir, "fresh.pq-key.json")));

    // Existing file is refused without modifying it
    const existing = path.join(tmpDir, "existing.pq-key.json");
    fs.writeFileSync(existing, "sentinel\n", "utf8");
    assert.throws(() => assertPqKeyOutDoesNotExist(existing), /REFUSED.*already exists/i);
    assert.equal(fs.readFileSync(existing, "utf8"), "sentinel\n");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("warnIfPqKeyNotGitignored warns for non-.pq-key.json names and stays silent for .pq-key.json", () => {
  const nonIgnoredWarnings = [];
  assert.equal(
    warnIfPqKeyNotGitignored(path.join(os.tmpdir(), "my-secret-key.json"), {
      warn: (m) => nonIgnoredWarnings.push(m),
    }),
    true
  );
  assert.equal(nonIgnoredWarnings.length, 1);
  assert.match(nonIgnoredWarnings[0], /NOT covered by \.gitignore/i);

  const ignoredWarnings = [];
  assert.equal(
    warnIfPqKeyNotGitignored(path.join(os.tmpdir(), "my-secret.pq-key.json"), {
      warn: (m) => ignoredWarnings.push(m),
    }),
    false
  );
  assert.equal(ignoredWarnings.length, 0);
});

test("--seed - and --mnemonic - read secrets from stdin without CLI history warning", async () => {
  // Public SEP-0005 Test Vector 1 (m/44'/148'/0'), not a real key.
  const vecSeed = "SBGWSG6BTNCKCOB3DIFBGCVMUPQFYPA2G4O34RMTB343OYPXU5DJDVMN";
  const vecMnemonic =
    "illness spike retreat truth genius clock brain pass fit cave bargain toe";
  const vecPub = "GDRXE2BQUC3AZNPVFSCEZ76NJ3WWL25FYFK6RGZGIEKWE4SOOHSUJUJ6";

  const warningsSeed = [];
  const optsSeed = parseArgs(["--seed", "-"]);
  const resSeed = await resolveKeypairFromOpts(optsSeed, {
    stdinStream: Readable.from([`${vecSeed}\n`]),
    warn: (m) => warningsSeed.push(m),
  });
  assert.equal(resSeed.keypair.publicKey(), vecPub);
  assert.equal(resSeed.sourceKind, "raw-ed25519-seed");
  assert.equal(warningsSeed.length, 0);

  const warningsMnemonic = [];
  const optsMnemonic = parseArgs(["--mnemonic", "-", "--account-index", "0"]);
  const resMnemonic = await resolveKeypairFromOpts(optsMnemonic, {
    stdinStream: Readable.from([`${vecMnemonic}\n`]),
    warn: (m) => warningsMnemonic.push(m),
  });
  assert.equal(resMnemonic.keypair.publicKey(), vecPub);
  assert.equal(resMnemonic.sourceKind, "sep5-mnemonic-m/44'/148'/0'");
  assert.equal(warningsMnemonic.length, 0);

  // Passing seed directly as an argument still works and emits a warning.
  const cliWarnings = [];
  const resDirect = await resolveKeypairFromOpts(parseArgs(["--seed", vecSeed]), {
    warn: (m) => cliWarnings.push(m),
  });
  assert.equal(resDirect.keypair.publicKey(), vecPub);
  assert.equal(cliWarnings.length, 1);
  assert.match(cliWarnings[0], /WARNING:.*shell history/i);
});
