import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Readable } from "node:stream";
import { fileURLToPath } from "node:url";
import { deriveSep5Keypair } from "./sep5.mjs";
import { judgeDemoNonce } from "./demo-nonce.mjs";
import {
  buildTtlLedgerKeys,
  computeStarkExtendTo,
  DEFAULT_STARK_TARGET_LEDGER,
  parseCliArgs as parseExtendTtlArgs,
  planTtlGroups,
} from "./extend-ttl.mjs";
import {
  assertNoScalarInStarkBundle,
  assertNotMainnetAccount,
  assertPqKeyOutDoesNotExist,
  assertRegistryMatchesBeforeProving,
  assertSafeNetworkPassphrase,
  assertStarkRegistryMatchesBeforeProving,
  buildStarkProverStdinPayload,
  DEFAULT_TESTNET_REGISTRY,
  DEFAULT_TESTNET_STARK_REGISTRY,
  MAINNET_PASSPHRASE,
  parseArgs,
  parseProverImageIdOutput,
  parseStarkProverConfigOutput,
  readStarkProverConfig,
  resolveKeypairFromOpts,
  resolvePqKeyOutPath,
  STARK_CIRCUIT_CONSTANTS_DIGEST,
  STARK_DOMAIN_TAG,
  STARK_PROOF_SYSTEM_ID,
  TESTNET_PASSPHRASE,
  warnIfPqKeyNotGitignored,
} from "./prove-recovery.mjs";
import { DEFAULT_ACTION_CONTEXT, parseSignArgs, resolveMessageHex } from "./sign-action.mjs";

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

test("assertRegistryMatchesBeforeProving validates IMAGE_ID, network_id, nonce, and offline behavior", async () => {
  const pinnedImageId = "2dc0126959500583087d378508d7d4f7d2340b3ddb1b2c3422f2874052b186d8";
  const testnetNetworkId = crypto
    .createHash("sha256")
    .update(TESTNET_PASSPHRASE, "utf8")
    .digest("hex");
  const baseParams = {
    proverImageIdHex: pinnedImageId,
    networkPassphrase: TESTNET_PASSPHRASE,
    targetNonce: "0",
    registryAddress: DEFAULT_TESTNET_REGISTRY,
    gAddress: "GDRXE2BQUC3AZNPVFSCEZ76NJ3WWL25FYFK6RGZGIEKWE4SOOHSUJUJ6",
  };

  // Helper parser for PRINT_IMAGE_ID_ONLY stdout
  assert.equal(parseProverImageIdOutput(`IMAGE_ID_HEX=${pinnedImageId}\n`), pinnedImageId);
  assert.throws(() => parseProverImageIdOutput("no id here"), /REFUSED.*IMAGE_ID_HEX/i);

  // 1. All match (onChainNonce is BigInt 0n, targetNonce is string "0")
  const ok = await assertRegistryMatchesBeforeProving(baseParams, {
    fetchState: async () => ({
      imageIdHex: pinnedImageId,
      networkIdHex: testnetNetworkId,
      onChainNonce: 0n,
    }),
  });
  assert.deepEqual(ok, {
    checked: true,
    imageIdHex: pinnedImageId,
    networkIdHex: testnetNetworkId,
    onChainNonce: 0n,
  });

  // 2. IMAGE_ID mismatch
  await assert.rejects(
    () =>
      assertRegistryMatchesBeforeProving(
        {
          ...baseParams,
          proverImageIdHex: "f98ade525504d101a417ee50869b9e9b979ddacff2f1803df2e9e0db44463873",
        },
        {
          fetchState: async () => ({
            imageIdHex: pinnedImageId,
            networkIdHex: testnetNetworkId,
            onChainNonce: 0n,
          }),
        }
      ),
    /REFUSED:.*IMAGE_ID.*does not match/i
  );

  // 3. network_id mismatch
  await assert.rejects(
    () =>
      assertRegistryMatchesBeforeProving(baseParams, {
        fetchState: async () => ({
          imageIdHex: pinnedImageId,
          networkIdHex: "00".repeat(32),
          onChainNonce: 0n,
        }),
      }),
    /REFUSED:.*Network passphrase SHA-256.*does not match/i
  );

  // 4. nonce mismatch (names on-chain nonce and suggests --nonce <n>)
  await assert.rejects(
    () =>
      assertRegistryMatchesBeforeProving(baseParams, {
        fetchState: async () => ({
          imageIdHex: pinnedImageId,
          networkIdHex: testnetNetworkId,
          onChainNonce: 3n,
        }),
      }),
    /REFUSED:.*On-chain nonce.*is 3.*--nonce 3/i
  );

  // 5. RPC unreachable without --allow-offline-check -> refused
  const rpcDown = async () => {
    throw new Error("ECONNREFUSED");
  };
  await assert.rejects(
    () => assertRegistryMatchesBeforeProving(baseParams, { fetchState: rpcDown }),
    /REFUSED:.*Could not query Testnet registry/i
  );

  // 6. RPC unreachable with --allow-offline-check -> warns and proceeds
  const offlineWarnings = [];
  const offlineRes = await assertRegistryMatchesBeforeProving(baseParams, {
    fetchState: rpcDown,
    allowOffline: true,
    warn: (m) => offlineWarnings.push(m),
  });
  assert.deepEqual(offlineRes, { checked: false });
  assert.equal(offlineWarnings.length, 1);
  assert.match(offlineWarnings[0], /WARNING:.*--allow-offline-check/i);
});

test("pinned zkvm/artifacts/pq-recovery-guest.bin has expected size and SHA-256", () => {
  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  const binPath = path.resolve(__dirname, "..", "zkvm", "artifacts", "pq-recovery-guest.bin");
  const buf = fs.readFileSync(binPath);
  assert.equal(buf.length, 431476, "pq-recovery-guest.bin size must remain 431476 bytes");
  const sha256 = crypto.createHash("sha256").update(buf).digest("hex");
  assert.equal(
    sha256,
    "8592b2b07c0a2702581d79f4f6bdf585cb982c2752d0d1dcea4bb6567904749f",
    "pq-recovery-guest.bin SHA-256 must match pinned guest artifact"
  );
});

test("buildTtlLedgerKeys preserves all 11 SDK 14.6.1 XDR keys and includes 11 v0001 STARK, 9 example app, 13 earlier v0002 STARK, and 12 current scalar-hiding STARK entries (56 total)", () => {
  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  const fixturePath = path.resolve(__dirname, "./fixtures/ttl-ledger-keys-sdk14.json");
  const expectedKeys = JSON.parse(fs.readFileSync(fixturePath, "utf8"));
  const actualKeys = buildTtlLedgerKeys().map((entry) => ({
    name: entry.name,
    xdr_base64: entry.key.toXdr("base64"),
  }));

  assert.equal(actualKeys.length, 56);
  assert.deepEqual(actualKeys.slice(0, 11), expectedKeys);
  assert.deepEqual(
    actualKeys.slice(11).map((e) => e.name),
    [
      "STARK Verifier instance",
      "STARK Verifier WASM code",
      "STARK Recovery instance",
      "STARK Recovery WASM code",
      "STARK Binding (GA5TNKXP...)",
      "STARK Nonce (GA5TNKXP...)",
      "STARK Pin instance",
      "STARK Pin record (GA5TNKXP...)",
      "STARK Binding (GAQ5IO2W...)",
      "STARK Nonce (GAQ5IO2W...)",
      "STARK Pin record (GAQ5IO2W...)",
      "Example Vote instance",
      "Example Vote WASM code",
      "Example Vote 1 (GDLU4NKN...)",
      "Example Vote 2 (GDLU4NKN...)",
      "Example Vote Nonce (GDLU4NKN...)",
      "Example Binding (GDLU4NKN...)",
      "Example Nonce (GDLU4NKN...)",
      "Example Pin record (GDLU4NKN...)",
      "Example Late pin record (GAG3C6CD...)",
      "Earlier v0002 STARK Table instance",
      "Earlier v0002 STARK Table WASM code",
      "Earlier v0002 STARK Verifier instance",
      "Earlier v0002 STARK Verifier WASM code",
      "Earlier v0002 STARK Recovery instance",
      "Hidden STARK Recovery WASM code",
      "Earlier v0002 STARK Pin instance",
      "Earlier v0002 STARK Binding (GB6AWADH...)",
      "Earlier v0002 STARK Nonce (GB6AWADH...)",
      "Earlier v0002 STARK Pin record (GB6AWADH...)",
      "Earlier v0002 STARK Binding (GAORTQWA...)",
      "Earlier v0002 STARK Nonce (GAORTQWA...)",
      "Earlier v0002 STARK Pin record (GAORTQWA...)",
      "Hidden STARK Table instance",
      "Hidden STARK Table WASM code",
      "Hidden STARK Verifier instance",
      "Hidden STARK Verifier WASM code",
      "Hidden STARK Recovery instance",
      "Hidden STARK Pin instance",
      "Hidden STARK Binding (GBZXMDZ6...)",
      "Hidden STARK Nonce (GBZXMDZ6...)",
      "Hidden STARK Pin record (GBZXMDZ6...)",
      "Hidden STARK Binding (GBVLTRE3...)",
      "Hidden STARK Nonce (GBVLTRE3...)",
      "Hidden STARK Pin record (GBVLTRE3...)",
    ]
  );
  assert.equal(new Set(actualKeys.map((e) => e.xdr_base64)).size, 56);
});

test("extend-ttl plans STARK and example app entries separately with default target 7083268 and --stark-extend-to override", () => {
  const specs = buildTtlLedgerKeys();
  const hasTarget = (s) => Boolean(s.stark || s.example);
  assert.equal(DEFAULT_STARK_TARGET_LEDGER, 7_083_268);

  // Default CLI parsing and --stark-extend-to override / validation
  assert.equal(parseExtendTtlArgs([]).starkExtendToLedger, DEFAULT_STARK_TARGET_LEDGER);
  assert.equal(
    parseExtendTtlArgs(["--stark-extend-to", "7500000"]).starkExtendToLedger,
    7_500_000
  );
  assert.equal(
    parseExtendTtlArgs(["--stark-extend-to=7600000"]).starkExtendToLedger,
    7_600_000
  );
  assert.throws(() => parseExtendTtlArgs(["--stark-extend-to", "0"]), /positive integer/i);
  assert.throws(() => parseExtendTtlArgs(["--stark-extend-to", "abc"]), /positive integer/i);

  // Relative extendTo computation
  assert.equal(computeStarkExtendTo(6_390_729, DEFAULT_STARK_TARGET_LEDGER), 692_539);
  assert.equal(computeStarkExtendTo(7_083_268, DEFAULT_STARK_TARGET_LEDGER), 0);
  assert.equal(computeStarkExtendTo(7_100_000, DEFAULT_STARK_TARGET_LEDGER), 0);

  // When the 11 STARK and 9 example entries are already >= 7,083,268, they are skipped while core 11 keep defaultExtendTo
  const rowsFunded = specs.map((s) => ({
    name: s.name,
    stark: Boolean(s.stark),
    example: Boolean(s.example),
    found: true,
    liveUntilLedger: hasTarget(s) ? 7_083_370 : 9_490_658,
  }));
  const fundedPlan = planTtlGroups(specs, rowsFunded, {
    latestLedger: 6_390_729,
    defaultExtendTo: 3_110_300,
    starkTargetLedger: DEFAULT_STARK_TARGET_LEDGER,
  });
  assert.equal(fundedPlan.coreSpecs.length, 11);
  assert.equal(fundedPlan.coreExtendTo, 3_110_300);
  assert.equal(fundedPlan.starkToExtend.length, 0);
  assert.equal(fundedPlan.starkSkipped.length, 45);
  assert.equal(fundedPlan.starkExtendTo, 692_539);

  // When some of these entries fall below the target, only those are scheduled in the separate group
  const rowsPartial = specs.map((s) => ({
    name: s.name,
    stark: Boolean(s.stark),
    example: Boolean(s.example),
    found: true,
    liveUntilLedger: /^STARK Verifier|Example Vote 1/.test(s.name) ? 7_000_000 : hasTarget(s) ? 7_083_370 : 9_490_658,
  }));
  const partialPlan = planTtlGroups(specs, rowsPartial, {
    latestLedger: 6_390_729,
    defaultExtendTo: 3_110_300,
    starkTargetLedger: DEFAULT_STARK_TARGET_LEDGER,
  });
  assert.equal(partialPlan.coreSpecs.length, 11);
  assert.deepEqual(
    partialPlan.starkToExtend.map((s) => s.name),
    ["STARK Verifier instance", "STARK Verifier WASM code", "Example Vote 1 (GDLU4NKN...)"]
  );
  assert.equal(partialPlan.starkSkipped.length, 42);
  assert.equal(partialPlan.starkExtendTo, 692_539);

  // Higher --stark-extend-to schedules all 45 of these entries with relative extendTo = target - latestLedger
  const overridePlan = planTtlGroups(specs, rowsFunded, {
    latestLedger: 6_390_729,
    defaultExtendTo: 3_110_300,
    starkTargetLedger: 7_500_000,
  });
  assert.equal(overridePlan.coreSpecs.length, 11);
  assert.equal(overridePlan.starkToExtend.length, 45);
  assert.equal(overridePlan.starkSkipped.length, 0);
  assert.equal(overridePlan.starkExtendTo, 7_500_000 - 6_390_729);
});

test("prove-recovery --stark parses flags, verifies prover config, checks registry/nonce, and builds stdin payload", async () => {
  const testnetNetworkId = crypto
    .createHash("sha256")
    .update(TESTNET_PASSPHRASE, "utf8")
    .digest("hex");

  const opts = parseArgs([
    "--stark",
    "--random-demo",
    "--registry",
    DEFAULT_TESTNET_REGISTRY,
    "--nonce",
    "2",
  ]);
  assert.equal(opts.stark, true);
  assert.equal(opts.registry, DEFAULT_TESTNET_REGISTRY);
  assert.equal(opts.nonce, "2");

  const defaultStarkOpts = parseArgs(["--stark", "--random-demo"]);
  assert.equal(defaultStarkOpts.registry, DEFAULT_TESTNET_STARK_REGISTRY);

  // --print-config parser + mismatch rejection (pins CIRCUIT_CONSTANTS_DIGEST and refuses earlier PREPROCESSED_ROOT_HEX)
  const validOut = `PROOF_SYSTEM=${STARK_PROOF_SYSTEM_ID}\nDOMAIN_TAG=${STARK_DOMAIN_TAG}\nCIRCUIT_CONSTANTS_DIGEST=${STARK_CIRCUIT_CONSTANTS_DIGEST}\n`;
  const parsed = parseStarkProverConfigOutput(validOut);
  assert.equal(parsed.proofSystem, STARK_PROOF_SYSTEM_ID);
  assert.equal(parsed.domainTag, STARK_DOMAIN_TAG);
  assert.equal(parsed.circuitConstantsDigest, STARK_CIRCUIT_CONSTANTS_DIGEST);

  assert.throws(
    () =>
      parseStarkProverConfigOutput(
        `PROOF_SYSTEM=${STARK_PROOF_SYSTEM_ID}\nDOMAIN_TAG=${STARK_DOMAIN_TAG}\nPREPROCESSED_ROOT_HEX=${"aa".repeat(32)}\n`
      ),
    /REFUSED:.*--print-config/i
  );

  assert.throws(
    () =>
      readStarkProverConfig({
        runStark: () => ({
          status: 0,
          stdout: `PROOF_SYSTEM=wrong\nDOMAIN_TAG=${STARK_DOMAIN_TAG}\nCIRCUIT_CONSTANTS_DIGEST=${STARK_CIRCUIT_CONSTANTS_DIGEST}\n`,
        }),
      }),
    /REFUSED:.*STARK prover config mismatch/i
  );

  assert.throws(
    () =>
      readStarkProverConfig({
        runStark: () => ({
          status: 0,
          stdout: `PROOF_SYSTEM=${STARK_PROOF_SYSTEM_ID}\nDOMAIN_TAG=${STARK_DOMAIN_TAG}\nCIRCUIT_CONSTANTS_DIGEST=${"00".repeat(32)}\n`,
        }),
      }),
    /REFUSED:.*STARK prover config mismatch/i
  );

  // Bundles containing scalar_hex must be refused
  assert.doesNotThrow(() =>
    assertNoScalarInStarkBundle({ proof_system: STARK_PROOF_SYSTEM_ID, proof_hex: "00" })
  );
  assert.throws(
    () =>
      assertNoScalarInStarkBundle({
        proof_system: STARK_PROOF_SYSTEM_ID,
        scalar_hex: "11".repeat(32),
      }),
    /REFUSED:.*scalar_hex/i
  );

  // Missing contract address rejected
  await assert.rejects(
    () =>
      assertStarkRegistryMatchesBeforeProving({
        networkPassphrase: TESTNET_PASSPHRASE,
        targetNonce: "0",
        registryAddress: "",
        gAddress: "GDRXE2BQUC3AZNPVFSCEZ76NJ3WWL25FYFK6RGZGIEKWE4SOOHSUJUJ6",
      }),
    /REFUSED:.*Valid Soroban STARK recovery contract address/i
  );

  // Matching network_id and nonce passes
  const ok = await assertStarkRegistryMatchesBeforeProving(
    {
      networkPassphrase: TESTNET_PASSPHRASE,
      targetNonce: "0",
      registryAddress: DEFAULT_TESTNET_REGISTRY,
      gAddress: "GDRXE2BQUC3AZNPVFSCEZ76NJ3WWL25FYFK6RGZGIEKWE4SOOHSUJUJ6",
    },
    {
      fetchState: async () => ({
        verifierAddress: DEFAULT_TESTNET_REGISTRY,
        networkIdHex: testnetNetworkId,
        onChainNonce: 0n,
      }),
    }
  );
  assert.equal(ok.checked, true);
  assert.equal(ok.onChainNonce, 0n);

  // Nonce mismatch rejected
  await assert.rejects(
    () =>
      assertStarkRegistryMatchesBeforeProving(
        {
          networkPassphrase: TESTNET_PASSPHRASE,
          targetNonce: "0",
          registryAddress: DEFAULT_TESTNET_REGISTRY,
          gAddress: "GDRXE2BQUC3AZNPVFSCEZ76NJ3WWL25FYFK6RGZGIEKWE4SOOHSUJUJ6",
        },
        {
          fetchState: async () => ({
            verifierAddress: DEFAULT_TESTNET_REGISTRY,
            networkIdHex: testnetNetworkId,
            onChainNonce: 1n,
          }),
        }
      ),
    /REFUSED:.*On-chain nonce.*is 1.*--nonce 1/i
  );

  // Stdin JSON payload carries seed via stdin (never CLI args) and translates paths cleanly
  const payloadStr = buildStarkProverStdinPayload({
    seed: "SBGWSG6BTNCKCOB3DIFBGCVMUPQFYPA2G4O34RMTB343OYPXU5DJDVMN",
    networkPassphrase: TESTNET_PASSPHRASE,
    registryAddress: DEFAULT_TESTNET_REGISTRY,
    nonce: "0",
    pqKeyOutAbs: "/tmp/test.pq-key.json",
    outAbs: "/tmp/test.json",
    hostPath: (p) => p,
  });
  const payload = JSON.parse(payloadStr);
  assert.equal(payload.seed, "SBGWSG6BTNCKCOB3DIFBGCVMUPQFYPA2G4O34RMTB343OYPXU5DJDVMN");
  assert.equal(payload.nonce, 0);
  assert.equal(payload.pq_key_path, "/tmp/test.pq-key.json");
  assert.equal(payload.out_path, "/tmp/test.json");
});

test("judgeDemoNonce passes an unspent demo, warns with a spare left, and fails without one", async () => {
  const entry = (file, onChain) => ({ file, bundle: { nonce: 0, onChain } });
  const judge = (demo, ...spares) =>
    judgeDemoNonce({ demo, spares, readNonce: async (bundle) => bundle.onChain });

  assert.equal((await judge(entry("demo", 0))).status, "PASS");
  const warned = await judge(entry("demo", 1), entry("spare-1", 1), entry("spare-2", 0));
  assert.equal(warned.status, "WARN");
  assert.match(warned.detail, /spare-2 is unspent/);
  assert.equal((await judge(entry("demo", 1), entry("spare-1", 1))).status, "FAIL");
});

test("sign-action takes exactly one of --message and --message-hex", () => {
  const messageHex = (...argv) => resolveMessageHex(parseSignArgs(["--key", "k.pq-key.json", ...argv]));

  // --message still signs the UTF-8 bytes of the text, including text that looks like hex.
  assert.equal(messageHex("--message", "hello \u00e9"), "68656c6c6f20c3a9");
  assert.equal(messageHex("--message", "00ff"), "30306666");
  assert.equal(messageHex("--message", ""), "");

  // --message-hex passes raw bytes through unchanged, for example the 133-byte vote message.
  const voteMessage = "00ff".repeat(66) + "0A";
  assert.equal(voteMessage.length, 133 * 2);
  assert.equal(messageHex("--message-hex", voteMessage), voteMessage);

  const exactlyOne = /Exactly one of --message <text> and --message-hex <hex> is required/;
  assert.throws(() => messageHex(), exactlyOne);
  assert.throws(() => messageHex("--message", "hello", "--message-hex", "00ff"), exactlyOne);
  assert.throws(() => messageHex("--message"), exactlyOne);
  assert.throws(() => messageHex("--message-hex"), exactlyOne);
  assert.throws(() => messageHex("--message-hex", "00ff", "--message"), exactlyOne);
});

test("sign-action --message-hex rejects empty, odd-length, and non-hex input", () => {
  for (const bad of ["", "0", "00f", "0x00ff", "zz", "00 ff", "00ff\n", " 00ff"]) {
    const opts = parseSignArgs(["--key", "k.pq-key.json", "--message-hex", bad]);
    assert.throws(() => resolveMessageHex(opts), /--message-hex must be a non-empty/, JSON.stringify(bad));
  }

  const opts = parseSignArgs(["--key", "k.pq-key.json", "--message-hex", "00ff"]);
  assert.equal(opts.context, DEFAULT_ACTION_CONTEXT);
  assert.equal(opts.message, null);
});
