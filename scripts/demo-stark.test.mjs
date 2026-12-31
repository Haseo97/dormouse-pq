import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { Keypair, SorobanDataBuilder } from "@stellar/stellar-sdk";
import { DEFAULT_TESTNET_STARK_REGISTRY } from "./prove-recovery.mjs";
import {
  buildThiefAttempts,
  ensureProver,
  findSecretsInBundle,
  forgePaymentWithScalar,
  parseArgs,
  parseContractErrorCode,
  privateScalarFromSeed,
  proveBundle,
  runDemo,
  signWithScalarOnly,
  simulateRecovery,
  withRetry,
} from "./demo-stark.mjs";

// Two public Testnet bundles with real proofs. These tests only read them.
const readBundle = (file) =>
  JSON.parse(fs.readFileSync(new URL(`../demo/${file}`, import.meta.url), "utf8"));
const OWNER = readBundle("stark-demo-bundle.json");
const THIEF = readBundle("stark-spares/stark-spare-1.json");

/** The checks of `register_recovery` that this demo uses, in the order of the contract. */
function localContract(proofOwners) {
  return async (fields) => {
    const journal = Buffer.from(fields.journal_hex, "hex");
    const refuse = (contractCode) => ({
      accepted: false,
      contractCode,
      raw: `HostError: Error(Contract, #${contractCode})`,
    });
    if (journal.subarray(4, 36).toString("hex") !== fields.ed25519_pubkey_hex) return refuse(9);
    const keyHash = crypto.createHash("sha256").update(Buffer.from(fields.ml_dsa_pubkey_hex, "hex")).digest();
    if (!journal.subarray(92, 124).equals(keyHash)) return refuse(10);
    if (proofOwners.get(fields.proof_hex) !== fields.ed25519_pubkey_hex) return refuse(2);
    return { accepted: true, cpu: 256_000_000 };
  };
}

function syntheticBundle(seed) {
  // Like the real prover, this accepts an S... seed or 64 hex characters.
  const key = seed.startsWith("S")
    ? Keypair.fromSecret(seed)
    : Keypair.fromRawEd25519Seed(Buffer.from(seed, "hex"));
  const pubkey = Buffer.from(key.rawPublicKey());
  const mlDsaKey = crypto.randomBytes(1312);
  const keyHash = crypto.createHash("sha256").update(mlDsaKey).digest();
  return {
    stellar_g_address: key.publicKey(),
    ed25519_pubkey_hex: pubkey.toString("hex"),
    ml_dsa_pubkey_hex: mlDsaKey.toString("hex"),
    ml_dsa_signature_hex: crypto.randomBytes(2420).toString("hex"),
    journal_hex: Buffer.concat([
      Buffer.from([0, 0, 0, 1]),
      pubkey,
      Buffer.from(key.publicKey()),
      keyHash,
      Buffer.alloc(72),
    ]).toString("hex"),
    proof_hex: crypto.randomBytes(4096).toString("hex"),
    benchmarks: { stark_time_secs: 6.5, proof_bytes: 4096 },
  };
}

async function runOffline(t, overrides = {}) {
  const workRoot = fs.mkdtempSync(path.join(os.tmpdir(), "dormouse-demo-test-"));
  t.after(() => fs.rmSync(workRoot, { recursive: true, force: true }));
  const lines = [];
  const proofOwners = new Map();
  const seeds = {};
  const ok = await runDemo(
    { proverBin: null, wslDistro: "Ubuntu" },
    {
      log: (line) => lines.push(line),
      prepareProver: () => ({ built: false }),
      readConfig: () => ({ proofSystem: "test-proof-system" }),
      checkRegistry: async () => {},
      prove: ({ name, seed, dir }) => {
        fs.writeFileSync(path.join(dir, `${name}.pq-key.json`), "{}");
        seeds[name] = seed;
        const bundle = syntheticBundle(seed);
        proofOwners.set(bundle.proof_hex, bundle.ed25519_pubkey_hex);
        return overrides.changeBundle ? overrides.changeBundle(bundle, seed, name) : bundle;
      },
      simulate: overrides.simulate
        ? overrides.simulate(localContract(proofOwners))
        : localContract(proofOwners),
      workRoot,
    }
  );
  return { ok, text: lines.join("\n"), seeds, leftovers: fs.readdirSync(workRoot) };
}

test("the private scalar alone makes a valid Ed25519 signature, but it is not the seed", () => {
  for (let i = 0; i < 20; i++) {
    const key = Keypair.random();
    const scalar = privateScalarFromSeed(key.rawSecretKey());
    const message = crypto.randomBytes(32);
    const signature = signWithScalarOnly(scalar, key.rawPublicKey(), message);
    assert.equal(key.verify(message, signature), true);
    assert.equal(key.verify(crypto.randomBytes(32), signature), false);

    const der = Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), key.rawPublicKey()]);
    const publicKey = crypto.createPublicKey({ key: der, format: "der", type: "spki" });
    assert.equal(crypto.verify(null, message, publicKey, signature), true, "OpenSSL agrees");
    assert.notEqual(Keypair.fromRawEd25519Seed(scalar).publicKey(), key.publicKey());
  }
});

test("the forged payment passes the old account's signature check", () => {
  const key = Keypair.random();
  const scalar = privateScalarFromSeed(key.rawSecretKey());
  assert.equal(forgePaymentWithScalar(scalar, key.publicKey()).accepted, true);
  assert.equal(forgePaymentWithScalar(scalar, Keypair.random().publicKey()).accepted, false);
});

test("each thief attempt stops at its own check, and the owner's bundle passes", async () => {
  const contract = localContract(
    new Map([
      [OWNER.proof_hex, OWNER.ed25519_pubkey_hex],
      [THIEF.proof_hex, THIEF.ed25519_pubkey_hex],
    ])
  );
  assert.equal((await contract(OWNER)).accepted, true);
  assert.equal((await contract(THIEF)).accepted, true);
  const codes = [];
  for (const attempt of buildThiefAttempts(OWNER, THIEF)) {
    const result = await contract(attempt.fields);
    assert.equal(result.contractCode, attempt.expectedCode, attempt.title);
    codes.push(result.contractCode);
  }
  assert.deepEqual(codes, [10, 9, 2]);
});

test("the secret search finds a planted seed or scalar, and nothing in a clean bundle", () => {
  const seed = crypto.randomBytes(32);
  const secrets = { seed, scalar: privateScalarFromSeed(seed) };
  assert.deepEqual(findSecretsInBundle(OWNER, secrets), []);
  assert.deepEqual(findSecretsInBundle({ ...OWNER, note: secrets.scalar.toString("hex") }, secrets), ["scalar"]);
  const proof = Buffer.from(OWNER.proof_hex, "hex");
  seed.copy(proof, 5001);
  assert.deepEqual(findSecretsInBundle({ ...OWNER, proof_hex: proof.toString("hex") }, secrets), ["seed"]);
});

test("the simulation sends the five public fields to the recovery contract, unsigned", async () => {
  const seen = [];
  const server = {
    simulateTransaction: async (tx) => {
      seen.push(tx);
      return { transactionData: new SorobanDataBuilder().setResources(256_123_456, 0, 0) };
    },
  };
  assert.deepEqual(await simulateRecovery(OWNER, { server }), { accepted: true, cpu: 256_123_456 });

  const [tx] = seen;
  assert.equal(tx.signatures.length, 0);
  const xdrBytes = tx.toEnvelope().toXDR();
  const [attempt] = buildThiefAttempts(OWNER, THIEF);
  const fields = Object.keys(attempt.fields);
  assert.equal(fields.length, 5);
  for (const field of fields) {
    assert.notEqual(Buffer.from(xdrBytes).indexOf(Buffer.from(OWNER[field], "hex")), -1, field);
  }
  assert.match(JSON.stringify(tx.operations[0].func), /register_recovery/);
  assert.equal(DEFAULT_TESTNET_STARK_REGISTRY, OWNER.registry_address);
});

test("a refusal gives the contract's own code, and a failed connection is not a refusal", async () => {
  const error = "HostError: Error(Contract, #2)\n\nEvent log (newest first):\n   0: Error(Contract, #7)";
  const refused = await simulateRecovery(OWNER, { server: { simulateTransaction: async () => ({ error }) } });
  assert.equal(refused.accepted, false);
  assert.equal(refused.contractCode, 2);
  assert.equal(parseContractErrorCode("HostError: Error(Budget, ExceededLimit)"), null);

  let calls = 0;
  const offline = async () => {
    calls++;
    throw new Error("fetch failed");
  };
  await assert.rejects(withRetry(offline, { wait: async () => {} }), /No answer from Stellar Testnet/);
  assert.equal(calls, 3);
});

test("the prover is built only when it is missing, natively or inside WSL2", () => {
  const calls = [];
  const spawn = (...args) => {
    calls.push(args);
    return { status: 0 };
  };
  const log = () => {};
  assert.deepEqual(ensureProver({ exists: () => true, spawn, log }), { built: false });
  assert.deepEqual(ensureProver({ proverBin: "/x", exists: () => false, spawn, log }), { built: false });
  assert.equal(calls.length, 0);

  assert.deepEqual(ensureProver({ platform: "linux", exists: () => false, spawn, log }), { built: true });
  assert.deepEqual(calls[0].slice(0, 2), ["cargo", ["build", "--release"]]);
  assert.match(calls[0][2].cwd.replaceAll("\\", "/"), /stark\/hidden\/prover$/);

  ensureProver({ platform: "win32", wslDistro: "Debian", exists: () => false, spawn, log });
  assert.equal(calls[1][0], "wsl");
  assert.deepEqual(calls[1][1].slice(0, 2), ["-d", "Debian"]);
  assert.match(calls[1][1].at(-1), /stark\/hidden\/prover' && cargo build --release$/);

  assert.throws(
    () => ensureProver({ platform: "linux", exists: () => false, spawn: () => ({ status: 101 }), log }),
    /could not be built/
  );
});

test("the prover gets the seed through stdin, and a failed run stops the demo", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "dormouse-demo-test-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const seed = Keypair.random().secret();
  let request;
  const bundle = proveBundle({
    name: "owner",
    seed,
    dir,
    runProver: (options) => {
      request = options;
      fs.writeFileSync(path.join(dir, "owner.json"), JSON.stringify(OWNER));
      return { status: 0 };
    },
  });
  assert.equal(bundle.proof_hex, OWNER.proof_hex);
  assert.equal(JSON.parse(request.stdinJson).seed, seed);
  assert.equal(request.args, undefined);
  assert.throws(
    () => proveBundle({ name: "owner", seed, dir, runProver: () => ({ status: 1, stderr: "prover log" }) }),
    /The STARK prover failed\.\nprover log/
  );
});

test("the full demo passes, uses the scalar as the thief's seed, and removes its key files", async (t) => {
  const { ok, text, seeds, leftovers } = await runOffline(t);
  assert.equal(ok, true, text);
  const ownerSeed = Keypair.fromSecret(seeds.owner).rawSecretKey();
  assert.equal(seeds.thief, privateScalarFromSeed(ownerSeed).toString("hex"));
  assert.match(text, /RESULT: The owner can recover the account\. All three attempts of the thief are refused\./);
  assert.ok(!text.includes("UNEXPECTED"));
  assert.ok(!text.includes(seeds.owner) && !text.includes(seeds.thief), "no secret is printed");
  assert.deepEqual(leftovers, []);
});

test("the demo fails when any step ends differently", async (t) => {
  const accept = { accepted: true, cpu: 1 };
  const refuse = (contractCode) => ({ accepted: false, contractCode, raw: `Error(Contract, #${contractCode})` });
  const changeCall = (index, result) => (contract) => {
    let call = 0;
    return async (fields) => (call++ === index ? result : contract(fields));
  };
  const cases = {
    "owner refused": { simulate: changeCall(0, refuse(2)) },
    "thief accepted": { simulate: changeCall(3, accept) },
    "thief refused for another reason": { simulate: changeCall(1, refuse(13)) },
    "error without a contract code": {
      simulate: changeCall(2, { accepted: false, contractCode: null, raw: "Error(Budget, ExceededLimit)" }),
    },
    "seed in the bundle": {
      changeBundle: (bundle, seed, name) =>
        name === "owner"
          ? { ...bundle, note_hex: Buffer.from(Keypair.fromSecret(seed).rawSecretKey()).toString("hex") }
          : bundle,
    },
  };
  for (const [name, overrides] of Object.entries(cases)) {
    const { ok, text, leftovers } = await runOffline(t, overrides);
    assert.equal(ok, false, name);
    assert.match(text, /RESULT: FAILED/, name);
    assert.ok(!text.includes("RESULT: The owner can recover"), name);
    assert.deepEqual(leftovers, [], name);
  }
});

test("a lost connection stops the demo with an error and still removes the key files", async (t) => {
  const workRoot = fs.mkdtempSync(path.join(os.tmpdir(), "dormouse-demo-test-"));
  t.after(() => fs.rmSync(workRoot, { recursive: true, force: true }));
  await assert.rejects(
    runDemo(
      { proverBin: null, wslDistro: "Ubuntu" },
      {
        log: () => {},
        prepareProver: () => {},
        readConfig: () => ({ proofSystem: "test" }),
        checkRegistry: async () => {},
        prove: ({ seed }) => syntheticBundle(seed),
        simulate: async () => {
          throw new Error("offline");
        },
        workRoot,
      }
    ),
    /offline/
  );
  assert.deepEqual(fs.readdirSync(workRoot), []);
});

test("options are checked, and there is no option for a seed", () => {
  assert.deepEqual(parseArgs([]), { proverBin: null, wslDistro: "Ubuntu", help: false });
  assert.equal(parseArgs(["--prover-bin", "/p"]).proverBin, "/p");
  assert.throws(() => parseArgs(["--prover-bin"]), /needs a value/);
  assert.throws(() => parseArgs(["--seed", "S"]), /Unknown option/);
});
