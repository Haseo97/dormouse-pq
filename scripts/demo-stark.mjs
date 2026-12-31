#!/usr/bin/env node
/**
 * Dormouse: STARK recovery demo in one command, owner against thief.
 *
 *   cd scripts && npm ci && npm run demo:stark
 *
 * The script makes a new random Testnet account and plays both sides:
 *   - The owner has the 32-byte seed, makes a STARK proof, and can recover the account.
 *   - The thief has only the Ed25519 private scalar, which is what Shor's algorithm could derive
 *     from the public key. The old signature check accepts the thief. The recovery contract does not.
 *
 * Every contract call is a read-only simulation on Stellar Testnet. The script never asks for a seed
 * or a phrase, needs no wallet and no funds, and sends no transaction.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  Account,
  Asset,
  BASE_FEE,
  Contract,
  Keypair,
  Networks,
  Operation,
  TransactionBuilder,
  rpc,
  xdr,
} from "@stellar/stellar-sdk";
import {
  DEFAULT_TESTNET_STARK_REGISTRY,
  TESTNET_RPC_URL,
  assertNoScalarInStarkBundle,
  assertStarkRegistryMatchesBeforeProving,
  buildStarkProverStdinPayload,
  fetchStarkRegistryPrecheckState,
  readStarkProverConfig,
} from "./prove-recovery.mjs";
import { buildScalarEncodings, searchBufferForEncodings } from "./compare-scalar-exposure.mjs";
import { getDefaultStarkProverPath, runStarkProverBinary, toWslPath } from "./host-runner.mjs";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const PROVER_DIR = path.join(REPO_ROOT, "stark", "hidden", "prover");
const TESTNET_TX_CPU_LIMIT = 400_000_000;
/** Order of the Ed25519 base point. */
const L = (1n << 252n) + 27742317777372353535851937790883648493n;

const REFUSAL_REASONS = {
  2: "all other checks pass, but the STARK proof does not",
  9: "the proof belongs to another account",
  10: "the proof is bound to another ML-DSA key",
};

const RECOVERY_FIELDS = [
  "ed25519_pubkey_hex",
  "ml_dsa_pubkey_hex",
  "ml_dsa_signature_hex",
  "journal_hex",
  "proof_hex",
];

function sha512(...parts) {
  return crypto.createHash("sha512").update(Buffer.concat(parts)).digest();
}

function littleEndianToBigInt(bytes) {
  return BigInt(`0x${Buffer.from(bytes).reverse().toString("hex")}`);
}

function bigIntToLittleEndian32(value) {
  return Buffer.from(value.toString(16).padStart(64, "0"), "hex").reverse();
}

/** RFC 8032: the private scalar is the clamped first half of SHA-512(seed). */
export function privateScalarFromSeed(seed) {
  const scalar = Buffer.from(sha512(Buffer.from(seed)).subarray(0, 32));
  scalar[0] &= 248;
  scalar[31] &= 127;
  scalar[31] |= 64;
  return scalar;
}

/**
 * Signs with the private scalar and the public key alone. The seed is not an input. The one-time
 * nonce comes from a fresh random key that the thief makes.
 */
export function signWithScalarOnly(scalar, publicKey, message) {
  const nonceKey = Keypair.random();
  const nonce = littleEndianToBigInt(privateScalarFromSeed(nonceKey.rawSecretKey()));
  const R = Buffer.from(nonceKey.rawPublicKey());
  const challenge = littleEndianToBigInt(sha512(R, Buffer.from(publicKey), Buffer.from(message)));
  const s = (nonce + (challenge % L) * littleEndianToBigInt(scalar)) % L;
  return Buffer.concat([R, bigIntToLittleEndian32(s)]);
}

/** A payment from the old account to the thief, signed with the scalar. It is never submitted. */
export function forgePaymentWithScalar(scalar, ownerAddress) {
  const ownerPublic = Keypair.fromPublicKey(ownerAddress);
  const payment = new TransactionBuilder(new Account(ownerAddress, "0"), {
    fee: BASE_FEE,
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(
      Operation.payment({
        destination: Keypair.random().publicKey(),
        asset: Asset.native(),
        amount: "100",
      })
    )
    .setTimeout(60)
    .build();
  const hash = Buffer.from(payment.hash());
  const signature = signWithScalarOnly(scalar, ownerPublic.rawPublicKey(), hash);
  return { hash, signature, accepted: ownerPublic.verify(hash, signature) };
}

function pickRecoveryFields(bundle) {
  return Object.fromEntries(RECOVERY_FIELDS.map((field) => [field, bundle[field]]));
}

/** The three ways in which the thief tries to take the owner's account. */
export function buildThiefAttempts(ownerBundle, thiefBundle) {
  const owner = pickRecoveryFields(ownerBundle);
  const thief = pickRecoveryFields(thiefBundle);
  return [
    {
      title: "Own key in the owner's bundle",
      fields: { ...owner, ml_dsa_pubkey_hex: thief.ml_dsa_pubkey_hex },
      expectedCode: 10,
    },
    {
      title: "Own bundle for the owner's account",
      fields: { ...thief, ed25519_pubkey_hex: owner.ed25519_pubkey_hex },
      expectedCode: 9,
    },
    {
      title: "Own proof in the owner's bundle",
      fields: { ...owner, proof_hex: thief.proof_hex },
      expectedCode: 2,
    },
  ];
}

/** Names of the secrets that appear in a public bundle, in any encoding that we search for. */
export function findSecretsInBundle(bundle, secrets) {
  const haystacks = [Buffer.from(JSON.stringify(bundle), "utf8")];
  for (const [key, value] of Object.entries(bundle)) {
    if (key.endsWith("_hex")) haystacks.push(Buffer.from(value, "hex"));
  }
  return Object.entries(secrets)
    .filter(([, secret]) => {
      const encodings = buildScalarEncodings(secret);
      return haystacks.some((bytes) => searchBufferForEncodings(bytes, encodings).length > 0);
    })
    .map(([name]) => name);
}

/** The first contract error in a simulation message is the one that `register_recovery` returned. */
export function parseContractErrorCode(message) {
  const match = String(message ?? "").match(/Error\(Contract, #(\d+)\)/);
  return match ? Number(match[1]) : null;
}

/** Retries a Testnet call. A failed connection throws, so it never counts as a refusal. */
export async function withRetry(
  call,
  { tries = 3, wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms)) } = {}
) {
  for (let attempt = 1; ; attempt++) {
    try {
      return await call();
    } catch (err) {
      if (attempt >= tries) {
        throw new Error(`No answer from Stellar Testnet (${err.message}). Please try again.`);
      }
      await wait(2000 * attempt);
    }
  }
}

/** Checks that the recovery contract is on Testnet and that the account is not recovered yet. */
async function checkTestnetRegistry(gAddress) {
  const state = await withRetry(() =>
    fetchStarkRegistryPrecheckState(DEFAULT_TESTNET_STARK_REGISTRY, gAddress)
  );
  await assertStarkRegistryMatchesBeforeProving(
    {
      networkPassphrase: Networks.TESTNET,
      targetNonce: "0",
      registryAddress: DEFAULT_TESTNET_STARK_REGISTRY,
      gAddress,
    },
    { fetchState: async () => state }
  );
}

/** Simulates `register_recovery`. Nothing is signed and nothing is submitted. */
export async function simulateRecovery(
  fields,
  { server = new rpc.Server(TESTNET_RPC_URL), retry = withRetry } = {}
) {
  // Any valid public key can be the source of a simulation. It does not have to exist.
  const tx = new TransactionBuilder(new Account(Keypair.random().publicKey(), "0"), {
    fee: BASE_FEE,
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(
      new Contract(DEFAULT_TESTNET_STARK_REGISTRY).call(
        "register_recovery",
        ...RECOVERY_FIELDS.map((field) => xdr.ScVal.scvBytes(Buffer.from(fields[field], "hex")))
      )
    )
    .setTimeout(60)
    .build();

  const sim = await retry(() => server.simulateTransaction(tx));
  if (rpc.Api.isSimulationError(sim)) {
    return { accepted: false, contractCode: parseContractErrorCode(sim.error), raw: sim.error };
  }
  return { accepted: true, cpu: Number(sim.transactionData.build().resources.instructions) };
}

/** Builds the prover when it is missing. On Windows, the build runs inside WSL2 like the prover. */
export function ensureProver({
  proverBin = null,
  wslDistro = "Ubuntu",
  platform = os.platform(),
  exists = fs.existsSync,
  spawn = spawnSync,
  log = console.log,
} = {}) {
  if (proverBin || exists(getDefaultStarkProverPath())) return { built: false };

  log("      Building the prover. This happens once and can take a few minutes.");
  // The build must start in this folder, because its rust-toolchain.toml picks the pinned nightly.
  let proc;
  if (platform === "win32") {
    const wslDir = toWslPath(PROVER_DIR).replace(/'/g, `'\\''`);
    const command = `export PATH="$HOME/.cargo/bin:$PATH"; cd '${wslDir}' && cargo build --release`;
    proc = spawn("wsl", ["-d", wslDistro, "--", "bash", "-lc", command], { stdio: "inherit" });
  } else {
    proc = spawn("cargo", ["build", "--release"], { cwd: PROVER_DIR, stdio: "inherit" });
  }

  if (proc.error || proc.status !== 0) {
    throw new Error(
      "The prover could not be built. Install Rust with rustup (https://rustup.rs) and try again."
    );
  }
  return { built: true };
}

/** Runs the prover once and returns the public bundle. The seed goes through stdin only. */
export function proveBundle({
  name,
  seed,
  dir,
  proverBin,
  wslDistro,
  runProver = runStarkProverBinary,
}) {
  const outAbs = path.join(dir, `${name}.json`);
  const proc = runProver({
    stdinJson: buildStarkProverStdinPayload({
      seed,
      networkPassphrase: Networks.TESTNET,
      registryAddress: DEFAULT_TESTNET_STARK_REGISTRY,
      nonce: "0",
      pqKeyOutAbs: path.join(dir, `${name}.pq-key.json`),
      outAbs,
    }),
    proverBin,
    wslDistro,
    captureStderr: true,
  });
  if (proc.error || proc.status !== 0) {
    throw new Error(`The STARK prover failed.\n${proc.error?.message ?? proc.stderr ?? ""}`.trim());
  }
  const bundle = JSON.parse(fs.readFileSync(outAbs, "utf8"));
  assertNoScalarInStarkBundle(bundle);
  return bundle;
}

export function parseArgs(argv) {
  const opts = { proverBin: null, wslDistro: "Ubuntu", help: false };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") {
      opts.help = true;
    } else if (arg === "--prover-bin" || arg === "--wsl-distro") {
      const value = argv[++i];
      if (!value || value.startsWith("--")) throw new Error(`${arg} needs a value.`);
      opts[arg === "--prover-bin" ? "proverBin" : "wslDistro"] = value;
    } else {
      throw new Error(`Unknown option: ${arg}`);
    }
  }
  return opts;
}

const HELP = `Usage: npm run demo:stark [-- options]

Makes a disposable Testnet account and shows two people who try to recover it with a STARK proof:
the owner, who has the seed, and a thief, who has only the Ed25519 private scalar.
All contract calls are simulations. No wallet, no funds, and no seed to enter.

Options:
  --prover-bin <path>   Use this prover binary instead of building one
  --wsl-distro <name>   WSL2 distro on Windows (default: Ubuntu)
  -h, --help            Show this text
`;

function shortAddress(address) {
  return `${address.slice(0, 6)}...${address.slice(-6)}`;
}

function row(title, result, detail = "") {
  return `      ${title.padEnd(36)}${result.padEnd(11)}${detail}`.trimEnd();
}

function proofDetail(bundle) {
  const { stark_time_secs: seconds, proof_bytes: bytes } = bundle.benchmarks;
  return `in ${seconds.toFixed(1)} s, ${bytes.toLocaleString("en-US")} bytes, checked locally`;
}

function cpuDetail(cpu) {
  const share = ((100 * cpu) / TESTNET_TX_CPU_LIMIT).toFixed(1);
  return `${cpu.toLocaleString("en-US")} CPU instructions, ${share}% of the limit`;
}

function firstLine(text) {
  return String(text).split("\n")[0];
}

/** Runs the whole demo. Returns true only if every step ended as expected. */
export async function runDemo(
  opts,
  {
    log = console.log,
    prepareProver = ensureProver,
    readConfig = readStarkProverConfig,
    checkRegistry = checkTestnetRegistry,
    prove = proveBundle,
    simulate = simulateRecovery,
    workRoot = path.join(PROVER_DIR, "target"),
  } = {}
) {
  const { proverBin, wslDistro } = opts;
  let ok = true;
  const check = (passed) => {
    if (!passed) ok = false;
    return passed;
  };

  log("DORMOUSE: STARK recovery demo, owner against thief");
  log("Stellar Testnet, simulation only. No wallet, no funds, no seed to enter.\n");

  log("[1/4] Prover");
  prepareProver({ proverBin, wslDistro, log });
  const { proofSystem } = readConfig({ proverBin, wslDistro });
  log(`      Ready: ${proofSystem}`);

  log("\n[2/4] New random account");
  const owner = Keypair.random();
  const ownerAddress = owner.publicKey();
  await checkRegistry(ownerAddress);
  log(`      ${shortAddress(ownerAddress)}, disposable and not recovered yet`);

  // The folder is inside target/, which Git ignores. Only this folder is removed at the end.
  fs.mkdirSync(workRoot, { recursive: true });
  const dir = fs.mkdtempSync(path.join(workRoot, "demo-stark-"));
  try {
    log("\n[3/4] THE OWNER has the seed");
    log("      Making the proof. This takes about 10 seconds on a laptop.");
    const ownerSeed = Buffer.from(owner.rawSecretKey());
    const scalar = privateScalarFromSeed(ownerSeed);
    const ownerBundle = prove({ name: "owner", seed: owner.secret(), dir, proverBin, wslDistro });
    log(row("STARK proof from the seed", "MADE", proofDetail(ownerBundle)));

    const leaked = findSecretsInBundle(ownerBundle, { seed: ownerSeed, scalar });
    check(leaked.length === 0);
    log(row("Seed or scalar in the bundle", leaked.length ? "FOUND" : "NOT FOUND", leaked.join(", ")));

    const recovery = await simulate(pickRecoveryFields(ownerBundle));
    check(recovery.accepted);
    log(
      recovery.accepted
        ? row("Recovery on Testnet", "ACCEPTED", cpuDetail(recovery.cpu))
        : row("Recovery on Testnet", "REFUSED", `UNEXPECTED: ${firstLine(recovery.raw)}`)
    );

    log("\n[4/4] THE THIEF has the private scalar, but not the seed");
    const payment = forgePaymentWithScalar(scalar, ownerAddress);
    check(payment.accepted);
    log(
      row(
        "Signature on a payment",
        payment.accepted ? "ACCEPTED" : "REFUSED",
        payment.accepted ? "by the old Ed25519 check (not submitted)" : "UNEXPECTED"
      )
    );

    // The prover needs a seed. The scalar is all that the thief has, so the thief tries that.
    const thiefBundle = prove({ name: "thief", seed: scalar.toString("hex"), dir, proverBin, wslDistro });
    check(thiefBundle.stellar_g_address !== ownerAddress);
    log(
      row(
        "STARK proof from the scalar",
        "MADE",
        `but it proves another account: ${shortAddress(thiefBundle.stellar_g_address)}`
      )
    );

    for (const { title, fields, expectedCode } of buildThiefAttempts(ownerBundle, thiefBundle)) {
      const result = await simulate(fields);
      const got = result.accepted ? "no error" : firstLine(result.raw);
      const detail = check(!result.accepted && result.contractCode === expectedCode)
        ? `#${expectedCode}, ${REFUSAL_REASONS[expectedCode]}`
        : `UNEXPECTED: wanted #${expectedCode}, got ${got}`;
      log(row(title, result.accepted ? "ACCEPTED" : "REFUSED", detail));
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }

  log(
    ok
      ? "\nRESULT: The owner can recover the account. All three attempts of the thief are refused."
      : "\nRESULT: FAILED. At least one step did not end as expected."
  );
  log("No transaction was sent, and the key files of this run are deleted.");
  log("\nLimits: This script computed the scalar from the seed, because no quantum computer can derive it");
  log("today. The three attempts show the checks at work. They do not prove that every attack fails.");
  log("Dormouse is an unaudited Testnet prototype.");
  return ok;
}

if (process.argv[1] && path.basename(process.argv[1]) === "demo-stark.mjs") {
  try {
    const opts = parseArgs(process.argv.slice(2));
    if (opts.help) console.log(HELP);
    else if (!(await runDemo(opts))) process.exitCode = 1;
  } catch (err) {
    console.error(`\nERROR: ${err.message}`);
    process.exitCode = 1;
  }
}
