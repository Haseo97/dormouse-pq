#!/usr/bin/env node
/**
 * Dormouse (dormouse-pq) — One-command local prover CLI for Stellar PQ Dormant Account Recovery.
 *
 * Generates a public `recovery-bundle.json` (RISC Zero v3.2.0 Groth16 seed proof
 * + FIPS 204 ML-DSA-44 challenge signature) and saves the new secret ML-DSA-44
 * key seed separately to `--pq-key-out` (default: `<out>.pq-key.json`, mode 0600 on Unix)
 * before proving starts, without ever writing the raw Ed25519 seed to disk.
 * With `--stark`, it makes an S-two STARK proof instead of the Groth16 proof (see docs/stark-path.md).
 *
 * Examples (bash on Linux/WSL2 — keeps secrets out of shell history):
 *   ( read -rsp 'Testnet seed (S...): ' SECRET && echo && printf '%s\n' "$SECRET" | node scripts/prove-recovery.mjs --seed - --out my-bundle.json )
 *   ( read -rsp 'Testnet mnemonic: ' SECRET && echo && printf '%s\n' "$SECRET" | node scripts/prove-recovery.mjs --mnemonic - --account-index 0 --out my-bundle.json )
 *   node scripts/prove-recovery.mjs --random-demo --out my-bundle.json
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  Account,
  BASE_FEE,
  Contract,
  Keypair,
  Networks,
  StrKey,
  TransactionBuilder,
  rpc,
  scValToNative,
  xdr,
} from "@stellar/stellar-sdk";
import { deriveSep5Keypair } from "./sep5.mjs";
import { runHostBinary, runStarkProverBinary, toHostPath } from "./host-runner.mjs";

export const DEFAULT_TESTNET_REGISTRY =
  "CCN7EQRNENGX5DDA4YJ46BJYYEZ3CGNU6E363SHMFH4USIPMAVAY2O4V";
export const DEFAULT_TESTNET_STARK_REGISTRY =
  "CBQTJG5C2FFWKR32GED4TNCKD342VUTNIG5UGS67JKJBAZVC56R46SHU";
export const STARK_PROOF_SYSTEM_ID = "s2-stark-hidden-b8_q21_p20_f3_l4-v2";
export const STARK_DOMAIN_TAG = "dormouse-pq/stark-recovery/v0002";
export const STARK_CIRCUIT_CONSTANTS_DIGEST =
  "4130e255c3d229d69bbb3dac7bbfe3bda703a46977455771496c44b37e9565da";
export const TESTNET_PASSPHRASE = "Test SDF Network ; September 2015";
export const MAINNET_PASSPHRASE = "Public Global Stellar Network ; September 2015";
export const MAINNET_HORIZON = "https://horizon.stellar.org";
export const TESTNET_RPC_URL = "https://soroban-testnet.stellar.org";
const SIM_SOURCE_KEY = "GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN7";

export function assertSafeNetworkPassphrase(passphrase) {
  if (passphrase === MAINNET_PASSPHRASE || /Public Global Stellar Network/i.test(passphrase)) {
    throw new Error(
      "REFUSED: Stellar Mainnet passphrase detected. This prototype is strictly for Testnet — NEVER use a real Mainnet seed."
    );
  }
}

export function resolvePqKeyOutPath(outPath, explicitPqKeyOut = null) {
  if (explicitPqKeyOut) {
    return path.resolve(explicitPqKeyOut);
  }
  const absOut = path.resolve(outPath);
  if (/\.json$/i.test(absOut)) {
    return absOut.replace(/\.json$/i, ".pq-key.json");
  }
  return `${absOut}.pq-key.json`;
}

export function warnIfPqKeyNotGitignored(
  pqKeyOutPath,
  { warn = (msg) => console.error(msg) } = {}
) {
  if (!/\.pq-key\.json$/i.test(path.basename(pqKeyOutPath))) {
    warn(
      `WARNING: '${path.basename(pqKeyOutPath)}' does not end with '.pq-key.json' and is NOT covered by .gitignore (*.pq-key.json). Do not commit this secret key file!`
    );
    return true;
  }
  return false;
}

export function assertPqKeyOutDoesNotExist(pqKeyOutPath) {
  const abs = path.resolve(pqKeyOutPath);
  if (fs.existsSync(abs)) {
    throw new Error(
      `REFUSED: PQ key file already exists at ${abs}. Refusing to overwrite an existing key; choose a new path via --pq-key-out.`
    );
  }
  return abs;
}

export async function readSecretFromStdin(stream = process.stdin) {
  const chunks = [];
  for await (const chunk of stream) {
    chunks.push(typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk);
  }
  const value = Buffer.concat(chunks).toString("utf8").trim();
  if (!value) {
    throw new Error("Expected secret input on stdin (because '-' was passed), but stdin was empty.");
  }
  return value;
}

export async function resolveKeypairFromOpts(
  opts,
  { stdinStream = process.stdin, warn = (msg) => console.error(msg) } = {}
) {
  const modes = [
    opts.seed !== null && opts.seed !== undefined,
    opts.mnemonic !== null && opts.mnemonic !== undefined,
    Boolean(opts.randomDemo),
  ].filter(Boolean).length;
  if (modes !== 1) {
    throw new Error('Specify exactly one of: --seed <S...|->, --mnemonic "<words>|-" , or --random-demo');
  }

  if (opts.randomDemo) {
    return {
      keypair: Keypair.random(),
      sourceKind: "disposable-random-testnet-seed",
    };
  }

  if (opts.seed !== null && opts.seed !== undefined) {
    let seedValue;
    if (opts.seed === "-") {
      seedValue = await readSecretFromStdin(stdinStream);
    } else {
      warn(
        "WARNING: Passing --seed as a CLI argument may record it in shell history. Prefer '--seed -' to read from stdin."
      );
      seedValue = opts.seed.trim();
    }
    return {
      keypair: Keypair.fromSecret(seedValue),
      sourceKind: "raw-ed25519-seed",
    };
  }

  let mnemonicValue;
  if (opts.mnemonic === "-") {
    mnemonicValue = await readSecretFromStdin(stdinStream);
  } else {
    warn(
      "WARNING: Passing --mnemonic as a CLI argument may record it in shell history. Prefer '--mnemonic -' to read from stdin."
    );
    mnemonicValue = opts.mnemonic;
  }
  return {
    keypair: deriveSep5Keypair(mnemonicValue, opts.accountIndex),
    sourceKind: `sep5-mnemonic-m/44'/148'/${opts.accountIndex}'`,
  };
}

/**
 * Checks Stellar Mainnet Horizon to ensure the target G-address does NOT exist
 * (i.e. has no funded/active account on Mainnet).
 */
export async function assertNotMainnetAccount(
  gAddress,
  { fetchImpl = fetch, allowOffline = false } = {}
) {
  let res;
  try {
    res = await fetchImpl(`${MAINNET_HORIZON}/accounts/${gAddress}`, {
      headers: { Accept: "application/json" },
    });
  } catch (err) {
    if (allowOffline) {
      console.warn(
        `WARNING: Could not reach Mainnet Horizon (${err.message}). Proceeding ONLY because --allow-offline-check was set. NEVER use a real Mainnet seed!`
      );
      return { checked: false, existsOnMainnet: false };
    }
    throw new Error(
      `REFUSED: Could not reach Mainnet Horizon to verify ${gAddress} is not a real Mainnet account (${err.message}). Pass --allow-offline-check only if you are 100% certain this is a disposable Testnet seed.`
    );
  }

  if (res.status === 200) {
    let balancesSummary = "";
    try {
      const data = await res.json();
      const xlm = (data.balances || []).find((b) => b.asset_type === "native");
      if (xlm) balancesSummary = ` (native XLM balance: ${xlm.balance})`;
    } catch {
      // ignore JSON parse errors
    }
    throw new Error(
      `REFUSED: Account ${gAddress} EXISTS ON STELLAR MAINNET${balancesSummary}! NEVER pass a real Mainnet seed or mnemonic into this prototype.`
    );
  }

  if (res.status !== 404) {
    throw new Error(
      `REFUSED: Unexpected status ${res.status} from Mainnet Horizon while checking ${gAddress}.`
    );
  }

  return { checked: true, existsOnMainnet: false };
}

export function parseProverImageIdOutput(stdout) {
  const match = String(stdout || "").match(/IMAGE_ID_HEX=([0-9a-f]{64})/i);
  if (!match) {
    throw new Error(
      `REFUSED: Could not read IMAGE_ID_HEX from prover binary output (${
        String(stdout || "").trim() || "<empty>"
      }).`
    );
  }
  return match[1].toLowerCase();
}

export function readProverImageId({
  proverBin = null,
  wslDistro = "Ubuntu",
  runHost = runHostBinary,
} = {}) {
  const proc = runHost({
    envVars: { PRINT_IMAGE_ID_ONLY: "1" },
    proverBin,
    wslDistro,
    captureStdout: true,
  });
  if (proc.status !== 0) {
    throw new Error(
      `REFUSED: Prover binary failed while querying IMAGE_ID (exit code ${proc.status}).`
    );
  }
  return parseProverImageIdOutput(proc.stdout);
}

async function simulateRegistryView(server, registryAddress, method, args = []) {
  const contract = new Contract(registryAddress);
  const tx = new TransactionBuilder(new Account(SIM_SOURCE_KEY, "0"), {
    fee: BASE_FEE,
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(60)
    .build();

  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) {
    throw new Error(`${method} simulation failed: ${sim.error}`);
  }
  return sim.result ? scValToNative(sim.result.retval) : null;
}

export async function fetchRegistryPrecheckState(
  registryAddress,
  gAddress,
  { rpcUrl = TESTNET_RPC_URL } = {}
) {
  const server = new rpc.Server(rpcUrl);
  const pkVal = xdr.ScVal.scvBytes(Buffer.from(StrKey.decodeEd25519PublicKey(gAddress)));
  const [cfg, rawNonce] = await Promise.all([
    simulateRegistryView(server, registryAddress, "get_config"),
    simulateRegistryView(server, registryAddress, "get_nonce", [pkVal]),
  ]);

  const imageIdHex = cfg?.image_id ? Buffer.from(cfg.image_id).toString("hex").toLowerCase() : "";
  const networkIdHex = cfg?.network_id
    ? Buffer.from(cfg.network_id).toString("hex").toLowerCase()
    : "";
  if (!imageIdHex || !networkIdHex) {
    throw new Error(`Registry ${registryAddress} returned incomplete get_config`);
  }
  return {
    imageIdHex,
    networkIdHex,
    onChainNonce: BigInt(rawNonce),
  };
}

/**
 * Verifies prover IMAGE_ID, network_id, and on-chain account nonce against the
 * target Soroban registry BEFORE proving starts (and before any key file is written).
 */
export async function assertRegistryMatchesBeforeProving(
  { proverImageIdHex, networkPassphrase, targetNonce, registryAddress, gAddress },
  {
    fetchState = fetchRegistryPrecheckState,
    allowOffline = false,
    warn = (msg) => console.warn(msg),
  } = {}
) {
  let expectedNonce;
  try {
    expectedNonce = BigInt(String(targetNonce).trim());
  } catch {
    throw new Error(`REFUSED: Invalid --nonce value '${targetNonce}' (expected non-negative integer).`);
  }
  if (expectedNonce < 0n) {
    throw new Error(`REFUSED: Invalid --nonce value '${targetNonce}' (must be >= 0).`);
  }

  let state;
  try {
    state = await fetchState(registryAddress, gAddress);
  } catch (err) {
    if (allowOffline) {
      warn(
        `WARNING: Could not reach Testnet registry ${registryAddress} (${err.message}). Proceeding ONLY because --allow-offline-check was set; the Rust prover still verifies its pinned IMAGE_ID.`
      );
      return { checked: false };
    }
    throw new Error(
      `REFUSED: Could not query Testnet registry ${registryAddress} before proving (${err.message}). Pass --allow-offline-check only if you are strictly offline.`
    );
  }

  const normalizedProverId = String(proverImageIdHex).trim().toLowerCase();
  const registryImageId = String(state.imageIdHex).trim().toLowerCase();
  if (registryImageId !== normalizedProverId) {
    throw new Error(
      `REFUSED: Prover IMAGE_ID (${normalizedProverId}) does not match registry ${registryAddress} config.image_id (${registryImageId}). Rebuild pq-recovery-host from this repo so it embeds the pinned guest binary.`
    );
  }

  const expectedNetworkId = crypto
    .createHash("sha256")
    .update(networkPassphrase, "utf8")
    .digest("hex");
  const registryNetworkId = String(state.networkIdHex).trim().toLowerCase();
  if (registryNetworkId !== expectedNetworkId) {
    throw new Error(
      `REFUSED: Network passphrase SHA-256 (${expectedNetworkId}) does not match registry ${registryAddress} config.network_id (${registryNetworkId}).`
    );
  }

  const onChainNonce = BigInt(state.onChainNonce);
  if (onChainNonce !== expectedNonce) {
    throw new Error(
      `REFUSED: On-chain nonce for ${gAddress} on registry ${registryAddress} is ${onChainNonce}, but --nonce ${expectedNonce} was requested. Re-run with --nonce ${onChainNonce}.`
    );
  }

  return {
    checked: true,
    imageIdHex: registryImageId,
    networkIdHex: registryNetworkId,
    onChainNonce,
  };
}

export function parseStarkProverConfigOutput(stdout) {
  const text = String(stdout || "");
  const psMatch = text.match(/PROOF_SYSTEM=(\S+)/);
  const dtMatch = text.match(/DOMAIN_TAG=(\S+)/);
  const cdMatch = text.match(/CIRCUIT_CONSTANTS_DIGEST=([0-9a-f]{64})/i);
  if (!psMatch || !dtMatch || !cdMatch) {
    throw new Error(
      `REFUSED: Could not parse STARK prover --print-config output (${text.trim() || "<empty>"}).`
    );
  }
  return {
    proofSystem: psMatch[1],
    domainTag: dtMatch[1],
    circuitConstantsDigest: cdMatch[1].toLowerCase(),
  };
}

export function readStarkProverConfig({
  proverBin = null,
  wslDistro = "Ubuntu",
  runStark = runStarkProverBinary,
} = {}) {
  const proc = runStark({
    args: ["--print-config"],
    proverBin,
    wslDistro,
    captureStdout: true,
  });
  if (proc.status !== 0) {
    throw new Error(
      `REFUSED: STARK prover binary failed while querying --print-config (exit code ${proc.status}).`
    );
  }
  const cfg = parseStarkProverConfigOutput(proc.stdout);
  if (
    cfg.proofSystem !== STARK_PROOF_SYSTEM_ID ||
    cfg.domainTag !== STARK_DOMAIN_TAG ||
    cfg.circuitConstantsDigest !== STARK_CIRCUIT_CONSTANTS_DIGEST
  ) {
    throw new Error(
      `REFUSED: STARK prover config mismatch (got ${cfg.proofSystem} / ${cfg.domainTag} / ${cfg.circuitConstantsDigest}, expected ${STARK_PROOF_SYSTEM_ID} / ${STARK_DOMAIN_TAG} / ${STARK_CIRCUIT_CONSTANTS_DIGEST}).`
    );
  }
  return cfg;
}

export function assertNoScalarInStarkBundle(bundle) {
  if (bundle && Object.prototype.hasOwnProperty.call(bundle, "scalar_hex")) {
    throw new Error(
      "REFUSED: STARK bundle contains scalar_hex. Refusing to write a bundle that exposes the Ed25519 private scalar."
    );
  }
}

export function buildStarkProverStdinPayload({
  seed,
  networkPassphrase,
  registryAddress,
  nonce,
  pqKeyOutAbs,
  useExistingPqKey = false,
  outAbs,
  mlDsaKeygenSeedHex = null,
  hostPath = toHostPath,
}) {
  const payload = {
    seed,
    network_passphrase: networkPassphrase,
    registry_address: registryAddress,
    nonce: Number(nonce),
    pq_key_path: hostPath(pqKeyOutAbs),
    use_existing_pq_key: Boolean(useExistingPqKey),
    out_path: hostPath(outAbs),
  };
  if (mlDsaKeygenSeedHex) {
    payload.ml_dsa_keygen_seed_hex = mlDsaKeygenSeedHex;
  }
  return JSON.stringify(payload);
}

export async function fetchStarkRegistryPrecheckState(
  registryAddress,
  gAddress,
  { rpcUrl = TESTNET_RPC_URL } = {}
) {
  const server = new rpc.Server(rpcUrl);
  const pkVal = xdr.ScVal.scvBytes(Buffer.from(StrKey.decodeEd25519PublicKey(gAddress)));
  const [cfg, rawNonce] = await Promise.all([
    simulateRegistryView(server, registryAddress, "get_config"),
    simulateRegistryView(server, registryAddress, "get_nonce", [pkVal]),
  ]);

  const verifierAddress = cfg?.verifier ? String(cfg.verifier) : "";
  const networkIdHex = cfg?.network_id
    ? Buffer.from(cfg.network_id).toString("hex").toLowerCase()
    : "";
  if (!verifierAddress || !networkIdHex) {
    throw new Error(`STARK recovery registry ${registryAddress} returned incomplete get_config`);
  }
  return {
    verifierAddress,
    networkIdHex,
    onChainNonce: BigInt(rawNonce),
  };
}

export async function assertStarkRegistryMatchesBeforeProving(
  { networkPassphrase, targetNonce, registryAddress, gAddress },
  {
    fetchState = fetchStarkRegistryPrecheckState,
    allowOffline = false,
    warn = (msg) => console.warn(msg),
  } = {}
) {
  if (!registryAddress || !StrKey.isValidContract(registryAddress)) {
    throw new Error(
      `REFUSED: Valid Soroban STARK recovery contract address (--registry C...) is required in --stark mode.`
    );
  }
  let expectedNonce;
  try {
    expectedNonce = BigInt(String(targetNonce).trim());
  } catch {
    throw new Error(`REFUSED: Invalid --nonce value '${targetNonce}' (expected non-negative integer).`);
  }
  if (expectedNonce < 0n) {
    throw new Error(`REFUSED: Invalid --nonce value '${targetNonce}' (must be >= 0).`);
  }

  let state;
  try {
    state = await fetchState(registryAddress, gAddress);
  } catch (err) {
    if (allowOffline) {
      warn(
        `WARNING: Could not reach Testnet STARK recovery contract ${registryAddress} (${err.message}). Proceeding ONLY because --allow-offline-check was set.`
      );
      return { checked: false };
    }
    throw new Error(
      `REFUSED: Could not query Testnet STARK recovery contract ${registryAddress} before proving (${err.message}). Pass --allow-offline-check only if you are strictly offline.`
    );
  }

  const expectedNetworkId = crypto
    .createHash("sha256")
    .update(networkPassphrase, "utf8")
    .digest("hex");
  const registryNetworkId = String(state.networkIdHex).trim().toLowerCase();
  if (registryNetworkId !== expectedNetworkId) {
    throw new Error(
      `REFUSED: Network passphrase SHA-256 (${expectedNetworkId}) does not match STARK registry ${registryAddress} config.network_id (${registryNetworkId}).`
    );
  }

  const onChainNonce = BigInt(state.onChainNonce);
  if (onChainNonce !== expectedNonce) {
    throw new Error(
      `REFUSED: On-chain nonce for ${gAddress} on STARK registry ${registryAddress} is ${onChainNonce}, but --nonce ${expectedNonce} was requested. Re-run with --nonce ${onChainNonce}.`
    );
  }

  return {
    checked: true,
    verifierAddress: state.verifierAddress,
    networkIdHex: registryNetworkId,
    onChainNonce,
  };
}

export function parseArgs(argv) {
  const opts = {
    seed: null,
    mnemonic: null,
    accountIndex: 0,
    randomDemo: false,
    stark: false,
    useExistingPqKey: false,
    registry: DEFAULT_TESTNET_REGISTRY,
    registryExplicit: false,
    networkPassphrase: TESTNET_PASSPHRASE,
    nonce: "0",
    out: "recovery-bundle.json",
    pqKeyOut: null,
    wslDistro: "Ubuntu",
    allowOfflineCheck: false,
    proverBin: null,
  };

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--seed") opts.seed = argv[++i];
    else if (a === "--mnemonic") opts.mnemonic = argv[++i];
    else if (a === "--account-index") opts.accountIndex = Number(argv[++i]);
    else if (a === "--random-demo") opts.randomDemo = true;
    else if (a === "--stark") opts.stark = true;
    else if (a === "--use-existing-pq-key") opts.useExistingPqKey = true;
    else if (a === "--registry") {
      opts.registry = argv[++i];
      opts.registryExplicit = true;
    } else if (a === "--network-passphrase") opts.networkPassphrase = argv[++i];
    else if (a === "--nonce") opts.nonce = String(argv[++i]);
    else if (a === "--out") opts.out = argv[++i];
    else if (a === "--pq-key-out") opts.pqKeyOut = argv[++i];
    else if (a === "--wsl-distro") opts.wslDistro = argv[++i];
    else if (a === "--prover-bin") opts.proverBin = argv[++i];
    else if (a === "--allow-offline-check") opts.allowOfflineCheck = true;
    else if (a === "--help" || a === "-h") {
      console.log(`Usage: node scripts/prove-recovery.mjs [options]

Options:
  --seed <S...|->              Stellar Testnet Ed25519 secret seed, or '-' to read from stdin
  --mnemonic "<words>|-"       BIP-39 mnemonic (derives SEP-5 m/44'/148'/x' locally), or '-' to read from stdin
  --account-index <n>          SEP-5 account index (default: 0)
  --random-demo                Generate a fresh disposable Testnet keypair and tag bundle as demo_only
  --stark                      Use S-two Circle STARK prover (no Groth16; reveals neither seed nor Ed25519 private scalar; hiding is tested with no formal zero-knowledge proof and no independent review; disposable Testnet accounts only)
  --use-existing-pq-key        (--stark) Reuse existing .pq-key.json at --pq-key-out instead of creating a new one
  --registry <C...>            Soroban RecoveryRegistry address (default Groth16: ${DEFAULT_TESTNET_REGISTRY}; default STARK: ${DEFAULT_TESTNET_STARK_REGISTRY})
  --nonce <n>                  Target account nonce (default: 0)
  --out <path>                 Output public JSON bundle path (default: recovery-bundle.json)
  --pq-key-out <path>          Output path for the secret ML-DSA-44 key file (default: --out with .json -> .pq-key.json; refuses to overwrite)
  --prover-bin <path>          Path to prover binary (default: zkvm/target/release/pq-recovery-host, or stark/hidden/prover/target/release/dormouse-stark-hidden-prover with --stark)
  --wsl-distro <name>          WSL2 distro name on Windows (default: Ubuntu)
  --allow-offline-check        Allow running if Mainnet Horizon or Testnet registry RPC cannot connect
`);
      process.exit(0);
    } else {
      throw new Error(`Unknown option: ${a}`);
    }
  }
  if (opts.stark && !opts.registryExplicit) {
    opts.registry = DEFAULT_TESTNET_STARK_REGISTRY;
  }
  return opts;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));

  console.error("=========================================================================");
  console.error("DORMOUSE (dormouse-pq) — STELLAR TESTNET PROTOTYPE ONLY!");
  console.error("WARNING: NEVER USE A REAL MAINNET SEED OR MNEMONIC!");
  if (opts.stark) {
    console.error("MODE: Hash-based S-two Circle STARK (no Groth16).");
    console.error("This proof reveals neither the seed nor the Ed25519 private scalar.");
    console.error("Hiding is tested, with no formal zero-knowledge proof and no independent review. Disposable Testnet accounts only.");
  } else {
    console.error("Groth16/BN254 wrap is NOT quantum-safe. Proving runs locally (~5-7 min).");
  }
  console.error("=========================================================================");

  assertSafeNetworkPassphrase(opts.networkPassphrase);

  const resolvedPqKeyOut = resolvePqKeyOutPath(opts.out, opts.pqKeyOut);
  const pqKeyOutAbs = opts.useExistingPqKey
    ? path.resolve(resolvedPqKeyOut)
    : assertPqKeyOutDoesNotExist(resolvedPqKeyOut);
  warnIfPqKeyNotGitignored(pqKeyOutAbs);
  const { keypair, sourceKind } = await resolveKeypairFromOpts(opts);

  const gAddress = keypair.publicKey();
  console.error(`Target dormant account: ${gAddress} (source: ${sourceKind})`);
  console.error(`Target registry:        ${opts.registry || "<missing>"} (nonce=${opts.nonce})`);
  console.error(`Secret PQ key path:     ${pqKeyOutAbs}`);

  // Mainnet Horizon existence & balance safety guard
  const guard = await assertNotMainnetAccount(gAddress, {
    allowOffline: opts.allowOfflineCheck,
  });
  if (guard.checked) {
    console.error("Safety check PASSED: account does not exist on Stellar Mainnet.");
  }

  const outAbs = path.resolve(opts.out);
  fs.mkdirSync(path.dirname(outAbs), { recursive: true });
  fs.mkdirSync(path.dirname(pqKeyOutAbs), { recursive: true });

  if (opts.stark) {
    const starkCfg = readStarkProverConfig({
      proverBin: opts.proverBin,
      wslDistro: opts.wslDistro,
    });
    console.error(`STARK prover config:    ${starkCfg.proofSystem} (${starkCfg.domainTag})`);
    const starkCheck = await assertStarkRegistryMatchesBeforeProving(
      {
        networkPassphrase: opts.networkPassphrase,
        targetNonce: opts.nonce,
        registryAddress: opts.registry,
        gAddress,
      },
      { allowOffline: opts.allowOfflineCheck }
    );
    if (starkCheck.checked) {
      console.error(
        `STARK registry check PASSED: network_id and on-chain nonce (${starkCheck.onChainNonce}) match ${opts.registry}.`
      );
    }

    const stdinJson = buildStarkProverStdinPayload({
      seed: keypair.secret(),
      networkPassphrase: opts.networkPassphrase,
      registryAddress: opts.registry,
      nonce: opts.nonce,
      pqKeyOutAbs,
      useExistingPqKey: opts.useExistingPqKey,
      outAbs,
      mlDsaKeygenSeedHex: process.env.ML_DSA_KEYGEN_SEED_HEX || null,
    });

    console.error("Starting local S-two Circle STARK prover (seed passed via stdin only)...");
    const proc = runStarkProverBinary({
      stdinJson,
      proverBin: opts.proverBin,
      wslDistro: opts.wslDistro,
    });
    if (proc.status !== 0) {
      throw new Error(`STARK prover exited with code ${proc.status}`);
    }

    const bundle = JSON.parse(fs.readFileSync(outAbs, "utf8"));
    assertNoScalarInStarkBundle(bundle);
    const enriched = {
      demo_only: opts.randomDemo,
      warning: opts.randomDemo
        ? "DEMO DATA ONLY — S-two Circle STARK bundle. This proof reveals neither the seed nor the Ed25519 private scalar. Hiding is tested, with no formal zero-knowledge proof and no independent review. Disposable Testnet accounts only."
        : "TESTNET STARK RECOVERY BUNDLE — This proof reveals neither the seed nor the Ed25519 private scalar. Hiding is tested, with no formal zero-knowledge proof and no independent review. Disposable Testnet accounts only.",
      key_source_kind: sourceKind,
      generated_at_utc: new Date().toISOString(),
      ...bundle,
    };
    assertNoScalarInStarkBundle(enriched);
    fs.writeFileSync(outAbs, JSON.stringify(enriched, null, 2) + "\n");
    console.error(`SUCCESS: Public STARK recovery bundle written to ${outAbs}`);
    console.error(`SECRET ML-DSA-44 KEY FILE: ${pqKeyOutAbs}`);
    console.error("Keep this file private and backed up — without it the recovered account cannot sign.");
    return;
  }

  // Pre-proving registry compatibility check (IMAGE_ID, network_id, on-chain nonce)
  // Runs BEFORE proving and BEFORE any secret ML-DSA key file is written.
  const proverImageIdHex = readProverImageId({
    proverBin: opts.proverBin,
    wslDistro: opts.wslDistro,
  });
  console.error(`Prover IMAGE_ID:        ${proverImageIdHex}`);
  const registryCheck = await assertRegistryMatchesBeforeProving(
    {
      proverImageIdHex,
      networkPassphrase: opts.networkPassphrase,
      targetNonce: opts.nonce,
      registryAddress: opts.registry,
      gAddress,
    },
    { allowOffline: opts.allowOfflineCheck }
  );
  if (registryCheck.checked) {
    console.error(
      `Registry check PASSED: IMAGE_ID, network_id, and on-chain nonce (${registryCheck.onChainNonce}) match ${opts.registry}.`
    );
  }

  const envVars = {
    STELLAR_TEST_SECRET: keypair.secret(),
    STELLAR_EXPECTED_PUBLIC: gAddress,
    STELLAR_REGISTRY_ADDRESS: opts.registry,
    STELLAR_NETWORK_PASSPHRASE: opts.networkPassphrase,
    STELLAR_NONCE: opts.nonce,
    OUTPUT_BUNDLE_PATH: toHostPath(outAbs),
    PQ_KEY_OUT_PATH: toHostPath(pqKeyOutAbs),
  };
  if (process.env.ML_DSA_KEYGEN_SEED_HEX) {
    envVars.ML_DSA_KEYGEN_SEED_HEX = process.env.ML_DSA_KEYGEN_SEED_HEX;
  }

  console.error("Starting local RISC Zero v3.2.0 STARK + Groth16 prover...");

  const proc = runHostBinary({
    envVars,
    proverBin: opts.proverBin,
    wslDistro: opts.wslDistro,
  });

  if (proc.status !== 0) {
    throw new Error(`Prover exited with code ${proc.status}`);
  }

  // Enrich bundle with clear demo metadata & source label (still ZERO private keys!)
  const bundle = JSON.parse(fs.readFileSync(outAbs, "utf8"));
  const enriched = {
    demo_only: opts.randomDemo,
    warning: opts.randomDemo
      ? "DEMO DATA ONLY — generated from a disposable testnet seed via scripts/prove-recovery.mjs --random-demo; never reuse on mainnet."
      : "TESTNET RECOVERY BUNDLE — public proof artifacts only (contains no private seed or ML-DSA secret key).",
    key_source_kind: sourceKind,
    generated_at_utc: new Date().toISOString(),
    ...bundle,
  };
  fs.writeFileSync(outAbs, JSON.stringify(enriched, null, 2) + "\n");
  console.error(`SUCCESS: Public recovery bundle written to ${outAbs}`);
  console.error(`SECRET ML-DSA-44 KEY FILE: ${pqKeyOutAbs}`);
  console.error("Keep this file safe and private — without this file the recovered account cannot sign.");
}

if (
  process.argv[1] &&
  (import.meta.url === `file:///${process.argv[1].replace(/\\/g, "/")}` ||
    process.argv[1].endsWith("prove-recovery.mjs"))
) {
  main().catch((err) => {
    console.error(`\nERROR: ${err.message}`);
    process.exit(1);
  });
}
