#!/usr/bin/env node
/**
 * Dormouse (dormouse-pq) — One-command local prover CLI for Stellar PQ Dormant Account Recovery.
 *
 * Generates a public `recovery-bundle.json` (RISC Zero v3.2.0 Groth16 seed proof
 * + FIPS 204 ML-DSA-44 challenge signature) WITHOUT ever writing the raw Ed25519
 * seed or ML-DSA secret key to disk.
 *
 * Examples:
 *   node scripts/prove-recovery.mjs --seed S... --out my-bundle.json
 *   node scripts/prove-recovery.mjs --mnemonic "word1 ... word12" --account-index 0 --out my-bundle.json
 *   node scripts/prove-recovery.mjs --random-demo --out demo/testnet-demo-bundle.json
 */

import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { Keypair } from "@stellar/stellar-sdk";
import { deriveSep5Keypair } from "./sep5.mjs";

export const DEFAULT_TESTNET_REGISTRY =
  "CCN7EQRNENGX5DDA4YJ46BJYYEZ3CGNU6E363SHMFH4USIPMAVAY2O4V";
export const TESTNET_PASSPHRASE = "Test SDF Network ; September 2015";
export const MAINNET_PASSPHRASE = "Public Global Stellar Network ; September 2015";
export const MAINNET_HORIZON = "https://horizon.stellar.org";

export function assertSafeNetworkPassphrase(passphrase) {
  if (passphrase === MAINNET_PASSPHRASE || /Public Global Stellar Network/i.test(passphrase)) {
    throw new Error(
      "REFUSED: Stellar Mainnet passphrase detected. This prototype is strictly for Testnet — NEVER use a real Mainnet seed."
    );
  }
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

function parseArgs(argv) {
  const opts = {
    seed: null,
    mnemonic: null,
    accountIndex: 0,
    randomDemo: false,
    registry: DEFAULT_TESTNET_REGISTRY,
    networkPassphrase: TESTNET_PASSPHRASE,
    nonce: "0",
    out: "recovery-bundle.json",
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
    else if (a === "--registry") opts.registry = argv[++i];
    else if (a === "--network-passphrase") opts.networkPassphrase = argv[++i];
    else if (a === "--nonce") opts.nonce = String(argv[++i]);
    else if (a === "--out") opts.out = argv[++i];
    else if (a === "--wsl-distro") opts.wslDistro = argv[++i];
    else if (a === "--prover-bin") opts.proverBin = argv[++i];
    else if (a === "--allow-offline-check") opts.allowOfflineCheck = true;
    else if (a === "--help" || a === "-h") {
      console.log(`Usage: node scripts/prove-recovery.mjs [options]

Options:
  --seed <S...>                Stellar Testnet Ed25519 secret seed (mutually exclusive with --mnemonic/--random-demo)
  --mnemonic "<words>"         BIP-39 mnemonic (derives SEP-5 m/44'/148'/x' seed locally off-guest)
  --account-index <n>          SEP-5 account index (default: 0)
  --random-demo                Generate a fresh disposable Testnet keypair and tag bundle as demo_only
  --registry <C...>            Soroban RecoveryRegistry address (default: ${DEFAULT_TESTNET_REGISTRY})
  --nonce <n>                  Target account nonce (default: 0)
  --out <path>                 Output JSON bundle path (default: recovery-bundle.json)
  --prover-bin <path>          Path to built pq-recovery-host binary (default: <repo>/zkvm/target/release/pq-recovery-host)
  --wsl-distro <name>          WSL2 distro name on Windows (default: Ubuntu)
  --allow-offline-check        Allow running if Mainnet Horizon safety check cannot connect
`);
      process.exit(0);
    } else {
      throw new Error(`Unknown option: ${a}`);
    }
  }
  return opts;
}

function toWslPath(winPath) {
  const abs = path.resolve(winPath);
  const match = abs.match(/^([A-Za-z]):\\(.*)$/);
  if (!match) return abs.replace(/\\/g, "/");
  return `/mnt/${match[1].toLowerCase()}/${match[2].replace(/\\/g, "/")}`;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));

  console.error("=========================================================================");
  console.error("DORMOUSE (dormouse-pq) — STELLAR TESTNET PROTOTYPE ONLY!");
  console.error("WARNING: NEVER USE A REAL MAINNET SEED OR MNEMONIC!");
  console.error("Groth16/BN254 wrap is NOT quantum-safe. Proving runs locally (~5-7 min).");
  console.error("=========================================================================");

  assertSafeNetworkPassphrase(opts.networkPassphrase);

  const modes = [Boolean(opts.seed), Boolean(opts.mnemonic), opts.randomDemo].filter(Boolean).length;
  if (modes !== 1) {
    throw new Error("Specify exactly one of: --seed <S...>, --mnemonic \"...\", or --random-demo");
  }

  let keypair;
  let sourceKind;
  if (opts.randomDemo) {
    keypair = Keypair.random();
    sourceKind = "disposable-random-testnet-seed";
  } else if (opts.seed) {
    keypair = Keypair.fromSecret(opts.seed.trim());
    sourceKind = "raw-ed25519-seed";
  } else {
    keypair = deriveSep5Keypair(opts.mnemonic, opts.accountIndex);
    sourceKind = `sep5-mnemonic-m/44'/148'/${opts.accountIndex}'`;
  }

  const gAddress = keypair.publicKey();
  console.error(`Target dormant account: ${gAddress} (source: ${sourceKind})`);
  console.error(`Target registry:        ${opts.registry} (nonce=${opts.nonce})`);

  // Mainnet Horizon existence & balance safety guard
  const guard = await assertNotMainnetAccount(gAddress, {
    allowOffline: opts.allowOfflineCheck,
  });
  if (guard.checked) {
    console.error("Safety check PASSED: account does not exist on Stellar Mainnet.");
  }

  const outAbs = path.resolve(opts.out);
  fs.mkdirSync(path.dirname(outAbs), { recursive: true });

  const envVars = {
    STELLAR_TEST_SECRET: keypair.secret(),
    STELLAR_EXPECTED_PUBLIC: gAddress,
    STELLAR_REGISTRY_ADDRESS: opts.registry,
    STELLAR_NETWORK_PASSPHRASE: opts.networkPassphrase,
    STELLAR_NONCE: opts.nonce,
    OUTPUT_BUNDLE_PATH: os.platform() === "win32" ? toWslPath(outAbs) : outAbs,
  };

  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  const defaultProverHostPath = path.join(
    repoRoot,
    "zkvm",
    "target",
    "release",
    "pq-recovery-host"
  );

  console.error("Starting local RISC Zero v3.2.0 STARK + Groth16 prover...");

  let proc;
  if (os.platform() === "win32") {
    // Pass secrets via env inside WSL2 without echoing them on command line args
    const wslEnvList = Object.keys(envVars).join(":");
    let proverWslPath;
    if (opts.proverBin) {
      proverWslPath = /^[A-Za-z]:[\\/]/.test(opts.proverBin)
        ? toWslPath(opts.proverBin)
        : opts.proverBin;
    } else {
      if (!fs.existsSync(defaultProverHostPath)) {
        throw new Error(
          `Built prover binary not found at ${defaultProverHostPath}.\n` +
            `Build it inside WSL2 with:\n` +
            `  cargo build --release --manifest-path zkvm/Cargo.toml\n` +
            `Or pass a custom WSL/Linux binary path with --prover-bin <path>.`
        );
      }
      proverWslPath = toWslPath(defaultProverHostPath);
    }
    const escapedProver = `'${proverWslPath.replace(/'/g, `'\\''`)}'`;
    proc = spawnSync(
      "wsl",
      [
        "-d",
        opts.wslDistro,
        "--",
        "bash",
        "-lc",
        `export PATH="$HOME/.cargo/bin:$HOME/.risc0/bin:$PATH"; ` +
          `if [ ! -x ${escapedProver} ]; then ` +
          `echo "ERROR: Prover binary not found or not executable at ${proverWslPath}. Build it with 'cargo build --release --manifest-path zkvm/Cargo.toml' or pass --prover-bin <path>." >&2; exit 1; fi; ` +
          `exec ${escapedProver}`,
      ],
      {
        stdio: "inherit",
        env: {
          ...process.env,
          ...envVars,
          WSLENV: process.env.WSLENV ? `${process.env.WSLENV}:${wslEnvList}` : wslEnvList,
        },
      }
    );
  } else {
    const proverBin = opts.proverBin ? path.resolve(opts.proverBin) : defaultProverHostPath;
    if (!fs.existsSync(proverBin)) {
      throw new Error(
        `Built prover binary not found at ${proverBin}.\n` +
          `Build it with:\n` +
          `  cargo build --release --manifest-path zkvm/Cargo.toml\n` +
          `Or pass a custom binary path with --prover-bin <path>.`
      );
    }
    proc = spawnSync(proverBin, [], {
      stdio: "inherit",
      env: { ...process.env, ...envVars },
    });
  }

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
}

if (import.meta.url === `file:///${process.argv[1].replace(/\\/g, "/")}` || process.argv[1]?.endsWith("prove-recovery.mjs")) {
  main().catch((err) => {
    console.error(`\nERROR: ${err.message}`);
    process.exit(1);
  });
}
