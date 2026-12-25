#!/usr/bin/env node
/**
 * Dormouse (dormouse-pq) — Sign a post-recovery action with a saved ML-DSA-44 key file.
 *
 * Calls `pq-recovery-host` in sign mode (no ZK proving) and outputs public JSON only:
 *   { stellar_g_address, ed25519_pubkey_hex, message_hex, context_hex, signature_hex }
 *
 * Examples:
 *   node scripts/sign-action.mjs --key my-bundle.pq-key.json --message "authorize-transfer:100-XLM" --out signed-action.json
 *   node scripts/sign-action.mjs --key my-bundle.pq-key.json --message "hello" --context stellar-pq-action-v1
 *   node scripts/sign-action.mjs --key my-bundle.pq-key.json --message-hex 00ff10 --context my-app-v1
 */

import fs from "node:fs";
import path from "node:path";
import { runHostBinary, toHostPath } from "./host-runner.mjs";

export const DEFAULT_ACTION_CONTEXT = "stellar-pq-action-v1";

export function parseSignArgs(argv) {
  const opts = {
    key: null,
    message: null,
    messageHex: null,
    context: DEFAULT_ACTION_CONTEXT,
    out: null,
    proverBin: null,
    wslDistro: "Ubuntu",
  };

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--key") opts.key = argv[++i];
    else if (a === "--message") opts.message = argv[++i];
    else if (a === "--message-hex") opts.messageHex = argv[++i];
    else if (a === "--context") opts.context = argv[++i];
    else if (a === "--out") opts.out = argv[++i];
    else if (a === "--prover-bin") opts.proverBin = argv[++i];
    else if (a === "--wsl-distro") opts.wslDistro = argv[++i];
    else if (a === "--help" || a === "-h") {
      console.log(`Usage: node scripts/sign-action.mjs --key <file> (--message <text> | --message-hex <hex>) [options]

Options:
  --key <file>           Path to saved dormouse-ml-dsa-44-key-v1 JSON file (required)
  --message <text>       UTF-8 message text to sign
  --message-hex <hex>    Raw message bytes to sign, as hex without a 0x prefix
                         (exactly one of --message and --message-hex is required)
  --context <text>       FIPS 204 ML-DSA-44 context string (default: ${DEFAULT_ACTION_CONTEXT})
  --out <file>           Write public signed JSON to file (default: print to stdout)
  --prover-bin <path>    Path to built pq-recovery-host binary (default: <repo>/zkvm/target/release/pq-recovery-host)
  --wsl-distro <name>    WSL2 distro name on Windows (default: Ubuntu)
`);
      process.exit(0);
    } else {
      throw new Error(`Unknown option: ${a}`);
    }
  }
  return opts;
}

/**
 * Returns the message bytes as hex for the host's SIGN_MESSAGE_HEX, from exactly one of
 * `--message` (UTF-8 text) and `--message-hex` (raw bytes, passed through unchanged).
 */
export function resolveMessageHex({ message, messageHex }) {
  const given = [message, messageHex].filter((value) => value !== null);
  if (given.length !== 1 || given[0] === undefined) {
    throw new Error("Exactly one of --message <text> and --message-hex <hex> is required");
  }
  if (messageHex === null) {
    return Buffer.from(message, "utf8").toString("hex");
  }
  if (!/^(?:[0-9a-f]{2})+$/i.test(messageHex)) {
    throw new Error("--message-hex must be a non-empty, even-length hex string without a 0x prefix");
  }
  return messageHex;
}

function main() {
  const opts = parseSignArgs(process.argv.slice(2));
  if (!opts.key) {
    throw new Error("--key <file> is required");
  }
  const messageHex = resolveMessageHex(opts);

  const keyAbs = path.resolve(opts.key);
  if (!fs.existsSync(keyAbs)) {
    throw new Error(`PQ key file not found at ${keyAbs}`);
  }

  const outAbs = opts.out ? path.resolve(opts.out) : null;
  if (outAbs) {
    fs.mkdirSync(path.dirname(outAbs), { recursive: true });
  }

  const envVars = {
    SIGN_ACTION_MODE: "1",
    PQ_KEY_PATH: toHostPath(keyAbs),
    SIGN_MESSAGE_HEX: messageHex,
    SIGN_CONTEXT: opts.context,
    SIGN_OUT_PATH: outAbs ? toHostPath(outAbs) : "-",
  };

  const proc = runHostBinary({
    envVars,
    proverBin: opts.proverBin,
    wslDistro: opts.wslDistro,
    captureStdout: !outAbs,
  });

  if (proc.status !== 0) {
    throw new Error(`Host sign mode exited with code ${proc.status}`);
  }

  if (outAbs) {
    console.error(`SUCCESS: Public signed action written to ${outAbs}`);
  } else {
    process.stdout.write(proc.stdout);
  }
}

if (
  process.argv[1] &&
  (import.meta.url === `file:///${process.argv[1].replace(/\\/g, "/")}` ||
    process.argv[1].endsWith("sign-action.mjs"))
) {
  try {
    main();
  } catch (err) {
    console.error(`\nERROR: ${err.message}`);
    process.exit(1);
  }
}
