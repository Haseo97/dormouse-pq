/**
 * Shared runner for invoking the built `pq-recovery-host` binary on Linux/macOS
 * or through WSL2 on Windows (forwarding env vars cleanly via `WSLENV`).
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";

export function toWslPath(winPath) {
  const abs = path.resolve(winPath);
  const match = abs.match(/^([A-Za-z]):\\(.*)$/);
  if (!match) return abs.replace(/\\/g, "/");
  return `/mnt/${match[1].toLowerCase()}/${match[2].replace(/\\/g, "/")}`;
}

export function toHostPath(localPath, platform = os.platform()) {
  if (localPath === "-") return "-";
  const abs = path.resolve(localPath);
  return platform === "win32" ? toWslPath(abs) : abs;
}

export function getDefaultProverHostPath() {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  return path.join(repoRoot, "zkvm", "target", "release", "pq-recovery-host");
}

export function getDefaultStarkProverPath() {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  return path.join(
    repoRoot,
    "stark",
    "hidden",
    "prover",
    "target",
    "release",
    "dormouse-stark-hidden-prover"
  );
}

export function runHostBinary({
  envVars = {},
  args = [],
  stdinInput = null,
  proverBin = null,
  defaultBinPath = getDefaultProverHostPath(),
  buildHint = "cargo build --release --manifest-path zkvm/Cargo.toml",
  wslDistro = "Ubuntu",
  captureStdout = false,
  captureStderr = false,
}) {
  const stdinMode = stdinInput !== null && stdinInput !== undefined ? "pipe" : "ignore";
  const stdoutMode = captureStdout ? "pipe" : "inherit";
  const stdio = [stdinMode, stdoutMode, captureStderr ? "pipe" : "inherit"];
  const encoding = captureStdout || captureStderr ? "utf8" : undefined;

  if (os.platform() === "win32") {
    const envKeys = Object.keys(envVars);
    const wslEnvList = envKeys.join(":");
    let proverWslPath;
    if (proverBin) {
      proverWslPath = /^[A-Za-z]:[\\/]/.test(proverBin)
        ? toWslPath(proverBin)
        : proverBin;
    } else {
      if (!fs.existsSync(defaultBinPath)) {
        throw new Error(
          `Built prover binary not found at ${defaultBinPath}.\n` +
            `Build it inside WSL2 with:\n` +
            `  ${buildHint}\n` +
            `Or pass a custom WSL/Linux binary path with --prover-bin <path>.`
        );
      }
      proverWslPath = toWslPath(defaultBinPath);
    }

    const escapedProver = `'${proverWslPath.replace(/'/g, `'\\''`)}'`;
    const escapedArgs = args
      .map((a) => `'${String(a).replace(/'/g, `'\\''`)}'`)
      .join(" ");
    const execCmd = escapedArgs ? `exec ${escapedProver} ${escapedArgs}` : `exec ${escapedProver}`;

    const env = { ...process.env, ...envVars };
    if (wslEnvList) {
      env.WSLENV = process.env.WSLENV ? `${process.env.WSLENV}:${wslEnvList}` : wslEnvList;
    }

    const proc = spawnSync(
      "wsl",
      [
        "-d",
        wslDistro,
        "--",
        "bash",
        "-lc",
        `export PATH="$HOME/.cargo/bin:$HOME/.risc0/bin:$PATH"; ` +
          `if [ ! -x ${escapedProver} ]; then ` +
          `echo "ERROR: Prover binary not found or not executable at ${proverWslPath}. Build it with '${buildHint}' or pass --prover-bin <path>." >&2; exit 1; fi; ` +
          execCmd,
      ],
      {
        stdio,
        input: stdinInput ?? undefined,
        encoding,
        env,
      }
    );
    return proc;
  }

  const binPath = proverBin ? path.resolve(proverBin) : defaultBinPath;
  if (!fs.existsSync(binPath)) {
    throw new Error(
      `Built prover binary not found at ${binPath}.\n` +
        `Build it with:\n` +
        `  ${buildHint}\n` +
        `Or pass a custom binary path with --prover-bin <path>.`
    );
  }
  return spawnSync(binPath, args, {
    stdio,
    input: stdinInput ?? undefined,
    encoding,
    env: { ...process.env, ...envVars },
  });
}

export function runStarkProverBinary({
  stdinJson = null,
  args = [],
  proverBin = null,
  wslDistro = "Ubuntu",
  captureStdout = false,
  captureStderr = false,
}) {
  return runHostBinary({
    envVars: {},
    args,
    stdinInput: stdinJson,
    proverBin,
    defaultBinPath: getDefaultStarkProverPath(),
    buildHint: "cargo +nightly-2026-01-15 build --release --manifest-path stark/hidden/prover/Cargo.toml",
    wslDistro,
    captureStdout,
    captureStderr,
  });
}
