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

export function runHostBinary({
  envVars,
  proverBin = null,
  wslDistro = "Ubuntu",
  captureStdout = false,
}) {
  const defaultProverHostPath = getDefaultProverHostPath();
  const stdio = captureStdout ? ["ignore", "pipe", "inherit"] : "inherit";

  if (os.platform() === "win32") {
    const wslEnvList = Object.keys(envVars).join(":");
    let proverWslPath;
    if (proverBin) {
      proverWslPath = /^[A-Za-z]:[\\/]/.test(proverBin)
        ? toWslPath(proverBin)
        : proverBin;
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
          `echo "ERROR: Prover binary not found or not executable at ${proverWslPath}. Build it with 'cargo build --release --manifest-path zkvm/Cargo.toml' or pass --prover-bin <path>." >&2; exit 1; fi; ` +
          `exec ${escapedProver}`,
      ],
      {
        stdio,
        encoding: captureStdout ? "utf8" : undefined,
        env: {
          ...process.env,
          ...envVars,
          WSLENV: process.env.WSLENV ? `${process.env.WSLENV}:${wslEnvList}` : wslEnvList,
        },
      }
    );
    return proc;
  }

  const binPath = proverBin ? path.resolve(proverBin) : defaultProverHostPath;
  if (!fs.existsSync(binPath)) {
    throw new Error(
      `Built prover binary not found at ${binPath}.\n` +
        `Build it with:\n` +
        `  cargo build --release --manifest-path zkvm/Cargo.toml\n` +
        `Or pass a custom binary path with --prover-bin <path>.`
    );
  }
  return spawnSync(binPath, [], {
    stdio,
    encoding: captureStdout ? "utf8" : undefined,
    env: { ...process.env, ...envVars },
  });
}
