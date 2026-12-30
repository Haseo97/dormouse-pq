#!/usr/bin/env bash
set -uo pipefail

WITH_ZKVM=0
WITH_STARK=0

usage() {
  cat <<'EOF'
Usage: ./check.sh [--with-zkvm] [--with-stark]

Runs Dormouse offline verification checks (read-only toward Stellar networks;
no Stellar identity and no on-chain transactions required):
  1. Rust workspace (cargo test)
  2. Client error mapper (node --test client/src/errors.test.ts)
  3. Scripts (npm --prefix scripts ci && test)
  4. Web (npm ci, typecheck, test, build)
  5. Random @stellar/stellar-sdk keypair parity (verify-stellar-sdk-parity.mjs)

Options:
  --with-zkvm   Also run zkVM ELF execution tests: cargo test --manifest-path zkvm/Cargo.toml
                (requires Linux x86_64 or WSL2 Ubuntu with rzup)
  --with-stark  Also run STARK contract tests (stable Rust) and STARK prover B.1-B.5 tests
                (when pinned nightly-2026-01-15 toolchain is installed)
  -h, --help    Show this help message
EOF
}

for arg in "$@"; do
  case "$arg" in
    --with-zkvm)
      WITH_ZKVM=1
      ;;
    --with-stark)
      WITH_STARK=1
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Error: Unknown argument '$arg'" >&2
      usage >&2
      exit 1
      ;;
  esac
done

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR" || exit 1

# Preflight: required tools
missing=()
for cmd in cargo node npm; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    missing+=("$cmd")
  fi
done
if [ "${#missing[@]}" -gt 0 ]; then
  echo "Error: Missing required tool(s): ${missing[*]}" >&2
  echo "Install Rust (cargo) and Node.js (>= 22.18.0 LTS or >= 23.6.0) and re-run ./check.sh." >&2
  exit 1
fi

# Preflight: Node.js version >= 22.18.0 or >= 23.6.0 (native TS type stripping)
NODE_RAW="$(node -v 2>/dev/null || echo "")"
NODE_VER="${NODE_RAW#v}"
IFS='.' read -r NODE_MAJOR NODE_MINOR NODE_PATCH <<< "$NODE_VER"
NODE_MAJOR="${NODE_MAJOR:-0}"
NODE_MINOR="${NODE_MINOR:-0}"

NODE_OK=0
if [ "$NODE_MAJOR" -ge 24 ]; then
  NODE_OK=1
elif [ "$NODE_MAJOR" -eq 23 ] && [ "$NODE_MINOR" -ge 6 ]; then
  NODE_OK=1
elif [ "$NODE_MAJOR" -eq 22 ] && [ "$NODE_MINOR" -ge 18 ]; then
  NODE_OK=1
fi

if [ "$NODE_OK" -ne 1 ]; then
  echo "Error: Node.js $NODE_RAW is too old." >&2
  echo "Dormouse requires Node.js >= 22.18.0 (LTS) or >= 23.6.0 for native TypeScript type stripping." >&2
  exit 1
fi

echo "Preflight OK: $(cargo --version) | node $NODE_RAW | npm $(npm -v)"

now_ms() {
  node -e 'process.stdout.write(String(Date.now()))'
}

fmt_secs() {
  node -e "process.stdout.write((($1)/1000).toFixed(1) + 's')"
}

NAMES=()
STATUSES=()
DURATIONS=()
FAILURES=0

run_group() {
  local name="$1"
  shift
  echo ""
  echo "========================================================================"
  echo ">>> $name"
  echo "========================================================================"
  local t0 t1 elapsed rc status
  t0="$(now_ms)"
  "$@"
  rc=$?
  t1="$(now_ms)"
  elapsed=$((t1 - t0))
  if [ "$rc" -eq 0 ]; then
    status="PASS"
  else
    status="FAIL"
    FAILURES=$((FAILURES + 1))
  fi
  NAMES+=("$name")
  STATUSES+=("$status")
  DURATIONS+=("$elapsed")
}

TOTAL_START="$(now_ms)"

# 1. Rust workspace (pq-recovery-core + ml-dsa-spike + recovery-registry + recovery-pin + example-vote)
run_group "1. Rust workspace (cargo test)" cargo test

# 2. TypeScript client error mapper
run_group "2. Client error mapper" node --test client/src/errors.test.ts

# 3. CLI scripts dependencies + SEP-5 & Mainnet safety guard tests
run_group "3. Scripts (npm ci + test)" bash -c 'npm --prefix scripts ci && npm --prefix scripts test'

# 4. Web dependencies + typecheck + unit tests + production build
run_group "4. Web (ci + typecheck + test + build)" bash -c 'cd web && npm ci && npm run typecheck && npm test && npm run build'

# 5. Random @stellar/stellar-sdk keypair parity check (after group 1 fetches Cargo deps)
run_group "5. Stellar SDK parity" node scripts/verify-stellar-sdk-parity.mjs

# 6. Optional zkVM guest/host ELF execution tests
if [ "$WITH_ZKVM" -eq 1 ]; then
  run_group "6. zkVM ELF execution tests" cargo test --manifest-path zkvm/Cargo.toml
fi

# 7. Optional STARK contract & prover tests (earlier v0001 + scalar-hiding v0002)
if [ "$WITH_STARK" -eq 1 ]; then
  run_group "STARK contracts & stwo (cargo test)" cargo test --manifest-path stark/Cargo.toml
  run_group "Hidden STARK contracts (cargo test)" cargo test --manifest-path stark/hidden/Cargo.toml
  UNAME_S="$(uname -s 2>/dev/null || echo "")"
  case "$UNAME_S" in
    MINGW*|MSYS*|CYGWIN*)
      if command -v dlltool >/dev/null 2>&1 && command -v rustup >/dev/null 2>&1 && rustup toolchain list | grep -q "nightly-2026-01-15"; then
        run_group "STARK prover & B.1-B.5 (nightly)" cargo test --release --manifest-path stark/prover/Cargo.toml
        run_group "Hidden STARK prover & B.1-B.5 (nightly)" cargo test --release --manifest-path stark/hidden/prover/Cargo.toml
      elif command -v wsl >/dev/null 2>&1; then
        PROVER_WIN_DIR="$(cygpath -w "$SCRIPT_DIR/stark/prover")"
        PROVER_WSL_DIR="$(wsl -e wslpath -u "$PROVER_WIN_DIR" | tr -d '\r')"
        run_group "STARK prover & B.1-B.5 (WSL2 nightly)" wsl -e bash -lc "cd '$PROVER_WSL_DIR' && cargo test --release"
        HIDDEN_PROVER_WIN_DIR="$(cygpath -w "$SCRIPT_DIR/stark/hidden/prover")"
        HIDDEN_PROVER_WSL_DIR="$(wsl -e wslpath -u "$HIDDEN_PROVER_WIN_DIR" | tr -d '\r')"
        run_group "Hidden STARK prover & B.1-B.5 (WSL2)" wsl -e bash -lc "cd '$HIDDEN_PROVER_WSL_DIR' && cargo test --release"
      else
        echo ""
        echo "[NOTE] Skipping STARK prover nightly tests: Windows GNU dlltool not found and WSL2 unavailable."
      fi
      ;;
    *)
      if command -v rustup >/dev/null 2>&1 && rustup toolchain list | grep -q "nightly-2026-01-15"; then
        run_group "STARK prover & B.1-B.5 (nightly)" cargo test --release --manifest-path stark/prover/Cargo.toml
        run_group "Hidden STARK prover & B.1-B.5 (nightly)" cargo test --release --manifest-path stark/hidden/prover/Cargo.toml
      else
        echo ""
        echo "[NOTE] Skipping STARK prover nightly tests: rustup toolchain 'nightly-2026-01-15' not installed."
      fi
      ;;
  esac
fi

TOTAL_END="$(now_ms)"
TOTAL_MS=$((TOTAL_END - TOTAL_START))

echo ""
echo "========================================================================"
echo "Dormouse Verification Summary"
echo "========================================================================"
printf "| %-40s | %-6s | %8s |\n" "Group" "Status" "Duration"
printf "|-%-40s-|-%-6s-|-%8s-|\n" "----------------------------------------" "------" "--------"
for i in "${!NAMES[@]}"; do
  printf "| %-40s | %-6s | %8s |\n" "${NAMES[$i]}" "${STATUSES[$i]}" "$(fmt_secs "${DURATIONS[$i]}")"
done
printf "|-%-40s-|-%-6s-|-%8s-|\n" "----------------------------------------" "------" "--------"
printf "| %-40s | %-6s | %8s |\n" "Total" "$([ "$FAILURES" -eq 0 ] && echo PASS || echo FAIL)" "$(fmt_secs "$TOTAL_MS")"
echo "========================================================================"

if [ "$FAILURES" -ne 0 ]; then
  exit 1
fi
exit 0
