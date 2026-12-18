import { spawnSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  Address,
  Account,
  BASE_FEE,
  Keypair,
  Networks,
  Operation,
  SorobanDataBuilder,
  StrKey,
  TransactionBuilder,
  rpc,
  xdr,
} from "@stellar/stellar-sdk";

export const TESTNET_RPC_URL = "https://soroban-testnet.stellar.org";
export const EXPLORER_TX_BASE = "https://stellar.expert/explorer/testnet/tx/";

export const VERIFIER_CONTRACT =
  "CAE74CV54FAAL5HQE3IN3WL4CSJ74KTJLDXZMQAOMBWMZB3PQSK3CFRM";
export const VERIFIER_WASM_HASH =
  "c90667bec71e58abd030306af60f2179085c7d4cba7d96890de0e203b9b1c5a8";

export const REGISTRY_V2_CONTRACT =
  "CCN7EQRNENGX5DDA4YJ46BJYYEZ3CGNU6E363SHMFH4USIPMAVAY2O4V";
export const REGISTRY_V2_WASM_HASH =
  "e3184b892075df99101c505bbeba1f8dc00e2fd5b59176220421b9cefc4aea41";

export const RECORDED_ACCOUNT =
  "GDAYWOPTPQWBRBDPBPK5TO6I2XMJXJTMTNTUR5CB6SCVCPKOK3ZOIXAW";

const SECONDS_PER_LEDGER = 5;
const FALLBACK_EXTEND_TO = 120_000;
const SAFETY_MARGIN_LEDGERS = 100;
// Stellar transaction fee is a u32 (max 4,294,967,295 stroops = ~429.5 XLM).
// Keep a generous safety headroom so a single ExtendFootprintTTL tx never overflows u32.
const SAFE_MAX_TX_FEE_STROOPS = 2_500_000_000;

export function buildTtlLedgerKeys() {
  const verifierScAddr = Address.fromString(VERIFIER_CONTRACT).toScAddress();
  const registryScAddr = Address.fromString(REGISTRY_V2_CONTRACT).toScAddress();
  const recordedPubkeyBytes = Buffer.from(StrKey.decodeEd25519PublicKey(RECORDED_ACCOUNT));

  return [
    {
      name: "Verifier instance",
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: verifierScAddr,
          key: xdr.ScVal.scvLedgerKeyContractInstance(),
          durability: xdr.ContractDataDurability.persistent(),
        })
      ),
    },
    {
      name: "Verifier WASM code",
      key: xdr.LedgerKey.contractCode(
        new xdr.LedgerKeyContractCode({
          hash: Buffer.from(VERIFIER_WASM_HASH, "hex"),
        })
      ),
    },
    {
      name: "Registry v2 instance",
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: registryScAddr,
          key: xdr.ScVal.scvLedgerKeyContractInstance(),
          durability: xdr.ContractDataDurability.persistent(),
        })
      ),
    },
    {
      name: "Registry v2 WASM code",
      key: xdr.LedgerKey.contractCode(
        new xdr.LedgerKeyContractCode({
          hash: Buffer.from(REGISTRY_V2_WASM_HASH, "hex"),
        })
      ),
    },
    {
      name: "Recorded Binding (GDAYWOPT...)",
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: registryScAddr,
          key: xdr.ScVal.scvVec([
            xdr.ScVal.scvSymbol("Binding"),
            xdr.ScVal.scvBytes(recordedPubkeyBytes),
          ]),
          durability: xdr.ContractDataDurability.persistent(),
        })
      ),
    },
    {
      name: "Recorded Nonce (GDAYWOPT...)",
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: registryScAddr,
          key: xdr.ScVal.scvVec([
            xdr.ScVal.scvSymbol("Nonce"),
            xdr.ScVal.scvBytes(recordedPubkeyBytes),
          ]),
          durability: xdr.ContractDataDurability.persistent(),
        })
      ),
    },
  ];
}

export async function readArchivalSettings(server) {
  try {
    const cfgKey = xdr.LedgerKey.configSetting(
      new xdr.LedgerKeyConfigSetting({
        configSettingId: xdr.ConfigSettingId.configSettingStateArchival(),
      })
    );
    const res = await server.getLedgerEntries(cfgKey);
    const entry = res.entries?.[0];
    if (!entry) return null;
    const settings = entry.val.configSetting().stateArchivalSettings();
    const maxEntryTtl = Number(settings.maxEntryTtl());
    const minPersistentTtl = Number(settings.minPersistentTtl());
    return {
      maxEntryTtl:
        Number.isFinite(maxEntryTtl) && maxEntryTtl > SAFETY_MARGIN_LEDGERS
          ? maxEntryTtl
          : null,
      minPersistentTtl: Number.isFinite(minPersistentTtl) ? minPersistentTtl : null,
    };
  } catch {
    return null;
  }
}

export async function inspectTtlEntries(server) {
  const specs = buildTtlLedgerKeys();
  const res = await server.getLedgerEntries(...specs.map((s) => s.key));
  const latestLedger = Number(res.latestLedger);
  const byKeyB64 = new Map();
  for (const e of res.entries ?? []) {
    byKeyB64.set(e.key.toXDR("base64"), e);
  }

  const nowMs = Date.now();
  const rows = specs.map((spec) => {
    const found = byKeyB64.get(spec.key.toXDR("base64"));
    if (!found || found.liveUntilLedgerSeq === undefined) {
      return {
        name: spec.name,
        found: false,
        liveUntilLedger: null,
        ledgersRemaining: null,
        daysRemaining: null,
        approxExpiryUtc: null,
      };
    }
    const liveUntilLedger = Number(found.liveUntilLedgerSeq);
    const ledgersRemaining = liveUntilLedger - latestLedger;
    const secondsRemaining = ledgersRemaining * SECONDS_PER_LEDGER;
    const daysRemaining = secondsRemaining / 86_400;
    const approxExpiryUtc = new Date(nowMs + secondsRemaining * 1000).toISOString();
    return {
      name: spec.name,
      found: true,
      liveUntilLedger,
      ledgersRemaining,
      daysRemaining,
      approxExpiryUtc,
    };
  });

  return { latestLedger, rows };
}

function formatTtlTable(label, { latestLedger, rows }) {
  console.log(`\n=== ${label} (latest ledger: ${latestLedger}) ===`);
  for (const r of rows) {
    if (!r.found) {
      console.log(`  - ${r.name.padEnd(32)} | MISSING / ARCHIVED`);
      continue;
    }
    const days = r.daysRemaining.toFixed(2).padStart(6);
    const dateShort = r.approxExpiryUtc.replace(".000Z", "Z");
    console.log(
      `  - ${r.name.padEnd(32)} | liveUntil=${r.liveUntilLedger} | remaining=${String(
        r.ledgersRemaining
      ).padStart(7)} ledgers (~${days} d) | approx=${dateShort}`
    );
  }
}

function parseCliArgs(argv) {
  let checkOnly = false;
  let sourceAlias = null;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--check") {
      checkOnly = true;
    } else if (arg === "--source") {
      sourceAlias = argv[++i] ?? null;
    } else if (arg.startsWith("--source=")) {
      sourceAlias = arg.slice("--source=".length);
    } else if (arg === "-h" || arg === "--help") {
      printUsage();
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  return { checkOnly, sourceAlias };
}

function printUsage() {
  console.log(
    [
      "Usage:",
      "  node scripts/extend-ttl.mjs --check",
      "  node scripts/extend-ttl.mjs --source <stellar-cli-testnet-identity>",
      "  STELLAR_SECRET_KEY=S... node scripts/extend-ttl.mjs",
      "",
      "Extends TTL for all 6 Dormouse Testnet Soroban entries in ONE ExtendFootprintTTL tx:",
      "  1. Verifier instance        (CAE74...CFRM)",
      "  2. Verifier WASM code       (c9066...c5a8)",
      "  3. Registry v2 instance     (CCN7E...2O4V)",
      "  4. Registry v2 WASM code    (e3184...ea41)",
      "  5. Recorded Binding         (GDAYWOPT...)",
      "  6. Recorded Nonce           (GDAYWOPT...)",
    ].join("\n")
  );
}

function resolveTestnetSigner(sourceAlias) {
  if (sourceAlias) {
    const res = spawnSync("stellar", ["keys", "secret", sourceAlias], {
      encoding: "utf8",
    });
    if (res.status !== 0) {
      throw new Error(
        `Failed to read Stellar CLI identity "${sourceAlias}". ` +
          `Create & fund one on Testnet first: stellar keys generate ${sourceAlias} --network testnet --fund`
      );
    }
    const secret = res.stdout.trim();
    if (!StrKey.isValidEd25519SecretSeed(secret)) {
      throw new Error(`Identity "${sourceAlias}" did not return a valid Ed25519 secret seed.`);
    }
    return Keypair.fromSecret(secret);
  }

  const envSecret = (
    process.env.STELLAR_SECRET_KEY ||
    process.env.DORMOUSE_TESTNET_SECRET ||
    ""
  ).trim();
  if (envSecret) {
    if (!StrKey.isValidEd25519SecretSeed(envSecret)) {
      throw new Error("Environment variable secret is not a valid Ed25519 secret seed (S...).");
    }
    return Keypair.fromSecret(envSecret);
  }

  throw new Error(
    "Missing Testnet signer. Pass --source <stellar-cli identity> or set STELLAR_SECRET_KEY=S... (or pass --check for read-only mode)."
  );
}

async function main() {
  const { checkOnly, sourceAlias } = parseCliArgs(process.argv.slice(2));
  const server = new rpc.Server(TESTNET_RPC_URL);

  const archival = await readArchivalSettings(server);
  const maxEntryTtl = archival?.maxEntryTtl ?? null;
  let extendTo =
    maxEntryTtl !== null ? maxEntryTtl - SAFETY_MARGIN_LEDGERS : FALLBACK_EXTEND_TO;

  console.log(
    `Soroban Testnet StateArchival maxEntryTtl=${
      maxEntryTtl !== null ? maxEntryTtl : "unreadable (using fallback)"
    }${
      archival?.minPersistentTtl != null ? `, minPersistentTtl=${archival.minPersistentTtl}` : ""
    } -> initial target extendTo=${extendTo} ledgers (~${(
      (extendTo * SECONDS_PER_LEDGER) /
      86_400
    ).toFixed(2)} days)`
  );

  const before = await inspectTtlEntries(server);
  formatTtlTable(checkOnly ? "TTL Check (Read-Only)" : "BEFORE ExtendFootprintTTL", before);

  if (checkOnly) {
    const missing = before.rows.filter((r) => !r.found);
    if (missing.length > 0) {
      console.error(`\nERROR: ${missing.length} entry/entries missing or archived!`);
      process.exit(1);
    }
    return;
  }

  const missingBefore = before.rows.filter((r) => !r.found);
  if (missingBefore.length > 0) {
    throw new Error(
      `Cannot extend missing/archived entries: ${missingBefore.map((m) => m.name).join(", ")}`
    );
  }

  const signer = resolveTestnetSigner(sourceAlias);
  console.log(`\nSubmitting ONE ExtendFootprintTTL transaction from ${signer.publicKey()}...`);

  const sourceAccount = await server.getAccount(signer.publicKey());
  const baseSequence = sourceAccount.sequenceNumber();
  const allKeys = buildTtlLedgerKeys().map((s) => s.key);
  const sorobanData = new SorobanDataBuilder().setReadOnly(allKeys).build();

  const buildExtendTx = (targetExtendTo) =>
    new TransactionBuilder(new Account(signer.publicKey(), baseSequence), {
      fee: BASE_FEE,
      networkPassphrase: Networks.TESTNET,
    })
      .addOperation(Operation.extendFootprintTtl({ extendTo: targetExtendTo }))
      .setSorobanData(sorobanData)
      .setTimeout(60)
      .build();

  let tx = buildExtendTx(extendTo);
  let sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) {
    throw new Error(`Simulation failed: ${sim.error}`);
  }

  let totalFeeEst = Number(sim.minResourceFee ?? "0") + Number(BASE_FEE);
  if (totalFeeEst > SAFE_MAX_TX_FEE_STROOPS) {
    const scale = SAFE_MAX_TX_FEE_STROOPS / totalFeeEst;
    const scaledExtendTo = Math.max(FALLBACK_EXTEND_TO, Math.floor(extendTo * scale));
    console.log(
      `Initial simulation fee (${totalFeeEst.toLocaleString()} stroops) exceeds single-tx u32 safety budget (${SAFE_MAX_TX_FEE_STROOPS.toLocaleString()} stroops). Scaling extendTo ${extendTo} -> ${scaledExtendTo} ledgers (~${(
        (scaledExtendTo * SECONDS_PER_LEDGER) /
        86_400
      ).toFixed(2)} days) and re-simulating...`
    );
    extendTo = scaledExtendTo;
    tx = buildExtendTx(extendTo);
    sim = await server.simulateTransaction(tx);
    if (rpc.Api.isSimulationError(sim)) {
      throw new Error(`Scaled simulation failed: ${sim.error}`);
    }
    totalFeeEst = Number(sim.minResourceFee ?? "0") + Number(BASE_FEE);
  }

  const minResourceFee = sim.minResourceFee ?? "0";
  console.log(
    `Simulation OK (extendTo=${extendTo} ledgers, minResourceFee=${minResourceFee} stroops, estTotal=${(
      totalFeeEst / 1e7
    ).toFixed(4)} XLM). Signing & sending...`
  );

  const assembled = rpc.assembleTransaction(tx, sim).build();
  assembled.sign(signer);

  const sent = await server.sendTransaction(assembled);
  if (sent.status === "ERROR") {
    const code = sent.errorResult?.result?.()?.switch?.()?.name;
    throw new Error(
      `sendTransaction ERROR (${code || "unknown"}): ${
        sent.errorResult?.toXDR("base64") || JSON.stringify(sent)
      }`
    );
  }

  let finalRes = await server.getTransaction(sent.hash);
  for (let i = 0; i < 30 && finalRes.status === "NOT_FOUND"; i++) {
    await new Promise((r) => setTimeout(r, 1500));
    finalRes = await server.getTransaction(sent.hash);
  }

  if (finalRes.status !== "SUCCESS") {
    throw new Error(`Transaction ${sent.hash} did not succeed: status=${finalRes.status}`);
  }

  const feeCharged = finalRes.resultXdr ? finalRes.resultXdr.feeCharged().toString() : "unknown";
  console.log(`\nSUCCESS!`);
  console.log(`  TX_HASH:  ${sent.hash}`);
  console.log(`  EXPLORER: ${EXPLORER_TX_BASE}${sent.hash}`);
  console.log(`  LEDGER:   ${finalRes.ledger}`);
  console.log(`  FEE:      ${feeCharged} stroops`);

  const after = await inspectTtlEntries(server);
  formatTtlTable("AFTER ExtendFootprintTTL", after);
}

const isEntrypoint =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isEntrypoint) {
  main().catch((err) => {
    console.error(`\nERROR: ${err.message}`);
    process.exit(1);
  });
}
