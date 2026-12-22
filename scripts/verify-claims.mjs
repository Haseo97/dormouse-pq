import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  Account,
  Address,
  BASE_FEE,
  Contract,
  Networks,
  StrKey,
  TransactionBuilder,
  rpc,
  scValToNative,
  xdr,
} from "@stellar/stellar-sdk";
import {
  RECORDED_ACCOUNT,
  REGISTRY_V2_CONTRACT,
  REGISTRY_V2_WASM_HASH,
  TESTNET_RPC_URL,
  VERIFIER_CONTRACT,
  VERIFIER_WASM_HASH,
  inspectTtlEntries,
} from "./extend-ttl.mjs";

const TESTNET_HORIZON_URL = "https://horizon-testnet.stellar.org";
const SIM_SOURCE_KEY = "GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN7";

const EXPECTED_IMAGE_ID =
  "2dc0126959500583087d378508d7d4f7d2340b3ddb1b2c3422f2874052b186d8";
const EXPECTED_NETWORK_ID = crypto
  .createHash("sha256")
  .update(Networks.TESTNET, "utf8")
  .digest("hex");

const REGISTER_RECOVERY_TX =
  "2b7fc90cd8ac53dea8a98a2c37c32e3af18590ee779407bb030ac6df4f317675";
const VERIFY_BOUND_SIG_TX =
  "94860b8515042d8bf8b1330de6e2457859c840d3c751e912be5e4bbf1f80a52b";

const TTL_WARN_DAYS = 2;

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const demoBundlePath = path.resolve(__dirname, "../demo/testnet-demo-bundle.json");

let passCount = 0;
let warnCount = 0;
let failCount = 0;

function report(status, label, detail) {
  if (status === "PASS") passCount++;
  else if (status === "WARN") warnCount++;
  else failCount++;
  const tag = `[${status}]`.padEnd(6);
  console.log(`${tag} ${label}${detail ? ` — ${detail}` : ""}`);
}

async function simulateReadOnly(server, contractId, method, args = []) {
  const contract = new Contract(contractId);
  const tx = new TransactionBuilder(new Account(SIM_SOURCE_KEY, "0"), {
    fee: BASE_FEE,
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(60)
    .build();

  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) {
    throw new Error(sim.error);
  }
  return sim.result ? scValToNative(sim.result.retval) : null;
}

async function checkContractAndWasm(server, label, contractId, expectedWasmHash) {
  const instanceKey = xdr.LedgerKey.contractData(
    new xdr.LedgerKeyContractData({
      contract: Address.fromString(contractId).toScAddress(),
      key: xdr.ScVal.scvLedgerKeyContractInstance(),
      durability: xdr.ContractDataDurability.persistent,
    })
  );
  const codeKey = xdr.LedgerKey.contractCode(
    new xdr.LedgerKeyContractCode({
      hash: Buffer.from(expectedWasmHash, "hex"),
    })
  );

  const res = await server.getLedgerEntries(instanceKey, codeKey);
  const byKey = new Map((res.entries ?? []).map((e) => [e.key.toXdr("base64"), e]));

  const instEntry = byKey.get(instanceKey.toXdr("base64"));
  const codeEntry = byKey.get(codeKey.toXdr("base64"));

  if (!instEntry) {
    report("FAIL", `${label} contract instance`, `missing on Testnet (${contractId})`);
    return;
  }

  const contractData = xdr.expectUnionVariant(instEntry.val, "contractData").contractData;
  const instance = xdr.expectUnionVariant(contractData.val, "scvContractInstance").instance;
  const exec = xdr.expectUnionVariant(instance.executable, "contractExecutableWasm");
  const actualWasmHash = Buffer.from(exec.wasmHash.toBytes()).toString("hex");
  if (actualWasmHash !== expectedWasmHash) {
    report(
      "FAIL",
      `${label} WASM hash`,
      `expected ${expectedWasmHash}, got ${actualWasmHash}`
    );
    return;
  }

  if (!codeEntry) {
    report("FAIL", `${label} WASM code entry`, `code ledger entry missing (${expectedWasmHash})`);
    return;
  }

  report(
    "PASS",
    `${label} contract & WASM hash`,
    `${contractId} -> wasm=${actualWasmHash.slice(0, 12)}... (liveUntil=${instEntry.liveUntilLedgerSeq})`
  );
}

async function checkTxSuccess(server, label, txHash) {
  const rpcTx = await server.getTransaction(txHash);
  if (rpcTx.status === "SUCCESS") {
    report("PASS", label, `SUCCESS on ledger ${rpcTx.ledger} (Soroban RPC) · tx=${txHash}`);
    return;
  }
  if (rpcTx.status === "FAILED") {
    report("FAIL", label, `FAILED on ledger ${rpcTx.ledger} (Soroban RPC) · tx=${txHash}`);
    return;
  }

  // Soroban RPC only retains recent tx history (~24h); fall back to Stellar Testnet Horizon.
  const hzRes = await fetch(`${TESTNET_HORIZON_URL}/transactions/${txHash}`, {
    headers: { Accept: "application/json" },
  });
  if (!hzRes.ok) {
    report(
      "FAIL",
      label,
      `not found in Soroban RPC (${rpcTx.status}) or Horizon (HTTP ${hzRes.status}) · tx=${txHash}`
    );
    return;
  }
  const data = await hzRes.json();
  if (data.successful === true) {
    report(
      "PASS",
      label,
      `SUCCESS on ledger ${data.ledger} (Testnet Horizon; fee=${data.fee_charged} stroops) · tx=${txHash}`
    );
  } else {
    report("FAIL", label, `successful=${data.successful} on ledger ${data.ledger} · tx=${txHash}`);
  }
}

async function main() {
  console.log("Dormouse (dormouse-pq) — Key-less On-Chain Claim Checker (Stellar Testnet)\n");
  const server = new rpc.Server(TESTNET_RPC_URL);

  // 1. Both contracts exist and WASM hashes match
  await checkContractAndWasm(server, "Verifier", VERIFIER_CONTRACT, VERIFIER_WASM_HASH);
  await checkContractAndWasm(server, "Registry v2", REGISTRY_V2_CONTRACT, REGISTRY_V2_WASM_HASH);

  // 2. Registry v2 config: verifier, image_id, network_id
  try {
    const cfg = await simulateReadOnly(server, REGISTRY_V2_CONTRACT, "get_config");
    const verifierAddr = String(cfg?.verifier ?? "");
    const imageIdHex = cfg?.image_id ? Buffer.from(cfg.image_id).toString("hex") : "";
    const networkIdHex = cfg?.network_id ? Buffer.from(cfg.network_id).toString("hex") : "";

    if (verifierAddr === VERIFIER_CONTRACT) {
      report("PASS", "Registry v2 config.verifier", verifierAddr);
    } else {
      report("FAIL", "Registry v2 config.verifier", `expected ${VERIFIER_CONTRACT}, got ${verifierAddr}`);
    }

    if (imageIdHex === EXPECTED_IMAGE_ID) {
      report("PASS", "Registry v2 config.image_id", imageIdHex);
    } else {
      report("FAIL", "Registry v2 config.image_id", `expected ${EXPECTED_IMAGE_ID}, got ${imageIdHex}`);
    }

    if (networkIdHex === EXPECTED_NETWORK_ID) {
      report("PASS", "Registry v2 config.network_id", `${networkIdHex} (Testnet)`);
    } else {
      report("FAIL", "Registry v2 config.network_id", `expected ${EXPECTED_NETWORK_ID}, got ${networkIdHex}`);
    }
  } catch (err) {
    report("FAIL", "Registry v2 get_config", err.message);
  }

  // 3. Recorded register_recovery and verify_bound_signature transactions are SUCCESS
  await checkTxSuccess(server, "Recorded register_recovery tx", REGISTER_RECOVERY_TX);
  await checkTxSuccess(server, "Recorded verify_bound_signature tx", VERIFY_BOUND_SIG_TX);

  // 4. Binding for recorded account exists and get_nonce == 1
  try {
    const recordedPk = xdr.ScVal.scvBytes(
      Buffer.from(StrKey.decodeEd25519PublicKey(RECORDED_ACCOUNT))
    );
    const [binding, nonceRaw] = await Promise.all([
      simulateReadOnly(server, REGISTRY_V2_CONTRACT, "get_binding", [recordedPk]),
      simulateReadOnly(server, REGISTRY_V2_CONTRACT, "get_nonce", [recordedPk]),
    ]);
    const nonce = Number(nonceRaw);

    if (binding && typeof binding === "object") {
      const pkHash = binding.ml_dsa_pubkey_hash
        ? Buffer.from(binding.ml_dsa_pubkey_hash).toString("hex")
        : "";
      report(
        "PASS",
        `Recorded binding (${RECORDED_ACCOUNT.slice(0, 10)}...)`,
        `exists (bound_at_ledger=${binding.bound_at_ledger}, ml_dsa_pk_hash=${pkHash.slice(0, 12)}...)`
      );
    } else {
      report("FAIL", `Recorded binding (${RECORDED_ACCOUNT})`, "get_binding returned null");
    }

    if (nonce === 1) {
      report("PASS", `Recorded account get_nonce (${RECORDED_ACCOUNT.slice(0, 10)}...)`, "nonce == 1");
    } else {
      report("FAIL", `Recorded account get_nonce (${RECORDED_ACCOUNT})`, `expected 1, got ${nonce}`);
    }
  } catch (err) {
    report("FAIL", "Recorded account binding/nonce check", err.message);
  }

  // 5. Official demo bundle pubkey nonce == 0 (UNSPENT)
  try {
    const demoBundle = JSON.parse(fs.readFileSync(demoBundlePath, "utf8"));
    const demoPk = xdr.ScVal.scvBytes(Buffer.from(demoBundle.ed25519_pubkey_hex, "hex"));
    const demoNonce = Number(
      await simulateReadOnly(server, REGISTRY_V2_CONTRACT, "get_nonce", [demoPk])
    );
    if (demoNonce === 0) {
      report(
        "PASS",
        `Official demo bundle nonce (${demoBundle.stellar_g_address.slice(0, 10)}...)`,
        "nonce == 0 (UNSPENT)"
      );
    } else {
      report(
        "FAIL",
        `Official demo bundle nonce (${demoBundle.stellar_g_address})`,
        `expected 0 (UNSPENT), got ${demoNonce}`
      );
    }
  } catch (err) {
    report("FAIL", "Official demo bundle nonce check", err.message);
  }

  // 6. TTL remaining for all 11 entries; WARN if < 2 days, FAIL if missing
  try {
    const ttl = await inspectTtlEntries(server);
    for (const row of ttl.rows) {
      if (!row.found) {
        report("FAIL", `TTL: ${row.name}`, "MISSING / ARCHIVED");
      } else if (row.daysRemaining < TTL_WARN_DAYS) {
        report(
          "WARN",
          `TTL: ${row.name}`,
          `liveUntil=${row.liveUntilLedger} (${row.ledgersRemaining} ledgers, ~${row.daysRemaining.toFixed(
            2
          )} d < ${TTL_WARN_DAYS} d; approx ${row.approxExpiryUtc}) — run npm run extend-ttl`
        );
      } else {
        report(
          "PASS",
          `TTL: ${row.name}`,
          `liveUntil=${row.liveUntilLedger} (${row.ledgersRemaining} ledgers, ~${row.daysRemaining.toFixed(
            2
          )} d; approx ${row.approxExpiryUtc})`
        );
      }
    }
  } catch (err) {
    report("FAIL", "TTL entries inspection", err.message);
  }

  console.log(`\nSummary: ${passCount} PASS, ${warnCount} WARN, ${failCount} FAIL`);
  if (failCount > 0) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error(`\n[FAIL] Unhandled error: ${err.message}`);
  process.exit(1);
});
