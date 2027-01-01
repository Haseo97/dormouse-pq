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
  EXAMPLE_VOTE_CONTRACT,
  EXAMPLE_VOTE_MEMBER_A,
  EXAMPLE_VOTE_MEMBER_B,
  EXAMPLE_VOTE_WASM_HASH,
  RECORDED_ACCOUNT,
  RECOVERY_PIN_CONTRACT,
  RECOVERY_PIN_WASM_HASH,
  REGISTRY_V2_CONTRACT,
  REGISTRY_V2_WASM_HASH,
  STARK_HIDDEN_EARLIER_PIN_CONTRACT,
  STARK_HIDDEN_EARLIER_REBIND_ACCOUNT,
  STARK_HIDDEN_EARLIER_RECORDED_ACCOUNT,
  STARK_HIDDEN_EARLIER_RECOVERY_CONTRACT,
  STARK_HIDDEN_EARLIER_TABLE_CONTRACT,
  STARK_HIDDEN_EARLIER_TABLE_WASM_HASH,
  STARK_HIDDEN_EARLIER_VERIFIER_CONTRACT,
  STARK_HIDDEN_EARLIER_VERIFIER_WASM_HASH,
  STARK_HIDDEN_PIN_CONTRACT,
  STARK_HIDDEN_REBIND_ACCOUNT,
  STARK_HIDDEN_RECORDED_ACCOUNT,
  STARK_HIDDEN_RECOVERY_CONTRACT,
  STARK_HIDDEN_RECOVERY_WASM_HASH,
  STARK_HIDDEN_TABLE_CONTRACT,
  STARK_HIDDEN_TABLE_WASM_HASH,
  STARK_HIDDEN_VERIFIER_CONTRACT,
  STARK_HIDDEN_VERIFIER_WASM_HASH,
  STARK_PIN_CONTRACT,
  STARK_REBIND_ACCOUNT,
  STARK_RECORDED_ACCOUNT,
  STARK_RECOVERY_CONTRACT,
  STARK_RECOVERY_WASM_HASH,
  STARK_VERIFIER_CONTRACT,
  STARK_VERIFIER_WASM_HASH,
  TESTNET_RPC_URL,
  VERIFIER_CONTRACT,
  VERIFIER_WASM_HASH,
  inspectTtlEntries,
} from "./extend-ttl.mjs";
import { judgeDemoNonce } from "./demo-nonce.mjs";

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
const STARK_REGISTER_RECOVERY_TX =
  "ec49c4c0ece553edaf6aeab4961c406e04fea9c43dcc49a8a5556fc8ee4c99d7";
const EXPECTED_STARK_BOUND_LEDGER = 6399939;
const STARK_PIN_TXS = [
  ["Earlier STARK pin deploy tx", "e5661f8388cc27a6ada28ac1a8e61f184fa0b90075a8e8140e7586c832863c60"],
  ["Earlier STARK pin tx (recorded account)", "081a209cf521eb36c1f7ceb66794bea27a283acf0e421b4ccf5f6adadad2412d"],
  ["Earlier STARK re-bind demo: owner register_recovery tx", "33e5058f9203df5f4b82340329e1d5858b64fae7fe359711f5b5fe26d90620b2"],
  ["Earlier STARK re-bind demo: pin tx", "881637a30ff90a0430cd4aec151d614bfe95c947198fa3a5dafa5635171685e9"],
  ["Earlier STARK re-bind demo: second register_recovery tx", "49a9d1d403612bd7e37ebf951faa2a4148d62dca0214cd0be3b3bb0f0b6c2d6b"],
  ["Earlier STARK pin and re-bind TTL extension tx", "4f89cd523c5cd588098b4e08be963dc4fdbe9c2dec36b034db3569922147248b"],
];
const STARK_HIDDEN_EARLIER_REGISTER_RECOVERY_TX =
  "f3047125c979fc6060406184ba06e19064a89b8756e6d62d59443d7b943712ec";
const EXPECTED_STARK_HIDDEN_EARLIER_BOUND_LEDGER = 6519110;
const STARK_HIDDEN_EARLIER_TXS = [
  ["Earlier v0002 STARK table deploy tx", "8697cc5be48dd8ab9b6a9daf5b1908a929b39b38a2a68a5b05fb3ef6870dc867"],
  ["Earlier v0002 STARK verifier deploy tx", "8d61c4eb2f263082bf3a6e0923f258a4e8e6a0e1c5e9c214502f69d6e255f2b8"],
  ["Earlier v0002 STARK recovery deploy tx", "af9b336e3c252daf6214188c42cd7e5d0f5ecc2564c649c6b641a0351143571b"],
  ["Earlier v0002 STARK pin deploy tx", "07fdfc2c76c0a95deae72462797f89f4561029ce292cf0deb4ae3c59c4f71e48"],
  ["Earlier v0002 STARK deploy TTL extension tx", "45a2b8623ee51c0210241e0f857a7fd5d6f1b23388a9d34023fdeda5da988b7c"],
  ["Earlier v0002 STARK comparison earlier register_recovery tx", "974c0c790843abc41edba5bc6065b12bbe43ad9a0210edca3226500c0ee79ddf"],
  ["Earlier v0002 STARK pin tx (recorded account)", "b783b9e36f29480dc9d58226973a1761c84aa507a31807601e2b685c9cdff9f8"],
  ["Earlier v0002 STARK recorded binding TTL extension tx", "0af5b85408fdbc1b71761329e4cf44d3152caba014fe4171816c08a94c1a22a9"],
  ["Earlier v0002 STARK re-bind demo: owner register_recovery tx", "44b3c0f61d10fe14d4b9236375c8ae5cc35e0bb41da7c1d15841ee5c39135686"],
  ["Earlier v0002 STARK re-bind demo: pin tx", "a598b3889c52d955152a009181ba6503219d4c80337f2d020d7cfc43429cf0cd"],
  ["Earlier v0002 STARK re-bind demo: second register_recovery tx", "620be75dbb73ad5b1cbc24eb2dba88bab6040219b95e7e01720116ae6de836b0"],
  ["Earlier v0002 STARK re-bind demo TTL extension tx", "14233577b7ad19feb7935fd6fb1f8fce97df0a44be6a8a9272a53ef0f0c3d320"],
];
const STARK_HIDDEN_REGISTER_RECOVERY_TX =
  "c1da86ba8992f7c948c25eee4f866532030d0a4284a47c1197620c57e130c16e";
const EXPECTED_STARK_HIDDEN_BOUND_LEDGER = 6521328;
const STARK_HIDDEN_TXS = [
  ["STARK table deploy tx", "f64d75d55a61ad5ff64aad3ec72c3834647336e62f8eb07f04289bc1364d5710"],
  ["STARK verifier deploy tx", "7ccbb7731314abb375dd445475f240bb45de270b44131f619f3691dd26fac9ad"],
  ["STARK recovery deploy tx", "4bcee0feba90d0600253aa95d7565d5eca6178d02893c15aaf1d908ccd7f50b8"],
  ["STARK pin deploy tx", "2538475bff90c0bd90fa037175af0a5fd03e4c2ef59553012009d1ced268dd55"],
  ["STARK deploy TTL extension tx", "593bf84e49c6a56bdf2cee995b3af2cb135a6c7689ec210dde2184f0d20b24b0"],
  ["STARK comparison earlier register_recovery tx", "cf8f979232cee2c174760ec299e65ead69b5db7558db8f44ac2a3f20717f451e"],
  ["STARK pin tx (recorded account)", "f55f30542ad21c8f9af4203711f036db4ff4f2136307b53b40b3c1461f505c22"],
  ["STARK recorded binding TTL extension tx", "d74ec1cba83d897b180c9fed808adde81cdaef9d7250a5786a8ab0795867387a"],
  ["STARK re-bind demo: owner register_recovery tx", "02fb5f6220f2894081832a730aa98749c63d9d9e8109ad1e5f1f26016228aba9"],
  ["STARK re-bind demo: pin tx", "5271bf6f8ae96aaef328539e6a5b5aa4d138005192f3467cf28df95b3b156ca8"],
  ["STARK re-bind demo: second register_recovery tx", "846d9d497bbcbc18f0fd5669622815060448d19c39df4cb30eab56b3ee3e5d5f"],
  ["STARK re-bind demo TTL extension tx", "fb293a2b61737b91ae671b70c72a804e62dc132df6dd92d8dcbf43a7e98069c8"],
];
const STARK_MIN_TTL_LEDGER = 7_083_268;
const EXPECTED_STARK_REGISTRY_ID = crypto
  .createHash("sha256")
  .update(STARK_RECOVERY_CONTRACT, "utf8")
  .digest("hex");
const EXPECTED_STARK_HIDDEN_EARLIER_REGISTRY_ID = crypto
  .createHash("sha256")
  .update(STARK_HIDDEN_EARLIER_RECOVERY_CONTRACT, "utf8")
  .digest("hex");
const EXPECTED_STARK_HIDDEN_REGISTRY_ID = crypto
  .createHash("sha256")
  .update(STARK_HIDDEN_RECOVERY_CONTRACT, "utf8")
  .digest("hex");

const EXAMPLE_VOTE_CUTOFF_LEDGER = 6439690;
const EXAMPLE_VOTE_TXS = [
  ["Example app: old-key vote tx before the cutoff", "3b730b472e3bc75a4ce5befe0eac774180b122079ce1e162da95d7de4520f91e"],
  ["Example app: new-key vote tx after the cutoff", "9e7d76e672a4daa38359e0c15223b7c34f2063551a5b145269fb32116e562891"],
];

const TTL_WARN_DAYS = 2;

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const demoDir = path.resolve(__dirname, "../demo");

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

async function checkDemoNonce(server, { label, contractId, file, spareFiles }) {
  const load = (rel) => ({
    file: `demo/${rel}`,
    bundle: JSON.parse(fs.readFileSync(path.join(demoDir, rel), "utf8")),
  });
  try {
    const demo = load(file);
    const { status, detail } = await judgeDemoNonce({
      demo,
      spares: spareFiles.map(load),
      readNonce: async (bundle) =>
        Number(
          await simulateReadOnly(server, contractId, "get_nonce", [
            xdr.ScVal.scvBytes(Buffer.from(bundle.ed25519_pubkey_hex, "hex")),
          ])
        ),
    });
    report(status, `${label} (${demo.bundle.stellar_g_address.slice(0, 10)}...)`, detail);
  } catch (err) {
    report("FAIL", `${label} check`, err.message);
  }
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
  await checkDemoNonce(server, {
    label: "Official demo bundle nonce",
    contractId: REGISTRY_V2_CONTRACT,
    file: "testnet-demo-bundle.json",
    spareFiles: [1, 2, 3, 4, 5].map((n) => `judge-bundles/judge-${n}.json`),
  });

  // 6. Scalar-hiding S-two STARK contracts (v0002), config, live txs, binding, pin, and unspent demo nonce
  await checkContractAndWasm(
    server,
    "STARK Table",
    STARK_HIDDEN_TABLE_CONTRACT,
    STARK_HIDDEN_TABLE_WASM_HASH
  );
  await checkContractAndWasm(
    server,
    "STARK Verifier",
    STARK_HIDDEN_VERIFIER_CONTRACT,
    STARK_HIDDEN_VERIFIER_WASM_HASH
  );
  await checkContractAndWasm(
    server,
    "STARK Recovery",
    STARK_HIDDEN_RECOVERY_CONTRACT,
    STARK_HIDDEN_RECOVERY_WASM_HASH
  );

  // Verify verifier instance storage pins DataKey::Table == STARK_HIDDEN_TABLE_CONTRACT
  try {
    const verInstKey = xdr.LedgerKey.contractData(
      new xdr.LedgerKeyContractData({
        contract: Address.fromString(STARK_HIDDEN_VERIFIER_CONTRACT).toScAddress(),
        key: xdr.ScVal.scvLedgerKeyContractInstance(),
        durability: xdr.ContractDataDurability.persistent,
      })
    );
    const verRes = await server.getLedgerEntries(verInstKey);
    const verEntry = verRes.entries?.[0];
    if (!verEntry) {
      report("FAIL", "STARK Verifier config.table", "verifier instance missing");
    } else {
      const cd = xdr.expectUnionVariant(verEntry.val, "contractData").contractData;
      const inst = xdr.expectUnionVariant(cd.val, "scvContractInstance").instance;
      const storage = inst.storage ?? [];
      let foundTable = "";
      for (const pair of storage) {
        const k = scValToNative(pair.key);
        if ((Array.isArray(k) && k[0] === "Table") || k === "Table") {
          foundTable = String(scValToNative(pair.val));
        }
      }
      if (foundTable === STARK_HIDDEN_TABLE_CONTRACT) {
        report("PASS", "STARK Verifier config.table", foundTable);
      } else {
        report(
          "FAIL",
          "STARK Verifier config.table",
          `expected ${STARK_HIDDEN_TABLE_CONTRACT}, got ${foundTable || "<missing>"}`
        );
      }
    }
  } catch (err) {
    report("FAIL", "STARK Verifier config.table", err.message);
  }

  try {
    const hcfg = await simulateReadOnly(server, STARK_HIDDEN_RECOVERY_CONTRACT, "get_config");
    const hVerifier = String(hcfg?.verifier ?? "");
    const hNetworkId = hcfg?.network_id ? Buffer.from(hcfg.network_id).toString("hex") : "";
    const hRegistryId = hcfg?.registry_id ? Buffer.from(hcfg.registry_id).toString("hex") : "";

    if (hVerifier === STARK_HIDDEN_VERIFIER_CONTRACT) {
      report("PASS", "STARK Recovery config.verifier", hVerifier);
    } else {
      report(
        "FAIL",
        "STARK Recovery config.verifier",
        `expected ${STARK_HIDDEN_VERIFIER_CONTRACT}, got ${hVerifier}`
      );
    }

    if (hNetworkId === EXPECTED_NETWORK_ID) {
      report("PASS", "STARK Recovery config.network_id", `${hNetworkId} (Testnet)`);
    } else {
      report(
        "FAIL",
        "STARK Recovery config.network_id",
        `expected ${EXPECTED_NETWORK_ID}, got ${hNetworkId}`
      );
    }

    if (hRegistryId === EXPECTED_STARK_HIDDEN_REGISTRY_ID) {
      report(
        "PASS",
        "STARK Recovery config.registry_id",
        `${hRegistryId} (SHA-256 of contract ID)`
      );
    } else {
      report(
        "FAIL",
        "STARK Recovery config.registry_id",
        `expected ${EXPECTED_STARK_HIDDEN_REGISTRY_ID}, got ${hRegistryId}`
      );
    }
  } catch (err) {
    report("FAIL", "STARK Recovery get_config", err.message);
  }

  await checkTxSuccess(
    server,
    "Recorded STARK register_recovery tx",
    STARK_HIDDEN_REGISTER_RECOVERY_TX
  );

  try {
    const hiddenRecPk = xdr.ScVal.scvBytes(
      Buffer.from(StrKey.decodeEd25519PublicKey(STARK_HIDDEN_RECORDED_ACCOUNT))
    );
    const [hBinding, hNonceRaw] = await Promise.all([
      simulateReadOnly(server, STARK_HIDDEN_RECOVERY_CONTRACT, "get_binding", [hiddenRecPk]),
      simulateReadOnly(server, STARK_HIDDEN_RECOVERY_CONTRACT, "get_nonce", [hiddenRecPk]),
    ]);
    const hNonce = Number(hNonceRaw);

    if (
      hBinding &&
      typeof hBinding === "object" &&
      Number(hBinding.bound_at_ledger) === EXPECTED_STARK_HIDDEN_BOUND_LEDGER
    ) {
      const pkHash = hBinding.ml_dsa_pubkey_hash
        ? Buffer.from(hBinding.ml_dsa_pubkey_hash).toString("hex")
        : "";
      report(
        "PASS",
        `STARK recorded binding (${STARK_HIDDEN_RECORDED_ACCOUNT.slice(0, 10)}...)`,
        `exists (bound_at_ledger=${hBinding.bound_at_ledger}, ml_dsa_pk_hash=${pkHash.slice(0, 12)}...)`
      );
    } else {
      report(
        "FAIL",
        `STARK recorded binding (${STARK_HIDDEN_RECORDED_ACCOUNT})`,
        `expected bound_at_ledger=${EXPECTED_STARK_HIDDEN_BOUND_LEDGER}, got ${JSON.stringify(hBinding)}`
      );
    }

    if (hNonce === 1) {
      report(
        "PASS",
        `STARK recorded account get_nonce (${STARK_HIDDEN_RECORDED_ACCOUNT.slice(0, 10)}...)`,
        "nonce == 1"
      );
    } else {
      report(
        "FAIL",
        `STARK recorded account get_nonce (${STARK_HIDDEN_RECORDED_ACCOUNT})`,
        `expected 1, got ${hNonce}`
      );
    }

    const hiddenRebindPk = xdr.ScVal.scvBytes(
      Buffer.from(StrKey.decodeEd25519PublicKey(STARK_HIDDEN_REBIND_ACCOUNT))
    );
    const hRebindNonce = Number(
      await simulateReadOnly(server, STARK_HIDDEN_RECOVERY_CONTRACT, "get_nonce", [hiddenRebindPk])
    );
    report(
      hRebindNonce === 2 ? "PASS" : "FAIL",
      `STARK re-bind demo account get_nonce (${STARK_HIDDEN_REBIND_ACCOUNT.slice(0, 10)}...)`,
      hRebindNonce === 2 ? "nonce == 2" : `expected 2, got ${hRebindNonce}`
    );
  } catch (err) {
    report("FAIL", "STARK recorded account binding/nonce check", err.message);
  }

  await checkDemoNonce(server, {
    label: "STARK demo bundle nonce",
    contractId: STARK_HIDDEN_RECOVERY_CONTRACT,
    file: "stark-demo-bundle.json",
    spareFiles: [1, 2, 3].map((n) => `stark-spares/stark-spare-${n}.json`),
  });

  await checkContractAndWasm(server, "STARK Pin", STARK_HIDDEN_PIN_CONTRACT, RECOVERY_PIN_WASM_HASH);
  try {
    const hPinRegistry = String(
      await simulateReadOnly(server, STARK_HIDDEN_PIN_CONTRACT, "get_registry")
    );
    if (hPinRegistry === STARK_HIDDEN_RECOVERY_CONTRACT) {
      report("PASS", "STARK Pin get_registry", hPinRegistry);
    } else {
      report(
        "FAIL",
        "STARK Pin get_registry",
        `expected ${STARK_HIDDEN_RECOVERY_CONTRACT}, got ${hPinRegistry}`
      );
    }
  } catch (err) {
    report("FAIL", "STARK Pin get_registry", err.message);
  }
  for (const [label, txHash] of STARK_HIDDEN_TXS) {
    await checkTxSuccess(server, label, txHash);
  }
  for (const [label, account, expected] of [
    ["STARK Pin status, recorded account", STARK_HIDDEN_RECORDED_ACCOUNT, "Pinned"],
    ["STARK Pin status, re-bind demo account", STARK_HIDDEN_REBIND_ACCOUNT, "Rebound"],
  ]) {
    try {
      const pk = xdr.ScVal.scvBytes(Buffer.from(StrKey.decodeEd25519PublicKey(account)));
      const raw = await simulateReadOnly(server, STARK_HIDDEN_PIN_CONTRACT, "status", [pk]);
      const actual = Array.isArray(raw) ? raw[0] : raw;
      report(
        actual === expected ? "PASS" : "FAIL",
        `${label} (${account.slice(0, 10)}...)`,
        actual === expected ? actual : `expected ${expected}, got ${actual}`
      );
    } catch (err) {
      report("FAIL", `${label} (${account.slice(0, 10)}...)`, err.message);
    }
  }

  // 6b. Earlier v0002 STARK contracts (before CPU optimization), config, live txs, binding, and pin
  await checkContractAndWasm(
    server,
    "Earlier v0002 STARK Table",
    STARK_HIDDEN_EARLIER_TABLE_CONTRACT,
    STARK_HIDDEN_EARLIER_TABLE_WASM_HASH
  );
  await checkContractAndWasm(
    server,
    "Earlier v0002 STARK Verifier",
    STARK_HIDDEN_EARLIER_VERIFIER_CONTRACT,
    STARK_HIDDEN_EARLIER_VERIFIER_WASM_HASH
  );
  await checkContractAndWasm(
    server,
    "Earlier v0002 STARK Recovery",
    STARK_HIDDEN_EARLIER_RECOVERY_CONTRACT,
    STARK_HIDDEN_RECOVERY_WASM_HASH
  );
  try {
    const eVerInstKey = xdr.LedgerKey.contractData(
      new xdr.LedgerKeyContractData({
        contract: Address.fromString(STARK_HIDDEN_EARLIER_VERIFIER_CONTRACT).toScAddress(),
        key: xdr.ScVal.scvLedgerKeyContractInstance(),
        durability: xdr.ContractDataDurability.persistent,
      })
    );
    const eVerRes = await server.getLedgerEntries(eVerInstKey);
    const eVerEntry = eVerRes.entries?.[0];
    if (!eVerEntry) {
      report("FAIL", "Earlier v0002 STARK Verifier config.table", "verifier instance missing");
    } else {
      const cd = xdr.expectUnionVariant(eVerEntry.val, "contractData").contractData;
      const inst = xdr.expectUnionVariant(cd.val, "scvContractInstance").instance;
      const storage = inst.storage ?? [];
      let foundTable = "";
      for (const pair of storage) {
        const k = scValToNative(pair.key);
        if ((Array.isArray(k) && k[0] === "Table") || k === "Table") {
          foundTable = String(scValToNative(pair.val));
        }
      }
      report(
        foundTable === STARK_HIDDEN_EARLIER_TABLE_CONTRACT ? "PASS" : "FAIL",
        "Earlier v0002 STARK Verifier config.table",
        foundTable === STARK_HIDDEN_EARLIER_TABLE_CONTRACT
          ? foundTable
          : `expected ${STARK_HIDDEN_EARLIER_TABLE_CONTRACT}, got ${foundTable || "<missing>"}`
      );
    }
  } catch (err) {
    report("FAIL", "Earlier v0002 STARK Verifier config.table", err.message);
  }
  try {
    const ecfg = await simulateReadOnly(server, STARK_HIDDEN_EARLIER_RECOVERY_CONTRACT, "get_config");
    const eVerifier = String(ecfg?.verifier ?? "");
    const eNetworkId = ecfg?.network_id ? Buffer.from(ecfg.network_id).toString("hex") : "";
    const eRegistryId = ecfg?.registry_id ? Buffer.from(ecfg.registry_id).toString("hex") : "";
    report(
      eVerifier === STARK_HIDDEN_EARLIER_VERIFIER_CONTRACT ? "PASS" : "FAIL",
      "Earlier v0002 STARK Recovery config.verifier",
      eVerifier === STARK_HIDDEN_EARLIER_VERIFIER_CONTRACT
        ? eVerifier
        : `expected ${STARK_HIDDEN_EARLIER_VERIFIER_CONTRACT}, got ${eVerifier}`
    );
    report(
      eNetworkId === EXPECTED_NETWORK_ID ? "PASS" : "FAIL",
      "Earlier v0002 STARK Recovery config.network_id",
      eNetworkId === EXPECTED_NETWORK_ID
        ? `${eNetworkId} (Testnet)`
        : `expected ${EXPECTED_NETWORK_ID}, got ${eNetworkId}`
    );
    report(
      eRegistryId === EXPECTED_STARK_HIDDEN_EARLIER_REGISTRY_ID ? "PASS" : "FAIL",
      "Earlier v0002 STARK Recovery config.registry_id",
      eRegistryId === EXPECTED_STARK_HIDDEN_EARLIER_REGISTRY_ID
        ? `${eRegistryId} (SHA-256 of contract ID)`
        : `expected ${EXPECTED_STARK_HIDDEN_EARLIER_REGISTRY_ID}, got ${eRegistryId}`
    );
  } catch (err) {
    report("FAIL", "Earlier v0002 STARK Recovery get_config", err.message);
  }
  await checkTxSuccess(
    server,
    "Recorded Earlier v0002 STARK register_recovery tx",
    STARK_HIDDEN_EARLIER_REGISTER_RECOVERY_TX
  );
  try {
    const eRecPk = xdr.ScVal.scvBytes(
      Buffer.from(StrKey.decodeEd25519PublicKey(STARK_HIDDEN_EARLIER_RECORDED_ACCOUNT))
    );
    const [eBinding, eNonceRaw] = await Promise.all([
      simulateReadOnly(server, STARK_HIDDEN_EARLIER_RECOVERY_CONTRACT, "get_binding", [eRecPk]),
      simulateReadOnly(server, STARK_HIDDEN_EARLIER_RECOVERY_CONTRACT, "get_nonce", [eRecPk]),
    ]);
    const eNonce = Number(eNonceRaw);
    if (
      eBinding &&
      typeof eBinding === "object" &&
      Number(eBinding.bound_at_ledger) === EXPECTED_STARK_HIDDEN_EARLIER_BOUND_LEDGER
    ) {
      const pkHash = eBinding.ml_dsa_pubkey_hash
        ? Buffer.from(eBinding.ml_dsa_pubkey_hash).toString("hex")
        : "";
      report(
        "PASS",
        `Earlier v0002 STARK recorded binding (${STARK_HIDDEN_EARLIER_RECORDED_ACCOUNT.slice(0, 10)}...)`,
        `exists (bound_at_ledger=${eBinding.bound_at_ledger}, ml_dsa_pk_hash=${pkHash.slice(0, 12)}...)`
      );
    } else {
      report(
        "FAIL",
        `Earlier v0002 STARK recorded binding (${STARK_HIDDEN_EARLIER_RECORDED_ACCOUNT})`,
        `expected bound_at_ledger=${EXPECTED_STARK_HIDDEN_EARLIER_BOUND_LEDGER}, got ${JSON.stringify(eBinding)}`
      );
    }
    report(
      eNonce === 1 ? "PASS" : "FAIL",
      `Earlier v0002 STARK recorded account get_nonce (${STARK_HIDDEN_EARLIER_RECORDED_ACCOUNT.slice(0, 10)}...)`,
      eNonce === 1 ? "nonce == 1" : `expected 1, got ${eNonce}`
    );
    const eRebindPk = xdr.ScVal.scvBytes(
      Buffer.from(StrKey.decodeEd25519PublicKey(STARK_HIDDEN_EARLIER_REBIND_ACCOUNT))
    );
    const eRebindNonce = Number(
      await simulateReadOnly(server, STARK_HIDDEN_EARLIER_RECOVERY_CONTRACT, "get_nonce", [eRebindPk])
    );
    report(
      eRebindNonce === 2 ? "PASS" : "FAIL",
      `Earlier v0002 STARK re-bind demo account get_nonce (${STARK_HIDDEN_EARLIER_REBIND_ACCOUNT.slice(0, 10)}...)`,
      eRebindNonce === 2 ? "nonce == 2" : `expected 2, got ${eRebindNonce}`
    );
  } catch (err) {
    report("FAIL", "Earlier v0002 STARK recorded account binding/nonce check", err.message);
  }
  await checkContractAndWasm(
    server,
    "Earlier v0002 STARK Pin",
    STARK_HIDDEN_EARLIER_PIN_CONTRACT,
    RECOVERY_PIN_WASM_HASH
  );
  try {
    const ePinRegistry = String(
      await simulateReadOnly(server, STARK_HIDDEN_EARLIER_PIN_CONTRACT, "get_registry")
    );
    report(
      ePinRegistry === STARK_HIDDEN_EARLIER_RECOVERY_CONTRACT ? "PASS" : "FAIL",
      "Earlier v0002 STARK Pin get_registry",
      ePinRegistry === STARK_HIDDEN_EARLIER_RECOVERY_CONTRACT
        ? ePinRegistry
        : `expected ${STARK_HIDDEN_EARLIER_RECOVERY_CONTRACT}, got ${ePinRegistry}`
    );
  } catch (err) {
    report("FAIL", "Earlier v0002 STARK Pin get_registry", err.message);
  }
  for (const [label, txHash] of STARK_HIDDEN_EARLIER_TXS) {
    await checkTxSuccess(server, label, txHash);
  }
  for (const [label, account, expected] of [
    ["Earlier v0002 STARK Pin status, recorded account", STARK_HIDDEN_EARLIER_RECORDED_ACCOUNT, "Pinned"],
    ["Earlier v0002 STARK Pin status, re-bind demo account", STARK_HIDDEN_EARLIER_REBIND_ACCOUNT, "Rebound"],
  ]) {
    try {
      const pk = xdr.ScVal.scvBytes(Buffer.from(StrKey.decodeEd25519PublicKey(account)));
      const raw = await simulateReadOnly(server, STARK_HIDDEN_EARLIER_PIN_CONTRACT, "status", [pk]);
      const actual = Array.isArray(raw) ? raw[0] : raw;
      report(
        actual === expected ? "PASS" : "FAIL",
        `${label} (${account.slice(0, 10)}...)`,
        actual === expected ? actual : `expected ${expected}, got ${actual}`
      );
    } catch (err) {
      report("FAIL", `${label} (${account.slice(0, 10)}...)`, err.message);
    }
  }

  // 7. Earlier STARK contracts (v0001, scalar-revealing), config, live txs, binding, and pin
  await checkContractAndWasm(
    server,
    "Earlier STARK Verifier",
    STARK_VERIFIER_CONTRACT,
    STARK_VERIFIER_WASM_HASH
  );
  await checkContractAndWasm(
    server,
    "Earlier STARK Recovery",
    STARK_RECOVERY_CONTRACT,
    STARK_RECOVERY_WASM_HASH
  );

  try {
    const scfg = await simulateReadOnly(server, STARK_RECOVERY_CONTRACT, "get_config");
    const sVerifier = String(scfg?.verifier ?? "");
    const sNetworkId = scfg?.network_id ? Buffer.from(scfg.network_id).toString("hex") : "";
    const sRegistryId = scfg?.registry_id ? Buffer.from(scfg.registry_id).toString("hex") : "";

    if (sVerifier === STARK_VERIFIER_CONTRACT) {
      report("PASS", "Earlier STARK Recovery config.verifier", sVerifier);
    } else {
      report(
        "FAIL",
        "Earlier STARK Recovery config.verifier",
        `expected ${STARK_VERIFIER_CONTRACT}, got ${sVerifier}`
      );
    }

    if (sNetworkId === EXPECTED_NETWORK_ID) {
      report("PASS", "Earlier STARK Recovery config.network_id", `${sNetworkId} (Testnet)`);
    } else {
      report(
        "FAIL",
        "Earlier STARK Recovery config.network_id",
        `expected ${EXPECTED_NETWORK_ID}, got ${sNetworkId}`
      );
    }

    if (sRegistryId === EXPECTED_STARK_REGISTRY_ID) {
      report(
        "PASS",
        "Earlier STARK Recovery config.registry_id",
        `${sRegistryId} (SHA-256 of contract ID)`
      );
    } else {
      report(
        "FAIL",
        "Earlier STARK Recovery config.registry_id",
        `expected ${EXPECTED_STARK_REGISTRY_ID}, got ${sRegistryId}`
      );
    }
  } catch (err) {
    report("FAIL", "Earlier STARK Recovery get_config", err.message);
  }

  await checkTxSuccess(server, "Recorded Earlier STARK register_recovery tx", STARK_REGISTER_RECOVERY_TX);

  try {
    const starkRecPk = xdr.ScVal.scvBytes(
      Buffer.from(StrKey.decodeEd25519PublicKey(STARK_RECORDED_ACCOUNT))
    );
    const [sBinding, sNonceRaw] = await Promise.all([
      simulateReadOnly(server, STARK_RECOVERY_CONTRACT, "get_binding", [starkRecPk]),
      simulateReadOnly(server, STARK_RECOVERY_CONTRACT, "get_nonce", [starkRecPk]),
    ]);
    const sNonce = Number(sNonceRaw);

    if (
      sBinding &&
      typeof sBinding === "object" &&
      Number(sBinding.bound_at_ledger) === EXPECTED_STARK_BOUND_LEDGER
    ) {
      const pkHash = sBinding.ml_dsa_pubkey_hash
        ? Buffer.from(sBinding.ml_dsa_pubkey_hash).toString("hex")
        : "";
      report(
        "PASS",
        `Earlier STARK recorded binding (${STARK_RECORDED_ACCOUNT.slice(0, 10)}...)`,
        `exists (bound_at_ledger=${sBinding.bound_at_ledger}, ml_dsa_pk_hash=${pkHash.slice(0, 12)}...)`
      );
    } else {
      report(
        "FAIL",
        `Earlier STARK recorded binding (${STARK_RECORDED_ACCOUNT})`,
        `expected bound_at_ledger=${EXPECTED_STARK_BOUND_LEDGER}, got ${JSON.stringify(sBinding)}`
      );
    }

    if (sNonce === 1) {
      report(
        "PASS",
        `Earlier STARK recorded account get_nonce (${STARK_RECORDED_ACCOUNT.slice(0, 10)}...)`,
        "nonce == 1"
      );
    } else {
      report(
        "FAIL",
        `Earlier STARK recorded account get_nonce (${STARK_RECORDED_ACCOUNT})`,
        `expected 1, got ${sNonce}`
      );
    }
  } catch (err) {
    report("FAIL", "Earlier STARK recorded account binding/nonce check", err.message);
  }

  await checkContractAndWasm(server, "Earlier STARK Pin", STARK_PIN_CONTRACT, RECOVERY_PIN_WASM_HASH);
  try {
    const pinRegistry = String(await simulateReadOnly(server, STARK_PIN_CONTRACT, "get_registry"));
    if (pinRegistry === STARK_RECOVERY_CONTRACT) {
      report("PASS", "Earlier STARK Pin get_registry", pinRegistry);
    } else {
      report(
        "FAIL",
        "Earlier STARK Pin get_registry",
        `expected ${STARK_RECOVERY_CONTRACT}, got ${pinRegistry}`
      );
    }
  } catch (err) {
    report("FAIL", "Earlier STARK Pin get_registry", err.message);
  }
  for (const [label, txHash] of STARK_PIN_TXS) {
    await checkTxSuccess(server, label, txHash);
  }
  for (const [label, account, expected] of [
    ["Earlier STARK Pin status, recorded account", STARK_RECORDED_ACCOUNT, "Pinned"],
    ["Earlier STARK Pin status, re-bind demo account", STARK_REBIND_ACCOUNT, "Rebound"],
  ]) {
    try {
      const pk = xdr.ScVal.scvBytes(Buffer.from(StrKey.decodeEd25519PublicKey(account)));
      const raw = await simulateReadOnly(server, STARK_PIN_CONTRACT, "status", [pk]);
      const actual = Array.isArray(raw) ? raw[0] : raw;
      report(
        actual === expected ? "PASS" : "FAIL",
        `${label} (${account.slice(0, 10)}...)`,
        actual === expected ? actual : `expected ${expected}, got ${actual}`
      );
    } catch (err) {
      report("FAIL", `${label} (${account.slice(0, 10)}...)`, err.message);
    }
  }

  // 8. Example voting app: fixed configuration, both votes, and pins on each side of the cutoff
  await checkContractAndWasm(server, "Example Vote", EXAMPLE_VOTE_CONTRACT, EXAMPLE_VOTE_WASM_HASH);
  for (const [label, txHash] of EXAMPLE_VOTE_TXS) {
    await checkTxSuccess(server, label, txHash);
  }
  const [memberA, memberB] = [EXAMPLE_VOTE_MEMBER_A, EXAMPLE_VOTE_MEMBER_B].map((account) =>
    xdr.ScVal.scvBytes(Buffer.from(StrKey.decodeEd25519PublicKey(account)))
  );
  const readExample = (method, args) => simulateReadOnly(server, EXAMPLE_VOTE_CONTRACT, method, args);
  const readPinnedAt = async (member) =>
    (await simulateReadOnly(server, RECOVERY_PIN_CONTRACT, "get_pin", [member]))?.pinned_at_ledger;
  const equals = (expected) => ({ expected: `${expected}`, ok: (value) => value === expected });
  for (const [label, read, { expected, ok }] of [
    ["get_pin_contract", () => readExample("get_pin_contract"), equals(RECOVERY_PIN_CONTRACT)],
    ["get_cutoff_ledger", () => readExample("get_cutoff_ledger"), equals(EXAMPLE_VOTE_CUTOFF_LEDGER)],
    ["get_vote, member A, proposal 1", () => readExample("get_vote", [memberA, xdr.ScVal.scvU32(1)]), equals(true)],
    ["get_vote, member A, proposal 2", () => readExample("get_vote", [memberA, xdr.ScVal.scvU32(2)]), equals(false)],
    ["get_nonce, member A", async () => Number(await readExample("get_nonce", [memberA])), equals(1)],
    [
      "member A pinned at or before the cutoff",
      () => readPinnedAt(memberA),
      { expected: `<= ${EXAMPLE_VOTE_CUTOFF_LEDGER}`, ok: (ledger) => ledger <= EXAMPLE_VOTE_CUTOFF_LEDGER },
    ],
    [
      "member B pinned after the cutoff",
      () => readPinnedAt(memberB),
      { expected: `> ${EXAMPLE_VOTE_CUTOFF_LEDGER}`, ok: (ledger) => ledger > EXAMPLE_VOTE_CUTOFF_LEDGER },
    ],
  ]) {
    try {
      const actual = await read();
      const passed = ok(actual);
      report(passed ? "PASS" : "FAIL", `Example app: ${label}`, passed ? `${actual}` : `expected ${expected}, got ${actual}`);
    } catch (err) {
      report("FAIL", `Example app: ${label}`, err.message);
    }
  }

  // 9. TTL remaining for all 56 entries (11 core entries; 45 STARK and example app entries >= 7,083,268)
  try {
    const ttl = await inspectTtlEntries(server);
    for (const row of ttl.rows) {
      if (!row.found) {
        report("FAIL", `TTL: ${row.name}`, "MISSING / ARCHIVED");
      } else if ((row.stark || row.example) && row.liveUntilLedger < STARK_MIN_TTL_LEDGER) {
        report(
          "FAIL",
          `TTL: ${row.name}`,
          `liveUntil=${row.liveUntilLedger} < required ${STARK_MIN_TTL_LEDGER} (2027-01-31)`
        );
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
