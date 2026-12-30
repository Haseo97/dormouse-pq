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

export const RECOVERY_PIN_CONTRACT =
  "CCXK2NKJ3KAQSEBZKIZNKKTW2DKFRF2WCOG3RBZCTTD2SJ4DOO5TWFZD";
export const RECOVERY_PIN_WASM_HASH =
  "d125fbad6ad779c3f5fadc01726b20c13d8140f131cc09d4b54d70acfa8d1a63";

export const RECORDED_ACCOUNT =
  "GDAYWOPTPQWBRBDPBPK5TO6I2XMJXJTMTNTUR5CB6SCVCPKOK3ZOIXAW";
export const GCL44XS7_ACCOUNT =
  "GCL44XS7Q3CBZ4VVEVM4KWDRAZ4QRTQYGZFIYU52LOPLPUGPKOJ35G63";

export const STARK_VERIFIER_CONTRACT =
  "CDXIXI3DD5D722D3DZTE275J73F5MONCDV5Y6HRISYNQHWVY6RKEYD53";
export const STARK_VERIFIER_WASM_HASH =
  "215c7ba0fb4b10d4d4da358888b8b4b665102efe81e872dbc68d07777835c473";
export const STARK_RECOVERY_CONTRACT =
  "CCVH7R24JTXYPOYLXK6ZYJ2IPECX53D2LJ3RX3STW7HW7SB5NGPAXPUI";
export const STARK_RECOVERY_WASM_HASH =
  "0fb1db7631f36ee3c7e3d9c93aff7c2ee8b0f9e413cdd6a4a9251e3fd3b04f60";
export const STARK_RECORDED_ACCOUNT =
  "GA5TNKXPDUK2S4H26X4UCQEFPRCHLPCAHBVHB3PSHS5476WXY5LXHZLQ";
// Second RecoveryPinContract instance (same WASM as RECOVERY_PIN_CONTRACT) reading STARK_RECOVERY_CONTRACT.
export const STARK_PIN_CONTRACT =
  "CD4TZC7GGGARIY375W26W3HEHRBHZZJU5EYTRZA7MUCPNTIJMKBIFEJO";
// Disposable account of the live re-bind demo (owner key pinned at nonce 0, then replaced at nonce 1).
export const STARK_REBIND_ACCOUNT =
  "GAQ5IO2WLHVAJQKUINPYAHFZLFNQOAOLZZWTOXIGCRXVYHYJDILPAJPF";

// Earlier scalar-hiding S-two Circle STARK deployment (v0002, before the CPU optimization).
export const STARK_HIDDEN_EARLIER_TABLE_CONTRACT =
  "CAYYLAL6NEO2FBYJSOD3G5KJS74MNBHHHE4N4GSQLSONZYFJ6U3ZNIQN";
export const STARK_HIDDEN_EARLIER_TABLE_WASM_HASH =
  "e0c45dbf803d7651a929578bc3d2875ef92cfbd13bc007b4042b6ebe9abb1bec";
export const STARK_HIDDEN_EARLIER_VERIFIER_CONTRACT =
  "CC7ZV4OAZNH623VN3OVXZBKSX4YILSYUTHOQIQEDOTRAGOUTON7ZP2BV";
export const STARK_HIDDEN_EARLIER_VERIFIER_WASM_HASH =
  "415ecb8d58eb35a4066ef7fdf78ab245c0d8f3fe1ebae40d5f6820b515d3f1f9";
export const STARK_HIDDEN_EARLIER_RECOVERY_CONTRACT =
  "CDXCOYVIDJQ3NG32XINMOGKZHR2ORFYCGBATFBXLCHVDJRYTV34TPNFP";
export const STARK_HIDDEN_EARLIER_PIN_CONTRACT =
  "CABNVYSURDGENYXGCTCW5VUPYI67LHHJNXF3FNCEBXMC3ZVIZC5QJO26";
export const STARK_HIDDEN_EARLIER_RECORDED_ACCOUNT =
  "GB6AWADHOGNVWOI3JFDDVASFUUKMUT4TI5OAKP7MCZZG7GJBYCOUODNQ";
export const STARK_HIDDEN_EARLIER_REBIND_ACCOUNT =
  "GAORTQWA4DCBFAGCKEPFHHQDHST5SX43FEOFYI4PHM67DCXFP4VJ24J5";

// Current scalar-hiding S-two Circle STARK deployment (v0002, cheaper constraint & table eval).
export const STARK_HIDDEN_TABLE_CONTRACT =
  "CBQ3Z4PPYK2HLQREVSWGHPNRI6GMURMXVY23EUT2NUWUMXSNW5ISD263";
export const STARK_HIDDEN_TABLE_WASM_HASH =
  "c2267f2e4762749d686fc1db20b9830c2bf784de3bed72214ac216471b9b544c";
export const STARK_HIDDEN_VERIFIER_CONTRACT =
  "CBDFFO64NIK77M6Z43LCX32ZE42FCQAIBZZ5465IR7HA555AKJRSWD2O";
export const STARK_HIDDEN_VERIFIER_WASM_HASH =
  "aaf864820598f28bb2cdb05bdc812d040017544bc730014010211fd760eedb26";
export const STARK_HIDDEN_RECOVERY_CONTRACT =
  "CBQTJG5C2FFWKR32GED4TNCKD342VUTNIG5UGS67JKJBAZVC56R46SHU";
export const STARK_HIDDEN_RECOVERY_WASM_HASH =
  "abaaa985f915c480dc7e1f5e13609c04f55f022371f74f988c9c28d6646bf2b9";
export const STARK_HIDDEN_PIN_CONTRACT =
  "CBZNGOSBY4HWAPTZ37W62ZRLTSHQIPE6ZKQAC5E7ZPLCVHVIV3IKBDDK";
export const STARK_HIDDEN_RECORDED_ACCOUNT =
  "GBZXMDZ62BAHRH5RY3ZNOKXMIQRYVO5SU5XK6FDJNI2XM4FOYGGZ3VNP";
export const STARK_HIDDEN_REBIND_ACCOUNT =
  "GBVLTRE3G3B6MSGDT5BYJMUMZQWIM2XK5XTZFCMGFHHWFG3JIDN5DPQY";

// Example voting app (contracts/example-vote), reading RECOVERY_PIN_CONTRACT, and its two disposable members:
// A was pinned before the cutoff ledger, B after it.
export const EXAMPLE_VOTE_CONTRACT =
  "CDVMUHGK22DISXDYEIFWMLZGW4CPTXNYN2ZBPNY3P6MW7N7GWETDTID3";
export const EXAMPLE_VOTE_WASM_HASH =
  "b78d32a831f1197b99ae8a19f66977650145f72858fbb35716b60599587ac8a9";
export const EXAMPLE_VOTE_MEMBER_A =
  "GDLU4NKNFCF3R6KR3HRNEUP6F7ZWNFHXO4YFPIUF3MDIRAXNF2AHRNCS";
export const EXAMPLE_VOTE_MEMBER_B =
  "GAG3C6CDQLRQI6SFL65I6YIPA4J2KSFJX3A2XHBPEE764OVQKFC2VADP";

const SECONDS_PER_LEDGER = 5;
const FALLBACK_EXTEND_TO = 120_000;
const SAFETY_MARGIN_LEDGERS = 100;
// Default absolute target ledger for the STARK and example app entries 12-56 (past 31 January 2027).
export const DEFAULT_STARK_TARGET_LEDGER = 7_083_268;
// Stellar transaction fee is a u32 (max 4,294,967,295 stroops = ~429.5 XLM).
// Keep a generous safety headroom so a single ExtendFootprintTTL tx never overflows u32.
export const SAFE_MAX_TX_FEE_STROOPS = 2_500_000_000;

/** STARK and example app entries are kept alive until one absolute ledger; core entries get the maximum TTL. */
function hasTargetLedger(item) {
  return Boolean(item.stark || item.example);
}

export function buildTtlLedgerKeys() {
  const verifierScAddr = Address.fromString(VERIFIER_CONTRACT).toScAddress();
  const registryScAddr = Address.fromString(REGISTRY_V2_CONTRACT).toScAddress();
  const recoveryPinScAddr = Address.fromString(RECOVERY_PIN_CONTRACT).toScAddress();
  const starkVerifierScAddr = Address.fromString(STARK_VERIFIER_CONTRACT).toScAddress();
  const starkRecoveryScAddr = Address.fromString(STARK_RECOVERY_CONTRACT).toScAddress();
  const recordedPubkeyBytes = Buffer.from(StrKey.decodeEd25519PublicKey(RECORDED_ACCOUNT));
  const gclPubkeyBytes = Buffer.from(StrKey.decodeEd25519PublicKey(GCL44XS7_ACCOUNT));
  const starkRecordedPubkeyBytes = Buffer.from(
    StrKey.decodeEd25519PublicKey(STARK_RECORDED_ACCOUNT)
  );
  const starkPinScAddr = Address.fromString(STARK_PIN_CONTRACT).toScAddress();
  const starkRebindPubkeyBytes = Buffer.from(
    StrKey.decodeEd25519PublicKey(STARK_REBIND_ACCOUNT)
  );
  const exampleVoteScAddr = Address.fromString(EXAMPLE_VOTE_CONTRACT).toScAddress();
  const exampleMemberBytes = Buffer.from(StrKey.decodeEd25519PublicKey(EXAMPLE_VOTE_MEMBER_A));
  const exampleLateMemberBytes = Buffer.from(StrKey.decodeEd25519PublicKey(EXAMPLE_VOTE_MEMBER_B));
  const earlierHiddenTableScAddr = Address.fromString(STARK_HIDDEN_EARLIER_TABLE_CONTRACT).toScAddress();
  const earlierHiddenVerifierScAddr = Address.fromString(STARK_HIDDEN_EARLIER_VERIFIER_CONTRACT).toScAddress();
  const earlierHiddenRecoveryScAddr = Address.fromString(STARK_HIDDEN_EARLIER_RECOVERY_CONTRACT).toScAddress();
  const earlierHiddenPinScAddr = Address.fromString(STARK_HIDDEN_EARLIER_PIN_CONTRACT).toScAddress();
  const earlierHiddenRecordedPubkeyBytes = Buffer.from(
    StrKey.decodeEd25519PublicKey(STARK_HIDDEN_EARLIER_RECORDED_ACCOUNT)
  );
  const earlierHiddenRebindPubkeyBytes = Buffer.from(
    StrKey.decodeEd25519PublicKey(STARK_HIDDEN_EARLIER_REBIND_ACCOUNT)
  );
  const hiddenTableScAddr = Address.fromString(STARK_HIDDEN_TABLE_CONTRACT).toScAddress();
  const hiddenVerifierScAddr = Address.fromString(STARK_HIDDEN_VERIFIER_CONTRACT).toScAddress();
  const hiddenRecoveryScAddr = Address.fromString(STARK_HIDDEN_RECOVERY_CONTRACT).toScAddress();
  const hiddenPinScAddr = Address.fromString(STARK_HIDDEN_PIN_CONTRACT).toScAddress();
  const hiddenRecordedPubkeyBytes = Buffer.from(
    StrKey.decodeEd25519PublicKey(STARK_HIDDEN_RECORDED_ACCOUNT)
  );
  const hiddenRebindPubkeyBytes = Buffer.from(
    StrKey.decodeEd25519PublicKey(STARK_HIDDEN_REBIND_ACCOUNT)
  );

  return [
    {
      name: "Verifier instance",
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: verifierScAddr,
          key: xdr.ScVal.scvLedgerKeyContractInstance(),
          durability: xdr.ContractDataDurability.persistent,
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
          durability: xdr.ContractDataDurability.persistent,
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
          durability: xdr.ContractDataDurability.persistent,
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
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "Recovery Pin instance",
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: recoveryPinScAddr,
          key: xdr.ScVal.scvLedgerKeyContractInstance(),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "Recovery Pin WASM code",
      key: xdr.LedgerKey.contractCode(
        new xdr.LedgerKeyContractCode({
          hash: Buffer.from(RECOVERY_PIN_WASM_HASH, "hex"),
        })
      ),
    },
    {
      name: "Pin record (GDAYWOPT...)",
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: recoveryPinScAddr,
          key: xdr.ScVal.scvVec([
            xdr.ScVal.scvSymbol("Pin"),
            xdr.ScVal.scvBytes(recordedPubkeyBytes),
          ]),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "Recorded Binding (GCL44XS7...)",
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: registryScAddr,
          key: xdr.ScVal.scvVec([
            xdr.ScVal.scvSymbol("Binding"),
            xdr.ScVal.scvBytes(gclPubkeyBytes),
          ]),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "Recorded Nonce (GCL44XS7...)",
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: registryScAddr,
          key: xdr.ScVal.scvVec([
            xdr.ScVal.scvSymbol("Nonce"),
            xdr.ScVal.scvBytes(gclPubkeyBytes),
          ]),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "STARK Verifier instance",
      stark: true,
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: starkVerifierScAddr,
          key: xdr.ScVal.scvLedgerKeyContractInstance(),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "STARK Verifier WASM code",
      stark: true,
      key: xdr.LedgerKey.contractCode(
        new xdr.LedgerKeyContractCode({
          hash: Buffer.from(STARK_VERIFIER_WASM_HASH, "hex"),
        })
      ),
    },
    {
      name: "STARK Recovery instance",
      stark: true,
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: starkRecoveryScAddr,
          key: xdr.ScVal.scvLedgerKeyContractInstance(),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "STARK Recovery WASM code",
      stark: true,
      key: xdr.LedgerKey.contractCode(
        new xdr.LedgerKeyContractCode({
          hash: Buffer.from(STARK_RECOVERY_WASM_HASH, "hex"),
        })
      ),
    },
    {
      name: "STARK Binding (GA5TNKXP...)",
      stark: true,
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: starkRecoveryScAddr,
          key: xdr.ScVal.scvVec([
            xdr.ScVal.scvSymbol("Binding"),
            xdr.ScVal.scvBytes(starkRecordedPubkeyBytes),
          ]),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "STARK Nonce (GA5TNKXP...)",
      stark: true,
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: starkRecoveryScAddr,
          key: xdr.ScVal.scvVec([
            xdr.ScVal.scvSymbol("Nonce"),
            xdr.ScVal.scvBytes(starkRecordedPubkeyBytes),
          ]),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "STARK Pin instance",
      stark: true,
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: starkPinScAddr,
          key: xdr.ScVal.scvLedgerKeyContractInstance(),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "STARK Pin record (GA5TNKXP...)",
      stark: true,
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: starkPinScAddr,
          key: xdr.ScVal.scvVec([
            xdr.ScVal.scvSymbol("Pin"),
            xdr.ScVal.scvBytes(starkRecordedPubkeyBytes),
          ]),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "STARK Binding (GAQ5IO2W...)",
      stark: true,
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: starkRecoveryScAddr,
          key: xdr.ScVal.scvVec([
            xdr.ScVal.scvSymbol("Binding"),
            xdr.ScVal.scvBytes(starkRebindPubkeyBytes),
          ]),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "STARK Nonce (GAQ5IO2W...)",
      stark: true,
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: starkRecoveryScAddr,
          key: xdr.ScVal.scvVec([
            xdr.ScVal.scvSymbol("Nonce"),
            xdr.ScVal.scvBytes(starkRebindPubkeyBytes),
          ]),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "STARK Pin record (GAQ5IO2W...)",
      stark: true,
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: starkPinScAddr,
          key: xdr.ScVal.scvVec([
            xdr.ScVal.scvSymbol("Pin"),
            xdr.ScVal.scvBytes(starkRebindPubkeyBytes),
          ]),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "Example Vote instance",
      example: true,
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: exampleVoteScAddr,
          key: xdr.ScVal.scvLedgerKeyContractInstance(),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "Example Vote WASM code",
      example: true,
      key: xdr.LedgerKey.contractCode(
        new xdr.LedgerKeyContractCode({
          hash: Buffer.from(EXAMPLE_VOTE_WASM_HASH, "hex"),
        })
      ),
    },
    {
      name: "Example Vote 1 (GDLU4NKN...)",
      example: true,
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: exampleVoteScAddr,
          key: xdr.ScVal.scvVec([
            xdr.ScVal.scvSymbol("Vote"),
            xdr.ScVal.scvBytes(exampleMemberBytes),
            xdr.ScVal.scvU32(1),
          ]),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "Example Vote 2 (GDLU4NKN...)",
      example: true,
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: exampleVoteScAddr,
          key: xdr.ScVal.scvVec([
            xdr.ScVal.scvSymbol("Vote"),
            xdr.ScVal.scvBytes(exampleMemberBytes),
            xdr.ScVal.scvU32(2),
          ]),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "Example Vote Nonce (GDLU4NKN...)",
      example: true,
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: exampleVoteScAddr,
          key: xdr.ScVal.scvVec([
            xdr.ScVal.scvSymbol("Nonce"),
            xdr.ScVal.scvBytes(exampleMemberBytes),
          ]),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "Example Binding (GDLU4NKN...)",
      example: true,
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: registryScAddr,
          key: xdr.ScVal.scvVec([
            xdr.ScVal.scvSymbol("Binding"),
            xdr.ScVal.scvBytes(exampleMemberBytes),
          ]),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "Example Nonce (GDLU4NKN...)",
      example: true,
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: registryScAddr,
          key: xdr.ScVal.scvVec([
            xdr.ScVal.scvSymbol("Nonce"),
            xdr.ScVal.scvBytes(exampleMemberBytes),
          ]),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "Example Pin record (GDLU4NKN...)",
      example: true,
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: recoveryPinScAddr,
          key: xdr.ScVal.scvVec([
            xdr.ScVal.scvSymbol("Pin"),
            xdr.ScVal.scvBytes(exampleMemberBytes),
          ]),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "Example Late pin record (GAG3C6CD...)",
      example: true,
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: recoveryPinScAddr,
          key: xdr.ScVal.scvVec([
            xdr.ScVal.scvSymbol("Pin"),
            xdr.ScVal.scvBytes(exampleLateMemberBytes),
          ]),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "Earlier v0002 STARK Table instance",
      stark: true,
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: earlierHiddenTableScAddr,
          key: xdr.ScVal.scvLedgerKeyContractInstance(),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "Earlier v0002 STARK Table WASM code",
      stark: true,
      key: xdr.LedgerKey.contractCode(
        new xdr.LedgerKeyContractCode({
          hash: Buffer.from(STARK_HIDDEN_EARLIER_TABLE_WASM_HASH, "hex"),
        })
      ),
    },
    {
      name: "Earlier v0002 STARK Verifier instance",
      stark: true,
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: earlierHiddenVerifierScAddr,
          key: xdr.ScVal.scvLedgerKeyContractInstance(),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "Earlier v0002 STARK Verifier WASM code",
      stark: true,
      key: xdr.LedgerKey.contractCode(
        new xdr.LedgerKeyContractCode({
          hash: Buffer.from(STARK_HIDDEN_EARLIER_VERIFIER_WASM_HASH, "hex"),
        })
      ),
    },
    {
      name: "Earlier v0002 STARK Recovery instance",
      stark: true,
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: earlierHiddenRecoveryScAddr,
          key: xdr.ScVal.scvLedgerKeyContractInstance(),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "Hidden STARK Recovery WASM code",
      stark: true,
      key: xdr.LedgerKey.contractCode(
        new xdr.LedgerKeyContractCode({
          hash: Buffer.from(STARK_HIDDEN_RECOVERY_WASM_HASH, "hex"),
        })
      ),
    },
    {
      name: "Earlier v0002 STARK Pin instance",
      stark: true,
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: earlierHiddenPinScAddr,
          key: xdr.ScVal.scvLedgerKeyContractInstance(),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "Earlier v0002 STARK Binding (GB6AWADH...)",
      stark: true,
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: earlierHiddenRecoveryScAddr,
          key: xdr.ScVal.scvVec([
            xdr.ScVal.scvSymbol("Binding"),
            xdr.ScVal.scvBytes(earlierHiddenRecordedPubkeyBytes),
          ]),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "Earlier v0002 STARK Nonce (GB6AWADH...)",
      stark: true,
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: earlierHiddenRecoveryScAddr,
          key: xdr.ScVal.scvVec([
            xdr.ScVal.scvSymbol("Nonce"),
            xdr.ScVal.scvBytes(earlierHiddenRecordedPubkeyBytes),
          ]),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "Earlier v0002 STARK Pin record (GB6AWADH...)",
      stark: true,
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: earlierHiddenPinScAddr,
          key: xdr.ScVal.scvVec([
            xdr.ScVal.scvSymbol("Pin"),
            xdr.ScVal.scvBytes(earlierHiddenRecordedPubkeyBytes),
          ]),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "Earlier v0002 STARK Binding (GAORTQWA...)",
      stark: true,
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: earlierHiddenRecoveryScAddr,
          key: xdr.ScVal.scvVec([
            xdr.ScVal.scvSymbol("Binding"),
            xdr.ScVal.scvBytes(earlierHiddenRebindPubkeyBytes),
          ]),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "Earlier v0002 STARK Nonce (GAORTQWA...)",
      stark: true,
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: earlierHiddenRecoveryScAddr,
          key: xdr.ScVal.scvVec([
            xdr.ScVal.scvSymbol("Nonce"),
            xdr.ScVal.scvBytes(earlierHiddenRebindPubkeyBytes),
          ]),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "Earlier v0002 STARK Pin record (GAORTQWA...)",
      stark: true,
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: earlierHiddenPinScAddr,
          key: xdr.ScVal.scvVec([
            xdr.ScVal.scvSymbol("Pin"),
            xdr.ScVal.scvBytes(earlierHiddenRebindPubkeyBytes),
          ]),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "Hidden STARK Table instance",
      stark: true,
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: hiddenTableScAddr,
          key: xdr.ScVal.scvLedgerKeyContractInstance(),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "Hidden STARK Table WASM code",
      stark: true,
      key: xdr.LedgerKey.contractCode(
        new xdr.LedgerKeyContractCode({
          hash: Buffer.from(STARK_HIDDEN_TABLE_WASM_HASH, "hex"),
        })
      ),
    },
    {
      name: "Hidden STARK Verifier instance",
      stark: true,
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: hiddenVerifierScAddr,
          key: xdr.ScVal.scvLedgerKeyContractInstance(),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "Hidden STARK Verifier WASM code",
      stark: true,
      key: xdr.LedgerKey.contractCode(
        new xdr.LedgerKeyContractCode({
          hash: Buffer.from(STARK_HIDDEN_VERIFIER_WASM_HASH, "hex"),
        })
      ),
    },
    {
      name: "Hidden STARK Recovery instance",
      stark: true,
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: hiddenRecoveryScAddr,
          key: xdr.ScVal.scvLedgerKeyContractInstance(),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "Hidden STARK Pin instance",
      stark: true,
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: hiddenPinScAddr,
          key: xdr.ScVal.scvLedgerKeyContractInstance(),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "Hidden STARK Binding (GBZXMDZ6...)",
      stark: true,
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: hiddenRecoveryScAddr,
          key: xdr.ScVal.scvVec([
            xdr.ScVal.scvSymbol("Binding"),
            xdr.ScVal.scvBytes(hiddenRecordedPubkeyBytes),
          ]),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "Hidden STARK Nonce (GBZXMDZ6...)",
      stark: true,
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: hiddenRecoveryScAddr,
          key: xdr.ScVal.scvVec([
            xdr.ScVal.scvSymbol("Nonce"),
            xdr.ScVal.scvBytes(hiddenRecordedPubkeyBytes),
          ]),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "Hidden STARK Pin record (GBZXMDZ6...)",
      stark: true,
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: hiddenPinScAddr,
          key: xdr.ScVal.scvVec([
            xdr.ScVal.scvSymbol("Pin"),
            xdr.ScVal.scvBytes(hiddenRecordedPubkeyBytes),
          ]),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "Hidden STARK Binding (GBVLTRE3...)",
      stark: true,
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: hiddenRecoveryScAddr,
          key: xdr.ScVal.scvVec([
            xdr.ScVal.scvSymbol("Binding"),
            xdr.ScVal.scvBytes(hiddenRebindPubkeyBytes),
          ]),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "Hidden STARK Nonce (GBVLTRE3...)",
      stark: true,
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: hiddenRecoveryScAddr,
          key: xdr.ScVal.scvVec([
            xdr.ScVal.scvSymbol("Nonce"),
            xdr.ScVal.scvBytes(hiddenRebindPubkeyBytes),
          ]),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
    {
      name: "Hidden STARK Pin record (GBVLTRE3...)",
      stark: true,
      key: xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: hiddenPinScAddr,
          key: xdr.ScVal.scvVec([
            xdr.ScVal.scvSymbol("Pin"),
            xdr.ScVal.scvBytes(hiddenRebindPubkeyBytes),
          ]),
          durability: xdr.ContractDataDurability.persistent,
        })
      ),
    },
  ];
}

export async function readArchivalSettings(server) {
  try {
    const cfgKey = xdr.LedgerKey.configSetting(
      new xdr.LedgerKeyConfigSetting({
        configSettingId: xdr.ConfigSettingId.configSettingStateArchival,
      })
    );
    const res = await server.getLedgerEntries(cfgKey);
    const entry = res.entries?.[0];
    if (!entry) return null;
    const cfgEntry = xdr.expectUnionVariant(entry.val, "configSetting").configSetting;
    const settings = xdr.expectUnionVariant(
      cfgEntry,
      "configSettingStateArchival"
    ).stateArchivalSettings;
    const maxEntryTtl = Number(settings.maxEntryTtl);
    const minPersistentTtl = Number(settings.minPersistentTtl);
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
    byKeyB64.set(e.key.toXdr("base64"), e);
  }

  const nowMs = Date.now();
  const rows = specs.map((spec) => {
    const found = byKeyB64.get(spec.key.toXdr("base64"));
    if (!found || found.liveUntilLedgerSeq === undefined) {
      return {
        name: spec.name,
        stark: Boolean(spec.stark),
        example: Boolean(spec.example),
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
      stark: Boolean(spec.stark),
      example: Boolean(spec.example),
      found: true,
      liveUntilLedger,
      ledgersRemaining,
      daysRemaining,
      approxExpiryUtc,
    };
  });

  return { latestLedger, rows };
}

export function formatTtlTable(
  label,
  { latestLedger, rows },
  { starkTargetLedger = DEFAULT_STARK_TARGET_LEDGER } = {}
) {
  console.log(
    `\n=== ${label} (latest ledger: ${latestLedger}, STARK and example app target ledger: ${starkTargetLedger}) ===`
  );
  for (const r of rows) {
    if (!r.found) {
      console.log(`  - ${r.name.padEnd(32)} | MISSING / ARCHIVED`);
      continue;
    }
    const days = r.daysRemaining.toFixed(2).padStart(6);
    const dateShort = r.approxExpiryUtc.replace(".000Z", "Z");
    const targetTag = hasTargetLedger(r)
      ? r.liveUntilLedger >= starkTargetLedger
        ? ` | target ${starkTargetLedger} (OK)`
        : ` | target ${starkTargetLedger} (needs +${starkTargetLedger - r.liveUntilLedger})`
      : "";
    console.log(
      `  - ${r.name.padEnd(32)} | liveUntil=${r.liveUntilLedger} | remaining=${String(
        r.ledgersRemaining
      ).padStart(7)} ledgers (~${days} d) | approx=${dateShort}${targetTag}`
    );
  }
}

export function computeStarkExtendTo(
  latestLedger,
  starkTargetLedger = DEFAULT_STARK_TARGET_LEDGER
) {
  const diff = Math.floor(starkTargetLedger) - Math.floor(latestLedger);
  return diff > 0 ? diff : 0;
}

export function planTtlGroups(
  selectedSpecs,
  rows,
  { latestLedger, defaultExtendTo, starkTargetLedger = DEFAULT_STARK_TARGET_LEDGER }
) {
  const rowByName = new Map(rows.map((r) => [r.name, r]));
  const coreSpecs = [];
  const starkToExtend = [];
  const starkSkipped = [];

  for (const spec of selectedSpecs) {
    if (!hasTargetLedger(spec)) {
      coreSpecs.push(spec);
      continue;
    }
    const row = rowByName.get(spec.name);
    if (row && row.found && row.liveUntilLedger >= starkTargetLedger) {
      starkSkipped.push({ spec, liveUntilLedger: row.liveUntilLedger });
    } else {
      starkToExtend.push(spec);
    }
  }

  const starkExtendTo = computeStarkExtendTo(latestLedger, starkTargetLedger);
  return {
    coreSpecs,
    coreExtendTo: defaultExtendTo,
    starkTargetLedger,
    starkExtendTo,
    starkToExtend: starkExtendTo > 0 ? starkToExtend : [],
    starkSkipped:
      starkExtendTo > 0
        ? starkSkipped
        : [
            ...starkSkipped,
            ...starkToExtend.map((spec) => ({
              spec,
              liveUntilLedger: rowByName.get(spec.name)?.liveUntilLedger ?? null,
            })),
          ],
  };
}

export function parseCliArgs(argv) {
  let checkOnly = false;
  let simulateOnly = false;
  let sourceAlias = null;
  let entryIndices = null;
  let extendToOverride = null;
  let starkExtendToLedger = DEFAULT_STARK_TARGET_LEDGER;
  let starkExtendToProvided = false;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--check") {
      checkOnly = true;
    } else if (arg === "--simulate-only") {
      simulateOnly = true;
    } else if (arg === "--source") {
      sourceAlias = argv[++i] ?? null;
    } else if (arg.startsWith("--source=")) {
      sourceAlias = arg.slice("--source=".length);
    } else if (arg === "--entries") {
      entryIndices = (argv[++i] ?? "")
        .split(",")
        .map((s) => Number(s.trim()))
        .filter((n) => Number.isInteger(n) && n >= 1);
    } else if (arg.startsWith("--entries=")) {
      entryIndices = arg
        .slice("--entries=".length)
        .split(",")
        .map((s) => Number(s.trim()))
        .filter((n) => Number.isInteger(n) && n >= 1);
    } else if (arg === "--extend-to") {
      extendToOverride = Number(argv[++i]);
    } else if (arg.startsWith("--extend-to=")) {
      extendToOverride = Number(arg.slice("--extend-to=".length));
    } else if (arg === "--stark-extend-to") {
      starkExtendToLedger = Number(argv[++i]);
      starkExtendToProvided = true;
    } else if (arg.startsWith("--stark-extend-to=")) {
      starkExtendToLedger = Number(arg.slice("--stark-extend-to=".length));
      starkExtendToProvided = true;
    } else if (arg === "-h" || arg === "--help") {
      printUsage();
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  if (
    starkExtendToProvided &&
    (!Number.isInteger(starkExtendToLedger) || starkExtendToLedger <= 0)
  ) {
    throw new Error("--stark-extend-to must be a positive integer absolute target ledger.");
  }
  return {
    checkOnly,
    simulateOnly,
    sourceAlias,
    entryIndices,
    extendToOverride,
    starkExtendToLedger,
  };
}

function printUsage() {
  console.log(
    [
      "Usage:",
      "  node scripts/extend-ttl.mjs --check [--stark-extend-to <ledger>]",
      "  node scripts/extend-ttl.mjs --source <stellar-cli-testnet-identity> [--simulate-only] [--entries 1,2,...] [--extend-to <ledgers>] [--stark-extend-to <ledger>]",
      "  STELLAR_SECRET_KEY=S... node scripts/extend-ttl.mjs",
      "",
      "Options:",
      "  --check                      Print current TTLs and targets without sending transactions.",
      "  --simulate-only              Simulate ExtendFootprintTTL transactions without sending.",
      "  --source <alias>             Stellar CLI Testnet identity alias to pay fees.",
      "  --entries 1,2,...            Comma-separated 1-based entry indices to process.",
      "  --extend-to <ledgers>        Relative ledger TTL for core entries 1-11 (default: maxEntryTtl - 100).",
      `  --stark-extend-to <ledger>   Absolute target ledger for entries 12-56 (default: ${DEFAULT_STARK_TARGET_LEDGER},`,
      "                               ~31 January 2027). Entries already at or above this ledger are skipped",
      "                               with 0 fee; entries below it are extended in separate transaction(s) with",
      "                               relative extendTo = targetLedger - latestLedger.",
      "",
      "Extends TTL for all 56 Dormouse Testnet Soroban entries (automatically splitting",
      "into multiple ExtendFootprintTTL transactions if a single batch exceeds the u32 safety budget):",
      "   1. Verifier instance           (CAE74...CFRM)",
      "   2. Verifier WASM code          (c9066...c5a8)",
      "   3. Registry v2 instance        (CCN7E...2O4V)",
      "   4. Registry v2 WASM code       (e3184...ea41)",
      "   5. Recorded Binding            (GDAYWOPT...)",
      "   6. Recorded Nonce              (GDAYWOPT...)",
      "   7. Recovery Pin instance       (CCXK2...WFZD)",
      "   8. Recovery Pin WASM code      (d125f...1a63)",
      "   9. Pin record                  (GDAYWOPT...)",
      "  10. Recorded Binding            (GCL44XS7...)",
      "  11. Recorded Nonce              (GCL44XS7...)",
      "  12. STARK Verifier instance     (CDXIX...YD53)",
      "  13. STARK Verifier WASM code    (215c7...c473)",
      "  14. STARK Recovery instance     (CCVH7...XPUI)",
      "  15. STARK Recovery WASM code    (0fb1d...4f60)",
      "  16. STARK Binding               (GA5TNKXP...)",
      "  17. STARK Nonce                 (GA5TNKXP...)",
      "  18. STARK Pin instance          (CD4TZ...FEJO)",
      "  19. STARK Pin record            (GA5TNKXP...)",
      "  20. STARK Binding               (GAQ5IO2W...)",
      "  21. STARK Nonce                 (GAQ5IO2W...)",
      "  22. STARK Pin record            (GAQ5IO2W...)",
      "  23. Example Vote instance       (CDVMU...TID3)",
      "  24. Example Vote WASM code      (b78d3...c8a9)",
      "  25. Example Vote 1              (GDLU4NKN...)",
      "  26. Example Vote 2              (GDLU4NKN...)",
      "  27. Example Vote Nonce          (GDLU4NKN...)",
      "  28. Example Binding             (GDLU4NKN..., Registry v2)",
      "  29. Example Nonce               (GDLU4NKN..., Registry v2)",
      "  30. Example Pin record          (GDLU4NKN..., Recovery Pin)",
      "  31. Example Late pin record     (GAG3C6CD..., Recovery Pin)",
      "  32. Earlier v0002 Table inst.   (CAYYL...NIQN)",
      "  33. Earlier v0002 Table WASM    (e0c45...1bec)",
      "  34. Earlier v0002 Verifier inst.(CC7ZV...P2BV)",
      "  35. Earlier v0002 Verifier WASM (415ec...1f9)",
      "  36. Earlier v0002 Recovery inst.(CDXCO...PNFP)",
      "  37. Hidden STARK Recovery WASM  (abaaa...b2b9)",
      "  38. Earlier v0002 Pin instance  (CABNV...JO26)",
      "  39. Earlier v0002 Binding       (GB6AWADH...)",
      "  40. Earlier v0002 Nonce         (GB6AWADH...)",
      "  41. Earlier v0002 Pin record    (GB6AWADH...)",
      "  42. Earlier v0002 Binding       (GAORTQWA...)",
      "  43. Earlier v0002 Nonce         (GAORTQWA...)",
      "  44. Earlier v0002 Pin record    (GAORTQWA...)",
      "  45. Hidden STARK Table instance (CBQ3Z...D263)",
      "  46. Hidden STARK Table WASM     (c2267...544c)",
      "  47. Hidden STARK Verifier inst. (CBDFF...WD2O)",
      "  48. Hidden STARK Verifier WASM  (aaf86...db26)",
      "  49. Hidden STARK Recovery inst. (CBQTJ...6SHU)",
      "  50. Hidden STARK Pin instance   (CBZNG...BDDK)",
      "  51. Hidden STARK Binding        (GBZXMDZ6...)",
      "  52. Hidden STARK Nonce          (GBZXMDZ6...)",
      "  53. Hidden STARK Pin record     (GBZXMDZ6...)",
      "  54. Hidden STARK Binding        (GBVLTRE3...)",
      "  55. Hidden STARK Nonce          (GBVLTRE3...)",
      "  56. Hidden STARK Pin record     (GBVLTRE3...)",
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

async function simulateBatch(server, publicKey, baseSequence, specs, targetExtendTo) {
  const sorobanData = new SorobanDataBuilder()
    .setReadOnly(specs.map((s) => s.key))
    .build();
  const tx = new TransactionBuilder(new Account(publicKey, baseSequence), {
    fee: BASE_FEE,
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(Operation.extendFootprintTtl({ extendTo: targetExtendTo }))
    .setSorobanData(sorobanData)
    .setTimeout(60)
    .build();

  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) {
    throw new Error(`Simulation failed for [${specs.map((s) => s.name).join(", ")}]: ${sim.error}`);
  }
  const minResourceFee = Number(sim.minResourceFee ?? "0");
  const totalFeeEst = minResourceFee + Number(BASE_FEE);
  return { tx, sim, minResourceFee, totalFeeEst, extendTo: targetExtendTo };
}

/**
 * Plans and optionally submits one or more ExtendFootprintTTL transactions for `specs`.
 * Splits batches before scaling `extendTo` so entries stay within SAFE_MAX_TX_FEE_STROOPS
 * without needlessly truncating TTL.
 */
export async function extendTtlBatchList(
  server,
  signer,
  { specs = buildTtlLedgerKeys(), targetExtendTo = null, simulateOnly = false } = {}
) {
  let extendTo = targetExtendTo;
  if (extendTo === null) {
    const archival = await readArchivalSettings(server);
    const maxEntryTtl = archival?.maxEntryTtl ?? null;
    extendTo =
      maxEntryTtl !== null ? maxEntryTtl - SAFETY_MARGIN_LEDGERS : FALLBACK_EXTEND_TO;
  }

  if (specs.length === 0) {
    return [];
  }

  const results = [];
  const queue = [specs];

  while (queue.length > 0) {
    const batch = queue.shift();
    const sourceAccount = await server.getAccount(signer.publicKey());
    const baseSequence = sourceAccount.sequenceNumber();

    let plan = await simulateBatch(server, signer.publicKey(), baseSequence, batch, extendTo);

    if (plan.totalFeeEst > SAFE_MAX_TX_FEE_STROOPS && batch.length > 1) {
      const mid = Math.ceil(batch.length / 2);
      console.log(
        `Batch of ${batch.length} entries estimated fee (${plan.totalFeeEst.toLocaleString()} stroops) exceeds single-tx safety budget (${SAFE_MAX_TX_FEE_STROOPS.toLocaleString()} stroops). Splitting into ${mid} + ${batch.length - mid} entries to preserve extendTo=${extendTo}...`
      );
      queue.unshift(batch.slice(mid));
      queue.unshift(batch.slice(0, mid));
      continue;
    }

    if (plan.totalFeeEst > SAFE_MAX_TX_FEE_STROOPS) {
      const scale = SAFE_MAX_TX_FEE_STROOPS / plan.totalFeeEst;
      const minFloor = Math.min(FALLBACK_EXTEND_TO, extendTo);
      const scaledExtendTo = Math.max(minFloor, Math.min(extendTo, Math.floor(extendTo * scale)));
      console.log(
        `Single-entry batch [${batch[0].name}] fee (${plan.totalFeeEst.toLocaleString()} stroops) exceeds safety budget (${SAFE_MAX_TX_FEE_STROOPS.toLocaleString()} stroops). Scaling extendTo ${extendTo} -> ${scaledExtendTo} ledgers (~${(
          (scaledExtendTo * SECONDS_PER_LEDGER) /
          86_400
        ).toFixed(2)} days) and re-simulating...`
      );
      plan = await simulateBatch(server, signer.publicKey(), baseSequence, batch, scaledExtendTo);
    }

    const approxExpiry = new Date(
      Date.now() + plan.extendTo * SECONDS_PER_LEDGER * 1000
    ).toISOString();
    console.log(
      `\nBatch [${batch.map((s) => s.name).join(", ")}]:\n` +
        `  Simulation OK: extendTo=${plan.extendTo} ledgers (~${(
          (plan.extendTo * SECONDS_PER_LEDGER) /
          86_400
        ).toFixed(2)} days, approx ${approxExpiry}), minResourceFee=${plan.minResourceFee.toLocaleString()} stroops, estTotal=${(
          plan.totalFeeEst / 1e7
        ).toFixed(4)} XLM`
    );

    if (simulateOnly) {
      results.push({
        simulatedOnly: true,
        entries: batch.map((s) => s.name),
        extendTo: plan.extendTo,
        minResourceFee: plan.minResourceFee,
        totalFeeEst: plan.totalFeeEst,
        approxExpiryUtc: approxExpiry,
      });
      continue;
    }

    const assembled = rpc.assembleTransaction(plan.tx, plan.sim).build();
    assembled.sign(signer);

    const sent = await server.sendTransaction(assembled);
    if (sent.status === "ERROR") {
      const code = sent.errorResult?.result?.type;
      throw new Error(
        `sendTransaction ERROR (${code || "unknown"}): ${
          sent.errorResult?.toXdr("base64") || JSON.stringify(sent)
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

    const feeCharged = finalRes.resultXdr ? finalRes.resultXdr.feeCharged.toString() : "unknown";
    console.log(`  SUCCESS!`);
    console.log(`  TX_HASH:  ${sent.hash}`);
    console.log(`  EXPLORER: ${EXPLORER_TX_BASE}${sent.hash}`);
    console.log(`  LEDGER:   ${finalRes.ledger}`);
    console.log(`  FEE:      ${feeCharged} stroops`);

    results.push({
      simulatedOnly: false,
      entries: batch.map((s) => s.name),
      extendTo: plan.extendTo,
      txHash: sent.hash,
      ledger: finalRes.ledger,
      feeCharged,
    });
  }

  return results;
}

async function main() {
  const {
    checkOnly,
    simulateOnly,
    sourceAlias,
    entryIndices,
    extendToOverride,
    starkExtendToLedger,
  } = parseCliArgs(process.argv.slice(2));
  const server = new rpc.Server(TESTNET_RPC_URL);

  const archival = await readArchivalSettings(server);
  const maxEntryTtl = archival?.maxEntryTtl ?? null;
  const extendTo =
    extendToOverride !== null && Number.isFinite(extendToOverride) && extendToOverride > 0
      ? Math.floor(extendToOverride)
      : maxEntryTtl !== null
        ? maxEntryTtl - SAFETY_MARGIN_LEDGERS
        : FALLBACK_EXTEND_TO;

  const before = await inspectTtlEntries(server);
  const starkRelativeExtendTo = computeStarkExtendTo(before.latestLedger, starkExtendToLedger);

  console.log(
    `Soroban Testnet StateArchival maxEntryTtl=${
      maxEntryTtl !== null ? maxEntryTtl : "unreadable (using fallback)"
    }${
      archival?.minPersistentTtl != null ? `, minPersistentTtl=${archival.minPersistentTtl}` : ""
    } -> core (1-11) target extendTo=${extendTo} ledgers (~${(
      (extendTo * SECONDS_PER_LEDGER) /
      86_400
    ).toFixed(2)} days)`
  );
  console.log(
    `STARK and example app (12-56) target ledger=${starkExtendToLedger} (default ${DEFAULT_STARK_TARGET_LEDGER}, ~2027-01-31) -> relative extendTo=${starkRelativeExtendTo} ledgers (~${(
      (starkRelativeExtendTo * SECONDS_PER_LEDGER) /
      86_400
    ).toFixed(2)} days from latest ledger ${before.latestLedger})`
  );

  formatTtlTable(
    checkOnly ? "TTL Check (Read-Only)" : "BEFORE ExtendFootprintTTL",
    before,
    { starkTargetLedger: starkExtendToLedger }
  );

  if (checkOnly) {
    const missing = before.rows.filter((r) => !r.found);
    if (missing.length > 0) {
      console.error(`\nERROR: ${missing.length} entry/entries missing or archived!`);
      process.exit(1);
    }
    return;
  }

  const allSpecs = buildTtlLedgerKeys();
  const selectedSpecs =
    entryIndices && entryIndices.length > 0
      ? entryIndices.map((idx) => {
          const item = allSpecs[idx - 1];
          if (!item) throw new Error(`Invalid entry index ${idx} (valid: 1..${allSpecs.length})`);
          return item;
        })
      : allSpecs;

  const missingSelected = selectedSpecs.filter((s) => {
    const row = before.rows.find((r) => r.name === s.name);
    return !row?.found;
  });
  if (missingSelected.length > 0) {
    throw new Error(
      `Cannot extend missing/archived entries: ${missingSelected.map((m) => m.name).join(", ")}`
    );
  }

  const plan = planTtlGroups(selectedSpecs, before.rows, {
    latestLedger: before.latestLedger,
    defaultExtendTo: extendTo,
    starkTargetLedger: starkExtendToLedger,
  });

  if (plan.starkSkipped.length > 0) {
    console.log(
      `\nSTARK and example app entries already at or above target ledger ${plan.starkTargetLedger} (skipped, extendTo=0, fee=0 stroops / 0.0000 XLM):`
    );
    for (const item of plan.starkSkipped) {
      console.log(
        `  - ${item.spec.name.padEnd(32)} | liveUntil=${item.liveUntilLedger} >= ${plan.starkTargetLedger} | skipped (fee=0)`
      );
    }
  }

  const totalToExtend = plan.coreSpecs.length + plan.starkToExtend.length;
  if (totalToExtend === 0) {
    console.log("\nNo entries need TTL extension. Total fee: 0 stroops (0.0000 XLM).");
    return;
  }

  const signer = resolveTestnetSigner(sourceAlias);

  if (plan.coreSpecs.length > 0) {
    console.log(
      `\n${simulateOnly ? "Simulating" : "Submitting"} core ExtendFootprintTTL for ${
        plan.coreSpecs.length
      } entries (extendTo=${plan.coreExtendTo}) from ${signer.publicKey()}...`
    );
    await extendTtlBatchList(server, signer, {
      specs: plan.coreSpecs,
      targetExtendTo: plan.coreExtendTo,
      simulateOnly,
    });
  }

  if (plan.starkToExtend.length > 0) {
    console.log(
      `\n${simulateOnly ? "Simulating" : "Submitting"} separate STARK and example app ExtendFootprintTTL for ${
        plan.starkToExtend.length
      } entries (target ledger=${plan.starkTargetLedger}, relative extendTo=${
        plan.starkExtendTo
      }) from ${signer.publicKey()}...`
    );
    await extendTtlBatchList(server, signer, {
      specs: plan.starkToExtend,
      targetExtendTo: plan.starkExtendTo,
      simulateOnly,
    });
  }

  if (!simulateOnly) {
    const after = await inspectTtlEntries(server);
    formatTtlTable("AFTER ExtendFootprintTTL", after, {
      starkTargetLedger: starkExtendToLedger,
    });
  }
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
