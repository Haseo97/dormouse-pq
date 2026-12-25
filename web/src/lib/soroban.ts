import {
  Account,
  BASE_FEE,
  Contract,
  Keypair,
  Networks,
  StrKey,
  TransactionBuilder,
  nativeToScVal,
  rpc,
  scValToNative,
  xdr,
} from "@stellar/stellar-sdk";
import {
  mapSorobanRecoveryError,
  mapStarkSimulationError,
  submitStateError,
  type MappedRecoveryError,
} from "@client/errors.ts";
import {
  RECOVERY_PIN_CONTRACT,
  REGISTRY_V2_CONTRACT,
  STARK_RECOVERY_CONTRACT,
  TESTNET_FRIENDBOT_URL,
  TESTNET_RPC_URL,
} from "../data/recordedEvidence";
import {
  EXAMPLE_MEMBER_A_HEX,
  EXAMPLE_MEMBER_B_HEX,
  EXAMPLE_NEW_KEY_VOTE_PROPOSAL,
  EXAMPLE_VOTE_CHECKS,
  EXAMPLE_VOTE_CONTRACT,
  type ExampleVoteCheckId,
} from "../data/exampleVote.ts";
import {
  judgeExampleVote,
  withTimeout,
  type ExampleVoteResult,
  type ExampleVoteStatus,
} from "./exampleVote.ts";
import {
  TESTNET_TX_CPU_LIMIT,
  formatStroopsToXlm,
  parseSimSuccess,
} from "./simParser.ts";
import { sendUntilAccepted, waitForFinalStatus } from "./confirmTx.ts";
import { assembleContractTx, signContractTx } from "./submitTx.ts";

export { TESTNET_TX_CPU_LIMIT, formatStroopsToXlm, parseSimSuccess };

export interface RecoveryBundle {
  demo_only?: boolean;
  warning?: string;
  key_source_kind?: string;
  generated_at_utc?: string;
  stellar_g_address: string;
  ed25519_pubkey_hex: string;
  ml_dsa_pubkey_hex: string;
  ml_dsa_pubkey_hash_hex: string;
  ml_dsa_signature_hex: string;
  ml_dsa_context_hex: string;
  post_action_msg_hex: string;
  post_action_ctx_hex: string;
  post_action_sig_hex: string;
  seal_hex: string;
  image_id_hex: string;
  journal_hex: string;
  journal_digest_hex: string;
  registry_address: string;
  registry_id_hex: string;
  network_passphrase: string;
  network_id_hex: string;
  nonce: number;
  benchmarks?: {
    stark_time_secs: number;
    groth16_wrap_time_secs: number;
    total_time_secs: number;
    segments: number;
    user_cycles: number;
    total_cycles: number;
    stark_seal_bytes: number;
    groth16_seal_bytes: number;
  };
}

export interface OnChainAccountStatus {
  nonce: number;
  bound: boolean;
  boundAtLedger?: number;
  mlDsaPubkeyHashHex?: string;
  registryContract: string;
}

export interface SimulationOutcome {
  ok: boolean;
  cpuInstructions?: number;
  cpuPctOfLimit?: number;
  writeBytes?: number;
  txXdrBytes?: number;
  minResourceFeeStroops?: number;
  estimatedTotalFeeStroops?: number;
  estimatedTotalXlm?: string;
  latestLedger?: number;
  error?: MappedRecoveryError;
}

export interface StarkRecoveryBundle {
  proof_system: string;
  stellar_g_address: string;
  ed25519_pubkey_hex: string;
  scalar_hex: string;
  ml_dsa_pubkey_hex: string;
  ml_dsa_pubkey_hash_hex: string;
  ml_dsa_signature_hex: string;
  ml_dsa_context_hex: string;
  post_action_msg_hex: string;
  post_action_ctx_hex: string;
  post_action_sig_hex: string;
  proof_hex: string;
  journal_hex: string;
  journal_digest_hex: string;
  registry_address: string;
  registry_id_hex: string;
  network_passphrase: string;
  network_id_hex: string;
  nonce: number;
  benchmarks?: {
    stark_time_secs: number;
    verify_native_ms: number;
    proof_bytes: number;
  };
}

export type StarkAttackId =
  | "frontrun"
  | "replay"
  | "wrong_account"
  | "wrong_network"
  | "wrong_registry"
  | "tampered_proof"
  | "unclamped_scalar"
  | "corrupt_ml_dsa_sig";

export interface SubmitOutcome {
  ok: boolean;
  txHash?: string;
  ledger?: number;
  feePayerPublicKey?: string;
  cpuInstructions?: number;
  feeChargedStroops?: number;
  feeBump?: boolean;
  error?: MappedRecoveryError;
}

export type AttackId =
  | "frontrun"
  | "replay"
  | "wrong_account"
  | "wrong_network"
  | "wrong_registry"
  | "corrupt_ml_dsa_sig"
  | "tampered_seal";

const TX_TIMEOUT_SECS = 60;
const server = new rpc.Server(TESTNET_RPC_URL);
// Standard dummy public key used strictly for read-only Soroban RPC simulateTransaction calls
const SIM_SOURCE_KEY = "GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN7";

export function hexToUint8Array(hex: string): Uint8Array {
  const clean = hex.trim().replace(/^0x/i, "");
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error("Invalid hex encoding");
  }
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

export function uint8ArrayToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function flipHexByte(hex: string, byteIndex: number): string {
  const bytes = hexToUint8Array(hex);
  bytes[byteIndex] ^= 0xff;
  return uint8ArrayToHex(bytes);
}

export function shortMiddle(str: string, head = 8, tail = 8): string {
  if (str.length <= head + tail + 3) return str;
  return `${str.slice(0, head)}...${str.slice(-tail)}`;
}

function buildContractTx(
  sourcePublicKey: string,
  sequence: string,
  contractId: string,
  method: string,
  args: xdr.ScVal[]
) {
  const account = new Account(sourcePublicKey, sequence);
  const contract = new Contract(contractId);
  return new TransactionBuilder(account, {
    fee: BASE_FEE,
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(TX_TIMEOUT_SECS)
    .build();
}

function toScBytes(hex: string): xdr.ScVal {
  return xdr.ScVal.scvBytes(hexToUint8Array(hex));
}

export interface TestnetBindingLookup {
  address: string;
  registryContract: string;
  bound: boolean;
  nonce: number;
  boundAtLedger?: number;
  mlDsaPubkeyHashHex?: string;
}

export async function fetchTestnetBindingByG(
  gAddress: string
): Promise<TestnetBindingLookup> {
  const clean = gAddress.trim();
  if (!StrKey.isValidEd25519PublicKey(clean)) {
    throw new Error("Invalid Stellar public key (G...).");
  }

  const gBytes56 = new TextEncoder().encode(clean);
  const pkBytes32 = StrKey.decodeEd25519PublicKey(clean);

  const gScVal = xdr.ScVal.scvBytes(gBytes56);
  const pkScVal = xdr.ScVal.scvBytes(pkBytes32);

  const bindTx = buildContractTx(
    SIM_SOURCE_KEY,
    "0",
    REGISTRY_V2_CONTRACT,
    "get_binding_by_g",
    [gScVal]
  );
  const nonceTx = buildContractTx(SIM_SOURCE_KEY, "0", REGISTRY_V2_CONTRACT, "get_nonce", [
    pkScVal,
  ]);

  const [bindSim, nonceSim] = await Promise.all([
    server.simulateTransaction(bindTx),
    server.simulateTransaction(nonceTx),
  ]);

  if (rpc.Api.isSimulationError(bindSim)) {
    throw new Error(`Registry v2 get_binding_by_g failed: ${bindSim.error}`);
  }
  if (rpc.Api.isSimulationError(nonceSim)) {
    throw new Error(`Registry v2 get_nonce failed: ${nonceSim.error}`);
  }

  const nonce =
    rpc.Api.isSimulationSuccess(nonceSim) && nonceSim.result
      ? Number(scValToNative(nonceSim.result.retval) ?? 0)
      : 0;

  let bound = false;
  let boundAtLedger: number | undefined;
  let mlDsaPubkeyHashHex: string | undefined;

  if (rpc.Api.isSimulationSuccess(bindSim) && bindSim.result) {
    const native = scValToNative(bindSim.result.retval);
    if (native && typeof native === "object") {
      bound = true;
      boundAtLedger = Number(native.bound_at_ledger);
      if (native.ml_dsa_pubkey_hash instanceof Uint8Array) {
        mlDsaPubkeyHashHex = uint8ArrayToHex(native.ml_dsa_pubkey_hash);
      }
    }
  }

  return {
    address: clean,
    registryContract: REGISTRY_V2_CONTRACT,
    bound,
    nonce,
    boundAtLedger,
    mlDsaPubkeyHashHex,
  };
}

export async function fetchAccountNonce(
  ed25519PubkeyHex: string,
  registryContract: string = REGISTRY_V2_CONTRACT
): Promise<number> {
  const pkVal = toScBytes(ed25519PubkeyHex);
  const nonceTx = buildContractTx(SIM_SOURCE_KEY, "0", registryContract, "get_nonce", [pkVal]);
  const nonceSim = await server.simulateTransaction(nonceTx);
  if (rpc.Api.isSimulationSuccess(nonceSim) && nonceSim.result) {
    return Number(scValToNative(nonceSim.result.retval) ?? 0);
  }
  throw new Error(`Could not read the on-chain nonce from ${registryContract}`);
}

export async function fetchOnChainStatus(
  ed25519PubkeyHex: string
): Promise<OnChainAccountStatus> {
  const pkVal = toScBytes(ed25519PubkeyHex);

  const nonceTx = buildContractTx(SIM_SOURCE_KEY, "0", REGISTRY_V2_CONTRACT, "get_nonce", [pkVal]);
  const bindTx = buildContractTx(SIM_SOURCE_KEY, "0", REGISTRY_V2_CONTRACT, "get_binding", [pkVal]);

  const [nonceSim, bindSim] = await Promise.all([
    server.simulateTransaction(nonceTx),
    server.simulateTransaction(bindTx),
  ]);

  // A failed read is not "nonce 0, not bound": the caller shows "RPC unavailable" instead.
  if (!rpc.Api.isSimulationSuccess(nonceSim) || !nonceSim.result) {
    throw new Error("Could not read the on-chain nonce from Registry v2");
  }
  if (!rpc.Api.isSimulationSuccess(bindSim) || !bindSim.result) {
    throw new Error("Could not read the on-chain binding from Registry v2");
  }
  const nonce = Number(scValToNative(nonceSim.result.retval) ?? 0);

  let bound = false;
  let boundAtLedger: number | undefined;
  let mlDsaPubkeyHashHex: string | undefined;
  const native = scValToNative(bindSim.result.retval);
  if (native && typeof native === "object") {
    bound = true;
    boundAtLedger = Number(native.bound_at_ledger);
    if (native.ml_dsa_pubkey_hash instanceof Uint8Array) {
      mlDsaPubkeyHashHex = uint8ArrayToHex(native.ml_dsa_pubkey_hash);
    }
  }

  return {
    nonce,
    bound,
    boundAtLedger,
    mlDsaPubkeyHashHex,
    registryContract: REGISTRY_V2_CONTRACT,
  };
}

function buildRegisterArgs(params: {
  ed25519_pubkey_hex: string;
  ml_dsa_pubkey_hex: string;
  ml_dsa_signature_hex: string;
  journal_hex: string;
  seal_hex: string;
}): xdr.ScVal[] {
  return [
    toScBytes(params.ed25519_pubkey_hex),
    toScBytes(params.ml_dsa_pubkey_hex),
    toScBytes(params.ml_dsa_signature_hex),
    toScBytes(params.journal_hex),
    toScBytes(params.seal_hex),
  ];
}

export async function simulateRegisterRecovery(
  bundle: RecoveryBundle
): Promise<SimulationOutcome> {
  const tx = buildContractTx(
    SIM_SOURCE_KEY,
    "0",
    REGISTRY_V2_CONTRACT,
    "register_recovery",
    buildRegisterArgs(bundle)
  );

  try {
    const sim = await server.simulateTransaction(tx);
    if (rpc.Api.isSimulationError(sim)) {
      return {
        ok: false,
        latestLedger: sim.latestLedger,
        error: mapSorobanRecoveryError(sim.error),
      };
    }
    return parseSimSuccess(sim);
  } catch (err) {
    return {
      ok: false,
      error: mapSorobanRecoveryError(err),
    };
  }
}

export async function simulateAttackScenario(
  bundle: RecoveryBundle,
  attack: AttackId
): Promise<SimulationOutcome> {
  const mutated = {
    ed25519_pubkey_hex: bundle.ed25519_pubkey_hex,
    ml_dsa_pubkey_hex: bundle.ml_dsa_pubkey_hex,
    ml_dsa_signature_hex: bundle.ml_dsa_signature_hex,
    journal_hex: bundle.journal_hex,
    seal_hex: bundle.seal_hex,
  };

  // Canonical 196-byte journal offsets:
  // [0..4] version | [4..36] ed25519_pubkey | [36..92] stellar_g_address |
  // [92..124] ml_dsa_pubkey_hash | [124..156] network_id | [156..188] registry_id | [188..196] nonce
  switch (attack) {
    case "frontrun":
      // Attacker swaps ML-DSA public key while keeping victim's journal + proof
      mutated.ml_dsa_pubkey_hex = flipHexByte(bundle.ml_dsa_pubkey_hex, 0);
      break;
    case "replay":
      // Journal carries stale/mismatched nonce (byte 195 flipped)
      mutated.journal_hex = flipHexByte(bundle.journal_hex, 195);
      break;
    case "wrong_account":
      // Attacker claims another account's pubkey using this proof's journal
      mutated.ed25519_pubkey_hex = flipHexByte(bundle.ed25519_pubkey_hex, 0);
      break;
    case "wrong_network":
      // Journal was generated for another Stellar network (network_id byte 124 flipped)
      mutated.journal_hex = flipHexByte(bundle.journal_hex, 124);
      break;
    case "wrong_registry":
      // Journal was generated for another RecoveryRegistry contract (registry_id byte 156 flipped)
      mutated.journal_hex = flipHexByte(bundle.journal_hex, 156);
      break;
    case "corrupt_ml_dsa_sig":
      // Corrupts ML-DSA-44 challenge signature -> hits CAP-87 HostError(Crypto, InvalidInput)
      mutated.ml_dsa_signature_hex = flipHexByte(bundle.ml_dsa_signature_hex, 0);
      break;
    case "tampered_seal":
      // Flips a byte inside the 256B BN254 Groth16 proof (after 4B selector) -> hits verifier #2
      mutated.seal_hex = flipHexByte(bundle.seal_hex, 6);
      break;
  }

  const tx = buildContractTx(
    SIM_SOURCE_KEY,
    "0",
    REGISTRY_V2_CONTRACT,
    "register_recovery",
    buildRegisterArgs(mutated)
  );

  try {
    const sim = await server.simulateTransaction(tx);
    if (rpc.Api.isSimulationError(sim)) {
      return {
        ok: false,
        latestLedger: sim.latestLedger,
        error: mapSorobanRecoveryError(sim.error),
      };
    }
    return parseSimSuccess(sim);
  } catch (err) {
    return {
      ok: false,
      error: mapSorobanRecoveryError(err),
    };
  }
}

export type RecoveryPinStatus = "Unpinned" | "Pinned" | "Rebound" | "Missing";

export async function fetchRecoveryPinStatus(
  ed25519PubkeyHex: string,
  pinContract: string = RECOVERY_PIN_CONTRACT
): Promise<RecoveryPinStatus | null> {
  try {
    const tx = buildContractTx(
      SIM_SOURCE_KEY,
      "0",
      pinContract,
      "status",
      [toScBytes(ed25519PubkeyHex)]
    );
    const sim = await server.simulateTransaction(tx);
    if (rpc.Api.isSimulationError(sim) || !sim.result?.retval) {
      return null;
    }
    const raw = scValToNative(sim.result.retval);
    const label = Array.isArray(raw) ? raw[0] : raw;
    if (
      label === "Unpinned" ||
      label === "Pinned" ||
      label === "Rebound" ||
      label === "Missing"
    ) {
      return label;
    }
    return null;
  } catch {
    return null;
  }
}

export async function simulateVerifyBoundSignature(params: {
  ed25519PubkeyHex: string;
  messageHex: string;
  signatureHex: string;
  contextHex: string;
  tamperSignature?: boolean;
}): Promise<SimulationOutcome> {
  const sigHex = params.tamperSignature
    ? flipHexByte(params.signatureHex, 0)
    : params.signatureHex;

  const args = [
    toScBytes(params.ed25519PubkeyHex),
    toScBytes(params.messageHex),
    toScBytes(sigHex),
    toScBytes(params.contextHex),
  ];

  const tx = buildContractTx(
    SIM_SOURCE_KEY,
    "0",
    REGISTRY_V2_CONTRACT,
    "verify_bound_signature",
    args
  );
  try {
    const sim = await server.simulateTransaction(tx);
    if (rpc.Api.isSimulationError(sim)) {
      return {
        ok: false,
        latestLedger: sim.latestLedger,
        error: mapSorobanRecoveryError(sim.error),
      };
    }
    return parseSimSuccess(sim);
  } catch (err) {
    return {
      ok: false,
      error: mapSorobanRecoveryError(err),
    };
  }
}

/**
 * Submits `register_recovery` for real on Stellar Testnet using a freshly generated,
 * Friendbot-funded ephemeral Testnet fee-payer account (no browser wallet required because
 * the ZK seed proof + ML-DSA-44 signature is the sole authorization).
 */
export async function submitRegisterRecoveryWithEphemeralTestnetPayer(
  bundle: RecoveryBundle
): Promise<SubmitOutcome> {
  try {
    const feePayer = Keypair.random();
    const fbRes = await fetch(`${TESTNET_FRIENDBOT_URL}?addr=${feePayer.publicKey()}`);
    if (!fbRes.ok) {
      throw new Error(`Friendbot funding failed (HTTP ${fbRes.status})`);
    }

    const sourceAccount = await server.getAccount(feePayer.publicKey());
    const contract = new Contract(REGISTRY_V2_CONTRACT);
    const tx = new TransactionBuilder(sourceAccount, {
      fee: BASE_FEE,
      networkPassphrase: Networks.TESTNET,
    })
      .addOperation(contract.call("register_recovery", ...buildRegisterArgs(bundle)))
      .setTimeout(TX_TIMEOUT_SECS)
      .build();
    const submitDeadlineMs = Date.now() + (TX_TIMEOUT_SECS + 15) * 1000;

    const sim = await server.simulateTransaction(tx);
    if (rpc.Api.isSimulationError(sim)) {
      return {
        ok: false,
        feePayerPublicKey: feePayer.publicKey(),
        error: mapSorobanRecoveryError(sim.error),
      };
    }

    const simParsed = parseSimSuccess(sim);
    const assembled = assembleContractTx(tx, sim);
    const signed = signContractTx(assembled, feePayer);

    const txHash = uint8ArrayToHex(signed.hash());
    const pending = { txHash, feePayerPublicKey: feePayer.publicKey() };

    const sent = await sendUntilAccepted(() => server.sendTransaction(signed));
    if (sent?.status === "ERROR") {
      return {
        ok: false,
        feePayerPublicKey: feePayer.publicKey(),
        error: mapSorobanRecoveryError(sent.errorResult?.toXdr("base64") || "sendTransaction ERROR"),
      };
    }
    if (sent?.status === "TRY_AGAIN_LATER") {
      return {
        ok: false,
        feePayerPublicKey: feePayer.publicKey(),
        error: submitStateError("SUBMIT_NOT_ACCEPTED", sent.status),
      };
    }

    // The transaction can still be applied until its time bound, so poll slightly past it.
    const finalRes = await waitForFinalStatus(() => server.getTransaction(txHash), {
      deadlineMs: submitDeadlineMs,
    });
    if (!finalRes) {
      return { ok: false, ...pending, error: submitStateError("SUBMIT_UNCONFIRMED", "NOT_FOUND") };
    }
    if (finalRes.status !== "SUCCESS") {
      // Applied but failed. Ask the contract why, for example #13 when someone else used the bundle first.
      const why = await simulateRegisterRecovery(bundle);
      return {
        ok: false,
        ...pending,
        error: why.error ?? mapSorobanRecoveryError(`Transaction status: ${finalRes.status}`),
      };
    }

    return {
      ok: true,
      ...pending,
      ledger: finalRes.ledger,
      cpuInstructions: simParsed.cpuInstructions,
      feeChargedStroops: Number(finalRes.resultXdr.feeCharged),
      feeBump: assembled.needsFeeBump,
    };
  } catch (err) {
    return {
      ok: false,
      error: mapSorobanRecoveryError(err),
    };
  }
}

export const TESTNET_TX_SIZE_LIMIT = 132_096;

function buildStarkRegisterArgs(params: {
  ed25519_pubkey_hex: string;
  scalar_hex: string;
  ml_dsa_pubkey_hex: string;
  ml_dsa_signature_hex: string;
  journal_hex: string;
  proof_hex: string;
}): xdr.ScVal[] {
  return [
    toScBytes(params.ed25519_pubkey_hex),
    toScBytes(params.scalar_hex),
    toScBytes(params.ml_dsa_pubkey_hex),
    toScBytes(params.ml_dsa_signature_hex),
    toScBytes(params.journal_hex),
    toScBytes(params.proof_hex),
  ];
}

export async function simulateStarkRegisterRecovery(
  bundle: StarkRecoveryBundle
): Promise<SimulationOutcome> {
  const tx = buildContractTx(
    SIM_SOURCE_KEY,
    "0",
    STARK_RECOVERY_CONTRACT,
    "register_recovery",
    buildStarkRegisterArgs(bundle)
  );

  try {
    const sim = await server.simulateTransaction(tx);
    if (rpc.Api.isSimulationError(sim)) {
      return {
        ok: false,
        latestLedger: sim.latestLedger,
        error: mapStarkSimulationError(sim.error),
      };
    }
    const parsed = parseSimSuccess(sim);
    const txXdrBytes = assembleContractTx(tx, sim).tx.toEnvelope().toXDR().length;
    return {
      ...parsed,
      txXdrBytes,
    };
  } catch (err) {
    return {
      ok: false,
      error: mapStarkSimulationError(err),
    };
  }
}

export async function simulateStarkAttackScenario(
  bundle: StarkRecoveryBundle,
  attack: StarkAttackId
): Promise<SimulationOutcome> {
  const mutated = {
    ed25519_pubkey_hex: bundle.ed25519_pubkey_hex,
    scalar_hex: bundle.scalar_hex,
    ml_dsa_pubkey_hex: bundle.ml_dsa_pubkey_hex,
    ml_dsa_signature_hex: bundle.ml_dsa_signature_hex,
    journal_hex: bundle.journal_hex,
    proof_hex: bundle.proof_hex,
  };

  switch (attack) {
    case "frontrun":
      mutated.ml_dsa_pubkey_hex = flipHexByte(bundle.ml_dsa_pubkey_hex, 0);
      break;
    case "replay":
      mutated.journal_hex = flipHexByte(bundle.journal_hex, 195);
      break;
    case "wrong_account":
      mutated.ed25519_pubkey_hex = flipHexByte(bundle.ed25519_pubkey_hex, 0);
      break;
    case "wrong_network":
      mutated.journal_hex = flipHexByte(bundle.journal_hex, 124);
      break;
    case "wrong_registry":
      mutated.journal_hex = flipHexByte(bundle.journal_hex, 156);
      break;
    case "tampered_proof": {
      const proofBytes = hexToUint8Array(bundle.proof_hex);
      const mid = Math.floor(proofBytes.length / 2);
      proofBytes[mid] ^= 0x01;
      mutated.proof_hex = uint8ArrayToHex(proofBytes);
      break;
    }
    case "unclamped_scalar": {
      const scBytes = hexToUint8Array(bundle.scalar_hex);
      scBytes[0] |= 0x01;
      mutated.scalar_hex = uint8ArrayToHex(scBytes);
      break;
    }
    case "corrupt_ml_dsa_sig":
      mutated.ml_dsa_signature_hex = flipHexByte(bundle.ml_dsa_signature_hex, 0);
      break;
  }

  const tx = buildContractTx(
    SIM_SOURCE_KEY,
    "0",
    STARK_RECOVERY_CONTRACT,
    "register_recovery",
    buildStarkRegisterArgs(mutated)
  );

  try {
    const sim = await server.simulateTransaction(tx);
    if (rpc.Api.isSimulationError(sim)) {
      return {
        ok: false,
        latestLedger: sim.latestLedger,
        error: mapStarkSimulationError(sim.error),
      };
    }
    return parseSimSuccess(sim);
  } catch (err) {
    return {
      ok: false,
      error: mapStarkSimulationError(err),
    };
  }
}

const EXAMPLE_VOTE_TIMEOUT_MS = 20_000;

/** Reads the example voting app and both pins. Throws if any read fails. */
export async function fetchExampleVoteStatus(): Promise<ExampleVoteStatus> {
  const read = async (contractId: string, method: string, ...args: xdr.ScVal[]) => {
    const sim = await server.simulateTransaction(
      buildContractTx(SIM_SOURCE_KEY, "0", contractId, method, args)
    );
    if (!rpc.Api.isSimulationSuccess(sim) || !sim.result) {
      throw new Error(`Could not read ${method} from ${contractId}`);
    }
    return { value: scValToNative(sim.result.retval), latestLedger: sim.latestLedger };
  };
  const memberA = toScBytes(EXAMPLE_MEMBER_A_HEX);
  const memberB = toScBytes(EXAMPLE_MEMBER_B_HEX);
  const proposal = nativeToScVal(EXAMPLE_NEW_KEY_VOTE_PROPOSAL, { type: "u32" });

  const [cutoff, pinA, pinB, vote, nonce] = await withTimeout(
    Promise.all([
      read(EXAMPLE_VOTE_CONTRACT, "get_cutoff_ledger"),
      read(RECOVERY_PIN_CONTRACT, "get_pin", memberA),
      read(RECOVERY_PIN_CONTRACT, "get_pin", memberB),
      read(EXAMPLE_VOTE_CONTRACT, "get_vote", memberA, proposal),
      read(EXAMPLE_VOTE_CONTRACT, "get_nonce", memberA),
    ]),
    EXAMPLE_VOTE_TIMEOUT_MS
  );

  return {
    cutoffLedger: Number(cutoff.value),
    latestLedger: Math.max(...[cutoff, pinA, pinB, vote, nonce].map((r) => r.latestLedger)),
    memberAPinnedAt: pinA.value ? Number(pinA.value.pinned_at_ledger) : null,
    memberBPinnedAt: pinB.value ? Number(pinB.value.pinned_at_ledger) : null,
    memberAVote: vote.value ?? null,
    memberANonce: Number(nonce.value),
  };
}

/** Simulates one call to the example voting app that the contract must refuse. */
export async function simulateExampleVoteCheck(
  id: ExampleVoteCheckId
): Promise<ExampleVoteResult> {
  const { call, expectedError } = EXAMPLE_VOTE_CHECKS.find((c) => c.id === id)!;
  const args = [
    toScBytes(call.memberHex),
    nativeToScVal(call.proposal, { type: "u32" }),
    xdr.ScVal.scvBool(call.approve),
  ];
  if (call.method === "vote_with_new_key") {
    args.push(
      nativeToScVal(call.nonce, { type: "u64" }),
      toScBytes(call.mlDsaPubkeyHex),
      toScBytes(call.signatureHex)
    );
  }

  try {
    const sim = await withTimeout(
      server.simulateTransaction(
        buildContractTx(SIM_SOURCE_KEY, "0", EXAMPLE_VOTE_CONTRACT, call.method, args)
      ),
      EXAMPLE_VOTE_TIMEOUT_MS
    );
    if (rpc.Api.isSimulationError(sim)) {
      return judgeExampleVote({ kind: "simulation_error", error: sim.error }, expectedError);
    }
    return judgeExampleVote(
      { kind: rpc.Api.isSimulationSuccess(sim) ? "success" : "no_answer" },
      expectedError
    );
  } catch {
    return judgeExampleVote({ kind: "no_answer" }, expectedError);
  }
}
