import { Networks } from "@stellar/stellar-sdk";
import {
  EXPLORER_TX_BASE,
  PINNED_IMAGE_ID,
  REGISTRY_V2_CONTRACT,
  STARK_PROOF_SYSTEM,
  STARK_RECOVERY_CONTRACT,
  STARK_TABLE_CONTRACT,
  STARK_VERIFIER_CONTRACT,
  VERIFIER_V32_CONTRACT,
} from "../data/recordedEvidence.ts";

export interface DecodedCanonicalJournal {
  version: number;
  ed25519_pubkey_hex: string;
  stellar_g_address: string;
  ml_dsa_pubkey_hash_hex: string;
  network_id_hex: string;
  registry_id_hex: string;
  nonce: number;
}

export type ProofRecordAction =
  | "register_recovery_simulate"
  | "register_recovery_submit"
  | "verify_bound_signature_simulate";

export interface DormouseProofRecord {
  schema: "dormouse-proof-record/1";
  action: ProofRecordAction;
  network: string;
  registry_id: string;
  verifier_id: string;
  image_id: string;
  journal: DecodedCanonicalJournal;
  result: string;
  tx_hash: string | null;
  explorer_url: string | null;
  ledger: number | null;
  cpu_instructions: number | null;
  fee_stroops: number | null;
  timestamp_utc: string;
}

/** Record of a Section 04b simulation. The STARK path has a table contract and no image ID. */
export interface DormouseStarkProofRecord {
  schema: "dormouse-stark-proof-record/1";
  action: "stark_register_recovery_simulate";
  network: string;
  registry_id: string;
  verifier_id: string;
  table_id: string;
  proof_system: string;
  proof_bytes: number;
  journal: DecodedCanonicalJournal;
  result: string;
  ledger: number | null;
  cpu_instructions: number | null;
  fee_stroops: number | null;
  /** Size before signing. One signature adds 72 bytes. */
  unsigned_tx_bytes: number | null;
  timestamp_utc: string;
}

const CANONICAL_JOURNAL_BYTES = 196;

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim().replace(/^0x/i, "");
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error("Invalid hex encoding for canonical journal");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Decodes the canonical 196-byte Dormouse recovery journal:
 *   [0..4]     u32 BE version
 *   [4..36]    ed25519_pubkey (32 B)
 *   [36..92]   stellar_g_address (56 B ASCII)
 *   [92..124]  ml_dsa_pubkey_hash (32 B)
 *   [124..156] network_id (32 B)
 *   [156..188] registry_id (32 B)
 *   [188..196] u64 BE nonce
 */
export function decodeCanonicalJournal(journalHex: string): DecodedCanonicalJournal {
  const bytes = hexToBytes(journalHex);
  if (bytes.length !== CANONICAL_JOURNAL_BYTES) {
    throw new Error(
      `Canonical journal must be ${CANONICAL_JOURNAL_BYTES} bytes, got ${bytes.length}.`
    );
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const version = view.getUint32(0, false);
  const ed25519_pubkey_hex = bytesToHex(bytes.subarray(4, 36));
  const stellar_g_address = new TextDecoder("ascii").decode(bytes.subarray(36, 92));
  const ml_dsa_pubkey_hash_hex = bytesToHex(bytes.subarray(92, 124));
  const network_id_hex = bytesToHex(bytes.subarray(124, 156));
  const registry_id_hex = bytesToHex(bytes.subarray(156, 188));
  const nonceBig = view.getBigUint64(188, false);
  const nonce = Number(nonceBig);

  return {
    version,
    ed25519_pubkey_hex,
    stellar_g_address,
    ml_dsa_pubkey_hash_hex,
    network_id_hex,
    registry_id_hex,
    nonce,
  };
}

export function buildProofRecord(params: {
  action: ProofRecordAction;
  journal: DecodedCanonicalJournal;
  result: string;
  txHash?: string | null;
  ledger?: number | null;
  cpuInstructions?: number | null;
  feeStroops?: number | null;
  timestampUtc?: string;
}): DormouseProofRecord {
  const txHash = params.txHash ?? null;
  return {
    schema: "dormouse-proof-record/1",
    action: params.action,
    network: Networks.TESTNET,
    registry_id: REGISTRY_V2_CONTRACT,
    verifier_id: VERIFIER_V32_CONTRACT,
    image_id: PINNED_IMAGE_ID,
    journal: params.journal,
    result: params.result,
    tx_hash: txHash,
    explorer_url: txHash ? `${EXPLORER_TX_BASE}${txHash}` : null,
    ledger: params.ledger ?? null,
    cpu_instructions: params.cpuInstructions ?? null,
    fee_stroops: params.feeStroops ?? null,
    timestamp_utc: params.timestampUtc ?? new Date().toISOString(),
  };
}

export function buildStarkProofRecord(params: {
  journal: DecodedCanonicalJournal;
  proofHex: string;
  ledger?: number | null;
  cpuInstructions?: number | null;
  feeStroops?: number | null;
  unsignedTxBytes?: number | null;
  timestampUtc?: string;
}): DormouseStarkProofRecord {
  return {
    schema: "dormouse-stark-proof-record/1",
    action: "stark_register_recovery_simulate",
    network: Networks.TESTNET,
    registry_id: STARK_RECOVERY_CONTRACT,
    verifier_id: STARK_VERIFIER_CONTRACT,
    table_id: STARK_TABLE_CONTRACT,
    proof_system: STARK_PROOF_SYSTEM,
    proof_bytes: hexToBytes(params.proofHex).length,
    journal: params.journal,
    result: "SIMULATION_PASSED",
    ledger: params.ledger ?? null,
    cpu_instructions: params.cpuInstructions ?? null,
    fee_stroops: params.feeStroops ?? null,
    unsigned_tx_bytes: params.unsignedTxBytes ?? null,
    timestamp_utc: params.timestampUtc ?? new Date().toISOString(),
  };
}

export function downloadProofRecordJson(
  record: DormouseProofRecord | DormouseStarkProofRecord,
  filename: string
): void {
  const blob = new Blob([`${JSON.stringify(record, null, 2)}\n`], {
    type: "application/json",
  });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
