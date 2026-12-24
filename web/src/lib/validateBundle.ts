import { Networks, StrKey } from "@stellar/stellar-sdk";
import { REGISTRY_V2_CONTRACT } from "../data/recordedEvidence.ts";
import { decodeCanonicalJournal } from "./proofRecord.ts";
import type { RecoveryBundle } from "./soroban.ts";

export const MAX_BUNDLE_FILE_BYTES = 64 * 1024; // 64 KB

const REQUIRED_HEX_BYTE_LENGTHS: Record<string, number> = {
  ed25519_pubkey_hex: 32,
  ml_dsa_pubkey_hex: 1312,
  ml_dsa_signature_hex: 2420,
  journal_hex: 196,
  seal_hex: 260,
};

const OPTIONAL_FIXED_HEX_BYTE_LENGTHS: Record<string, number> = {
  ml_dsa_pubkey_hash_hex: 32,
  journal_digest_hex: 32,
  image_id_hex: 32,
  registry_id_hex: 32,
  network_id_hex: 32,
  post_action_sig_hex: 2420,
};

export function validateHexField(fieldName: string, value: unknown, expectedBytes?: number): string {
  if (typeof value !== "string") {
    throw new Error(`Field "${fieldName}" must be a hex string.`);
  }
  const clean = value.trim().replace(/^0x/i, "");
  if (clean.length === 0 || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error(`Field "${fieldName}" must be a valid even-length hex string.`);
  }
  const actualBytes = clean.length / 2;
  if (expectedBytes !== undefined && actualBytes !== expectedBytes) {
    throw new Error(
      `Field "${fieldName}" must be exactly ${expectedBytes} bytes (${expectedBytes * 2} hex chars), got ${actualBytes} bytes.`
    );
  }
  return clean.toLowerCase();
}

/**
 * The displayed account, the submitted key, and the proven journal must describe one account.
 * Otherwise an edited file could show one address while spending another account's nonce.
 */
export function assertBundleIdentity(bundle: {
  stellar_g_address: string;
  ed25519_pubkey_hex: string;
  journal_hex: string;
  nonce: number;
}): void {
  const journal = decodeCanonicalJournal(bundle.journal_hex);
  const rawKey = StrKey.decodeEd25519PublicKey(bundle.stellar_g_address);
  const keyHex = Array.from(rawKey, (b) => b.toString(16).padStart(2, "0")).join("");
  if (
    keyHex !== bundle.ed25519_pubkey_hex ||
    journal.ed25519_pubkey_hex !== bundle.ed25519_pubkey_hex ||
    journal.stellar_g_address !== bundle.stellar_g_address
  ) {
    throw new Error(
      'Fields "stellar_g_address", "ed25519_pubkey_hex", and "journal_hex" must describe the same account.'
    );
  }
  if (journal.nonce !== bundle.nonce) {
    throw new Error(`Field "nonce" (${bundle.nonce}) does not match the journal nonce (${journal.nonce}).`);
  }
}

export function validateRecoveryBundle(raw: unknown): RecoveryBundle {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("Invalid bundle format: root JSON value must be an object.");
  }

  const record = raw as Record<string, unknown>;

  // 1. Pin registry: reject any bundle explicitly targeting a different registry contract.
  if (
    record.registry_address !== undefined &&
    record.registry_address !== null &&
    record.registry_address !== ""
  ) {
    if (
      typeof record.registry_address !== "string" ||
      record.registry_address.trim() !== REGISTRY_V2_CONTRACT
    ) {
      throw new Error(`This demo only verifies against Registry v2 ${REGISTRY_V2_CONTRACT}.`);
    }
  }

  // 2. Network passphrase (if present) must strictly be Stellar Testnet.
  if (
    record.network_passphrase !== undefined &&
    record.network_passphrase !== null &&
    record.network_passphrase !== ""
  ) {
    if (
      typeof record.network_passphrase !== "string" ||
      record.network_passphrase !== Networks.TESTNET
    ) {
      throw new Error(
        `Invalid network_passphrase: this demo only accepts Stellar Testnet ("${Networks.TESTNET}").`
      );
    }
  }

  // 3. Valid Stellar Ed25519 G... public key.
  if (
    typeof record.stellar_g_address !== "string" ||
    !StrKey.isValidEd25519PublicKey(record.stellar_g_address)
  ) {
    throw new Error('Field "stellar_g_address" must be a valid Stellar Ed25519 public key (G...).');
  }

  // 4. Nonce must be a non-negative safe integer.
  if (
    typeof record.nonce !== "number" ||
    !Number.isInteger(record.nonce) ||
    !Number.isSafeInteger(record.nonce) ||
    record.nonce < 0
  ) {
    throw new Error('Field "nonce" must be an integer >= 0.');
  }

  // 5. Required fixed-size hex fields (lengths matched to RecoveryRegistryContract & Groth16 seal).
  const normalizedHex: Record<string, string> = {};
  for (const [field, expectedBytes] of Object.entries(REQUIRED_HEX_BYTE_LENGTHS)) {
    if (record[field] === undefined || record[field] === null) {
      throw new Error(`Required field "${field}" is missing from the bundle file.`);
    }
    normalizedHex[field] = validateHexField(field, record[field], expectedBytes);
  }

  // 6. Validate every other *_hex field present in the uploaded object.
  for (const [key, val] of Object.entries(record)) {
    if (!key.endsWith("_hex") || key in REQUIRED_HEX_BYTE_LENGTHS) continue;
    if (val === undefined || val === null) continue;
    const expectedBytes = OPTIONAL_FIXED_HEX_BYTE_LENGTHS[key];
    normalizedHex[key] = validateHexField(key, val, expectedBytes);
  }

  const bundle: RecoveryBundle = {
    ...(record as unknown as RecoveryBundle),
    ...normalizedHex,
    stellar_g_address: record.stellar_g_address,
    nonce: record.nonce,
    registry_address: REGISTRY_V2_CONTRACT,
    network_passphrase: Networks.TESTNET,
  };
  assertBundleIdentity(bundle);
  return bundle;
}
