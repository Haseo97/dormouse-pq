import { Networks, StrKey } from "@stellar/stellar-sdk";
import { STARK_RECOVERY_CONTRACT } from "../data/recordedEvidence.ts";
import type { StarkRecoveryBundle } from "./soroban.ts";
import { assertBundleIdentity, validateHexField } from "./validateBundle.ts";

/** A STARK bundle is about 228 KB of JSON (an ~107 KB proof in hex). */
export const MAX_STARK_BUNDLE_FILE_BYTES = 512 * 1024;

export const EARLIER_SCALAR_BUNDLE_ERROR =
  "This bundle was made for our earlier STARK version and contains a private scalar. Create a new one with the current CLI.";

const HEX_BYTES: Record<string, number | undefined> = {
  ed25519_pubkey_hex: 32,
  ml_dsa_pubkey_hex: 1312,
  ml_dsa_signature_hex: 2420,
  journal_hex: 196,
  proof_hex: undefined,
};

export function validateStarkBundle(raw: unknown): StarkRecoveryBundle {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("Invalid bundle format: root JSON value must be an object.");
  }
  const record = raw as Record<string, unknown>;
  if (Object.prototype.hasOwnProperty.call(record, "scalar_hex")) {
    throw new Error(EARLIER_SCALAR_BUNDLE_ERROR);
  }
  if (record.registry_address !== STARK_RECOVERY_CONTRACT) {
    throw new Error(`Section 04b only simulates against StarkHiddenRecoveryContract ${STARK_RECOVERY_CONTRACT}.`);
  }
  if (record.network_passphrase !== Networks.TESTNET) {
    throw new Error(`Invalid network_passphrase: this demo only accepts Stellar Testnet ("${Networks.TESTNET}").`);
  }
  if (typeof record.stellar_g_address !== "string" || !StrKey.isValidEd25519PublicKey(record.stellar_g_address)) {
    throw new Error('Field "stellar_g_address" must be a valid Stellar Ed25519 public key (G...).');
  }
  if (typeof record.nonce !== "number" || !Number.isSafeInteger(record.nonce) || record.nonce < 0) {
    throw new Error('Field "nonce" must be an integer >= 0.');
  }
  const hex: Record<string, string> = {};
  for (const [field, bytes] of Object.entries(HEX_BYTES)) {
    hex[field] = validateHexField(field, record[field], bytes);
  }
  const bundle = { ...(record as unknown as StarkRecoveryBundle), ...hex };
  assertBundleIdentity(bundle);
  return bundle;
}
