import crypto from "node:crypto";
import { Keypair } from "@stellar/stellar-sdk";

const ED25519_CURVE = "ed25519 seed";
const HARDENED_OFFSET = 0x80000000;

/**
 * Derives a Stellar Keypair from a BIP-39 mnemonic using SEP-0005
 * (BIP-39 PBKDF2-HMAC-SHA512 -> SLIP-10 Ed25519 path m/44'/148'/accountIndex').
 *
 * Honesty note: PBKDF2 + SLIP-10 runs locally in the CLI (off-guest) to obtain
 * the 32-byte raw Ed25519 seed; the RISC Zero guest proves knowledge of that
 * 32-byte Ed25519 seed (`pubkey == Ed25519_basepoint * clamp(SHA-512(seed)[0..32])`).
 */
export function deriveSep5Keypair(mnemonic, accountIndex = 0, passphrase = "") {
  const normalized = mnemonic.trim().replace(/\s+/g, " ").normalize("NFKD");
  const words = normalized.split(" ");
  if (![12, 15, 18, 21, 24].includes(words.length)) {
    throw new Error(`Invalid BIP-39 mnemonic word count: ${words.length} (expected 12/15/18/21/24)`);
  }
  if (!Number.isInteger(accountIndex) || accountIndex < 0) {
    throw new Error(`Invalid SEP-5 account index: ${accountIndex}`);
  }

  const salt = `mnemonic${passphrase.normalize("NFKD")}`;
  const bip39Seed = crypto.pbkdf2Sync(normalized, salt, 2048, 64, "sha512");

  // SLIP-10 master key
  let I = crypto.createHmac("sha512", ED25519_CURVE).update(bip39Seed).digest();
  let key = I.subarray(0, 32);
  let chainCode = I.subarray(32, 64);

  // Hardened derivation m/44'/148'/accountIndex'
  for (const index of [44, 148, accountIndex]) {
    const data = Buffer.alloc(1 + 32 + 4);
    data[0] = 0x00;
    key.copy(data, 1);
    data.writeUInt32BE((index + HARDENED_OFFSET) >>> 0, 33);
    I = crypto.createHmac("sha512", chainCode).update(data).digest();
    key = I.subarray(0, 32);
    chainCode = I.subarray(32, 64);
  }

  return Keypair.fromRawEd25519Seed(Buffer.from(key));
}
