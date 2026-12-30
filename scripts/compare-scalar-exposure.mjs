#!/usr/bin/env node
/**
 * Dormouse before/after scalar-exposure comparison tool (Stellar Testnet only).
 *
 * Compares two Testnet `register_recovery` transactions for the same disposable account:
 *   - OLD: earlier STARK contract (`CCVH7R24…XPUI`), which takes `scalar` on-chain
 *   - NEW: scalar-hiding STARK contract (`CDXCOYVI…PNFP`), which takes no `scalar` argument
 *
 * Verifies transaction hashes against the Testnet network passphrase, proves that argument 2
 * of the old transaction is the clamped Ed25519 private scalar (`scalar * B == ed25519_pubkey`),
 * searches the complete new transaction envelope and RPC metadata (return value + events) across
 * multiple encodings, and runs a positive control by planting each encoding into a copy of the
 * new envelope. Never prints the scalar or saves the old envelope.
 */

import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import {
  Address,
  Networks,
  StrKey,
  TransactionBuilder,
  scValToNative,
  xdr,
} from "@stellar/stellar-sdk";

export const TESTNET_PASSPHRASE = Networks.TESTNET;
export const DEFAULT_HORIZON_URL = "https://horizon-testnet.stellar.org";
export const DEFAULT_RPC_URL = "https://soroban-testnet.stellar.org";

export const OLD_STARK_RECOVERY_CONTRACT =
  "CCVH7R24JTXYPOYLXK6ZYJ2IPECX53D2LJ3RX3STW7HW7SB5NGPAXPUI";
export const NEW_HIDDEN_RECOVERY_CONTRACT =
  "CDXCOYVIDJQ3NG32XINMOGKZHR2ORFYCGBATFBXLCHVDJRYTV34TPNFP";

// --- RFC 8032 Ed25519 field & twisted Edwards curve arithmetic (BigInt) ---
const Q = (1n << 255n) - 19n;
const L = (1n << 252n) + 27742317777372353535851937790883648493n;
const D = (Q - 121665n) * modInv(121666n, Q) % Q;
const BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202n;
const BY = 46316835694926478169428394003475163141307993866256225615783033603165251855960n;

function mod(a, m = Q) {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

function modPow(base, exp, m = Q) {
  let result = 1n;
  let b = mod(base, m);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return result;
}

function modInv(a, m = Q) {
  return modPow(a, m - 2n, m);
}

// Extended twisted Edwards coordinates (X, Y, Z, T) with x = X/Z, y = Y/Z, xy = T/Z.
function edAdd(P, R) {
  const [X1, Y1, Z1, T1] = P;
  const [X2, Y2, Z2, T2] = R;
  const A = mod((Y1 - X1) * (Y2 - X2));
  const B = mod((Y1 + X1) * (Y2 + X2));
  const C = mod(2n * D * T1 * T2);
  const Dd = mod(2n * Z1 * Z2);
  const E = mod(B - A);
  const F = mod(Dd - C);
  const G = mod(Dd + C);
  const H = mod(B + A);
  return [mod(E * F), mod(G * H), mod(F * G), mod(E * H)];
}

function edScalarMulBase(scalarBytesLE) {
  if (scalarBytesLE.length !== 32) {
    throw new Error(`Expected 32-byte scalar, got ${scalarBytesLE.length}`);
  }
  let s = 0n;
  for (let i = 31; i >= 0; i--) {
    s = (s << 8n) | BigInt(scalarBytesLE[i]);
  }
  let acc = [0n, 1n, 1n, 0n];
  let cur = [BX, BY, 1n, mod(BX * BY)];
  while (s > 0n) {
    if (s & 1n) acc = edAdd(acc, cur);
    cur = edAdd(cur, cur);
    s >>= 1n;
  }
  const zInv = modInv(acc[2], Q);
  const x = mod(acc[0] * zInv, Q);
  const y = mod(acc[1] * zInv, Q);
  const out = Buffer.alloc(32);
  let yTmp = y;
  for (let i = 0; i < 32; i++) {
    out[i] = Number(yTmp & 0xffn);
    yTmp >>= 8n;
  }
  if ((x & 1n) === 1n) {
    out[31] |= 0x80;
  }
  return out;
}

export function isClampedEd25519Scalar(buf) {
  if (!Buffer.isBuffer(buf) || buf.length !== 32) return false;
  return (buf[0] & 0x07) === 0 && (buf[31] & 0x80) === 0 && (buf[31] & 0x40) === 0x40;
}

export function verifyScalarMatchesPubkey(scalarBuf, pubkeyBuf) {
  if (!Buffer.isBuffer(scalarBuf) || scalarBuf.length !== 32) return false;
  if (!Buffer.isBuffer(pubkeyBuf) || pubkeyBuf.length !== 32) return false;
  const derived = edScalarMulBase(scalarBuf);
  return crypto.timingSafeEqual(derived, pubkeyBuf);
}

function leBytesToBigInt(buf) {
  let n = 0n;
  for (let i = buf.length - 1; i >= 0; i--) {
    n = (n << 8n) | BigInt(buf[i]);
  }
  return n;
}

function bigIntToLeBytes(n, len = 32) {
  const out = Buffer.alloc(len);
  let v = n;
  for (let i = 0; i < len; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function swapWords(buf, wordSize) {
  const out = Buffer.alloc(buf.length);
  for (let i = 0; i < buf.length; i += wordSize) {
    for (let j = 0; j < wordSize; j++) {
      out[i + j] = buf[i + wordSize - 1 - j];
    }
  }
  return out;
}

function reverseWordOrder(buf, wordSize) {
  const out = Buffer.alloc(buf.length);
  const count = buf.length / wordSize;
  for (let i = 0; i < count; i++) {
    buf.copy(out, (count - 1 - i) * wordSize, i * wordSize, (i + 1) * wordSize);
  }
  return out;
}

function sliding8BytePieces(buf) {
  const pieces = [];
  for (let i = 0; i <= buf.length - 8; i++) {
    pieces.push(buf.subarray(i, i + 8));
  }
  return pieces;
}

/**
 * Builds the list of scalar search encodings (never logged or returned as plaintext).
 * Covers raw LE/BE, reduced mod L (LE/BE), lowercase/uppercase hex (LE/BE), base64 (LE/BE),
 * 32-bit and 16-bit words in both byte orders and reversed word orders, and every 8-byte piece.
 */
export function buildScalarEncodings(scalarLE) {
  const sLE = Buffer.from(scalarLE);
  const sBE = Buffer.from(scalarLE).reverse();
  const sModL_LE = bigIntToLeBytes(leBytesToBigInt(sLE) % L, 32);
  const sModL_BE = Buffer.from(sModL_LE).reverse();

  const u32Swapped = swapWords(sLE, 4);
  const u32RevLE = reverseWordOrder(sLE, 4);
  const u16Swapped = swapWords(sLE, 2);
  const u16RevLE = reverseWordOrder(sLE, 2);

  return [
    { name: "raw_le", needles: [sLE], plantSample: sLE },
    { name: "raw_be", needles: [sBE], plantSample: sBE },
    { name: "mod_l_le", needles: [sModL_LE], plantSample: sModL_LE },
    { name: "mod_l_be", needles: [sModL_BE], plantSample: sModL_BE },
    { name: "hex_lower_le", needles: [Buffer.from(sLE.toString("hex"), "ascii")], plantSample: Buffer.from(sLE.toString("hex"), "ascii") },
    { name: "hex_upper_le", needles: [Buffer.from(sLE.toString("hex").toUpperCase(), "ascii")], plantSample: Buffer.from(sLE.toString("hex").toUpperCase(), "ascii") },
    { name: "hex_lower_be", needles: [Buffer.from(sBE.toString("hex"), "ascii")], plantSample: Buffer.from(sBE.toString("hex"), "ascii") },
    { name: "hex_upper_be", needles: [Buffer.from(sBE.toString("hex").toUpperCase(), "ascii")], plantSample: Buffer.from(sBE.toString("hex").toUpperCase(), "ascii") },
    { name: "base64_le", needles: [Buffer.from(sLE.toString("base64"), "ascii")], plantSample: Buffer.from(sLE.toString("base64"), "ascii") },
    { name: "base64_be", needles: [Buffer.from(sBE.toString("base64"), "ascii")], plantSample: Buffer.from(sBE.toString("base64"), "ascii") },
    { name: "u32_byte_swapped", needles: [u32Swapped], plantSample: u32Swapped },
    { name: "u32_word_reversed_le", needles: [u32RevLE], plantSample: u32RevLE },
    { name: "u16_byte_swapped", needles: [u16Swapped], plantSample: u16Swapped },
    { name: "u16_word_reversed_le", needles: [u16RevLE], plantSample: u16RevLE },
    { name: "piece8_le", needles: sliding8BytePieces(sLE), plantSample: sLE.subarray(12, 20) },
    { name: "piece8_be", needles: sliding8BytePieces(sBE), plantSample: sBE.subarray(12, 20) },
    { name: "piece8_mod_l_le", needles: sliding8BytePieces(sModL_LE), plantSample: sModL_LE.subarray(12, 20) },
    { name: "piece8_mod_l_be", needles: sliding8BytePieces(sModL_BE), plantSample: sModL_BE.subarray(12, 20) },
  ];
}

export function searchBufferForEncodings(haystackBuf, encodings) {
  const matched = [];
  for (const enc of encodings) {
    for (const needle of enc.needles) {
      if (haystackBuf.indexOf(needle) !== -1) {
        matched.push(enc.name);
        break;
      }
    }
  }
  return matched;
}

/**
 * Positive control: plants each encoding's sample into a fresh copy of `targetBuf`
 * and asserts that `searchBufferForEncodings` detects it every single time.
 */
export function runPositiveControl(targetBuf, encodings) {
  let detected = 0;
  const missed = [];
  const offset = Math.min(Math.max(0, Math.floor(targetBuf.length / 2)), Math.max(0, targetBuf.length - 64));
  for (const enc of encodings) {
    const copy = Buffer.from(targetBuf);
    if (copy.length < enc.plantSample.length) {
      const padded = Buffer.concat([copy, enc.plantSample]);
      const found = searchBufferForEncodings(padded, [enc]);
      if (found.includes(enc.name)) detected++;
      else missed.push(enc.name);
    } else {
      enc.plantSample.copy(copy, offset);
      const found = searchBufferForEncodings(copy, [enc]);
      if (found.includes(enc.name)) detected++;
      else missed.push(enc.name);
    }
  }
  return { detected, total: encodings.length, missed };
}

function assertTestnetOnly(networkPassphrase) {
  if (networkPassphrase !== TESTNET_PASSPHRASE) {
    throw new Error("Refused: only Stellar Testnet is supported by this comparison tool");
  }
}

export function computeEnvelopeHashHex(envelopeXdrBase64, networkPassphrase = TESTNET_PASSPHRASE) {
  assertTestnetOnly(networkPassphrase);
  const tx = TransactionBuilder.fromXDR(envelopeXdrBase64, networkPassphrase);
  return Buffer.from(tx.hash()).toString("hex");
}

function scValBytes(scVal, label) {
  const kind = typeof scVal?.type === "string" ? scVal.type : scVal?.type?.name;
  if (!scVal || kind !== "scvBytes") {
    throw new Error(`Expected scvBytes for ${label}, got ${kind ?? "missing"}`);
  }
  return Buffer.from(scValToNative(scVal));
}

export function parseRegisterRecoveryEnvelope(envelopeXdrBase64, expectedContractId, expectedTxHash, networkPassphrase = TESTNET_PASSPHRASE) {
  assertTestnetOnly(networkPassphrase);
  const recomputedHash = computeEnvelopeHashHex(envelopeXdrBase64, networkPassphrase);
  if (expectedTxHash && recomputedHash !== expectedTxHash.toLowerCase()) {
    throw new Error(
      `Envelope hash mismatch: expected ${expectedTxHash.toLowerCase()}, recomputed ${recomputedHash}`
    );
  }

  const envBuf = Buffer.from(envelopeXdrBase64, "base64");
  const env = xdr.TransactionEnvelope.fromXDR(envBuf);
  const envType = typeof env.type === "string" ? env.type : env.type?.name;
  let ops;
  if (envType === "envelopeTypeTx") {
    ops = env.value.tx.operations;
  } else if (envType === "envelopeTypeTxFeeBump") {
    ops = env.value.tx.innerTx.value.tx.operations;
  } else {
    throw new Error(`Unsupported transaction envelope type: ${envType}`);
  }
  if (!ops || ops.length !== 1) {
    throw new Error(`Expected exactly 1 operation, found ${ops?.length ?? 0}`);
  }
  const opBody = ops[0].body;
  const opType = typeof opBody?.type === "string" ? opBody.type : opBody?.type?.name;
  if (opType !== "invokeHostFunction") {
    throw new Error(`Expected invokeHostFunction operation, got ${opType}`);
  }
  const hf = opBody.value.hostFunction;
  const hfType = typeof hf?.type === "string" ? hf.type : hf?.type?.name;
  if (hfType !== "hostFunctionTypeInvokeContract") {
    throw new Error(`Expected hostFunctionTypeInvokeContract, got ${hfType}`);
  }
  const invoke = hf.value;
  const contractId = Address.fromScAddress(invoke.contractAddress).toString();
  if (contractId !== expectedContractId) {
    throw new Error(`Contract mismatch: expected ${expectedContractId}, got ${contractId}`);
  }
  const fnRaw = invoke.functionName;
  const fnName = typeof fnRaw === "string"
    ? fnRaw
    : Buffer.from(fnRaw instanceof Uint8Array ? fnRaw : (fnRaw?.bytes ?? fnRaw)).toString("utf8");
  if (fnName !== "register_recovery") {
    throw new Error(`Function mismatch: expected register_recovery, got ${fnName}`);
  }

  const args = invoke.args || [];
  return {
    hash: recomputedHash,
    contractId,
    fnName,
    args,
    envelopeBytes: envBuf,
  };
}

/**
 * Core comparison engine (network-agnostic; tested directly in offline unit tests).
 */
export function compareScalarExposure({
  oldTxHash,
  oldEnvelopeXdr,
  oldSuccessful,
  newTxHash,
  newEnvelopeXdr,
  newSuccessful,
  newMetadataBytes = null, // Buffer when available from RPC; null when expired/unavailable
  networkPassphrase = TESTNET_PASSPHRASE,
  oldContractId = OLD_STARK_RECOVERY_CONTRACT,
  newContractId = NEW_HIDDEN_RECOVERY_CONTRACT,
}) {
  assertTestnetOnly(networkPassphrase);
  if (oldContractId !== OLD_STARK_RECOVERY_CONTRACT || newContractId !== NEW_HIDDEN_RECOVERY_CONTRACT) {
    throw new Error("Refused: this tool only compares the pinned Dormouse Testnet STARK contracts");
  }
  if (!oldSuccessful) {
    throw new Error(`Old transaction ${oldTxHash} did not succeed on-chain`);
  }
  if (!newSuccessful) {
    throw new Error(`New transaction ${newTxHash} did not succeed on-chain`);
  }

  const oldParsed = parseRegisterRecoveryEnvelope(
    oldEnvelopeXdr,
    OLD_STARK_RECOVERY_CONTRACT,
    oldTxHash,
    networkPassphrase
  );
  const newParsed = parseRegisterRecoveryEnvelope(
    newEnvelopeXdr,
    NEW_HIDDEN_RECOVERY_CONTRACT,
    newTxHash,
    networkPassphrase
  );

  // Earlier contract: register_recovery(ed25519_pubkey, scalar, ml_dsa_pubkey, ml_dsa_signature, journal, proof)
  if (oldParsed.args.length !== 6) {
    throw new Error(`Old transaction expected 6 arguments (including scalar), got ${oldParsed.args.length}`);
  }
  const oldPubkey = scValBytes(oldParsed.args[0], "old.ed25519_pubkey");
  const oldScalar = scValBytes(oldParsed.args[1], "old.scalar");
  if (oldPubkey.length !== 32) {
    throw new Error(`Old ed25519_pubkey length must be 32, got ${oldPubkey.length}`);
  }
  if (oldScalar.length !== 32) {
    throw new Error(`Old scalar argument length must be 32, got ${oldScalar.length}`);
  }
  const clamped = isClampedEd25519Scalar(oldScalar);
  if (!clamped) {
    throw new Error("Old transaction argument 2 is not a clamped Ed25519 scalar");
  }
  const scalarMatchesPubkey = verifyScalarMatchesPubkey(oldScalar, oldPubkey);
  if (!scalarMatchesPubkey) {
    throw new Error("Old transaction argument 2 does not satisfy scalar * B == ed25519_pubkey");
  }

  // New contract: register_recovery(ed25519_pubkey, ml_dsa_pubkey, ml_dsa_signature, journal, proof)
  if (newParsed.args.length !== 5) {
    throw new Error(`New transaction expected 5 arguments (no scalar), got ${newParsed.args.length}`);
  }
  const newPubkey = scValBytes(newParsed.args[0], "new.ed25519_pubkey");
  if (newPubkey.length !== 32) {
    throw new Error(`New ed25519_pubkey length must be 32, got ${newPubkey.length}`);
  }
  if (!crypto.timingSafeEqual(oldPubkey, newPubkey)) {
    throw new Error("Account mismatch: old and new transactions do not name the same ed25519_pubkey");
  }

  const accountG = StrKey.encodeEd25519PublicKey(oldPubkey);
  const encodings = buildScalarEncodings(oldScalar);

  // Search full new transaction envelope
  const envMatches = searchBufferForEncodings(newParsed.envelopeBytes, encodings);

  // Search RPC metadata (return value + events) when available
  let metadataAvailable = Buffer.isBuffer(newMetadataBytes) && newMetadataBytes.length > 0;
  let metadataBytesLen = metadataAvailable ? newMetadataBytes.length : 0;
  let metadataMatches = metadataAvailable
    ? searchBufferForEncodings(newMetadataBytes, encodings)
    : [];

  // Positive control on a copy of the new envelope
  const control = runPositiveControl(newParsed.envelopeBytes, encodings);
  if (control.detected !== control.total) {
    throw new Error(
      `Control failure: planted scalar missed in ${control.missed.length}/${control.total} encodings (${control.missed.join(", ")})`
    );
  }

  // Zero out scalar copy after search
  oldScalar.fill(0);

  return {
    accountG,
    oldTxHash: oldParsed.hash,
    newTxHash: newParsed.hash,
    oldHasScalarArg: true,
    oldScalarMatchesPubkey: scalarMatchesPubkey,
    newHasScalarArg: false,
    newEnvelopeBytes: newParsed.envelopeBytes.length,
    encodingCount: encodings.length,
    envMatches,
    metadataAvailable,
    metadataBytesLen,
    metadataMatches,
    control,
    passed: envMatches.length === 0 && metadataMatches.length === 0 && control.detected === control.total,
  };
}

export function formatComparisonReport(res) {
  const envStatus =
    res.envMatches.length === 0
      ? `searched ${res.newEnvelopeBytes} bytes in ${res.encodingCount} encodings: not found`
      : `FOUND in ${res.envMatches.join(", ")}`;
  const metaLine = !res.metadataAvailable
    ? "     metadata      no longer available"
    : res.metadataMatches.length === 0
      ? `     metadata      searched ${res.metadataBytesLen} bytes: not found`
      : `     metadata      FOUND in ${res.metadataMatches.join(", ")}`;
  const resultLine = res.passed
    ? "the earlier transaction publishes the private scalar, the new one does not"
    : "FAILED: scalar bytes were detected in the new transaction or its metadata";

  return [
    `Account            ${res.accountG} (same in both transactions)`,
    `OLD  ${res.oldTxHash}  scalar in arguments: YES    scalar * B == account key: YES`,
    `NEW  ${res.newTxHash}  scalar in arguments: NO     ${envStatus}`,
    metaLine,
    `Control            planted scalar found in ${res.control.detected}/${res.control.total} encodings`,
    `Result             ${resultLine}`,
    `Limit              this is a search, not a zero-knowledge proof; see the blinding tests`,
  ].join("\n");
}

async function fetchHorizonTx(horizonUrl, txHash) {
  const url = `${horizonUrl.replace(/\/$/, "")}/transactions/${txHash}`;
  const resp = await fetch(url);
  if (!resp.ok) {
    throw new Error(`Horizon fetch failed for ${txHash}: HTTP ${resp.status}`);
  }
  return resp.json();
}

async function fetchRpcMetadataBytes(rpcUrl, txHash) {
  const resp = await fetch(rpcUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "getTransaction",
      params: { hash: txHash },
    }),
  });
  if (!resp.ok) {
    return null;
  }
  const data = await resp.json();
  const r = data?.result;
  if (!r || r.status !== "SUCCESS") {
    return null;
  }
  const chunks = [];
  if (typeof r.resultXdr === "string" && r.resultXdr.length > 0) {
    chunks.push(Buffer.from(r.resultXdr, "base64"));
  }
  if (typeof r.resultMetaXdr === "string" && r.resultMetaXdr.length > 0) {
    chunks.push(Buffer.from(r.resultMetaXdr, "base64"));
  }
  if (Array.isArray(r.diagnosticEventsXdr)) {
    for (const ev of r.diagnosticEventsXdr) {
      if (typeof ev === "string" && ev.length > 0) {
        chunks.push(Buffer.from(ev, "base64"));
      }
    }
  }
  return chunks.length > 0 ? Buffer.concat(chunks) : null;
}

async function verifyHorizonIsTestnet(horizonUrl) {
  const resp = await fetch(`${horizonUrl.replace(/\/$/, "")}/`);
  if (!resp.ok) {
    throw new Error(`Horizon root check failed: HTTP ${resp.status}`);
  }
  const root = await resp.json();
  if (root.network_passphrase !== TESTNET_PASSPHRASE) {
    throw new Error(`Refused: Horizon endpoint is not Stellar Testnet (got "${root.network_passphrase}")`);
  }
}

async function verifyRpcIsTestnet(rpcUrl) {
  const resp = await fetch(rpcUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getNetwork" }),
  });
  if (!resp.ok) {
    throw new Error(`RPC getNetwork failed: HTTP ${resp.status}`);
  }
  const data = await resp.json();
  if (data?.result?.passphrase !== TESTNET_PASSPHRASE) {
    throw new Error(`Refused: RPC endpoint is not Stellar Testnet (got "${data?.result?.passphrase}")`);
  }
}

async function main() {
  const argv = process.argv.slice(2);
  let horizonUrl = DEFAULT_HORIZON_URL;
  let rpcUrl = DEFAULT_RPC_URL;
  let networkPassphrase = TESTNET_PASSPHRASE;
  const positional = [];

  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--horizon-url" && argv[i + 1]) {
      horizonUrl = argv[++i];
    } else if (argv[i] === "--rpc-url" && argv[i + 1]) {
      rpcUrl = argv[++i];
    } else if (argv[i] === "--network-passphrase" && argv[i + 1]) {
      networkPassphrase = argv[++i];
    } else if (argv[i] === "-h" || argv[i] === "--help") {
      console.log("Usage: node scripts/compare-scalar-exposure.mjs <old_tx_hash> <new_tx_hash>");
      process.exit(0);
    } else if (argv[i].startsWith("-")) {
      throw new Error(`Unknown option: ${argv[i]}`);
    } else {
      positional.push(argv[i]);
    }
  }

  assertTestnetOnly(networkPassphrase);
  if (positional.length !== 2) {
    console.error("Usage: node scripts/compare-scalar-exposure.mjs <old_tx_hash> <new_tx_hash>");
    process.exit(2);
  }
  const [oldTxHash, newTxHash] = positional.map((h) => h.trim().toLowerCase());
  for (const h of [oldTxHash, newTxHash]) {
    if (!/^[0-9a-f]{64}$/.test(h)) {
      throw new Error(`Invalid 64-char hex transaction hash: ${h}`);
    }
  }

  await verifyHorizonIsTestnet(horizonUrl);
  await verifyRpcIsTestnet(rpcUrl);

  const [oldRec, newRec, newMetadataBytes] = await Promise.all([
    fetchHorizonTx(horizonUrl, oldTxHash),
    fetchHorizonTx(horizonUrl, newTxHash),
    fetchRpcMetadataBytes(rpcUrl, newTxHash),
  ]);

  const res = compareScalarExposure({
    oldTxHash,
    oldEnvelopeXdr: oldRec.envelope_xdr,
    oldSuccessful: oldRec.successful === true,
    newTxHash,
    newEnvelopeXdr: newRec.envelope_xdr,
    newSuccessful: newRec.successful === true,
    newMetadataBytes,
    networkPassphrase,
  });

  console.log(formatComparisonReport(res));
  if (!res.passed) {
    process.exit(1);
  }
}

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
if (isMain) {
  main().catch((err) => {
    console.error(`Error: ${err.message}`);
    process.exit(1);
  });
}
