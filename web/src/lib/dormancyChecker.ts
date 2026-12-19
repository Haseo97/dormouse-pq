import { StrKey } from "@stellar/stellar-sdk";

export const MAINNET_HORIZON_URL = "https://horizon.stellar.org";

/**
 * First Protocol 19 ledger on Stellar Mainnet (closed 2022-06-08 15:00:07 UTC, protocol 19).
 * Ledger 41232714 (closed 2022-06-08 15:00:01 UTC) was still protocol 18.
 * Source:
 *   - https://stellar.expert/explorer/public/ledger/41232714
 *   - https://stellar.expert/explorer/public/ledger/41232715
 */
export const FIRST_P19_MAINNET_LEDGER = 41232715n;
export const P19_MAINNET_ACTIVATION_DATE = "June 8, 2022";

export const ONE_YEAR_SECONDS = 365 * 24 * 60 * 60;
export const THREE_YEARS_SECONDS = 3 * ONE_YEAR_SECONDS;
export const OVER_100_XLM_THRESHOLD = 100;

export interface HorizonBalance {
  asset_type: string;
  balance: string;
}

export interface HorizonSigner {
  key: string;
  weight: number;
  type: string;
}

export interface HorizonThresholds {
  low_threshold: number;
  med_threshold: number;
  high_threshold: number;
}

export interface HorizonAccountResponse {
  id?: string;
  account_id?: string;
  sequence: string;
  sequence_ledger?: number;
  sequence_time?: string;
  balances?: HorizonBalance[];
  signers?: HorizonSigner[];
  thresholds?: HorizonThresholds;
  last_modified_time?: string;
}

export type DormancyCohort =
  | "not_found"
  | "excluded_master_weight_eq_0_locked"
  | "active_within_1y"
  | "no_outgoing_gt_1y"
  | "no_outgoing_since_p19"
  | "never_sent_created_after_p19";

export interface AddressValidationResult {
  ok: boolean;
  address?: string;
  kind?: "empty" | "secret_blocked" | "invalid_address";
  message?: string;
}

export interface DecodedSequenceInfo {
  creationLedger: bigint;
  txCountLow32: bigint;
}

export interface DormancyClassification {
  address: string;
  cohort: DormancyCohort;
  isNoOutgoingGt3y: boolean;
  isDormant: boolean;
  headline: string;
  suggestedPath: string | null;
  nativeXlmBalance: number | null;
  nativeXlmRaw: string | null;
  holdsOver100Xlm: boolean;
  masterWeight: number | null;
  otherSigners: HorizonSigner[];
  thresholds: HorizonThresholds | null;
  sequenceTimeUnix: number | null;
  sequenceTimeIso: string | null;
  sequenceLedger: number | null;
  ageDays: number | null;
  approximateCreationLedger: string | null;
}

export function validateGAddressInput(raw: string): AddressValidationResult {
  const trimmed = raw.trim();
  if (!trimmed) {
    return {
      ok: false,
      kind: "empty",
      message: "Enter a Stellar public address (G...).",
    };
  }

  const wordCount = trimmed.split(/\s+/).filter(Boolean).length;
  const looksLikeSecretKey =
    /^[sS]/.test(trimmed) ||
    StrKey.isValidEd25519SecretSeed(trimmed) ||
    wordCount >= 3;

  if (looksLikeSecretKey) {
    return {
      ok: false,
      kind: "secret_blocked",
      message: "Never paste a secret key or recovery phrase anywhere.",
    };
  }

  if (!StrKey.isValidEd25519PublicKey(trimmed)) {
    return {
      ok: false,
      kind: "invalid_address",
      message: "Invalid Stellar public key. Enter a valid 56-character Ed25519 G... address.",
    };
  }

  return { ok: true, address: trimmed };
}

/**
 * Decodes approximate account creation ledger from a Stellar sequence number using BigInt:
 *   creation_ledger = BigInt(sequence) >> 32n
 * Caveat: `bump_sequence` can alter the sequence number, so treat as approximate.
 */
export function decodeCreationLedger(sequence: string | undefined): DecodedSequenceInfo | null {
  if (typeof sequence !== "string") return null;
  const clean = sequence.trim();
  if (!/^\d+$/.test(clean)) return null;
  const seq = BigInt(clean);
  return {
    creationLedger: seq >> 32n,
    txCountLow32: seq & 0xffffffffn,
  };
}

function parseSequenceTimeUnix(raw: string | number | undefined): number | null {
  if (raw === undefined || raw === null) return null;
  const str = String(raw).trim();
  if (!str || str === "0" || !/^\d+$/.test(str)) return null;
  const parsed = Number.parseInt(str, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : null;
}

/**
 * Pure classifier mirroring `scripts/market/dormant_accounts.sql` cohorts and thresholds.
 * Deliberately ignores `last_modified_time` (incoming payments modify it).
 */
export function classifyMainnetAccount(
  address: string,
  account: HorizonAccountResponse | null,
  options?: { nowUnixSeconds?: number }
): DormancyClassification {
  if (!account) {
    return {
      address,
      cohort: "not_found",
      isNoOutgoingGt3y: false,
      isDormant: false,
      headline: "Account does not exist on Mainnet (never created or merged).",
      suggestedPath: null,
      nativeXlmBalance: null,
      nativeXlmRaw: null,
      holdsOver100Xlm: false,
      masterWeight: null,
      otherSigners: [],
      thresholds: null,
      sequenceTimeUnix: null,
      sequenceTimeIso: null,
      sequenceLedger: null,
      ageDays: null,
      approximateCreationLedger: null,
    };
  }

  const accountId = account.account_id || account.id || address;
  const nativeEntry = (account.balances ?? []).find((b) => b.asset_type === "native");
  const nativeXlmRaw = nativeEntry ? nativeEntry.balance : null;
  const parsedBalance = nativeXlmRaw !== null ? Number.parseFloat(nativeXlmRaw) : Number.NaN;
  const nativeXlmBalance = Number.isFinite(parsedBalance) ? parsedBalance : null;
  const holdsOver100Xlm =
    nativeXlmBalance !== null && nativeXlmBalance > OVER_100_XLM_THRESHOLD;

  const signers = account.signers ?? [];
  const masterSigner = signers.find(
    (s) => s.key === accountId && s.type === "ed25519_public_key"
  );
  const masterWeight = masterSigner ? Number(masterSigner.weight) : 0;
  const otherSigners = signers.filter((s) => s.key !== accountId);

  const seqInfo = decodeCreationLedger(account.sequence);
  const approximateCreationLedger = seqInfo ? seqInfo.creationLedger.toString() : null;

  const sequenceTimeUnix = parseSequenceTimeUnix(account.sequence_time);
  const sequenceTimeIso =
    sequenceTimeUnix !== null ? new Date(sequenceTimeUnix * 1000).toISOString() : null;
  const sequenceLedger =
    typeof account.sequence_ledger === "number" && Number.isFinite(account.sequence_ledger)
      ? account.sequence_ledger
      : null;

  const nowUnixSeconds = options?.nowUnixSeconds ?? Math.floor(Date.now() / 1000);
  const ageSeconds =
    sequenceTimeUnix !== null ? Math.max(0, nowUnixSeconds - sequenceTimeUnix) : null;
  const ageDays = ageSeconds !== null ? ageSeconds / 86_400 : null;

  const base = {
    address: accountId,
    nativeXlmBalance,
    nativeXlmRaw,
    holdsOver100Xlm,
    masterWeight,
    otherSigners,
    thresholds: account.thresholds ?? null,
    sequenceTimeUnix,
    sequenceTimeIso,
    sequenceLedger,
    ageDays,
    approximateCreationLedger,
  };

  // Rule 2: Master signer weight is 0 (excluded from SQL primary dormancy counts).
  if (masterWeight === 0) {
    return {
      ...base,
      cohort: "excluded_master_weight_eq_0_locked",
      isNoOutgoingGt3y: false,
      isDormant: false,
      headline: "Master key disabled — this key alone cannot authorize the account.",
      suggestedPath: null,
    };
  }

  // Rule 3: sequence_time present (> 0)
  if (sequenceTimeUnix !== null && ageSeconds !== null) {
    if (ageSeconds < ONE_YEAR_SECONDS) {
      return {
        ...base,
        cohort: "active_within_1y",
        isNoOutgoingGt3y: false,
        isDormant: false,
        headline: "Active within the last 1 year as a transaction source.",
        suggestedPath: "Add a post-quantum signer when Stellar's Stage 2 ships.",
      };
    }

    const isNoOutgoingGt3y = ageSeconds >= THREE_YEARS_SECONDS;
    return {
      ...base,
      cohort: "no_outgoing_gt_1y",
      isNoOutgoingGt3y,
      isDormant: true,
      headline: isNoOutgoingGt3y
        ? "No transaction-source activity for 3+ years (also in no_outgoing_gt_1y)."
        : "No transaction-source activity for 1+ year.",
      suggestedPath: "Dormouse-style seed-ownership recovery (prototype, Testnet only).",
    };
  }

  // Rule 4: sequence_time absent or 0
  if (seqInfo !== null && seqInfo.creationLedger < FIRST_P19_MAINNET_LEDGER) {
    return {
      ...base,
      cohort: "no_outgoing_since_p19",
      isNoOutgoingGt3y: false,
      isDormant: true,
      headline: `No transaction-source activity since Protocol 19 (${P19_MAINNET_ACTIVATION_DATE}).`,
      suggestedPath: "Dormouse-style seed-ownership recovery (prototype, Testnet only).",
    };
  }

  return {
    ...base,
    cohort: "never_sent_created_after_p19",
    isNoOutgoingGt3y: false,
    isDormant: false,
    headline:
      "Created after Protocol 19 and never used as a transaction source — not counted as dormant.",
    suggestedPath: "Add a post-quantum signer when Stellar's Stage 2 ships.",
  };
}

export async function lookupMainnetDormancy(
  rawInput: string,
  options?: { fetchImpl?: typeof fetch; nowUnixSeconds?: number }
): Promise<DormancyClassification> {
  const validation = validateGAddressInput(rawInput);
  if (!validation.ok || !validation.address) {
    throw new Error(validation.message || "Invalid Stellar public address.");
  }

  const fetchImpl = options?.fetchImpl ?? fetch;
  let res: Response;
  try {
    res = await fetchImpl(`${MAINNET_HORIZON_URL}/accounts/${validation.address}`, {
      headers: { Accept: "application/json" },
    });
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new Error(`Could not reach public Mainnet Horizon (${detail}).`);
  }

  if (res.status === 404) {
    return classifyMainnetAccount(validation.address, null, {
      nowUnixSeconds: options?.nowUnixSeconds,
    });
  }

  if (res.status === 429) {
    throw new Error("Public Mainnet Horizon rate limit reached (HTTP 429). Try again shortly.");
  }

  if (!res.ok) {
    throw new Error(`Public Mainnet Horizon returned HTTP ${res.status}.`);
  }

  const account = (await res.json()) as HorizonAccountResponse;
  return classifyMainnetAccount(validation.address, account, {
    nowUnixSeconds: options?.nowUnixSeconds,
  });
}
