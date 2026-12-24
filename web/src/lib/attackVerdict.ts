import type { MappedRecoveryError, RecoveryErrorCode } from "@client/errors.ts";

/**
 * - `blocked`: the contract rejected the call with exactly the expected error.
 * - `other_check`: the contract rejected it, but an earlier or different check fired.
 * - `inconclusive`: no contract verdict (RPC down, rate limit, budget, unknown error).
 * - `passed`: the simulation succeeded, which an attack never should.
 */
export type AttackVerdict = "blocked" | "other_check" | "inconclusive" | "passed";

export function judgeAttackOutcome(
  outcome: { ok: boolean; error?: MappedRecoveryError },
  expected: RecoveryErrorCode
): AttackVerdict {
  if (outcome.ok) return "passed";
  const err = outcome.error;
  if (!err) return "inconclusive";
  if (err.code === expected) return "blocked";
  if (err.contractCode !== undefined || err.code === "ML_DSA_SIGNATURE_INVALID") {
    return "other_check";
  }
  return "inconclusive";
}

/** "NONCE_MISMATCH (#13) · contract_precheck" */
export function formatErrorCode(err: MappedRecoveryError): string {
  const num = err.contractCode !== undefined ? ` (#${err.contractCode})` : "";
  return `${err.code}${num} · ${err.layer}`;
}
