/**
 * Error numbers of `contracts/example-vote`. They are not the registry's numbers, so
 * `client/src/errors.ts` must not be used here (its #2 is `INVALID_ZK_PROOF`).
 */
export const EXAMPLE_VOTE_ERRORS: Record<number, string> = {
  1: "NotMember",
  2: "OldKeyDisabled",
  3: "NotPinned",
  4: "PinnedTooLate",
  5: "KeyMismatch",
  6: "NonceMismatch",
  7: "AlreadyVoted",
  8: "InvalidMembers",
};

/** "OldKeyDisabled (#2)" */
export function formatExampleVoteError(code: number): string {
  return `${EXAMPLE_VOTE_ERRORS[code] ?? "Unknown error"} (#${code})`;
}

/** Number of the first `Error(Contract, #N)` in a simulation error, or null. */
export function parseContractErrorCode(simulationError: string): number | null {
  const match = /Error\(Contract, #(\d+)\)/.exec(simulationError);
  return match ? Number(match[1]) : null;
}

export type ExampleVoteSimulation =
  | { kind: "success" }
  | { kind: "simulation_error"; error: string }
  /** No usable answer: RPC down, timeout, or rate limit. */
  | { kind: "no_answer" };

/**
 * - `refused`: the contract returned exactly the expected error.
 * - `other_check`: the contract returned another error.
 * - `accepted`: the simulation succeeded, which these calls never should.
 * - `inconclusive`: no contract verdict.
 */
export interface ExampleVoteResult {
  verdict: "refused" | "other_check" | "accepted" | "inconclusive";
  errorCode?: number;
}

export function judgeExampleVote(
  sim: ExampleVoteSimulation,
  expectedError: number
): ExampleVoteResult {
  if (sim.kind === "success") return { verdict: "accepted" };
  if (sim.kind === "no_answer") return { verdict: "inconclusive" };
  const errorCode = parseContractErrorCode(sim.error);
  if (errorCode === null) return { verdict: "inconclusive" };
  return { verdict: errorCode === expectedError ? "refused" : "other_check", errorCode };
}

/** Live values read from Testnet. A failed read throws, so no field is ever a default. */
export interface ExampleVoteStatus {
  cutoffLedger: number;
  latestLedger: number;
  /** `null`: the pin contract has no pin for this member. */
  memberAPinnedAt: number | null;
  memberBPinnedAt: number | null;
  /** `null`: the voting contract has no vote stored. */
  memberAVote: boolean | null;
  memberANonce: number;
}

/** A pin made in the cutoff ledger itself still counts, as in the contract. */
export function describePin(pinnedAt: number | null, cutoffLedger: number): string {
  if (pinnedAt === null) return "No pin found";
  const label = pinnedAt <= cutoffLedger ? "Pinned in time" : "Pinned too late";
  return `${label} · ${pinnedAt.toLocaleString("en-US")}`;
}

/** The old key works up to and including the cutoff ledger. */
export function describeCutoff(cutoffLedger: number, latestLedger: number): string {
  const state = latestLedger > cutoffLedger ? "passed" : "not reached yet";
  return `${cutoffLedger.toLocaleString("en-US")} · ${state}`;
}

/** Only `vote_with_new_key` raises the nonce, so it tells this vote from an old-key vote. */
export function isNewKeyVoteRecorded(
  status: Pick<ExampleVoteStatus, "memberAVote" | "memberANonce">
): boolean {
  return status.memberAVote !== null && status.memberANonce > 0;
}

/** Rejects if `promise` has not settled after `ms`, so a hanging RPC cannot block the dialog. */
export function withTimeout<T>(promise: Promise<T>, ms: number): Promise<T> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`No answer after ${ms} ms`)), ms);
    promise.then(resolve, reject).finally(() => clearTimeout(timer));
  });
}
