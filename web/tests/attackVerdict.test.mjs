import test from "node:test";
import assert from "node:assert/strict";
import { mapSorobanRecoveryError } from "../../client/src/errors.ts";
import { formatErrorCode, judgeAttackOutcome } from "../src/lib/attackVerdict.ts";

const failed = (raw) => ({ ok: false, error: mapSorobanRecoveryError(raw) });

test("BLOCKED needs the expected contract error", () => {
  assert.equal(judgeAttackOutcome(failed("HostError: Error(Contract, #2)"), "INVALID_ZK_PROOF"), "blocked");
  assert.equal(
    judgeAttackOutcome(failed("HostError: Error(Crypto, InvalidInput)"), "ML_DSA_SIGNATURE_INVALID"),
    "blocked"
  );
  assert.equal(formatErrorCode(failed("Error(Contract, #13)").error), "NONCE_MISMATCH (#13) · contract_precheck");
});

test("another contract error is not reported as the check under test", () => {
  assert.equal(judgeAttackOutcome(failed("HostError: Error(Contract, #13)"), "INVALID_ZK_PROOF"), "other_check");
  assert.equal(
    judgeAttackOutcome(failed("HostError: Error(Crypto, InvalidInput)"), "INVALID_ZK_PROOF"),
    "other_check"
  );
});

test("an unreachable RPC or an unknown error is inconclusive, never BLOCKED", () => {
  for (const raw of [
    "Failed to fetch",
    "Request failed with status code 429",
    "HostError: Error(Budget, ExceededLimit)",
    "something unexpected",
  ]) {
    assert.equal(judgeAttackOutcome(failed(raw), "INVALID_ZK_PROOF"), "inconclusive", raw);
  }
  assert.equal(judgeAttackOutcome({ ok: false }, "INVALID_ZK_PROOF"), "inconclusive");
  assert.equal(judgeAttackOutcome({ ok: true }, "INVALID_ZK_PROOF"), "passed");
});
