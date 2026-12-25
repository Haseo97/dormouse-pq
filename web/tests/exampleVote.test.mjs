import test from "node:test";
import assert from "node:assert/strict";
import {
  EXAMPLE_MEMBER_A_HEX,
  EXAMPLE_MEMBER_B_HEX,
  EXAMPLE_VOTE_CHECKS,
  EXAMPLE_VOTE_CUTOFF_LEDGER,
} from "../src/data/exampleVote.ts";
import {
  EXAMPLE_VOTE_ERRORS,
  describeCutoff,
  describePin,
  formatExampleVoteError,
  isNewKeyVoteRecorded,
  judgeExampleVote,
  parseContractErrorCode,
  withTimeout,
} from "../src/lib/exampleVote.ts";

const contractError = (n) => ({
  kind: "simulation_error",
  error: `HostError: Error(Contract, #${n})\n\nEvent log (newest first):\n   0: [Diagnostic Event]`,
});

test("every error number has the name used by the voting contract", () => {
  const names = [
    "NotMember",
    "OldKeyDisabled",
    "NotPinned",
    "PinnedTooLate",
    "KeyMismatch",
    "NonceMismatch",
    "AlreadyVoted",
    "InvalidMembers",
  ];
  assert.equal(Object.keys(EXAMPLE_VOTE_ERRORS).length, names.length);
  names.forEach((name, i) => {
    assert.equal(parseContractErrorCode(contractError(i + 1).error), i + 1);
    assert.equal(formatExampleVoteError(i + 1), `${name} (#${i + 1})`);
  });
  assert.equal(formatExampleVoteError(99), "Unknown error (#99)");
});

test("each check is refused only by its own error", () => {
  const expected = { "old-key": 2, "late-pin": 4, replay: 6 };
  assert.deepEqual(
    Object.fromEntries(EXAMPLE_VOTE_CHECKS.map((c) => [c.id, c.expectedError])),
    expected
  );
  for (const { id, expectedError } of EXAMPLE_VOTE_CHECKS) {
    for (let n = 1; n <= 13; n++) {
      assert.deepEqual(
        judgeExampleVote(contractError(n), expectedError),
        { verdict: n === expectedError ? "refused" : "other_check", errorCode: n },
        `${id} #${n}`
      );
    }
  }
});

test("a successful simulation is accepted, not refused", () => {
  assert.deepEqual(judgeExampleVote({ kind: "success" }, 2), { verdict: "accepted" });
});

test("an RPC failure or an unknown error is inconclusive", () => {
  assert.deepEqual(judgeExampleVote({ kind: "no_answer" }, 2), { verdict: "inconclusive" });
  for (const error of [
    "",
    "Failed to fetch",
    "Request failed with status code 429",
    "HostError: Error(Budget, ExceededLimit)",
    "HostError: Error(Crypto, InvalidInput)",
    "HostError: Error(Contract, InvalidAction)",
  ]) {
    assert.deepEqual(
      judgeExampleVote({ kind: "simulation_error", error }, 2),
      { verdict: "inconclusive" },
      error
    );
  }
});

test("the first contract error in the text counts", () => {
  const error = "HostError: Error(Contract, #6)\n   1: [Diagnostic Event] Error(Contract, #2)";
  assert.equal(parseContractErrorCode(error), 6);
  assert.equal(judgeExampleVote({ kind: "simulation_error", error }, 6).verdict, "refused");
  assert.equal(judgeExampleVote({ kind: "simulation_error", error }, 2).verdict, "other_check");
});

test("stored keys and signatures have the exact byte lengths", () => {
  const bytes = (hex) => {
    assert.match(hex, /^([0-9a-f]{2})+$/);
    return hex.length / 2;
  };
  assert.equal(bytes(EXAMPLE_MEMBER_A_HEX), 32);
  assert.equal(bytes(EXAMPLE_MEMBER_B_HEX), 32);
  const newKeyCalls = EXAMPLE_VOTE_CHECKS.map((c) => c.call).filter(
    (call) => call.method === "vote_with_new_key"
  );
  assert.equal(newKeyCalls.length, 2);
  for (const call of newKeyCalls) {
    assert.equal(bytes(call.memberHex), 32);
    assert.equal(bytes(call.mlDsaPubkeyHex), 1312);
    assert.equal(bytes(call.signatureHex), 2420);
  }
});

test("pins, cutoff, and vote are described from the live ledgers", () => {
  const cutoff = EXAMPLE_VOTE_CUTOFF_LEDGER;
  assert.equal(describePin(6439405, cutoff), "Pinned in time · 6,439,405");
  assert.equal(describePin(cutoff, cutoff), "Pinned in time · 6,439,690");
  assert.equal(describePin(cutoff + 1, cutoff), "Pinned too late · 6,439,691");
  assert.equal(describePin(null, cutoff), "No pin found");
  assert.equal(describeCutoff(cutoff, cutoff), "6,439,690 · not reached yet");
  assert.equal(describeCutoff(cutoff, cutoff + 1), "6,439,690 · passed");
  // The stored vote is `false` (A voted against), which still counts as recorded.
  assert.equal(isNewKeyVoteRecorded({ memberAVote: false, memberANonce: 1 }), true);
  assert.equal(isNewKeyVoteRecorded({ memberAVote: null, memberANonce: 1 }), false);
  assert.equal(isNewKeyVoteRecorded({ memberAVote: true, memberANonce: 0 }), false);
});

test("a hanging RPC call ends with an error", async () => {
  await assert.rejects(withTimeout(new Promise(() => {}), 10), /No answer after 10 ms/);
  await assert.rejects(withTimeout(Promise.reject(new Error("down")), 1000), /down/);
  assert.equal(await withTimeout(Promise.resolve(7), 1000), 7);
});
