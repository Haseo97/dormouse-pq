import test from "node:test";
import assert from "node:assert/strict";
import { sendUntilAccepted, waitForFinalStatus } from "../src/lib/confirmTx.ts";

/** Plays back statuses; an Error entry is thrown. The last entry repeats. */
function script(...steps) {
  const fn = async () => {
    const step = steps[Math.min(fn.calls++, steps.length - 1)];
    if (step instanceof Error) throw step;
    return { status: step };
  };
  fn.calls = 0;
  return fn;
}
function clock() {
  let t = 0;
  return { now: () => t, sleep: async (ms) => void (t += ms) };
}

test("resends while the RPC is busy and stops once the transaction is queued", async () => {
  const send = script("TRY_AGAIN_LATER", "TRY_AGAIN_LATER", "PENDING");
  assert.equal((await sendUntilAccepted(send, clock())).status, "PENDING");
  assert.equal(send.calls, 3);
});

test("reports a busy RPC, and null when the last attempt got no answer", async () => {
  assert.equal((await sendUntilAccepted(script("TRY_AGAIN_LATER"), clock())).status, "TRY_AGAIN_LATER");
  assert.equal(await sendUntilAccepted(script("TRY_AGAIN_LATER", new Error("down")), clock()), null);
});

test("a lost answer is never turned into a definite failure by a later one", async () => {
  for (const later of ["TRY_AGAIN_LATER", "ERROR"]) {
    assert.equal(await sendUntilAccepted(script(new Error("Failed to fetch"), later), clock()), null, later);
  }
  const accepted = script(new Error("Failed to fetch"), "PENDING");
  assert.equal((await sendUntilAccepted(accepted, clock())).status, "PENDING");
});

test("a failed poll is retried, so a landed transaction is still reported", async () => {
  const get = script("NOT_FOUND", new Error("503"), "SUCCESS");
  assert.equal((await waitForFinalStatus(get, { deadlineMs: 75_000, ...clock() })).status, "SUCCESS");
});

test("keeps polling for the whole validity window, then reports unconfirmed", async () => {
  const late = clock();
  const landsAt50s = async () => ({ status: late.now() >= 50_000 ? "SUCCESS" : "NOT_FOUND" });
  assert.equal((await waitForFinalStatus(landsAt50s, { deadlineMs: 75_000, ...late })).status, "SUCCESS");
  assert.equal(await waitForFinalStatus(script("NOT_FOUND"), { deadlineMs: 75_000, ...clock() }), null);
});
