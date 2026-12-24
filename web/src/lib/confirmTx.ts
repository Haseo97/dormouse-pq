type Sleep = (ms: number) => Promise<void>;
const realSleep: Sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/**
 * Sends the same signed transaction until the RPC queues it. Resending is safe: the hash and the
 * sequence number do not change, so it can be applied at most once. Returns the last response, or
 * null when an attempt got no answer and no later one was accepted: the lost attempt may have landed,
 * and the RPC then answers a resend with TRY_AGAIN_LATER or ERROR.
 */
export async function sendUntilAccepted<T extends { status: string }>(
  send: () => Promise<T>,
  { attempts = 5, delayMs = 3000, sleep = realSleep }: { attempts?: number; delayMs?: number; sleep?: Sleep } = {}
): Promise<T | null> {
  let last: T | null = null;
  let answerLost = false;
  for (let i = 0; i < attempts; i++) {
    if (i > 0) await sleep(delayMs);
    try {
      last = await send();
      if (last.status === "ERROR" && answerLost) return null;
      if (last.status !== "TRY_AGAIN_LATER") return last;
    } catch {
      // The RPC may or may not have received this attempt, so its outcome is unknown.
      answerLost = true;
    }
  }
  return answerLost ? null : last;
}

/**
 * Polls until the transaction is SUCCESS or FAILED, or `deadlineMs` (epoch ms) passes. A failed
 * poll is not a failed transaction, so RPC errors are retried. Returns null when unconfirmed.
 */
export async function waitForFinalStatus<T extends { status: string }>(
  get: () => Promise<T>,
  {
    deadlineMs,
    intervalMs = 1500,
    now = Date.now,
    sleep = realSleep,
  }: { deadlineMs: number; intervalMs?: number; now?: () => number; sleep?: Sleep }
): Promise<T | null> {
  for (;;) {
    try {
      const res = await get();
      if (res.status !== "NOT_FOUND") return res;
    } catch {
      // Retry until the deadline.
    }
    if (now() >= deadlineMs) return null;
    await sleep(intervalMs);
  }
}
