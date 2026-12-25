import React, { useEffect, useRef, useState } from "react";
import {
  EXAMPLE_NEW_KEY_VOTE_TX,
  EXAMPLE_VOTE_CHECKS,
  EXAMPLE_VOTE_CONTRACT,
  type ExampleVoteCheck,
  type ExampleVoteCheckId,
} from "../data/exampleVote";
import { EXPLORER_CONTRACT_BASE, EXPLORER_TX_BASE } from "../data/recordedEvidence";
import {
  type ExampleVoteResult,
  type ExampleVoteStatus,
  describeCutoff,
  describePin,
  formatExampleVoteError,
  isNewKeyVoteRecorded,
} from "../lib/exampleVote";
import { fetchExampleVoteStatus, shortMiddle, simulateExampleVoteCheck } from "../lib/soroban";

interface ExampleVoteDialogProps {
  open: boolean;
  onClose: () => void;
  returnFocusRef: React.RefObject<HTMLButtonElement | null>;
}

const ALL_CHECK_IDS = EXAMPLE_VOTE_CHECKS.map((c) => c.id);

function CheckResult({ check, result }: { check: ExampleVoteCheck; result: ExampleVoteResult }) {
  if (result.verdict === "refused") {
    return (
      <div className="callout callout-err" role="status">
        <div className="mono fw-700 mb-4">
          REFUSED · {formatExampleVoteError(check.expectedError)}
        </div>
        <div className="small">{check.refusedText}</div>
      </div>
    );
  }
  const expected = formatExampleVoteError(check.expectedError);
  let headline = "INCONCLUSIVE";
  let text = "Testnet gave no clear answer, so this check proves nothing yet. Try again.";
  if (result.verdict === "accepted") {
    headline = "ACCEPTED · NOT EXPECTED";
    text = `The simulation passed, but the contract should return ${expected}. Nothing was submitted.`;
  } else if (result.verdict === "other_check" && result.errorCode !== undefined) {
    headline = `DIFFERENT ERROR · ${formatExampleVoteError(result.errorCode)}`;
    text = `The contract stopped this call for another reason. Expected: ${expected}.`;
  }
  return (
    <div className="callout callout-warn" role="status">
      <div className="mono fw-700 mb-4">{headline}</div>
      <div className="small">{text}</div>
    </div>
  );
}

export default function ExampleVoteDialog({
  open,
  onClose,
  returnFocusRef,
}: ExampleVoteDialogProps) {
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  // Bumped on every open and close; answers that belong to an earlier session are dropped.
  const session = useRef(0);
  const runningRef = useRef(false);

  const [status, setStatus] = useState<ExampleVoteStatus | "loading" | "failed">("loading");
  const [running, setRunning] = useState<boolean>(false);
  const [checks, setChecks] = useState<
    Partial<Record<ExampleVoteCheckId, { loading: boolean; result?: ExampleVoteResult }>>
  >({});

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    session.current += 1;
    runningRef.current = false;
    if (open) {
      setRunning(false);
      setChecks({});
      if (!dialog.open) dialog.showModal();
      void loadStatus();
    } else if (dialog.open) {
      dialog.close();
    }
  }, [open]);

  async function loadStatus() {
    const current = session.current;
    setStatus("loading");
    const next = await fetchExampleVoteStatus().catch(() => "failed" as const);
    if (current === session.current) setStatus(next);
  }

  async function runChecks(ids: ExampleVoteCheckId[]) {
    if (runningRef.current) return;
    const current = session.current;
    runningRef.current = true;
    setRunning(true);
    for (const id of ids) {
      setChecks((prev) => ({ ...prev, [id]: { loading: true } }));
      const result = await simulateExampleVoteCheck(id);
      if (current !== session.current) return;
      setChecks((prev) => ({ ...prev, [id]: { loading: false, result } }));
    }
    runningRef.current = false;
    setRunning(false);
  }

  function handleDialogClose() {
    onClose();
    requestAnimationFrame(() => {
      returnFocusRef.current?.focus();
    });
  }

  function handleBackdropClick(e: React.MouseEvent<HTMLDialogElement>) {
    if (e.target === dialogRef.current) {
      dialogRef.current?.close();
    }
  }

  const live = typeof status === "object" ? status : null;
  const reading = "reading Testnet...";

  return (
    <dialog
      ref={dialogRef}
      className="checker-dialog example-dialog"
      aria-labelledby="example-vote-dialog-title"
      onClose={handleDialogClose}
      onClick={handleBackdropClick}
    >
      <div className="checker-panel">
        <div className="checker-head">
          <div>
            <div className="eyebrow mono mb-4">READ-ONLY · STELLAR TESTNET</div>
            <h2 id="example-vote-dialog-title">Example Voting App</h2>
          </div>
          <button
            type="button"
            className="btn btn-secondary btn-sm mono"
            onClick={() => dialogRef.current?.close()}
            aria-label="Close example voting app"
          >
            Close [Esc]
          </button>
        </div>

        <p className="small muted mb-14">
          A small contract we wrote to show how an app can use a recovery. After its cutoff, it
          refuses the old key. A recovered key still works if it was pinned in time.
        </p>

        <div className="checker-result mb-14">
          <div className="kv-list mono">
            <div className="kv-row">
              <span>contract</span>
              <a
                className="kv-val text-accent"
                href={`${EXPLORER_CONTRACT_BASE}${EXAMPLE_VOTE_CONTRACT}`}
                target="_blank"
                rel="noopener noreferrer"
              >
                {shortMiddle(EXAMPLE_VOTE_CONTRACT, 8, 8)} ↗
              </a>
            </div>
            {status !== "failed" && (
              <>
                <div className="kv-row">
                  <span>cutoff_ledger</span>
                  <span className="kv-val">
                    {live ? describeCutoff(live.cutoffLedger, live.latestLedger) : reading}
                  </span>
                </div>
                <div className="kv-row">
                  <span>member_a</span>
                  <span className="kv-val">
                    {live ? describePin(live.memberAPinnedAt, live.cutoffLedger) : reading}
                  </span>
                </div>
                <div className="kv-row">
                  <span>vote_with_new_key</span>
                  {live && isNewKeyVoteRecorded(live) ? (
                    <a
                      className="kv-val text-accent"
                      href={`${EXPLORER_TX_BASE}${EXAMPLE_NEW_KEY_VOTE_TX}`}
                      target="_blank"
                      rel="noopener noreferrer"
                    >
                      Recorded · tx {shortMiddle(EXAMPLE_NEW_KEY_VOTE_TX, 6, 6)} ↗
                    </a>
                  ) : (
                    <span className="kv-val">{live ? "No vote found" : reading}</span>
                  )}
                </div>
                <div className="kv-row">
                  <span>member_b</span>
                  <span className="kv-val">
                    {live ? describePin(live.memberBPinnedAt, live.cutoffLedger) : reading}
                  </span>
                </div>
              </>
            )}
          </div>
          {status === "failed" && (
            <div className="callout callout-warn small mt-12" role="alert">
              <div className="fw-700 mb-10">Could not read Testnet</div>
              <button
                type="button"
                className="btn btn-secondary btn-sm mono"
                onClick={() => void loadStatus()}
              >
                Try again
              </button>
            </div>
          )}
        </div>

        <div className="btn-row mb-14">
          <button
            type="button"
            className="btn btn-primary btn-sm"
            disabled={running}
            onClick={() => void runChecks(ALL_CHECK_IDS)}
          >
            Run All {EXAMPLE_VOTE_CHECKS.length} Live Checks
          </button>
        </div>

        {EXAMPLE_VOTE_CHECKS.map((check) => {
          const state = checks[check.id];
          const refused = state?.result?.verdict === "refused";
          return (
            <div key={check.id} className={`attack-card mb-10 ${refused ? "rejected" : ""}`}>
              <div className="attack-head">
                <strong className="attack-title">{check.title}</strong>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm mono"
                  aria-label={`Simulate: ${check.title}`}
                  disabled={running}
                  onClick={() => void runChecks([check.id])}
                >
                  {state?.loading ? "Testing..." : "Simulate"}
                </button>
              </div>
              {state?.result && <CheckResult check={check} result={state.result} />}
            </div>
          );
        })}

        <p className="small muted">
          Simulations only. Nothing is signed or submitted. No outside app uses this contract yet.
        </p>
      </div>
    </dialog>
  );
}
