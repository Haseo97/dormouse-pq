import React, { useEffect, useRef, useState } from "react";
import { REGISTRY_V2_CONTRACT } from "../data/recordedEvidence";
import {
  type DormancyClassification,
  FIRST_P19_MAINNET_LEDGER,
  lookupMainnetDormancy,
  validateGAddressInput,
} from "../lib/dormancyChecker";
import {
  type TestnetBindingLookup,
  fetchTestnetBindingByG,
  shortMiddle,
} from "../lib/soroban";

type CheckerTab = "mainnet" | "testnet";

interface AddressCheckerDialogProps {
  open: boolean;
  onClose: () => void;
  returnFocusRef: React.RefObject<HTMLButtonElement | null>;
}

function formatXlm(val: number | null, raw: string | null): string {
  if (val === null) return raw ?? "—";
  if (val >= 1_000_000_000) return `${(val / 1e9).toFixed(2)}B XLM`;
  if (val >= 1_000_000) return `${(val / 1e6).toFixed(2)}M XLM`;
  return `${val.toLocaleString("en-US", { maximumFractionDigits: 2 })} XLM`;
}

function cohortBadgeClass(cohort: DormancyClassification["cohort"]): string {
  switch (cohort) {
    case "active_within_1y":
      return "badge b-ok mono";
    case "no_outgoing_gt_1y":
    case "no_outgoing_since_p19":
      return "badge b-warn mono";
    case "excluded_master_weight_eq_0_locked":
    case "not_found":
      return "badge b-err mono";
    default:
      return "badge b-sim mono";
  }
}

export default function AddressCheckerDialog({
  open,
  onClose,
  returnFocusRef,
}: AddressCheckerDialogProps) {
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);

  const [tab, setTab] = useState<CheckerTab>("mainnet");
  const [addressInput, setAddressInput] = useState<string>("");
  const [loading, setLoading] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [mainnetResult, setMainnetResult] = useState<DormancyClassification | null>(null);
  const [testnetResult, setTestnetResult] = useState<TestnetBindingLookup | null>(null);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if (open) {
      if (!dialog.open) {
        dialog.showModal();
      }
      inputRef.current?.focus();
    } else if (dialog.open) {
      dialog.close();
    }
  }, [open]);

  function handleDialogClose() {
    onClose();
    requestAnimationFrame(() => {
      returnFocusRef.current?.focus();
    });
  }

  function handleCloseClick() {
    dialogRef.current?.close();
  }

  function handleBackdropClick(e: React.MouseEvent<HTMLDialogElement>) {
    if (e.target === dialogRef.current) {
      dialogRef.current?.close();
    }
  }

  function handleSwitchTab(nextTab: CheckerTab) {
    setTab(nextTab);
    setErrorMsg(null);
    setMainnetResult(null);
    setTestnetResult(null);
  }

  async function handleSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setErrorMsg(null);
    setMainnetResult(null);
    setTestnetResult(null);

    const validation = validateGAddressInput(addressInput);
    if (!validation.ok || !validation.address) {
      setErrorMsg(validation.message || "Invalid Stellar public address.");
      return;
    }

    setLoading(true);
    try {
      if (tab === "mainnet") {
        const res = await lookupMainnetDormancy(validation.address);
        setMainnetResult(res);
      } else {
        const res = await fetchTestnetBindingByG(validation.address);
        setTestnetResult(res);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Lookup failed.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <dialog
      ref={dialogRef}
      className="checker-dialog"
      aria-labelledby="checker-dialog-title"
      onClose={handleDialogClose}
      onClick={handleBackdropClick}
    >
      <div className="checker-panel">
        <div className="checker-head">
          <div>
            <div className="eyebrow mono mb-4">READ-ONLY LOOKUP · PUBLIC G-ADDRESS ONLY</div>
            <h2 id="checker-dialog-title">Dormancy &amp; Recovery Checker</h2>
          </div>
          <button
            type="button"
            className="btn btn-secondary btn-sm mono"
            onClick={handleCloseClick}
            aria-label="Close address checker"
          >
            Close [Esc]
          </button>
        </div>

        <div className="checker-tabs" role="tablist" aria-label="Network lookup mode">
          <button
            type="button"
            role="tab"
            aria-selected={tab === "mainnet"}
            className={`checker-tab mono ${tab === "mainnet" ? "active" : ""}`}
            onClick={() => handleSwitchTab("mainnet")}
          >
            Mainnet — Dormancy
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "testnet"}
            className={`checker-tab mono ${tab === "testnet" ? "active" : ""}`}
            onClick={() => handleSwitchTab("testnet")}
          >
            Testnet — Registry v2
          </button>
        </div>

        {tab === "mainnet" ? (
          <p className="small muted mb-12">
            Queries public Stellar Mainnet Horizon (<span className="mono">horizon.stellar.org</span>
            ) read-only and classifies the account with the same cohorts as our Hubble market
            analysis. Never shows Testnet Registry v2 status.
          </p>
        ) : (
          <div className="callout callout-sim small mb-12">
            <strong>Testnet — Registry v2 ({shortMiddle(REGISTRY_V2_CONTRACT, 6, 6)}):</strong>{" "}
            Checks <span className="mono">get_binding_by_g</span> and{" "}
            <span className="mono">get_nonce</span> on Stellar Testnet only. A Testnet binding says
            nothing about a Mainnet account.
          </div>
        )}

        <form className="checker-form mb-14" onSubmit={handleSubmit} noValidate>
          <label className="sr-only" htmlFor="checker-g-input">
            Stellar public address (G...)
          </label>
          <input
            ref={inputRef}
            id="checker-g-input"
            type="text"
            className="checker-input mono"
            value={addressInput}
            onChange={(e) => setAddressInput(e.target.value)}
            placeholder="Paste any public Stellar G... address"
            autoComplete="off"
            spellCheck={false}
          />
          <div className="btn-row">
            <button type="submit" className="btn btn-primary btn-sm" disabled={loading}>
              {loading
                ? "Checking..."
                : tab === "mainnet"
                  ? "Check Mainnet Dormancy"
                  : "Check Testnet Registry v2"}
            </button>
            <button
              type="button"
              className="btn btn-secondary btn-sm mono"
              onClick={() => {
                setAddressInput("");
                setErrorMsg(null);
                setMainnetResult(null);
                setTestnetResult(null);
                inputRef.current?.focus();
              }}
              disabled={loading}
            >
              Clear
            </button>
          </div>
        </form>

        {errorMsg && (
          <div className="callout callout-err small mb-12" role="alert">
            {errorMsg}
          </div>
        )}

        {loading && (
          <div className="callout callout-sim loading-banner small mb-12">
            <span className="inline-pulse-label mono">
              <span className="pulse" />
              {tab === "mainnet"
                ? "QUERYING PUBLIC MAINNET HORIZON..."
                : "QUERYING TESTNET REGISTRY v2 RPC..."}
            </span>
          </div>
        )}

        {!loading && !errorMsg && !mainnetResult && !testnetResult && (
          <div className="vault-box mono small muted">
            {tab === "mainnet"
              ? "Paste a 56-character Stellar G... public key above to inspect its Mainnet dormancy cohort (read-only, never stored)."
              : "Paste a 56-character Stellar G... public key above to check whether it has an ML-DSA-44 binding on Testnet Registry v2."}
          </div>
        )}

        {mainnetResult && tab === "mainnet" && (
          <div className="checker-result">
            <div className="checker-badges mb-10">
              <span className={cohortBadgeClass(mainnetResult.cohort)}>{mainnetResult.cohort}</span>
              {mainnetResult.isNoOutgoingGt3y && (
                <span className="badge b-warn mono">no_outgoing_gt_3y</span>
              )}
              {mainnetResult.holdsOver100Xlm && (
                <span className="badge b-sim mono">&gt; 100 XLM</span>
              )}
            </div>

            <p className="small fw-700 mb-10">{mainnetResult.headline}</p>

            <div className="kv-list mono mb-12">
              <div className="kv-row">
                <span>account</span>
                <span className="kv-val">{shortMiddle(mainnetResult.address, 10, 8)}</span>
              </div>
              {mainnetResult.cohort !== "not_found" && (
                <>
                  <div className="kv-row">
                    <span>native_xlm</span>
                    <span className="kv-val">
                      {formatXlm(mainnetResult.nativeXlmBalance, mainnetResult.nativeXlmRaw)}
                    </span>
                  </div>
                  <div className="kv-row">
                    <span>master_weight</span>
                    <span className="kv-val">{mainnetResult.masterWeight}</span>
                  </div>
                  <div className="kv-row">
                    <span>last_sequence_time</span>
                    <span className="kv-val">
                      {mainnetResult.sequenceTimeIso
                        ? `${mainnetResult.sequenceTimeIso.replace(".000Z", "Z")} (~${Math.floor(
                            mainnetResult.ageDays ?? 0
                          )} d ago${
                            mainnetResult.sequenceLedger !== null
                              ? `, ledger ${mainnetResult.sequenceLedger}`
                              : ""
                          })`
                        : "Absent (no tx-source activity since Protocol 19)"}
                    </span>
                  </div>
                  <div className="kv-row">
                    <span>approx_creation_ledger</span>
                    <span className="kv-val">
                      {mainnetResult.approximateCreationLedger !== null
                        ? `${mainnetResult.approximateCreationLedger} (${
                            BigInt(mainnetResult.approximateCreationLedger) <
                            FIRST_P19_MAINNET_LEDGER
                              ? "< P19 ledger 41232715"
                              : ">= P19 ledger 41232715"
                          }; approximate — bump_sequence can shift)`
                        : "Unavailable"}
                    </span>
                  </div>
                </>
              )}
            </div>

            {mainnetResult.cohort === "excluded_master_weight_eq_0_locked" && (
              <div className="callout callout-warn small mb-12">
                <div className="fw-700 mb-4">Other signers on this account:</div>
                {mainnetResult.otherSigners.length === 0 ? (
                  <div>None — no active signers with weight &gt; 0.</div>
                ) : (
                  <ul className="checker-signer-list mono">
                    {mainnetResult.otherSigners.map((s) => (
                      <li key={`${s.type}-${s.key}`}>
                        {shortMiddle(s.key, 10, 8)} · weight={s.weight} · {s.type}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            )}

            {mainnetResult.suggestedPath && (
              <div className="callout callout-sim small mb-12">
                <strong>Suggested path:</strong> {mainnetResult.suggestedPath}
              </div>
            )}

            <div className="callout callout-warn small">
              <strong>Upper-bound caveats:</strong>{" "}
              <span className="mono">sequence_time</span> updates only when an account acts as a
              transaction source (not as an operation source, signer, or payment recipient).{" "}
              <span className="mono">last_modified_time</span> is ignored. Dormant ≠ lost (cold
              storage is common). Native XLM only; trustlines are not counted. This Mainnet check
              never queries Testnet Registry v2.
            </div>
          </div>
        )}

        {testnetResult && tab === "testnet" && (
          <div className="checker-result">
            <div className="checker-badges mb-10">
              {testnetResult.bound ? (
                <span className="badge b-ok mono">BOUND ON TESTNET REGISTRY v2</span>
              ) : (
                <span className="badge b-sim mono">NOT BOUND</span>
              )}
            </div>
            <p className="small fw-700 mb-10">
              {testnetResult.bound
                ? `Bound (ML-DSA-44 key hash ${shortMiddle(
                    testnetResult.mlDsaPubkeyHashHex || "",
                    10,
                    8
                  )}, nonce ${testnetResult.nonce})`
                : `Not bound on Testnet Registry v2 (nonce ${testnetResult.nonce}).`}
            </p>
            <div className="kv-list mono mb-12">
              <div className="kv-row">
                <span>account</span>
                <span className="kv-val">{shortMiddle(testnetResult.address, 10, 8)}</span>
              </div>
              <div className="kv-row">
                <span>registry_v2</span>
                <span className="kv-val">{shortMiddle(testnetResult.registryContract, 8, 8)}</span>
              </div>
              <div className="kv-row">
                <span>onchain_nonce</span>
                <span className="kv-val">{testnetResult.nonce}</span>
              </div>
              {testnetResult.bound && testnetResult.mlDsaPubkeyHashHex && (
                <div className="kv-row">
                  <span>ml_dsa_pk_hash</span>
                  <span className="kv-val mono-wrap">{testnetResult.mlDsaPubkeyHashHex}</span>
                </div>
              )}
              {testnetResult.bound && testnetResult.boundAtLedger !== undefined && (
                <div className="kv-row">
                  <span>bound_at_ledger</span>
                  <span className="kv-val">#{testnetResult.boundAtLedger}</span>
                </div>
              )}
            </div>
            <div className="callout callout-warn small">
              <strong>Testnet only:</strong> A Testnet Registry v2 binding says nothing about a
              Mainnet account.
            </div>
          </div>
        )}
      </div>
    </dialog>
  );
}
