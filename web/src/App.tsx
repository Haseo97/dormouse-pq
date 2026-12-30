import React, { useCallback, useEffect, useRef, useState } from "react";
import demoBundleJson from "@demo/testnet-demo-bundle.json";
import starkDemoBundleJson from "@demo/stark-demo-bundle.json";
import {
  EXPLORER_CONTRACT_BASE,
  EXPLORER_TX_BASE,
  PINNED_IMAGE_ID,
  RECORDED_POST_RECOVERY_VECTOR,
  RECORDED_TESTNET_TXS,
  RECOVERY_PIN_CONTRACT,
  REGISTRY_V2_CONTRACT,
  STARK_EARLIER_COMPARISON_TX,
  STARK_REBIND_DEMO,
  STARK_RECORDED_TX,
  STARK_RECOVERY_CONTRACT,
  STARK_RECOVERY_PIN_CONTRACT,
  STARK_TABLE_CONTRACT,
  STARK_VERIFIER_CONTRACT,
  VERIFIER_V32_CONTRACT,
} from "./data/recordedEvidence";
import { JUDGE_BUNDLES, type JudgeBundleEntry } from "./data/judgeBundles";
import { STARK_SPARES } from "./data/starkSpares";
import {
  type AttackId,
  type OnChainAccountStatus,
  type RecoveryBundle,
  type RecoveryPinStatus,
  type SimulationOutcome,
  type StarkAttackId,
  type StarkRecoveryBundle,
  type SubmitOutcome,
  TESTNET_TX_SIZE_LIMIT,
  fetchAccountNonce,
  fetchOnChainStatus,
  fetchRecoveryPinStatus,
  shortMiddle,
  simulateAttackScenario,
  simulateRegisterRecovery,
  simulateStarkAttackScenario,
  simulateStarkRegisterRecovery,
  simulateVerifyBoundSignature,
  submitRegisterRecoveryWithEphemeralTestnetPayer,
} from "./lib/soroban";
import {
  type BundleSourceKind,
  evaluateBundleSubmitPolicy,
} from "./lib/bundlePolicy";
import {
  type DecodedCanonicalJournal,
  buildProofRecord,
  buildStarkProofRecord,
  decodeCanonicalJournal,
  downloadProofRecordJson,
} from "./lib/proofRecord";
import { MAX_BUNDLE_FILE_BYTES, validateRecoveryBundle } from "./lib/validateBundle";
import { MAX_STARK_BUNDLE_FILE_BYTES, validateStarkBundle } from "./lib/validateStarkBundle";
import { formatErrorCode, judgeAttackOutcome } from "./lib/attackVerdict";
import { type PresetState, isSpent, isUnspent, pickAttackBase } from "./lib/presetFallback";
import type { MappedRecoveryError, RecoveryErrorCode } from "@client/errors.ts";
import AddressCheckerDialog from "./components/AddressCheckerDialog";
import ExampleVoteDialog from "./components/ExampleVoteDialog";

const DEMO_BUNDLE = demoBundleJson as RecoveryBundle;
const STARK_DEMO_BUNDLE = starkDemoBundleJson as StarkRecoveryBundle;
const OFFICIAL_DEMO_ID = "official-demo";
const STARK_DEMO_LABEL = "demo/stark-demo-bundle.json";
const RECORDED_REGISTER_TX = RECORDED_TESTNET_TXS[0];
const RECORDED_ACCOUNT_JOURNAL: DecodedCanonicalJournal = {
  version: 1,
  ed25519_pubkey_hex: RECORDED_POST_RECOVERY_VECTOR.ed25519_pubkey_hex,
  stellar_g_address: RECORDED_POST_RECOVERY_VECTOR.stellar_g_address,
  ml_dsa_pubkey_hash_hex: RECORDED_POST_RECOVERY_VECTOR.ml_dsa_pubkey_hash_hex,
  network_id_hex: "cee0302d59844d32bdca915c8203dd44b33fbb7edc19051ea37abedf28ecd472",
  registry_id_hex: "e4853d6ce5d1505d25ce51956d365d8a588b3f6eedca0aa25c50e72964555261",
  nonce: 0,
};

interface AttackSpec {
  id: AttackId;
  title: string;
  description: string;
  expectedCode: string;
  expected: RecoveryErrorCode;
}

const ATTACK_SPECS: AttackSpec[] = [
  {
    id: "frontrun",
    title: "Front-Running (Swap ML-DSA Public Key)",
    description:
      "Attacker substitutes their own ML-DSA-44 public key in the transaction while keeping the victim's journal and seal.",
    expectedCode: "Error(Contract, #10) · ML_DSA_KEY_MISMATCH",
    expected: "ML_DSA_KEY_MISMATCH",
  },
  {
    id: "replay",
    title: "Replay Attack (Stale / Mismatched Nonce)",
    description:
      "Resubmits a bundle carrying a nonce that does not match the account's current on-chain counter.",
    expectedCode: "Error(Contract, #13) · NONCE_MISMATCH",
    expected: "NONCE_MISMATCH",
  },
  {
    id: "wrong_account",
    title: "Account / Seed Spoofing (Different Account)",
    description:
      "Attempts to claim a victim's Ed25519 address using a proof journal derived from a different seed.",
    expectedCode: "Error(Contract, #9) · ACCOUNT_MISMATCH",
    expected: "ACCOUNT_MISMATCH",
  },
  {
    id: "wrong_network",
    title: "Cross-Network Replay (Wrong Network)",
    description:
      "Proof journal binds a different Stellar network_id (e.g., Mainnet proof replayed on Testnet).",
    expectedCode: "Error(Contract, #11) · NETWORK_MISMATCH",
    expected: "NETWORK_MISMATCH",
  },
  {
    id: "wrong_registry",
    title: "Cross-Registry Replay (Wrong Contract)",
    description:
      "Proof journal is bound to a different RecoveryRegistry contract address than this v2 registry.",
    expectedCode: "Error(Contract, #12) · REGISTRY_MISMATCH",
    expected: "REGISTRY_MISMATCH",
  },
  {
    id: "corrupt_ml_dsa_sig",
    title: "Corrupted ML-DSA-44 Signature (CAP-87)",
    description:
      "Journal and public key match, but the ML-DSA-44 signature over the 196-byte challenge is flipped by 1 byte.",
    expectedCode: "HostError(Crypto) · ML_DSA_SIGNATURE_INVALID",
    expected: "ML_DSA_SIGNATURE_INVALID",
  },
  {
    id: "tampered_seal",
    title: "Forged Groth16 Seal / Tampered Proof",
    description:
      "Passes pre-checks and CAP-87 ML-DSA verification, but a byte in the BN254 Groth16 proof is altered and rejected by the verifier.",
    expectedCode: "Error(Contract, #2) · INVALID_ZK_PROOF",
    expected: "INVALID_ZK_PROOF",
  },
];

interface StarkAttackSpec {
  id: StarkAttackId;
  title: string;
  description: string;
  expectedCode: string;
  expected: RecoveryErrorCode;
}

const STARK_ATTACK_SPECS: StarkAttackSpec[] = [
  {
    id: "frontrun",
    title: "Front-Running (Swap ML-DSA Public Key)",
    description:
      "Substitutes a different ML-DSA-44 public key while reusing the demo bundle's journal and STARK proof.",
    expectedCode: "Error(Contract, #10) · ML_DSA_KEY_MISMATCH",
    expected: "ML_DSA_KEY_MISMATCH",
  },
  {
    id: "replay",
    title: "Replay Attack (Stale / Mismatched Nonce)",
    description:
      "Mutates the journal nonce byte so it disagrees with the account's current on-chain counter.",
    expectedCode: "Error(Contract, #13) · NONCE_MISMATCH",
    expected: "NONCE_MISMATCH",
  },
  {
    id: "wrong_account",
    title: "Wrong Account (Ed25519 Address Mismatch)",
    description:
      "Claims a different Ed25519 public key against the demo bundle's canonical 196-byte journal.",
    expectedCode: "Error(Contract, #9) · ACCOUNT_MISMATCH",
    expected: "ACCOUNT_MISMATCH",
  },
  {
    id: "wrong_network",
    title: "Wrong Network (Cross-Network Replay)",
    description:
      "Alters the journal's network_id hash so it does not match Stellar Testnet.",
    expectedCode: "Error(Contract, #11) · NETWORK_MISMATCH",
    expected: "NETWORK_MISMATCH",
  },
  {
    id: "wrong_registry",
    title: "Wrong Registry (Cross-Contract Replay)",
    description:
      "Alters the journal's registry_id hash so it does not match StarkHiddenRecoveryContract.",
    expectedCode: "Error(Contract, #12) · REGISTRY_MISMATCH",
    expected: "REGISTRY_MISMATCH",
  },
  {
    id: "tampered_proof",
    title: "Tampered S-two STARK Proof (1 Byte Flipped)",
    description:
      "Passes journal pre-checks and CAP-87 ML-DSA verification, then fails inside StarkHiddenVerifierContract.",
    expectedCode: "Error(Contract, #2) · INVALID_ZK_PROOF",
    expected: "INVALID_ZK_PROOF",
  },
  {
    id: "foreign_proof",
    title: "Proof of Another Account",
    description:
      "Puts the valid STARK proof of a different account into this bundle. All journal checks pass, and the verifier rejects the proof.",
    expectedCode: "Error(Contract, #2) · INVALID_ZK_PROOF",
    expected: "INVALID_ZK_PROOF",
  },
  {
    id: "corrupt_ml_dsa_sig",
    title: "Corrupt ML-DSA-44 Signature (CAP-87)",
    description:
      "Flips a byte in the ML-DSA-44 challenge signature, triggering the native CAP-87 host crypto trap.",
    expectedCode: "HostError(Crypto) · ML_DSA_SIGNATURE_INVALID",
    expected: "ML_DSA_SIGNATURE_INVALID",
  },
];

function DormouseLogo({ size = 38 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 40 40"
      fill="none"
      aria-label="Dormouse Vault Logo"
    >
      <polygon
        points="20,2 35,10.5 35,29.5 20,38 5,29.5 5,10.5"
        fill="#11161D"
        stroke="#2DD4BF"
        strokeWidth="1.6"
      />
      <path
        d="M13 24.5C13 18.8 17 15 22.4 15C25.8 15 28 16.8 28 19.3C28 21.8 25.7 23.3 23 23.3H19.4C17.6 23.3 16.8 24.7 17.8 26C18.9 27.3 21.9 27.5 25.4 26.3"
        stroke="#E6EDF3"
        strokeWidth="2"
        strokeLinecap="round"
      />
      <circle
        cx="24"
        cy="14.5"
        r="2.4"
        fill="#11161D"
        stroke="#E6EDF3"
        strokeWidth="1.5"
      />
      <circle cx="25.3" cy="18.8" r="1.4" fill="#2DD4BF" />
    </svg>
  );
}

function AttackResult({
  outcome,
  expected,
  blockedHeadline = (err) => `BLOCKED · ${formatErrorCode(err)}`,
}: {
  outcome: SimulationOutcome;
  expected: RecoveryErrorCode;
  blockedHeadline?: (err: MappedRecoveryError) => string;
}) {
  const verdict = judgeAttackOutcome(outcome, expected);
  const err = outcome.error;
  if (verdict === "passed") {
    return (
      <div className="callout callout-warn">
        <div className="small">Unexpected simulation pass!</div>
      </div>
    );
  }
  if (verdict === "blocked" && err) {
    return (
      <div className="callout callout-err">
        <div className="mono fw-700 mb-4">{blockedHeadline(err)}</div>
        <div className="small">{err.message}</div>
      </div>
    );
  }
  return (
    <div className="callout callout-warn">
      <div className="mono fw-700 mb-4">
        {verdict === "other_check" ? "REJECTED BY A DIFFERENT CHECK" : "INCONCLUSIVE"}
        {err ? ` · ${formatErrorCode(err)}` : ""}
      </div>
      <div className="small">
        {verdict === "other_check"
          ? `The contract rejected this call before reaching the check under test (${expected}).`
          : `The contract gave no verdict, so this check proves nothing yet. ${
              err?.layer === "network" ? err.message : "Try again."
            }`}
      </div>
    </div>
  );
}

export default function App() {
  const [bundle, setBundle] = useState<RecoveryBundle>(DEMO_BUNDLE);
  const [bundleSource, setBundleSource] = useState<BundleSourceKind>("official_demo");
  const [activeJudgeId, setActiveJudgeId] = useState<string | null>(null);
  const [presetNonces, setPresetNonces] = useState<Record<string, number | null>>({});
  const [presetNoncesLoading, setPresetNoncesLoading] = useState<boolean>(false);
  const [fallbackNotice, setFallbackNotice] = useState<string | null>(null);
  const [bundleLabel, setBundleLabel] = useState<string>(
    "demo/testnet-demo-bundle.json (Official Demo · Simulate Only)"
  );
  const [uploadError, setUploadError] = useState<string | null>(null);

  const [status, setStatus] = useState<OnChainAccountStatus | null>(null);
  const [statusLoading, setStatusLoading] = useState<boolean>(false);

  const [simLoading, setSimLoading] = useState<boolean>(false);
  const [simResult, setSimResult] = useState<SimulationOutcome | null>(null);

  const [submitLoading, setSubmitLoading] = useState<boolean>(false);
  const [submitResult, setSubmitResult] = useState<SubmitOutcome | null>(null);
  const [replayDemoResult, setReplayDemoResult] = useState<SimulationOutcome | null>(null);

  const [attackResults, setAttackResults] = useState<
    Partial<Record<AttackId, { loading: boolean; outcome?: SimulationOutcome }>>
  >({});

  const [starkBundle, setStarkBundle] = useState<StarkRecoveryBundle>(STARK_DEMO_BUNDLE);
  const [starkLabel, setStarkLabel] = useState<string>(STARK_DEMO_LABEL);
  // What "Reset" returns to: the demo, or the spare that replaced it.
  const [starkPreset, setStarkPreset] = useState({ bundle: STARK_DEMO_BUNDLE, label: STARK_DEMO_LABEL });
  const [starkNotice, setStarkNotice] = useState<string | null>(null);
  const [starkUploadError, setStarkUploadError] = useState<string | null>(null);
  const [starkSimLoading, setStarkSimLoading] = useState<boolean>(false);
  const [starkSimResult, setStarkSimResult] = useState<SimulationOutcome | null>(null);
  const [starkAttackResults, setStarkAttackResults] = useState<
    Partial<Record<StarkAttackId, { loading: boolean; outcome?: SimulationOutcome }>>
  >({});
  const [starkPinLoading, setStarkPinLoading] = useState<boolean>(true);
  const [starkPinStatus, setStarkPinStatus] = useState<RecoveryPinStatus | null>(null);
  const [starkRebindStatus, setStarkRebindStatus] = useState<RecoveryPinStatus | null>(null);

  const [pqTargetMode, setPqTargetMode] = useState<"recorded" | "loaded">("recorded");
  const [pqPinStatus, setPqPinStatus] = useState<RecoveryPinStatus | null>(null);
  const [pqPinLoading, setPqPinLoading] = useState<boolean>(false);
  const [pqVerifyLoading, setPqVerifyLoading] = useState<boolean>(false);
  const [pqVerifyValid, setPqVerifyValid] = useState<SimulationOutcome | null>(null);
  const [pqVerifyTampered, setPqVerifyTampered] = useState<SimulationOutcome | null>(null);

  const [copiedCmd, setCopiedCmd] = useState<string | null>(null);
  const [checkerOpen, setCheckerOpen] = useState<boolean>(false);
  const [exampleOpen, setExampleOpen] = useState<boolean>(false);
  const executionOutputRef = useRef<HTMLDivElement | null>(null);
  const checkerFabRef = useRef<HTMLButtonElement | null>(null);
  const exampleFabRef = useRef<HTMLButtonElement | null>(null);
  // Bumped whenever the loaded bundle changes; async work started for an older bundle is dropped.
  const bundleEpoch = useRef(0);
  const starkEpoch = useRef(0);
  const statusRequest = useRef(0);
  const presetRequest = useRef(0);
  // True once the visitor, or the fallback below, has replaced the bundle the page opened with.
  const startBundleSettled = useRef(false);

  const refreshStatus = useCallback(async (target: RecoveryBundle) => {
    const request = ++statusRequest.current;
    setStatusLoading(true);
    let next: OnChainAccountStatus | null = null;
    try {
      next = await fetchOnChainStatus(target.ed25519_pubkey_hex);
    } catch {
      next = null;
    }
    if (request !== statusRequest.current) return;
    setStatus(next);
    setStatusLoading(false);
  }, []);

  const refreshPresetNonces = useCallback(async () => {
    const request = ++presetRequest.current;
    setPresetNoncesLoading(true);
    const presets = [
      { id: OFFICIAL_DEMO_ID, bundle: DEMO_BUNDLE },
      ...JUDGE_BUNDLES.map(({ id, bundle }) => ({ id, bundle })),
    ];
    const entries = await Promise.all(
      presets.map(async (p) => {
        const nonce = await fetchAccountNonce(p.bundle.ed25519_pubkey_hex).catch(() => null);
        return [p.id, nonce] as const;
      })
    );
    if (request !== presetRequest.current) return;
    setPresetNonces(Object.fromEntries(entries));
    setPresetNoncesLoading(false);
  }, []);

  useEffect(() => {
    refreshStatus(bundle);
  }, [bundle, refreshStatus]);

  useEffect(() => {
    refreshPresetNonces();
  }, [refreshPresetNonces]);

  // The bundles in this repository are public, so anyone can submit the official demo. If that
  // happens, open on an unspent judge bundle so Simulate still works.
  useEffect(() => {
    if (startBundleSettled.current) return;
    const official = { bundle: DEMO_BUNDLE, onChainNonce: presetNonces[OFFICIAL_DEMO_ID] ?? null };
    if (!isSpent(official)) return;
    const spare = JUDGE_BUNDLES.find((jb) =>
      isUnspent({ bundle: jb.bundle, onChainNonce: presetNonces[jb.id] ?? null })
    );
    if (!spare) return;
    startBundleSettled.current = true;
    selectJudgeBundle(spare);
    setFallbackNotice(
      `Someone already submitted the official demo bundle on Testnet, so ${spare.label} is loaded instead.`
    );
  }, [presetNonces]);

  // Same for the STARK demo: use the first unspent spare.
  useEffect(() => {
    let cancelled = false;
    const nonceOf = (b: StarkRecoveryBundle) =>
      fetchAccountNonce(b.ed25519_pubkey_hex, STARK_RECOVERY_CONTRACT).catch(() => null);
    (async () => {
      if (!isSpent({ bundle: STARK_DEMO_BUNDLE, onChainNonce: await nonceOf(STARK_DEMO_BUNDLE) })) return;
      for (const spare of STARK_SPARES) {
        const candidate = await spare
          .load()
          .then((m) => validateStarkBundle(m.default))
          .catch(() => null);
        if (!candidate || !isUnspent({ bundle: candidate, onChainNonce: await nonceOf(candidate) })) continue;
        if (cancelled || starkEpoch.current !== 0) return;
        loadStarkBundle(candidate, spare.label);
        setStarkPreset({ bundle: candidate, label: spare.label });
        setStarkNotice(
          `Someone already submitted ${STARK_DEMO_LABEL} on Testnet, so ${spare.label} is loaded instead.`
        );
        return;
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    const targetPubkeyHex =
      pqTargetMode === "loaded" && status?.bound
        ? bundle.ed25519_pubkey_hex
        : RECORDED_POST_RECOVERY_VECTOR.ed25519_pubkey_hex;
    let cancelled = false;
    setPqPinLoading(true);
    fetchRecoveryPinStatus(targetPubkeyHex).then((res) => {
      if (!cancelled) {
        setPqPinStatus(res);
        setPqPinLoading(false);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [pqTargetMode, status?.bound, bundle.ed25519_pubkey_hex]);

  useEffect(() => {
    let cancelled = false;
    Promise.all([
      fetchRecoveryPinStatus(STARK_RECORDED_TX.ed25519PubkeyHex, STARK_RECOVERY_PIN_CONTRACT),
      fetchRecoveryPinStatus(STARK_REBIND_DEMO.ed25519PubkeyHex, STARK_RECOVERY_PIN_CONTRACT),
    ]).then(([recorded, rebind]) => {
      if (!cancelled) {
        setStarkPinStatus(recorded);
        setStarkRebindStatus(rebind);
        setStarkPinLoading(false);
      }
    });
    return () => {
      cancelled = true;
    };
  }, []);

  const policy = evaluateBundleSubmitPolicy({
    sourceKind: bundleSource,
    bundleAddress: bundle.stellar_g_address,
    officialDemoAddress: DEMO_BUNDLE.stellar_g_address,
    bundleNonce: bundle.nonce,
    onChainNonce: status?.nonce ?? null,
  });
  const {
    isProtectedOfficialDemo,
    nonceMatchesBundle,
    bundleAlreadyConsumed,
    submitBlockedForOfficialDemo,
    canSubmitForReal,
  } = policy;
  const recordedTxForBundle =
    RECORDED_TESTNET_TXS.find(
      (tx) =>
        tx.id === "v2-register" &&
        tx.accountOrContract === bundle.stellar_g_address
    ) ?? RECORDED_REGISTER_TX;

  const presets: PresetState<RecoveryBundle>[] = [
    {
      id: OFFICIAL_DEMO_ID,
      label: "the official demo bundle",
      bundle: DEMO_BUNDLE,
      onChainNonce: presetNonces[OFFICIAL_DEMO_ID] ?? null,
    },
    ...JUDGE_BUNDLES.map((jb) => ({
      id: jb.id,
      label: jb.label,
      bundle: jb.bundle,
      onChainNonce: presetNonces[jb.id] ?? null,
    })),
  ];
  const attackBase = pickAttackBase({ bundle, onChainNonce: status?.nonce ?? null }, presets);
  const officialDemoSpent = isSpent(presets[0]);
  const attacksRunning = Object.values(attackResults).some((r) => r?.loading);
  const starkAttacksRunning = Object.values(starkAttackResults).some((r) => r?.loading);

  async function handleSimulate(options?: { scrollToOutput?: boolean }) {
    if (options?.scrollToOutput) {
      executionOutputRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
    }
    const epoch = bundleEpoch.current;
    setSimLoading(true);
    setSimResult(null);
    const out = await simulateRegisterRecovery(bundle);
    if (epoch !== bundleEpoch.current) return;
    setSimResult(out);
    setSimLoading(false);
  }

  async function handleSubmitOrReplay(options?: { scrollToOutput?: boolean }) {
    if (bundleAlreadyConsumed) {
      if (options?.scrollToOutput) {
        executionOutputRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
      }
      const epoch = bundleEpoch.current;
      setSimLoading(true);
      setReplayDemoResult(null);
      const out = await simulateRegisterRecovery(bundle);
      if (epoch !== bundleEpoch.current) return;
      setReplayDemoResult(out);
      setSimLoading(false);
      return;
    }

    if (!canSubmitForReal) {
      return;
    }

    const ok = window.confirm(
      `Submit a REAL register_recovery transaction to Stellar Testnet (registry v2 ${shortMiddle(
        REGISTRY_V2_CONTRACT,
        6,
        6
      )})?\n\nAccount: ${bundle.stellar_g_address}\nCurrent nonce: ${bundle.nonce} -> will permanently increment to ${
        bundle.nonce + 1
      } on Testnet (funded by an ephemeral Friendbot Testnet fee-payer).`
    );
    if (!ok) return;

    setSubmitLoading(true);
    setSubmitResult(null);
    setReplayDemoResult(null);
    const out = await submitRegisterRecoveryWithEphemeralTestnetPayer(bundle);
    setSubmitResult(out);
    setSubmitLoading(false);
    await Promise.all([refreshStatus(bundle), refreshPresetNonces()]);
  }

  async function runAttacks(ids: AttackId[]) {
    const epoch = bundleEpoch.current;
    for (const id of ids) {
      setAttackResults((prev) => ({ ...prev, [id]: { loading: true } }));
      const outcome = await simulateAttackScenario(attackBase.bundle, id);
      if (epoch !== bundleEpoch.current) return;
      setAttackResults((prev) => ({ ...prev, [id]: { loading: false, outcome } }));
    }
  }

  async function handleStarkSimulate() {
    const epoch = starkEpoch.current;
    setStarkSimLoading(true);
    setStarkSimResult(null);
    const out = await simulateStarkRegisterRecovery(starkBundle);
    if (epoch !== starkEpoch.current) return;
    setStarkSimResult(out);
    setStarkSimLoading(false);
  }

  async function loadForeignStarkProofHex(current: StarkRecoveryBundle): Promise<string> {
    if (STARK_DEMO_BUNDLE.ed25519_pubkey_hex !== current.ed25519_pubkey_hex) {
      return STARK_DEMO_BUNDLE.proof_hex;
    }
    for (const spare of STARK_SPARES) {
      const candidate = await spare
        .load()
        .then((m) => validateStarkBundle(m.default))
        .catch(() => null);
      if (candidate && candidate.ed25519_pubkey_hex !== current.ed25519_pubkey_hex) {
        return candidate.proof_hex;
      }
    }
    throw new Error("Could not load a spare STARK bundle for another account.");
  }

  async function runStarkAttacks(ids: StarkAttackId[]) {
    const epoch = starkEpoch.current;
    for (const id of ids) {
      setStarkAttackResults((prev) => ({ ...prev, [id]: { loading: true } }));
      let foreignProofHex: string | undefined;
      if (id === "foreign_proof") {
        try {
          foreignProofHex = await loadForeignStarkProofHex(starkBundle);
        } catch (err) {
          if (epoch !== starkEpoch.current) return;
          const raw = err instanceof Error ? err.message : String(err);
          setStarkAttackResults((prev) => ({
            ...prev,
            [id]: {
              loading: false,
              outcome: {
                ok: false,
                error: {
                  code: "NETWORK_RPC_ERROR",
                  title: "Failed to load spare STARK bundle",
                  message: raw,
                  layer: "network",
                  raw,
                },
              },
            },
          }));
          continue;
        }
        if (epoch !== starkEpoch.current) return;
      }
      const outcome = await simulateStarkAttackScenario(starkBundle, id, { foreignProofHex });
      if (epoch !== starkEpoch.current) return;
      setStarkAttackResults((prev) => ({ ...prev, [id]: { loading: false, outcome } }));
    }
  }

  function loadStarkBundle(next: StarkRecoveryBundle, label: string) {
    starkEpoch.current += 1;
    setStarkBundle(next);
    setStarkLabel(label);
    setStarkNotice(null);
    setStarkUploadError(null);
    setStarkSimLoading(false);
    setStarkSimResult(null);
    setStarkAttackResults({});
  }

  async function handleUploadStarkBundle(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    try {
      if (file.size > MAX_STARK_BUNDLE_FILE_BYTES) {
        throw new Error(`Bundle file is too large (${file.size.toLocaleString()} bytes). Maximum allowed size is 512 KB.`);
      }
      const text = await file.text();
      let json: unknown;
      try {
        json = JSON.parse(text);
      } catch {
        throw new Error("Invalid JSON file: could not parse STARK bundle.");
      }
      loadStarkBundle(validateStarkBundle(json), `${file.name} (Uploaded)`);
    } catch (err) {
      setStarkUploadError(err instanceof Error ? err.message : "Invalid STARK bundle JSON file.");
    }
  }

  const hasPostActionVector = Boolean(
    bundle.post_action_msg_hex && bundle.post_action_sig_hex && bundle.post_action_ctx_hex
  );

  async function handleVerifyBound(tamper: boolean) {
    const epoch = bundleEpoch.current;
    setPqVerifyLoading(true);
    const target =
      pqTargetMode === "loaded" && status?.bound && hasPostActionVector
        ? {
            ed25519PubkeyHex: bundle.ed25519_pubkey_hex,
            messageHex: bundle.post_action_msg_hex,
            signatureHex: bundle.post_action_sig_hex,
            contextHex: bundle.post_action_ctx_hex,
          }
        : {
            ed25519PubkeyHex: RECORDED_POST_RECOVERY_VECTOR.ed25519_pubkey_hex,
            messageHex: RECORDED_POST_RECOVERY_VECTOR.post_action_msg_hex,
            signatureHex: RECORDED_POST_RECOVERY_VECTOR.post_action_sig_hex,
            contextHex: RECORDED_POST_RECOVERY_VECTOR.post_action_ctx_hex,
          };

    const out = await simulateVerifyBoundSignature({
      ...target,
      tamperSignature: tamper,
    });
    if (epoch !== bundleEpoch.current) return;
    if (tamper) setPqVerifyTampered(out);
    else setPqVerifyValid(out);
    setPqVerifyLoading(false);
  }

  /** Clears everything that belongs to the previous bundle, including work still in flight. */
  function loadBundle(next: RecoveryBundle) {
    bundleEpoch.current += 1;
    if (next !== bundle) setStatus(null);
    setBundle(next);
    setFallbackNotice(null);
    setSimLoading(false);
    setSimResult(null);
    setSubmitResult(null);
    setReplayDemoResult(null);
    setAttackResults({});
    setPqTargetMode("recorded");
    setPqVerifyLoading(false);
    setPqVerifyValid(null);
    setPqVerifyTampered(null);
  }

  function selectOfficialDemo() {
    startBundleSettled.current = true;
    setUploadError(null);
    loadBundle(DEMO_BUNDLE);
    setBundleSource("official_demo");
    setActiveJudgeId(null);
    setBundleLabel("demo/testnet-demo-bundle.json (Official Demo · Simulate Only)");
  }

  function selectJudgeBundle(entry: JudgeBundleEntry) {
    setUploadError(null);
    try {
      const encodedBytes = new TextEncoder().encode(JSON.stringify(entry.raw)).length;
      if (encodedBytes > MAX_BUNDLE_FILE_BYTES) {
        throw new Error(`${entry.filename} exceeds maximum size (64 KB).`);
      }
      const validated = validateRecoveryBundle(entry.raw);
      loadBundle(validated);
      setBundleSource("judge_bundle");
      setActiveJudgeId(entry.id);
      setBundleLabel(`${entry.filename} (${entry.label} · 1-Time Real Submit)`);
    } catch (err) {
      setUploadError(err instanceof Error ? err.message : "Invalid judge bundle.");
    }
  }

  function handleUploadBundle(e: React.ChangeEvent<HTMLInputElement>) {
    setUploadError(null);
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > MAX_BUNDLE_FILE_BYTES) {
      setUploadError(
        `Bundle file is too large (${file.size.toLocaleString()} bytes). Maximum allowed size is 64 KB (65,536 bytes).`
      );
      e.target.value = "";
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      try {
        let rawJson: unknown;
        try {
          rawJson = JSON.parse(String(reader.result));
        } catch {
          throw new Error("Invalid JSON file: could not parse recovery bundle.");
        }
        const validated = validateRecoveryBundle(rawJson);
        const matchesOfficialDemo =
          validated.stellar_g_address === DEMO_BUNDLE.stellar_g_address;
        startBundleSettled.current = true;
        loadBundle(validated);
        setBundleSource(matchesOfficialDemo ? "official_demo" : "uploaded");
        setActiveJudgeId(null);
        setBundleLabel(
          matchesOfficialDemo
            ? `${file.name} (Official Demo Bundle · Protected)`
            : `${file.name} (Uploaded Bundle)`
        );
      } catch (err) {
        setUploadError(err instanceof Error ? err.message : "Invalid recovery bundle JSON file.");
      }
    };
    reader.onerror = () => {
      setUploadError("Could not read the selected file.");
    };
    reader.readAsText(file);
    e.target.value = "";
  }

  function copyText(id: string, text: string) {
    navigator.clipboard?.writeText(text);
    setCopiedCmd(id);
    setTimeout(() => setCopiedCmd(null), 1800);
  }

  function handleDownloadSimulateRecord() {
    if (!simResult?.ok) return;
    const journal = decodeCanonicalJournal(bundle.journal_hex);
    const record = buildProofRecord({
      action: "register_recovery_simulate",
      journal,
      result: "SIMULATION_PASSED",
      ledger: simResult.latestLedger ?? null,
      cpuInstructions: simResult.cpuInstructions ?? null,
      feeStroops: simResult.estimatedTotalFeeStroops ?? null,
    });
    const shortAddr = journal.stellar_g_address.slice(0, 10).toLowerCase();
    downloadProofRecordJson(record, `dormouse-simulate-${shortAddr}.json`);
  }

  function handleDownloadStarkSimulateRecord() {
    if (!starkSimResult?.ok) return;
    const journal = decodeCanonicalJournal(starkBundle.journal_hex);
    const record = buildStarkProofRecord({
      journal,
      proofHex: starkBundle.proof_hex,
      ledger: starkSimResult.latestLedger ?? null,
      cpuInstructions: starkSimResult.cpuInstructions ?? null,
      feeStroops: starkSimResult.estimatedTotalFeeStroops ?? null,
      unsignedTxBytes: starkSimResult.txXdrBytes ?? null,
    });
    const shortAddr = journal.stellar_g_address.slice(0, 10).toLowerCase();
    downloadProofRecordJson(record, `dormouse-stark-simulate-${shortAddr}.json`);
  }

  function handleDownloadSubmitRecord() {
    if (!submitResult?.ok) return;
    const journal = decodeCanonicalJournal(bundle.journal_hex);
    const record = buildProofRecord({
      action: "register_recovery_submit",
      journal,
      result: "SUBMITTED_SUCCESS",
      txHash: submitResult.txHash ?? null,
      ledger: submitResult.ledger ?? null,
      cpuInstructions: submitResult.cpuInstructions ?? null,
      feeStroops: submitResult.feeChargedStroops ?? null,
    });
    const shortAddr = journal.stellar_g_address.slice(0, 10).toLowerCase();
    downloadProofRecordJson(record, `dormouse-submit-${shortAddr}.json`);
  }

  function handleDownloadVerifyBoundRecord() {
    if (!pqVerifyValid?.ok) return;
    const usingLoaded = pqTargetMode === "loaded" && status?.bound && hasPostActionVector;
    const journal = usingLoaded
      ? decodeCanonicalJournal(bundle.journal_hex)
      : RECORDED_ACCOUNT_JOURNAL;
    const record = buildProofRecord({
      action: "verify_bound_signature_simulate",
      journal,
      result: "SIGNATURE_VALID",
      ledger: pqVerifyValid.latestLedger ?? null,
      cpuInstructions: pqVerifyValid.cpuInstructions ?? null,
      feeStroops: pqVerifyValid.estimatedTotalFeeStroops ?? null,
    });
    const shortAddr = journal.stellar_g_address.slice(0, 10).toLowerCase();
    downloadProofRecordJson(record, `dormouse-verify-sig-${shortAddr}.json`);
  }

  const cliSeedCmd =
    "( read -rsp 'Testnet seed (S...): ' SECRET && echo && printf '%s\\n' \"$SECRET\" | node scripts/prove-recovery.mjs --seed - --out my-bundle.json )";
  const cliMnemonicCmd =
    "( read -rsp 'Testnet mnemonic: ' SECRET && echo && printf '%s\\n' \"$SECRET\" | node scripts/prove-recovery.mjs --mnemonic - --account-index 0 --out my-bundle.json )";

  return (
    <div>
      {/* Sticky Topbar */}
      <header className="topbar">
        <div className="topbar-inner">
          <a className="brand" href="#top">
            <DormouseLogo size={38} />
            <div>
              <div className="brand-title">
                DORMOUSE <span className="brand-repo mono">/ dormouse-pq</span>
              </div>
              <div className="brand-sub">Wake dormant Stellar accounts, quantum-safe.</div>
            </div>
          </a>
          <div className="nav-chips mono">
            <span className="chip">
              <span className="pulse" /> STELLAR TESTNET · PROTOCOL 30 (CAP-87)
            </span>
            <a
              className="chip"
              href={`${EXPLORER_CONTRACT_BASE}${REGISTRY_V2_CONTRACT}`}
              target="_blank"
              rel="noreferrer"
            >
              REGISTRY v2: {shortMiddle(REGISTRY_V2_CONTRACT, 4, 4)} ↗
            </a>
          </div>
        </div>
      </header>

      <main id="top" className="container">
        {/* HERO + PROBLEM STATEMENT */}
        <section className="hero">
          <div>
            <div className="eyebrow mono">POST-QUANTUM DORMANT ACCOUNT RECOVERY · REFERENCE DEMO</div>
            <h1>Wake dormant Stellar accounts, quantum-safe.</h1>
            <p className="hero-lead">
              When <strong>Q-Day</strong> arrives, a quantum attacker running Shor&apos;s algorithm
              can derive the <strong>Ed25519 private scalar</strong> from a dormant Stellar
              account&apos;s public key, yet <strong>cannot invert SHA-512</strong> to recover the
              original <strong>32-byte seed</strong>. <strong>Dormouse</strong> proves seed
              ownership with a RISC Zero proof or an experimental S-two STARK, and binds a fresh{" "}
              <strong>ML-DSA-44 (FIPS 204 / CAP-87)</strong> key on Soroban.
            </p>
            <div className="callout callout-warn mono mb-18">
              <strong>[HONESTY NOTICE]</strong> The ML-DSA-44 (CAP-87) binding and SHA-512 seed
              preimage proof are quantum-resistant, but the{" "}
              <strong>Groth16 / BN254 wrapper is NOT quantum-safe</strong> (vulnerable to
              Shor&apos;s algorithm). Stage 2 (PQ signers for classic accounts) is not live yet;
              this contract is a reference Recovery Registry implementation. A second path (
              <a href="#stark-path">Section 04b</a>) verifies an S-two STARK on Soroban without
              Groth16/BN254, and reveals neither the seed nor the Ed25519 private scalar. It is
              experimental and has not been independently reviewed.
            </div>
            <div className="btn-row">
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => handleSimulate({ scrollToOutput: true })}
                disabled={simLoading}
              >
                {simLoading ? "Simulating via Testnet RPC..." : "Simulate on Testnet"}
              </button>
              <button
                type="button"
                className={
                  bundleAlreadyConsumed
                    ? "btn btn-danger mono"
                    : "btn btn-secondary mono"
                }
                onClick={() => handleSubmitOrReplay({ scrollToOutput: true })}
                disabled={
                  submitLoading ||
                  statusLoading ||
                  submitBlockedForOfficialDemo ||
                  (!nonceMatchesBundle && !bundleAlreadyConsumed)
                }
                title={
                  submitBlockedForOfficialDemo
                    ? "Disabled for the official demo bundle so nonce 0 stays unspent. See the recorded live transaction in Section 04, or upload your own bundle."
                    : undefined
                }
              >
                {submitLoading
                  ? "Submitting TX to Testnet..."
                  : bundleAlreadyConsumed
                    ? "Test Replay Attack (Expect #13)"
                    : submitBlockedForOfficialDemo
                      ? "Submit for real (Demo Protected)"
                      : `Submit for real [nonce=${bundle.nonce}]`}
              </button>
              <button
                type="button"
                className="btn-link mono"
                onClick={() => setCheckerOpen(true)}
              >
                Check any G-address →
              </button>
              <button
                type="button"
                className="btn-link mono"
                onClick={() => setExampleOpen(true)}
              >
                Try the example app →
              </button>
            </div>
            {submitBlockedForOfficialDemo && (
              <p className="demo-protect-note small muted">
                <strong>Official demo bundle protected:</strong>{" "}
                <span className="mono">Submit for real</span> is disabled for the shared demo
                bundle so <span className="mono">nonce=0</span> stays unspent for simulations. Pick
                an available <strong>Judge bundle</strong> in Section 01, check the recorded tx in{" "}
                <a href="#recorded-transactions">Section 04</a>, or upload your own bundle to submit
                for real.
              </p>
            )}
          </div>

          <div className="vault-box mono">
            <div className="vault-box-head">
              <span>PROVEN STATEMENT · RISC ZERO v3.2.0</span>
              <span className="text-accent">
                IMAGE {shortMiddle(PINNED_IMAGE_ID, 4, 4)}
              </span>
            </div>
            <div className="vault-eq">
              pubkey == Ed25519_G * clamp(SHA-512(seed)[0..32])
            </div>
            <div className="kv-list">
              <div className="kv-row">
                <span>REGISTRY_V2</span>
                <a
                  className="kv-val"
                  href={`${EXPLORER_CONTRACT_BASE}${REGISTRY_V2_CONTRACT}`}
                  target="_blank"
                  rel="noreferrer"
                >
                  {shortMiddle(REGISTRY_V2_CONTRACT, 6, 6)} ↗
                </a>
              </div>
              <div className="kv-row">
                <span>VERIFIER_3.2</span>
                <a
                  className="kv-val"
                  href={`${EXPLORER_CONTRACT_BASE}${VERIFIER_V32_CONTRACT}`}
                  target="_blank"
                  rel="noreferrer"
                >
                  {shortMiddle(VERIFIER_V32_CONTRACT, 6, 6)} ↗
                </a>
              </div>
              <div className="kv-row">
                <span>JOURNAL / SEAL</span>
                <span className="kv-val">196 B canonical / 260 B Groth16</span>
              </div>
              <div className="kv-row">
                <span>ML_DSA_CONTEXT</span>
                <span className="kv-val">stellar-pq-recovery-v1</span>
              </div>
            </div>
          </div>
        </section>

        {/* HOW IT WORKS (3-STEP OVERVIEW) */}
        <section aria-label="How it works">
          <div className="section-head mono">How It Works</div>
          <div className="grid-3">
            <div className="card step-card">
              <div className="step-num mono">STEP 01</div>
              <h3>Prove you know the seed</h3>
              <p className="small muted">
                Prove that your private Ed25519 seed leads, through SHA-512, to the dormant
                account&apos;s public key. Use RISC Zero with a Groth16 wrap, or an S-two STARK
                (experimental).
              </p>
            </div>
            <div className="card step-card">
              <div className="step-num mono">STEP 02</div>
              <h3>Soroban verifies on-chain</h3>
              <p className="small muted">
                The contract runs journal pre-checks, verifies your CAP-87 ML-DSA-44
                proof-of-possession signature, and checks the proof. Registry v2 takes Groth16, and a
                separate contract takes the STARK.
              </p>
            </div>
            <div className="card step-card">
              <div className="step-num mono">STEP 03</div>
              <h3>ML-DSA key bound with nonce</h3>
              <p className="small muted">
                Your new ML-DSA-44 public key is bound to the dormant account and its anti-replay
                nonce advances (<span className="mono">0 → 1</span>).
              </p>
            </div>
          </div>
        </section>

        {/* SECTION 1: INTERACTIVE RECOVERY CONSOLE */}
        <section>
          <div className="section-head mono">
            01 · Interactive Recovery Console (Simulate vs Submit)
          </div>
          <div className="grid-2">
            {/* Left: Loaded Bundle + Live Nonce State */}
            <div className="card">
              <div className="card-header">
                <div>
                  <h2>Loaded Recovery Bundle</h2>
                  <div className="small muted mono">{bundleLabel}</div>
                </div>
                {isProtectedOfficialDemo ? (
                  <span className="badge b-warn mono">OFFICIAL DEMO · PROTECTED</span>
                ) : bundleSource === "judge_bundle" ? (
                  bundleAlreadyConsumed ? (
                    <span className="badge b-warn mono">JUDGE BUNDLE · CONSUMED</span>
                  ) : (
                    <span className="badge b-ok mono">JUDGE BUNDLE · AVAILABLE</span>
                  )
                ) : bundle.demo_only ? (
                  <span className="badge b-warn mono">DEMO BUNDLE · UPLOADED</span>
                ) : (
                  <span className="badge b-sim mono">USER BUNDLE</span>
                )}
              </div>

              {/* Official Demo + Judge Bundles Picker */}
              <div className="bundle-picker mb-16">
                <div className="bundle-picker-head mono">
                  <span>PRESET BUNDLES (REGISTRY v2 · TESTNET)</span>
                  <span className="muted">
                    {presetNoncesLoading ? "checking nonces..." : "1-time submit per judge bundle"}
                  </span>
                </div>
                <div className="picker-row">
                  <button
                    type="button"
                    className={`picker-chip mono ${
                      bundleSource === "official_demo" ? "active" : ""
                    }`}
                    onClick={selectOfficialDemo}
                    disabled={submitLoading}
                  >
                    <span>Official Demo</span>
                    <span className={`picker-state ${officialDemoSpent ? "state-err" : "state-warn"}`}>
                      {officialDemoSpent ? "Consumed" : "Simulate Only"}
                    </span>
                  </button>
                  {JUDGE_BUNDLES.map((jb) => {
                    const n = presetNonces[jb.id];
                    const isAvailable = n === 0;
                    const isConsumed = typeof n === "number" && n > 0;
                    const isSelected = bundleSource === "judge_bundle" && activeJudgeId === jb.id;
                    return (
                      <button
                        key={jb.id}
                        type="button"
                        className={`picker-chip mono ${isSelected ? "active" : ""}`}
                        onClick={() => {
                          startBundleSettled.current = true;
                          selectJudgeBundle(jb);
                        }}
                        disabled={submitLoading}
                        title={`${jb.label} (${jb.bundle.stellar_g_address})`}
                      >
                        <span>{jb.label}</span>
                        <span
                          className={`picker-state ${
                            isAvailable
                              ? "state-ok"
                              : isConsumed
                                ? "state-err"
                                : "state-muted"
                          }`}
                        >
                          {isAvailable
                            ? "Available"
                            : isConsumed
                              ? "Consumed"
                              : presetNoncesLoading || n === undefined
                                ? "Checking..."
                                : "RPC unavailable"}
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="kv-list mono mb-16">
                <div className="kv-row">
                  <span>dormant_account</span>
                  <span className="kv-val">{shortMiddle(bundle.stellar_g_address, 10, 8)}</span>
                </div>
                <div className="kv-row">
                  <span>bundle_nonce</span>
                  <span className="kv-val">{bundle.nonce}</span>
                </div>
                <div className="kv-row">
                  <span>onchain_nonce</span>
                  <span className="kv-val">
                    {statusLoading ? (
                      "querying RPC..."
                    ) : status ? (
                      <span
                        className={
                          status.nonce === bundle.nonce
                            ? "badge b-ok"
                            : "badge b-err"
                        }
                      >
                        {status.nonce}{" "}
                        {status.nonce === bundle.nonce
                          ? "(UNSPENT · READY)"
                          : status.nonce > bundle.nonce
                            ? "(CONSUMED · REPLAY LOCKED)"
                            : "(BUNDLE NONCE IS AHEAD OF THE CHAIN)"}
                      </span>
                    ) : (
                      "RPC unavailable"
                    )}
                  </span>
                </div>
                <div className="kv-row">
                  <span>ml_dsa_pk_hash</span>
                  <span className="kv-val">
                    {bundle.ml_dsa_pubkey_hash_hex
                      ? shortMiddle(bundle.ml_dsa_pubkey_hash_hex, 10, 8)
                      : "—"}
                  </span>
                </div>
                <div className="kv-row">
                  <span>journal_digest</span>
                  <span className="kv-val">
                    {bundle.journal_digest_hex
                      ? shortMiddle(bundle.journal_digest_hex, 10, 8)
                      : "—"}
                  </span>
                </div>
                <div className="kv-row">
                  <span>seal_selector</span>
                  <span className="kv-val">0x{bundle.seal_hex.slice(0, 8)} (260 B)</span>
                </div>
              </div>

              <div className="btn-row">
                <label className="file-label mono">
                  Upload recovery-bundle.json
                  <input
                    type="file"
                    accept="application/json,.json"
                    onChange={handleUploadBundle}
                    disabled={submitLoading}
                  />
                </label>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm mono"
                  onClick={selectOfficialDemo}
                  disabled={submitLoading}
                >
                  Reset Demo Bundle
                </button>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm mono"
                  onClick={() => {
                    refreshStatus(bundle);
                    refreshPresetNonces();
                  }}
                  disabled={statusLoading || presetNoncesLoading}
                >
                  Refresh Nonce
                </button>
              </div>
              {fallbackNotice && <div className="callout callout-warn small mt-12">{fallbackNotice}</div>}
              {uploadError && (
                <div className="callout callout-err small mt-12">
                  {uploadError}
                </div>
              )}
            </div>

            {/* Right: Simulation / Submission Output */}
            <div id="execution-output" ref={executionOutputRef} className="card">
              <div className="card-header">
                <h2>Execution Output</h2>
                {simLoading ? (
                  <span className="badge b-sim mono">
                    <span className="pulse" /> SIMULATING ON TESTNET...
                  </span>
                ) : submitResult?.ok ? (
                  <span className="badge b-ok mono">RECORDED ON TESTNET</span>
                ) : bundleAlreadyConsumed ? (
                  <span className="badge b-warn mono">NONCE CONSUMED · READ-ONLY</span>
                ) : simResult?.ok ? (
                  <span className="badge b-sim mono">SIMULATION · NONCE UNCHANGED</span>
                ) : (
                  <span className="badge b-sim mono">LIVE SOROBAN RPC</span>
                )}
              </div>

              <p className="small muted mb-14">
                <strong>Simulate</strong> runs a live{" "}
                <span className="mono">simulateTransaction</span> against Stellar Testnet RPC
                without changing state or nonce (repeatable anytime).{" "}
                <strong>Submit for real</strong> is disabled for the official demo bundle (already
                recorded in <a href="#recorded-transactions">Section 04</a>) and enabled for any
                available <strong>Judge bundle</strong> or your own uploaded unspent bundle.
              </p>

              <div className="btn-row mb-16">
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  onClick={() => handleSimulate()}
                  disabled={simLoading}
                >
                  {simLoading ? "Running simulateTransaction..." : "Simulate on Testnet"}
                </button>
                <button
                  type="button"
                  className={
                    bundleAlreadyConsumed
                      ? "btn btn-danger btn-sm mono"
                      : "btn btn-secondary btn-sm mono"
                  }
                  onClick={() => handleSubmitOrReplay()}
                  disabled={
                    submitLoading ||
                    statusLoading ||
                    submitBlockedForOfficialDemo ||
                    (!nonceMatchesBundle && !bundleAlreadyConsumed)
                  }
                  title={
                    submitBlockedForOfficialDemo
                      ? "Disabled for the official demo bundle so nonce 0 stays unspent. See Section 04 for the recorded transaction, or upload your own bundle."
                      : undefined
                  }
                >
                  {submitLoading
                    ? "Funding Friendbot & Sending..."
                    : bundleAlreadyConsumed
                      ? "Test Replay Attack (#13)"
                      : submitBlockedForOfficialDemo
                        ? "Submit disabled (Official Demo)"
                        : "Submit for real (Friendbot Fee-Payer)"}
                </button>
              </div>

              {submitBlockedForOfficialDemo && (
                <div className="callout callout-warn small mb-12">
                  <strong>Official Demo Protected:</strong>{" "}
                  <span className="mono">Submit for real</span> is disabled for the official demo
                  bundle so <span className="mono">nonce=0</span> stays unspent for every reviewer.
                  A live <span className="mono">register_recovery</span> transaction is already
                  recorded in <a href="#recorded-transactions">Section 04</a> (
                  <a
                    href={`${EXPLORER_TX_BASE}${RECORDED_REGISTER_TX.txHash}`}
                    target="_blank"
                    rel="noopener noreferrer"
                  >
                    TX {shortMiddle(RECORDED_REGISTER_TX.txHash, 8, 6)} ↗
                  </a>
                  ). Pick an available Judge bundle or upload your own CLI-generated bundle to enable real submission.
                </div>
              )}

              {bundleAlreadyConsumed && status && (
                <div className="callout callout-warn mb-12">
                  <div className="callout-head mono">
                    <span>
                      NONCE ALREADY CONSUMED (ON-CHAIN {status.nonce} &gt; BUNDLE {bundle.nonce})
                    </span>
                  </div>
                  <div className="small">
                    {bundleSource === "judge_bundle"
                      ? "This judge bundle has already been submitted on Testnet (nonce consumed). Pick another available Judge bundle, see the recorded transaction below, or upload your own bundle."
                      : isProtectedOfficialDemo || bundle.demo_only
                        ? "This demo bundle has already been submitted on Testnet (nonce consumed). See the recorded transaction below, or upload your own bundle."
                        : "This bundle has already been submitted on Testnet (nonce consumed). See the recorded transaction below, or upload a fresh bundle with an unspent nonce."}
                  </div>
                  <div className="callout-links mono small">
                    <a href="#recorded-transactions">View recorded transaction in Section 04 ↓</a>
                    <a
                      href={`${EXPLORER_TX_BASE}${recordedTxForBundle.txHash}`}
                      target="_blank"
                      rel="noopener noreferrer"
                    >
                      Stellar Expert TX {shortMiddle(recordedTxForBundle.txHash, 8, 6)} ↗
                    </a>
                  </div>
                  <div className="small muted mt-6">
                    Attack rejection tests (Section 02) and post-recovery{" "}
                    <span className="mono">verify_bound_signature</span> (Section 03) remain fully
                    runnable below.
                  </div>
                </div>
              )}

              {simLoading && (
                <div className="callout callout-sim loading-banner mb-12">
                  <div className="callout-head mono">
                    <span className="inline-pulse-label">
                      <span className="pulse" /> SIMULATING ON STELLAR TESTNET RPC...
                    </span>
                  </div>
                  <div className="small">
                    Running live <span className="mono">simulateTransaction</span> for{" "}
                    <span className="mono">register_recovery</span> (CAP-87 ML-DSA-44 + RISC Zero
                    Groth16 verification, read-only).
                  </div>
                </div>
              )}

              {simResult && (
                <div
                  className={`callout mb-12 ${simResult.ok ? "callout-sim" : "callout-err"}`}
                >
                  <div className="callout-head mono">
                    <span>
                      {simResult.ok
                        ? "SIMULATION PASSED (READ-ONLY — NONCE UNCHANGED)"
                        : `${
                            simResult.error?.layer === "network" ? "SIMULATION NOT RUN" : "SIMULATION REJECTED"
                          } · ${simResult.error?.code}`}
                    </span>
                    {simResult.latestLedger && <span>LEDGER {simResult.latestLedger}</span>}
                  </div>
                  {simResult.ok ? (
                    <div className="kv-list mono">
                      <div className="kv-row">
                        <span>CPU Instructions</span>
                        <span className="kv-val">
                          {simResult.cpuInstructions?.toLocaleString()} (
                          {simResult.cpuPctOfLimit?.toFixed(1)}% of 400M)
                        </span>
                      </div>
                      <div className="kv-row">
                        <span>Estimated Total Fee</span>
                        <span className="kv-val">
                          {simResult.estimatedTotalFeeStroops?.toLocaleString()} stroops (
                          {simResult.estimatedTotalXlm})
                        </span>
                      </div>
                      <div className="kv-row">
                        <span>Persistent Write</span>
                        <span className="kv-val">{simResult.writeBytes} bytes</span>
                      </div>
                      <div className="record-actions">
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm mono"
                          onClick={handleDownloadSimulateRecord}
                        >
                          Download proof record (.json)
                        </button>
                      </div>
                    </div>
                  ) : (
                    <div className="small">
                      <strong>{simResult.error?.title}:</strong> {simResult.error?.message}
                    </div>
                  )}
                </div>
              )}

              {submitResult && (
                <div
                  className={`callout mb-12 ${submitResult.ok ? "callout-ok" : "callout-err"}`}
                >
                  {submitResult.ok ? (
                    <div className="mono small">
                      <div className="fw-700 mb-6">
                        RECORDED ON TESTNET · LEDGER {submitResult.ledger}
                      </div>
                      <div className="mono-wrap">
                        TX:{" "}
                        <a
                          href={`${EXPLORER_TX_BASE}${submitResult.txHash}`}
                          target="_blank"
                          rel="noreferrer"
                        >
                          {submitResult.txHash} ↗
                        </a>
                      </div>
                      <div>
                        CPU: {submitResult.cpuInstructions?.toLocaleString()} insns · Fee payer:{" "}
                        {shortMiddle(submitResult.feePayerPublicKey || "", 6, 6)} · Fee charged:{" "}
                        {submitResult.feeChargedStroops?.toLocaleString()} stroops
                      </div>
                      {submitResult.feeBump && (
                        <div>
                          Sent with a fee bump: the declared fee was above the 429.5 XLM that a plain
                          transaction can hold.
                        </div>
                      )}
                      <div className="record-actions">
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm mono"
                          onClick={handleDownloadSubmitRecord}
                        >
                          Download proof record (.json)
                        </button>
                      </div>
                    </div>
                  ) : (
                    <div className="small">
                      <strong>{submitResult.error?.title}:</strong> {submitResult.error?.message}
                      {submitResult.txHash && (
                        <div className="mono mono-wrap mt-6">
                          TX:{" "}
                          <a
                            href={`${EXPLORER_TX_BASE}${submitResult.txHash}`}
                            target="_blank"
                            rel="noreferrer"
                          >
                            {submitResult.txHash} ↗
                          </a>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              )}

              {replayDemoResult && (
                <AttackResult
                  outcome={replayDemoResult}
                  expected="NONCE_MISMATCH"
                  blockedHeadline={(err) => `REPLAY BLOCKED · ${err.code} (#${err.contractCode})`}
                />
              )}

              {!simLoading && !simResult && !submitResult && !replayDemoResult && (
                <div className="vault-box mono small muted">
                  {bundleAlreadyConsumed ? (
                    <>
                      Click <strong>Simulate on Testnet</strong> or{" "}
                      <strong>Test Replay Attack (#13)</strong> to observe the contract&apos;s live
                      replay rejection (<span className="mono">Error #13 · NONCE_MISMATCH</span>) on
                      Stellar Testnet RPC.
                    </>
                  ) : (
                    <>
                      Click <strong>Simulate on Testnet</strong> to verify the bundle&apos;s Groth16
                      proof and ML-DSA-44 signature directly against Stellar Testnet RPC (read-only,
                      nonce unchanged).
                    </>
                  )}
                </div>
              )}
            </div>
          </div>
        </section>

        {/* SECTION 2: LIVE ATTACK SIMULATION PANEL */}
        <section>
          <div className="section-head mono">
            02 · Live Testnet Attack Rejection Panel (via client/src/errors.ts)
          </div>
          <div className="card">
            <div className="card-header">
              <div>
                <h2>Test Attacks Live Against Registry v2 (Read-Only Simulation)</h2>
                <p className="small muted">
                  Each button mutates the active bundle, runs a live{" "}
                  <span className="mono">simulateTransaction</span> against{" "}
                  <span className="mono">{shortMiddle(REGISTRY_V2_CONTRACT, 6, 6)}</span>, and maps
                  the returned error via <span className="mono">client/src/errors.ts</span>.
                </p>
                {attackBase.fallbackLabel && (
                  <p className="small muted">
                    The loaded bundle is already used, so these checks run on{" "}
                    {attackBase.fallbackLabel}, whose nonce is still unspent.
                  </p>
                )}
              </div>
              <button
                type="button"
                className="btn btn-danger btn-sm mono"
                onClick={() => runAttacks(ATTACK_SPECS.map((a) => a.id))}
                disabled={attacksRunning}
              >
                Run All {ATTACK_SPECS.length} Live Attack Checks
              </button>
            </div>

            <div className="attack-grid">
              {ATTACK_SPECS.map((spec) => {
                const state = attackResults[spec.id];
                const blocked =
                  state?.outcome && judgeAttackOutcome(state.outcome, spec.expected) === "blocked";
                return (
                  <div
                    key={spec.id}
                    className={`attack-card ${blocked ? "rejected" : ""}`}
                  >
                    <div className="attack-head">
                      <strong className="attack-title">{spec.title}</strong>
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm mono"
                        disabled={attacksRunning}
                        onClick={() => runAttacks([spec.id])}
                      >
                        {state?.loading ? "Testing..." : "Simulate"}
                      </button>
                    </div>
                    <p className="attack-desc">{spec.description}</p>
                    <div className="mono attack-expected">
                      Expected: {spec.expectedCode}
                    </div>
                    {state?.outcome && (
                      <AttackResult outcome={state.outcome} expected={spec.expected} />
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        </section>

        {/* SECTION 3: POST-RECOVERY ML-DSA-44 SIGNATURE VERIFICATION */}
        <section>
          <div className="section-head mono">
            03 · Post-Recovery ML-DSA-44 Authentication (verify_bound_signature)
          </div>
          <div className="card">
            <div className="card-header">
              <div>
                <h2>Verify Post-Recovery ML-DSA-44 Signature (CAP-87)</h2>
                <p className="small muted">
                  Once a dormant account is bound in the registry, the contract verifies new
                  ML-DSA-44 (2,420 B) action signatures natively on-chain via CAP-87.
                </p>
              </div>
              <div className="btn-row">
                <button
                  type="button"
                  className={`btn btn-sm mono ${
                    pqTargetMode === "recorded" ? "btn-primary" : "btn-secondary"
                  }`}
                  disabled={pqVerifyLoading}
                  onClick={() => {
                    setPqTargetMode("recorded");
                    setPqVerifyValid(null);
                    setPqVerifyTampered(null);
                  }}
                >
                  Recorded Account (GDAYWOPT...)
                </button>
                <button
                  type="button"
                  className={`btn btn-sm mono ${
                    pqTargetMode === "loaded" ? "btn-primary" : "btn-secondary"
                  }`}
                  disabled={pqVerifyLoading || !status?.bound || !hasPostActionVector}
                  onClick={() => {
                    setPqTargetMode("loaded");
                    setPqVerifyValid(null);
                    setPqVerifyTampered(null);
                  }}
                >
                  Loaded Bundle {status?.bound && hasPostActionVector ? "(Bound)" : "(Not Bound Yet)"}
                </button>
              </div>
            </div>

            <div className="callout callout-warn small mb-14">
              <strong>Stateless Demo Scope:</strong>{" "}
              <span className="mono">verify_bound_signature</span> is a post-recovery authentication
              demo with <strong>no per-action replay protection</strong> (only{" "}
              <span className="mono">register_recovery</span> enforces an on-chain nonce). A
              production smart-account or Stage 2 signer must bind an incrementing{" "}
              <strong>per-action nonce / sequence number</strong> into every signed action.
            </div>

            <div className="kv-list mono mb-16">
              <div className="kv-row">
                <span>bound_account</span>
                <span className="kv-val">
                  {pqTargetMode === "loaded" && status?.bound
                    ? bundle.stellar_g_address
                    : RECORDED_POST_RECOVERY_VECTOR.stellar_g_address}
                </span>
              </div>
              <div className="kv-row">
                <span>action_context</span>
                <span className="kv-val">stellar-pq-action-v1 (FIPS 204)</span>
              </div>
              <div className="kv-row">
                <span>signature_size</span>
                <span className="kv-val">2,420 bytes (ML-DSA-44)</span>
              </div>
              <div className="kv-row">
                <span>recovery_pin_status</span>
                <span className="kv-val">
                  {pqPinLoading
                    ? "checking Testnet overlay..."
                    : pqPinStatus ?? "unavailable"}{" "}
                  ·{" "}
                  <a
                    href={`${EXPLORER_CONTRACT_BASE}${RECOVERY_PIN_CONTRACT}`}
                    target="_blank"
                    rel="noreferrer"
                  >
                    {shortMiddle(RECOVERY_PIN_CONTRACT, 6, 6)} ↗
                  </a>
                </span>
              </div>
            </div>

            <div className="btn-row mb-14">
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={pqVerifyLoading}
                onClick={() => handleVerifyBound(false)}
              >
                {pqVerifyLoading ? "Simulating..." : "Simulate Valid ML-DSA-44 Signature"}
              </button>
              <button
                type="button"
                className="btn btn-danger btn-sm mono"
                disabled={pqVerifyLoading}
                onClick={() => handleVerifyBound(true)}
              >
                Simulate Tampered Signature (1 Byte Flipped)
              </button>
            </div>

            <div className="grid-2">
              {pqVerifyValid && (
                <div className={`callout ${pqVerifyValid.ok ? "callout-ok" : "callout-err"}`}>
                  <div className="mono fw-700 mb-4">
                    {pqVerifyValid.ok
                      ? "SIMULATION PASSED · CAP-87 ML-DSA-44 RETURNED TRUE"
                      : `FAILED · ${pqVerifyValid.error?.code}`}
                  </div>
                  {pqVerifyValid.ok ? (
                    <>
                      <div className="mono small">
                        CPU: {pqVerifyValid.cpuInstructions?.toLocaleString()} insns (
                        {pqVerifyValid.cpuPctOfLimit?.toFixed(2)}%) · Est. Fee:{" "}
                        {pqVerifyValid.estimatedTotalFeeStroops?.toLocaleString()} stroops (
                        {pqVerifyValid.estimatedTotalXlm})
                      </div>
                      <div className="record-actions">
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm mono"
                          onClick={handleDownloadVerifyBoundRecord}
                        >
                          Download proof record (.json)
                        </button>
                      </div>
                    </>
                  ) : (
                    <div className="small">{pqVerifyValid.error?.message}</div>
                  )}
                </div>
              )}

              {pqVerifyTampered && (
                <AttackResult
                  outcome={pqVerifyTampered}
                  expected="ML_DSA_SIGNATURE_INVALID"
                  blockedHeadline={(err) => `BLOCKED ON TESTNET · ${err.code} (${err.layer})`}
                />
              )}
            </div>
          </div>
        </section>

        {/* SECTION 4: RECORDED ON-CHAIN EVIDENCE */}
        <section id="recorded-transactions">
          <div className="section-head mono">
            04 · Recorded Stellar Testnet Transactions (On-Chain Proof)
          </div>
          <div className="grid-2">
            {RECORDED_TESTNET_TXS.map((tx) => (
              <div key={tx.id} className="card">
                <div className="card-header">
                  <h3>{tx.label}</h3>
                  <span className="badge b-ok mono">{tx.badge}</span>
                </div>
                <div className="kv-list mono mb-10">
                  <div className="kv-row">
                    <span>account / contract</span>
                    <span className="kv-val">{shortMiddle(tx.accountOrContract, 8, 8)}</span>
                  </div>
                  <div className="kv-row">
                    <span>tx_hash</span>
                    <a
                      className="kv-val"
                      href={`${EXPLORER_TX_BASE}${tx.txHash}`}
                      target="_blank"
                      rel="noreferrer"
                    >
                      {shortMiddle(tx.txHash, 10, 8)} ↗
                    </a>
                  </div>
                  <div className="kv-row">
                    <span>ledger / cpu</span>
                    <span className="kv-val">
                      #{tx.ledger} · {tx.cpuInsns} insns
                    </span>
                  </div>
                  <div className="kv-row">
                    <span>fee_charged</span>
                    <span className="kv-val">{tx.feeStroops}</span>
                  </div>
                </div>
                <p className="small muted">{tx.note}</p>
              </div>
            ))}
          </div>
        </section>

        {/* SECTION 4B: HASH-BASED S-TWO STARK PATH (NO GROTH16, SIMULATION) */}
        <section id="stark-path">
          <div className="section-head mono">
            04b · Hash-Based Recovery: S-two STARK, No Groth16 (Simulation)
          </div>
          <div className="callout callout-ok small mb-14">
            <div>
              <strong>[PRIVATE SCALAR NOT EXPOSED]</strong> The proof now covers the whole way from
              the seed to the account key, so the transaction carries neither the seed nor the
              Ed25519 private scalar. Our earlier version published the scalar. Hiding is tested,
              with no formal zero-knowledge proof and no independent review. Disposable Testnet
              accounts only.
            </div>
            <div className="callout-links mono">
              <a
                href="https://github.com/Haseo97/dormouse-pq#the-private-scalar-is-no-longer-exposed"
                target="_blank"
                rel="noreferrer"
              >
                How it changed (README) ↗
              </a>
              <a
                href={`${EXPLORER_TX_BASE}${STARK_EARLIER_COMPARISON_TX}`}
                target="_blank"
                rel="noreferrer"
              >
                Earlier transaction, scalar visible ↗
              </a>
              <a
                href={`${EXPLORER_TX_BASE}${STARK_RECORDED_TX.txHash}`}
                target="_blank"
                rel="noreferrer"
              >
                New transaction, no scalar ↗
              </a>
            </div>
          </div>

          <div className="grid-2 mb-16">
            {/* Left: STARK Demo Bundle Read-Only Simulation */}
            <div className="card">
              <div className="card-header">
                <div>
                  <h2>Simulate S-two STARK Recovery</h2>
                  <div className="small muted mono">
                    {starkLabel} · {starkBundle.proof_system}
                  </div>
                </div>
                <span className="badge b-sim mono">SIMULATION · NO SUBMIT</span>
              </div>

              <p className="small muted mb-12">
                Reuses the same 196-byte canonical journal and CAP-87 ML-DSA-44 challenge as
                Registry v2, replacing BN254 Groth16 with a Soroban WASM S-two circle FRI verifier
                (Keccak-256 Merkle commitments and Fiat-Shamir channel). Web submission is disabled
                so nonce 0 stays unspent.
              </p>

              <div className="kv-list mono mb-14">
                <div className="kv-row">
                  <span>stark_recovery</span>
                  <a
                    className="kv-val"
                    href={`${EXPLORER_CONTRACT_BASE}${STARK_RECOVERY_CONTRACT}`}
                    target="_blank"
                    rel="noreferrer"
                  >
                    {shortMiddle(STARK_RECOVERY_CONTRACT, 6, 6)} ↗
                  </a>
                </div>
                <div className="kv-row">
                  <span>stark_verifier</span>
                  <a
                    className="kv-val"
                    href={`${EXPLORER_CONTRACT_BASE}${STARK_VERIFIER_CONTRACT}`}
                    target="_blank"
                    rel="noreferrer"
                  >
                    {shortMiddle(STARK_VERIFIER_CONTRACT, 6, 6)} ↗
                  </a>
                </div>
                <div className="kv-row">
                  <span>demo_account</span>
                  <span className="kv-val">
                    {shortMiddle(starkBundle.stellar_g_address, 10, 8)} (nonce {starkBundle.nonce})
                  </span>
                </div>
                <div className="kv-row">
                  <span>proof_size</span>
                  <span className="kv-val">
                    {(
                      starkBundle.proof_hex.length / 2
                    ).toLocaleString()}{" "}
                    bytes
                  </span>
                </div>
                <div className="kv-row">
                  <span>stark_table</span>
                  <a
                    className="kv-val"
                    href={`${EXPLORER_CONTRACT_BASE}${STARK_TABLE_CONTRACT}`}
                    target="_blank"
                    rel="noreferrer"
                  >
                    {shortMiddle(STARK_TABLE_CONTRACT, 6, 6)} ↗
                  </a>
                </div>
              </div>

              <div className="btn-row mb-14">
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  onClick={handleStarkSimulate}
                  disabled={starkSimLoading}
                >
                  {starkSimLoading
                    ? "Simulating STARK via Testnet RPC..."
                    : "Simulate STARK on Testnet"}
                </button>
                <label className="file-label mono">
                  Upload STARK bundle (simulate only)
                  <input type="file" accept="application/json,.json" onChange={handleUploadStarkBundle} />
                </label>
                {starkBundle !== starkPreset.bundle && (
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm mono"
                    onClick={() => loadStarkBundle(starkPreset.bundle, starkPreset.label)}
                  >
                    Reset STARK Demo
                  </button>
                )}
              </div>
              {starkNotice && <div className="callout callout-warn small mb-12">{starkNotice}</div>}
              {starkUploadError && <div className="callout callout-err small mb-12">{starkUploadError}</div>}

              {starkSimResult && (
                <div className={`callout ${starkSimResult.ok ? "callout-sim" : "callout-err"}`}>
                  <div className="callout-head mono">
                    <span>
                      {starkSimResult.ok
                        ? "SIMULATION PASSED (NON-MUTATING — NONCE UNCHANGED)"
                        : `${
                            starkSimResult.error?.layer === "network" ? "SIMULATION NOT RUN" : "SIMULATION REJECTED"
                          } · ${starkSimResult.error?.code}`}
                    </span>
                    {starkSimResult.latestLedger && (
                      <span>LEDGER {starkSimResult.latestLedger}</span>
                    )}
                  </div>
                  {starkSimResult.ok ? (
                    <div className="kv-list mono">
                      <div className="kv-row">
                        <span>CPU Instructions</span>
                        <span className="kv-val">
                          {starkSimResult.cpuInstructions?.toLocaleString()} (
                          {starkSimResult.cpuPctOfLimit?.toFixed(1)}% of 400M)
                        </span>
                      </div>
                      <div className="kv-row">
                        <span>Estimated Total Fee</span>
                        <span className="kv-val">
                          {starkSimResult.estimatedTotalFeeStroops?.toLocaleString()} stroops (
                          {starkSimResult.estimatedTotalXlm})
                        </span>
                      </div>
                      {starkSimResult.txXdrBytes !== undefined && (
                        <div className="kv-row">
                          <span>Transaction Size</span>
                          <span className="kv-val">
                            {starkSimResult.txXdrBytes.toLocaleString()} B (
                            {((starkSimResult.txXdrBytes / TESTNET_TX_SIZE_LIMIT) * 100).toFixed(1)}
                            % of 132,096 B)
                          </span>
                        </div>
                      )}
                      <div className="kv-row">
                        <span>Persistent Write</span>
                        <span className="kv-val">{starkSimResult.writeBytes} bytes</span>
                      </div>
                      <div className="record-actions">
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm mono"
                          onClick={handleDownloadStarkSimulateRecord}
                        >
                          Download proof record (.json)
                        </button>
                      </div>
                    </div>
                  ) : (
                    <div className="small">
                      <strong>{starkSimResult.error?.title}:</strong>{" "}
                      {starkSimResult.error?.message}
                    </div>
                  )}
                </div>
              )}
            </div>

            {/* Right: Recorded on Testnet Card */}
            <div className="card">
              <div className="card-header">
                <div>
                  <h2>Recorded on Testnet</h2>
                  <div className="small muted mono">{STARK_RECORDED_TX.label}</div>
                </div>
                <span className="badge b-ok mono">{STARK_RECORDED_TX.badge}</span>
              </div>
              <div className="kv-list mono mb-12">
                <div className="kv-row">
                  <span>disposable_account</span>
                  <span className="kv-val">{shortMiddle(STARK_RECORDED_TX.account, 10, 8)}</span>
                </div>
                <div className="kv-row">
                  <span>tx_hash</span>
                  <a
                    className="kv-val"
                    href={`${EXPLORER_TX_BASE}${STARK_RECORDED_TX.txHash}`}
                    target="_blank"
                    rel="noreferrer"
                  >
                    {shortMiddle(STARK_RECORDED_TX.txHash, 10, 8)} ↗
                  </a>
                </div>
                <div className="kv-row">
                  <span>ledger</span>
                  <span className="kv-val">#{STARK_RECORDED_TX.ledger.toLocaleString()}</span>
                </div>
                <div className="kv-row">
                  <span>cpu_instructions</span>
                  <span className="kv-val">{STARK_RECORDED_TX.cpuInsns}</span>
                </div>
                <div className="kv-row">
                  <span>tx_size</span>
                  <span className="kv-val">{STARK_RECORDED_TX.txSizeBytes}</span>
                </div>
                <div className="kv-row">
                  <span>fee_charged</span>
                  <span className="kv-val">{STARK_RECORDED_TX.feeCharged}</span>
                </div>
                <div className="kv-row">
                  <span>proof_size</span>
                  <span className="kv-val">{STARK_RECORDED_TX.proofSizeBytes}</span>
                </div>
                <div className="kv-row">
                  <span>local_proving</span>
                  <span className="kv-val">{STARK_RECORDED_TX.provingTime}</span>
                </div>
                <div className="kv-row">
                  <span>recovery_pin_status</span>
                  <span className="kv-val">
                    {starkPinLoading
                      ? "checking Testnet overlay..."
                      : starkPinStatus ?? "unavailable"}{" "}
                    ·{" "}
                    <a
                      href={`${EXPLORER_CONTRACT_BASE}${STARK_RECOVERY_PIN_CONTRACT}`}
                      target="_blank"
                      rel="noreferrer"
                    >
                      {shortMiddle(STARK_RECOVERY_PIN_CONTRACT, 6, 6)} ↗
                    </a>
                  </span>
                </div>
                <div className="kv-row">
                  <span>rebind_demo_status</span>
                  <span className="kv-val">
                    {starkPinLoading
                      ? "checking Testnet overlay..."
                      : starkRebindStatus ?? "unavailable"}{" "}
                    ·{" "}
                    <a
                      href={`${EXPLORER_TX_BASE}${STARK_REBIND_DEMO.rebindTxHash}`}
                      target="_blank"
                      rel="noreferrer"
                    >
                      tx {shortMiddle(STARK_REBIND_DEMO.rebindTxHash, 6, 6)} ↗
                    </a>
                  </span>
                </div>
              </div>
              <p className="small muted">{STARK_RECORDED_TX.note}</p>
              <p className="small muted">{STARK_REBIND_DEMO.note}</p>
            </div>
          </div>

          {/* STARK Live Attack Rejection Panel */}
          <div className="card">
            <div className="card-header">
              <div>
                <h2>STARK Live Attack Checks (Simulation)</h2>
                <p className="small muted">
                  Mutates <span className="mono">{starkLabel}</span> and runs live{" "}
                  <span className="mono">simulateTransaction</span> against{" "}
                  <span className="mono">{shortMiddle(STARK_RECOVERY_CONTRACT, 6, 6)}</span> without
                  submitting any transaction.
                </p>
              </div>
              <button
                type="button"
                className="btn btn-danger btn-sm mono"
                onClick={() => runStarkAttacks(STARK_ATTACK_SPECS.map((a) => a.id))}
                disabled={starkAttacksRunning}
              >
                Run All {STARK_ATTACK_SPECS.length} STARK Attack Checks
              </button>
            </div>

            <div className="attack-grid">
              {STARK_ATTACK_SPECS.map((spec) => {
                const state = starkAttackResults[spec.id];
                const blocked =
                  state?.outcome && judgeAttackOutcome(state.outcome, spec.expected) === "blocked";
                return (
                  <div key={spec.id} className={`attack-card ${blocked ? "rejected" : ""}`}>
                    <div className="attack-head">
                      <strong className="attack-title">{spec.title}</strong>
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm mono"
                        disabled={starkAttacksRunning}
                        onClick={() => runStarkAttacks([spec.id])}
                      >
                        {state?.loading ? "Testing..." : "Simulate"}
                      </button>
                    </div>
                    <p className="attack-desc">{spec.description}</p>
                    <div className="mono attack-expected">Expected: {spec.expectedCode}</div>
                    {state?.outcome && (
                      <AttackResult outcome={state.outcome} expected={spec.expected} />
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        </section>

        {/* SECTION 5: SELF-PROVING CLI */}
        <section>
          <div className="section-head mono">05 · Generate Your Own Recovery Proof Locally</div>
          <div className="term mono">
            <div className="term-bar">
              <span>
                Linux x86_64 / Windows WSL2 Ubuntu + Docker Engine · ~5.6–7.0 min · ~9.8 GiB RAM
              </span>
              <span className="text-accent">SEED NEVER LEAVES YOUR DEVICE</span>
            </div>
            <pre>
              <span className="t-dim">
                # 1. Bash (Linux/WSL2) — from a disposable Testnet Ed25519 secret seed (reads silently, stays out of shell history)
              </span>
              {"\n"}
              <span className="t-prompt">$</span> {cliSeedCmd}
              {"\n\n"}
              <span className="t-dim">
                # 2. Bash (Linux/WSL2) — from a disposable Testnet SEP-5 mnemonic (BIP-39 + SLIP-10 m/44&apos;/148&apos;/0&apos; derived off-guest)
              </span>
              {"\n"}
              <span className="t-prompt">$</span> {cliMnemonicCmd}
              {"\n\n"}
              <span className="t-dim">
                # 3. Upload the resulting my-bundle.json above to simulate or submit on Testnet
              </span>
            </pre>
            <div className="term-actions">
              <button
                type="button"
                className="btn btn-secondary btn-sm mono"
                onClick={() => copyText("seed", cliSeedCmd)}
              >
                {copiedCmd === "seed" ? "Copied --seed command ✓" : "Copy --seed command"}
              </button>
              <button
                type="button"
                className="btn btn-secondary btn-sm mono"
                onClick={() => copyText("mnemonic", cliMnemonicCmd)}
              >
                {copiedCmd === "mnemonic" ? "Copied --mnemonic command ✓" : "Copy --mnemonic command"}
              </button>
            </div>
            <div className="term-foot">
              <strong>TESTNET ONLY — NEVER USE A REAL MAINNET SEED OR MNEMONIC.</strong> Keep{" "}
              <code>my-bundle.pq-key.json</code> private and backed up: it is the only key that can
              sign after recovery. Proving runs locally (STARK ~252–327s + Groth16 Docker wrap
              ~87–94s). The CLI sends only the derived public <code>G...</code> address to public
              Horizon to refuse active Mainnet accounts (pass <code>--allow-offline-check</code> for
              air-gapped Testnet runs).
            </div>
          </div>
        </section>

        {/* SECTION 6: HONEST LIMITATIONS */}
        <section>
          <div className="section-head mono">06 · Security Boundaries &amp; Honest Limitations</div>
          <ul className="limit-list">
            <li>
              <strong>The Groth16 / BN254 wrapper is NOT quantum-safe:</strong> While the inner
              STARK (FRI/Poseidon2) and ML-DSA-44 (CAP-87) signatures are quantum-resistant, the
              outer Groth16 wrapper over BN254 remains vulnerable to Shor&apos;s algorithm (a
              quantum adversary could forge a Groth16 proof). A production protocol version requires
              a native STARK/FRI or post-quantum ZK verifier in Stellar Core / Soroban. The path in{" "}
              <a href="#stark-path">Section 04b</a> replaces this wrapper with an S-two STARK
              verifier, as a Soroban WASM contract and not a native host function. It reveals neither
              the seed nor the private scalar, and it is unreviewed.
            </li>
            <li>
              <strong>Stage 2 is not live yet — reference implementation:</strong>{" "}
              <span className="mono">RecoveryRegistryContract</span> records{" "}
              <span className="mono">G → ML-DSA-44</span> bindings and exposes{" "}
              <span className="mono">verify_bound_signature</span>, but cannot natively sign or
              take over classic Stellar account transactions until Stage 2 (Q1 2027).
            </li>
            <li>
              <strong>Monotonic nonce without expiry:</strong> Replay is prevented because{" "}
              <span className="mono">nonce</span> increments <span className="mono">0 → 1</span>;
              an unsubmitted bundle remains valid until the nonce advances, while front-running is
              blocked because <span className="mono">ml_dsa_pubkey_hash</span> is bound inside both
              the proof journal and the ML-DSA-44 signature.
            </li>
            <li>
              <strong>
                Stateless <span className="mono">verify_bound_signature</span> (no per-action replay
                protection):
              </strong>{" "}
              <span className="mono">verify_bound_signature</span> is a post-recovery authentication
              demo and does not track or consume action nonces. Production authorization flows must
              include an incrementing per-action nonce / sequence number and domain/expiry binding.
            </li>
            <li>
              <strong>Unaudited verifier contracts:</strong>{" "}
              <span className="mono">NethermindEth/stellar-risc0-verifier</span> is explicitly{" "}
              <em>not audited</em>; this project is strictly for Stellar Testnet demonstration. The
              S-two STARK verifier in <a href="#stark-path">Section 04b</a> is also unaudited.
            </li>
          </ul>
        </section>
      </main>

      <footer className="site-footer mono">
        <div className="site-footer-inner">
          <span>Built for Stellar Hacks: Full Orbit (Dec 2026)</span>
          <a
            href="https://github.com/Haseo97/dormouse-pq"
            target="_blank"
            rel="noopener noreferrer"
          >
            Open source on GitHub · MIT License ↗
          </a>
          <span>Stellar Testnet only · Unaudited reference prototype</span>
        </div>
      </footer>

      <button
        ref={exampleFabRef}
        type="button"
        className="checker-fab example-fab mono"
        aria-label="Open the example voting app"
        onClick={() => setExampleOpen(true)}
      >
        <span className="checker-fab-icon" aria-hidden="true">
          <svg
            width="16"
            height="16"
            viewBox="0 0 16 16"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinejoin="round"
          >
            <path d="M5 8V1.7h6V8" />
            <path d="M3.4 8h9.2l1.7 3v3.3H1.7V11z" />
            <path d="M1.7 11h12.6M6.6 4.6l1 1 1.8-2" strokeLinecap="round" />
          </svg>
        </span>
        <span className="checker-fab-label">Example app</span>
      </button>

      <button
        ref={checkerFabRef}
        type="button"
        className="checker-fab mono"
        aria-label="Check a Stellar address"
        onClick={() => setCheckerOpen(true)}
      >
        <span className="checker-fab-icon" aria-hidden="true">
          ⓘ
        </span>
        <span className="checker-fab-label">Check address</span>
      </button>

      <AddressCheckerDialog
        open={checkerOpen}
        onClose={() => setCheckerOpen(false)}
        returnFocusRef={checkerFabRef}
      />

      <ExampleVoteDialog
        open={exampleOpen}
        onClose={() => setExampleOpen(false)}
        returnFocusRef={exampleFabRef}
      />
    </div>
  );
}
