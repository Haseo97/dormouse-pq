export type BundleSourceKind = "official_demo" | "judge_bundle" | "uploaded";

export type BundleSubmitMode =
  | "submit"
  | "replay_test"
  | "disabled_official_demo"
  | "disabled_unavailable";

export interface BundleSubmitPolicyInput {
  sourceKind: BundleSourceKind;
  bundleAddress: string;
  officialDemoAddress: string;
  bundleNonce: number;
  onChainNonce: number | null;
}

export interface BundleSubmitPolicy {
  isProtectedOfficialDemo: boolean;
  nonceMatchesBundle: boolean;
  bundleAlreadyConsumed: boolean;
  submitBlockedForOfficialDemo: boolean;
  canSubmitForReal: boolean;
  submitMode: BundleSubmitMode;
}

export function evaluateBundleSubmitPolicy(
  input: BundleSubmitPolicyInput
): BundleSubmitPolicy {
  const isProtectedOfficialDemo =
    input.sourceKind === "official_demo" ||
    input.bundleAddress === input.officialDemoAddress;
  const nonceMatchesBundle =
    input.onChainNonce !== null && input.onChainNonce === input.bundleNonce;
  const bundleAlreadyConsumed =
    input.onChainNonce !== null && input.onChainNonce > input.bundleNonce;
  const submitBlockedForOfficialDemo = isProtectedOfficialDemo && !bundleAlreadyConsumed;
  const canSubmitForReal = !isProtectedOfficialDemo && nonceMatchesBundle;

  let submitMode: BundleSubmitMode;
  if (bundleAlreadyConsumed) {
    submitMode = "replay_test";
  } else if (isProtectedOfficialDemo) {
    submitMode = "disabled_official_demo";
  } else if (nonceMatchesBundle) {
    submitMode = "submit";
  } else {
    submitMode = "disabled_unavailable";
  }

  return {
    isProtectedOfficialDemo,
    nonceMatchesBundle,
    bundleAlreadyConsumed,
    submitBlockedForOfficialDemo,
    canSubmitForReal,
    submitMode,
  };
}
