import test from "node:test";
import assert from "node:assert/strict";
import { evaluateBundleSubmitPolicy } from "../src/lib/bundlePolicy.ts";

const OFFICIAL_G = "GD5BDZGASBEOJ2HOZBGGJ2U3GELJ5ORBA427WURFVVN4FNCUCCBVW4YB";
const JUDGE_G = "GBKT3YFYDHKJM52TPBFHKEUAFB2HUUPLZ7RCK6YIJHCV5MDPL75MFWMJ";
const USER_G = "GBRPYHIL2CI3FNQ4BXLFMNDLFJUNPU2HY3ZMFSHONUCEOASW7QC7OX2H";

test("official demo bundle at nonce 0 stays blocked from real Submit", () => {
  const policy = evaluateBundleSubmitPolicy({
    sourceKind: "official_demo",
    bundleAddress: OFFICIAL_G,
    officialDemoAddress: OFFICIAL_G,
    bundleNonce: 0,
    onChainNonce: 0,
  });

  assert.equal(policy.isProtectedOfficialDemo, true);
  assert.equal(policy.submitBlockedForOfficialDemo, true);
  assert.equal(policy.canSubmitForReal, false);
  assert.equal(policy.bundleAlreadyConsumed, false);
  assert.equal(policy.submitMode, "disabled_official_demo");
});

test("re-uploading the official demo bundle JSON still blocks real Submit", () => {
  const policy = evaluateBundleSubmitPolicy({
    sourceKind: "uploaded",
    bundleAddress: OFFICIAL_G,
    officialDemoAddress: OFFICIAL_G,
    bundleNonce: 0,
    onChainNonce: 0,
  });

  assert.equal(policy.isProtectedOfficialDemo, true);
  assert.equal(policy.submitBlockedForOfficialDemo, true);
  assert.equal(policy.canSubmitForReal, false);
  assert.equal(policy.submitMode, "disabled_official_demo");
});

test("available judge bundle (on-chain nonce 0 == bundle nonce 0) allows real Submit", () => {
  const policy = evaluateBundleSubmitPolicy({
    sourceKind: "judge_bundle",
    bundleAddress: JUDGE_G,
    officialDemoAddress: OFFICIAL_G,
    bundleNonce: 0,
    onChainNonce: 0,
  });

  assert.equal(policy.isProtectedOfficialDemo, false);
  assert.equal(policy.submitBlockedForOfficialDemo, false);
  assert.equal(policy.nonceMatchesBundle, true);
  assert.equal(policy.bundleAlreadyConsumed, false);
  assert.equal(policy.canSubmitForReal, true);
  assert.equal(policy.submitMode, "submit");
});

test("consumed judge bundle (on-chain nonce 1 > bundle nonce 0) blocks real Submit and switches to replay test", () => {
  const policy = evaluateBundleSubmitPolicy({
    sourceKind: "judge_bundle",
    bundleAddress: JUDGE_G,
    officialDemoAddress: OFFICIAL_G,
    bundleNonce: 0,
    onChainNonce: 1,
  });

  assert.equal(policy.isProtectedOfficialDemo, false);
  assert.equal(policy.bundleAlreadyConsumed, true);
  assert.equal(policy.canSubmitForReal, false);
  assert.equal(policy.submitMode, "replay_test");
});

test("judge bundle while on-chain status is unavailable disables real Submit", () => {
  const policy = evaluateBundleSubmitPolicy({
    sourceKind: "judge_bundle",
    bundleAddress: JUDGE_G,
    officialDemoAddress: OFFICIAL_G,
    bundleNonce: 0,
    onChainNonce: null,
  });

  assert.equal(policy.canSubmitForReal, false);
  assert.equal(policy.bundleAlreadyConsumed, false);
  assert.equal(policy.submitMode, "disabled_unavailable");
});

test("fresh uploaded user bundle allows real Submit; consumed uploaded bundle blocks it", () => {
  const fresh = evaluateBundleSubmitPolicy({
    sourceKind: "uploaded",
    bundleAddress: USER_G,
    officialDemoAddress: OFFICIAL_G,
    bundleNonce: 0,
    onChainNonce: 0,
  });
  assert.equal(fresh.canSubmitForReal, true);
  assert.equal(fresh.submitMode, "submit");

  const consumed = evaluateBundleSubmitPolicy({
    sourceKind: "uploaded",
    bundleAddress: USER_G,
    officialDemoAddress: OFFICIAL_G,
    bundleNonce: 0,
    onChainNonce: 2,
  });
  assert.equal(consumed.canSubmitForReal, false);
  assert.equal(consumed.bundleAlreadyConsumed, true);
  assert.equal(consumed.submitMode, "replay_test");
});
