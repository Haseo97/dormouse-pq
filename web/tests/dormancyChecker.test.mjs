import test from "node:test";
import assert from "node:assert/strict";
import {
  FIRST_P19_MAINNET_LEDGER,
  ONE_YEAR_SECONDS,
  THREE_YEARS_SECONDS,
  classifyMainnetAccount,
  decodeCreationLedger,
  lookupMainnetDormancy,
  validateGAddressInput,
} from "../src/lib/dormancyChecker.ts";

const ACTIVE_ADDR = "GDQ75AS5VSH3ZHZI3P4TAVAOOSNHN346KXJOPZVQMMS27KNCC5TOQEXP";
const BURN_ADDR = "GALAXYVOIDAOPZTDLHILAJQKCVVFMD4IKLXLSZV5YHO7VY74IWZILUTO";

// Trimmed real Horizon Mainnet fixture for GDQ75... (active account)
const ACTIVE_FIXTURE = {
  id: ACTIVE_ADDR,
  account_id: ACTIVE_ADDR,
  sequence: "283074999999999999",
  sequence_ledger: 65908361,
  sequence_time: "1796833061",
  last_modified_time: "2026-12-09T16:17:41Z",
  thresholds: { low_threshold: 0, med_threshold: 0, high_threshold: 0 },
  balances: [{ asset_type: "native", balance: "250.5000000" }],
  signers: [{ key: ACTIVE_ADDR, weight: 1, type: "ed25519_public_key" }],
};

// Trimmed real Horizon Mainnet fixture for GALAXYVOID... (SDF 2019 burn account)
const BURN_FIXTURE = {
  id: BURN_ADDR,
  account_id: BURN_ADDR,
  sequence: "114272277834498049",
  last_modified_time: "2026-12-16T00:00:00Z",
  thresholds: { low_threshold: 0, med_threshold: 0, high_threshold: 0 },
  balances: [{ asset_type: "native", balance: "55440000000.0000000" }],
  signers: [{ key: BURN_ADDR, weight: 0, type: "ed25519_public_key" }],
};

test("GDQ75... real fixture classifies as active_within_1y relative to fixed now", () => {
  const fixedNow = 1796833061 + 10 * 86_400; // 10 days after sequence_time
  const res = classifyMainnetAccount(ACTIVE_ADDR, ACTIVE_FIXTURE, {
    nowUnixSeconds: fixedNow,
  });

  assert.equal(res.cohort, "active_within_1y");
  assert.equal(res.isDormant, false);
  assert.equal(res.isNoOutgoingGt3y, false);
  assert.equal(res.masterWeight, 1);
  assert.equal(res.sequenceTimeUnix, 1796833061);
  assert.equal(res.sequenceLedger, 65908361);
  assert.equal(res.holdsOver100Xlm, true);
  assert.match(res.suggestedPath || "", /Stage 2/);
});

test("GALAXYVOID... real fixture hits master weight 0 path and ignores last_modified_time", () => {
  const res = classifyMainnetAccount(BURN_ADDR, BURN_FIXTURE, {
    nowUnixSeconds: 1797600000,
  });

  assert.equal(res.cohort, "excluded_master_weight_eq_0_locked");
  assert.equal(res.masterWeight, 0);
  assert.equal(res.holdsOver100Xlm, true);
  assert.equal(res.sequenceTimeUnix, null);
  assert.equal(res.approximateCreationLedger, "26606088");
  assert.match(res.headline, /Master key disabled/);
});

test("GALAXYVOID... fixture with master weight forced to 1 classifies as no_outgoing_since_p19", () => {
  const forcedMaster1 = {
    ...BURN_FIXTURE,
    signers: [{ key: BURN_ADDR, weight: 1, type: "ed25519_public_key" }],
  };
  const res = classifyMainnetAccount(BURN_ADDR, forcedMaster1, {
    nowUnixSeconds: 1797600000,
  });

  assert.equal(res.cohort, "no_outgoing_since_p19");
  assert.equal(res.isDormant, true);
  assert.equal(res.approximateCreationLedger, "26606088");
  assert.ok(BigInt(res.approximateCreationLedger) < FIRST_P19_MAINNET_LEDGER);
  assert.match(res.suggestedPath || "", /Dormouse-style/);
});

test("sequence_time absent or '0' with creation ledger >= 41232715 classifies as never_sent_created_after_p19", () => {
  const postP19Seq = (FIRST_P19_MAINNET_LEDGER << 32n).toString();
  const absentAccount = {
    id: ACTIVE_ADDR,
    sequence: postP19Seq,
    balances: [{ asset_type: "native", balance: "10.0000000" }],
    signers: [{ key: ACTIVE_ADDR, weight: 1, type: "ed25519_public_key" }],
  };
  const r1 = classifyMainnetAccount(ACTIVE_ADDR, absentAccount, { nowUnixSeconds: 1797600000 });
  assert.equal(r1.cohort, "never_sent_created_after_p19");
  assert.equal(r1.isDormant, false);
  assert.equal(r1.holdsOver100Xlm, false);
  assert.equal(r1.approximateCreationLedger, FIRST_P19_MAINNET_LEDGER.toString());

  // Defensive "0" handling
  const zeroSeqTimeAccount = { ...absentAccount, sequence_time: "0" };
  const r2 = classifyMainnetAccount(ACTIVE_ADDR, zeroSeqTimeAccount, {
    nowUnixSeconds: 1797600000,
  });
  assert.equal(r2.cohort, "never_sent_created_after_p19");
});

test("synthetic 1y and 3y boundaries classify accurately", () => {
  const baseSeqTime = 1_700_000_000;
  const acct = {
    id: ACTIVE_ADDR,
    sequence: (50_000_000n << 32n).toString(),
    sequence_time: String(baseSeqTime),
    balances: [{ asset_type: "native", balance: "100.0000000" }],
    signers: [{ key: ACTIVE_ADDR, weight: 1, type: "ed25519_public_key" }],
  };

  // Just under 1 year -> active_within_1y (and exact 100 XLM is NOT > 100 XLM)
  const under1y = classifyMainnetAccount(ACTIVE_ADDR, acct, {
    nowUnixSeconds: baseSeqTime + ONE_YEAR_SECONDS - 1,
  });
  assert.equal(under1y.cohort, "active_within_1y");
  assert.equal(under1y.isNoOutgoingGt3y, false);
  assert.equal(under1y.holdsOver100Xlm, false);

  // Exactly 1 year -> no_outgoing_gt_1y (not gt_3y)
  const exact1y = classifyMainnetAccount(ACTIVE_ADDR, acct, {
    nowUnixSeconds: baseSeqTime + ONE_YEAR_SECONDS,
  });
  assert.equal(exact1y.cohort, "no_outgoing_gt_1y");
  assert.equal(exact1y.isNoOutgoingGt3y, false);
  assert.equal(exact1y.isDormant, true);

  // Just under 3 years -> no_outgoing_gt_1y (not gt_3y)
  const under3y = classifyMainnetAccount(ACTIVE_ADDR, acct, {
    nowUnixSeconds: baseSeqTime + THREE_YEARS_SECONDS - 1,
  });
  assert.equal(under3y.cohort, "no_outgoing_gt_1y");
  assert.equal(under3y.isNoOutgoingGt3y, false);

  // Exactly 3 years -> no_outgoing_gt_1y + isNoOutgoingGt3y true
  const exact3y = classifyMainnetAccount(ACTIVE_ADDR, acct, {
    nowUnixSeconds: baseSeqTime + THREE_YEARS_SECONDS,
  });
  assert.equal(exact3y.cohort, "no_outgoing_gt_1y");
  assert.equal(exact3y.isNoOutgoingGt3y, true);
});

test("BigInt creation-ledger decoding handles >53-bit Stellar sequences exactly", () => {
  const burn = decodeCreationLedger("114272277834498049");
  assert.ok(burn);
  assert.equal(burn.creationLedger, 26606088n);
  assert.equal(burn.txCountLow32, 1n);

  const highLedger = 65_908_361n;
  const highSeq = ((highLedger << 32n) + 42n).toString();
  assert.ok(BigInt(highSeq) > BigInt(Number.MAX_SAFE_INTEGER));
  const decoded = decodeCreationLedger(highSeq);
  assert.ok(decoded);
  assert.equal(decoded.creationLedger, highLedger);
  assert.equal(decoded.txCountLow32, 42n);
});

test("secret key (S...) and recovery phrase inputs are blocked locally without calling fetch", async () => {
  let fetchCalls = 0;
  const spyFetch = async () => {
    fetchCalls++;
    throw new Error("fetch must not be called for secret inputs");
  };

  // Public example secret key from the Stellar docs (NOT a real key):
  // https://developers.stellar.org/docs/tokens/how-to-issue-an-asset
  const testSecret = "SCZANGBA5YHTNYVVV4C3U252E2B6P6F5T3U6MM63WBSBZATAQI3EBTQ4";
  const vSecret = validateGAddressInput(testSecret);
  assert.equal(vSecret.ok, false);
  assert.equal(vSecret.kind, "secret_blocked");

  await assert.rejects(
    () => lookupMainnetDormancy(testSecret, { fetchImpl: spyFetch }),
    /Never paste a secret key or recovery phrase anywhere/
  );

  // Made-up variant of the SEP-0005 test phrase
  const testMnemonic = "illness spike retreat truth genius clock brain pass fit rack crowd wreck";
  await assert.rejects(
    () => lookupMainnetDormancy(testMnemonic, { fetchImpl: spyFetch }),
    /Never paste a secret key or recovery phrase anywhere/
  );

  assert.equal(fetchCalls, 0);
});

test("404 response classifies cleanly as not_found", async () => {
  const mock404 = async () => new Response(null, { status: 404 });
  const res = await lookupMainnetDormancy(ACTIVE_ADDR, { fetchImpl: mock404 });
  assert.equal(res.cohort, "not_found");
  assert.match(res.headline, /Account does not exist on Mainnet/);
});
