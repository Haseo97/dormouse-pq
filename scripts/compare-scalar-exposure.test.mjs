import assert from "node:assert/strict";
import crypto from "node:crypto";
import test from "node:test";
import {
  Account,
  Contract,
  Keypair,
  Networks,
  TransactionBuilder,
  xdr,
} from "@stellar/stellar-sdk";
import {
  NEW_HIDDEN_RECOVERY_CONTRACT,
  OLD_STARK_RECOVERY_CONTRACT,
  TESTNET_PASSPHRASE,
  buildScalarEncodings,
  compareScalarExposure,
  formatComparisonReport,
  isClampedEd25519Scalar,
  verifyScalarMatchesPubkey,
} from "./compare-scalar-exposure.mjs";

function deriveRandomAccountInMemory() {
  const seed = crypto.randomBytes(32);
  const kp = Keypair.fromRawEd25519Seed(seed);
  const pubkey = Buffer.from(kp.rawPublicKey());
  const digest = crypto.createHash("sha512").update(seed).digest();
  const scalar = Buffer.from(digest.subarray(0, 32));
  scalar[0] &= 248;
  scalar[31] &= 127;
  scalar[31] |= 64;
  seed.fill(0);
  return { kp, pubkey, scalar };
}

function buildSyntheticOldEnvelope(pubkey, scalar) {
  const source = new Account(Keypair.random().publicKey(), "100");
  const contract = new Contract(OLD_STARK_RECOVERY_CONTRACT);
  const tx = new TransactionBuilder(source, { fee: "100", networkPassphrase: TESTNET_PASSPHRASE })
    .addOperation(
      contract.call(
        "register_recovery",
        xdr.ScVal.scvBytes(pubkey),
        xdr.ScVal.scvBytes(scalar),
        xdr.ScVal.scvBytes(crypto.randomBytes(1312)),
        xdr.ScVal.scvBytes(crypto.randomBytes(2420)),
        xdr.ScVal.scvBytes(crypto.randomBytes(196)),
        xdr.ScVal.scvBytes(crypto.randomBytes(4096))
      )
    )
    .setTimeout(300)
    .build();
  return { hash: Buffer.from(tx.hash()).toString("hex"), xdr: tx.toXDR() };
}

function buildSyntheticNewEnvelope(pubkey, proofBytes = crypto.randomBytes(4096)) {
  const source = new Account(Keypair.random().publicKey(), "100");
  const contract = new Contract(NEW_HIDDEN_RECOVERY_CONTRACT);
  const tx = new TransactionBuilder(source, { fee: "100", networkPassphrase: TESTNET_PASSPHRASE })
    .addOperation(
      contract.call(
        "register_recovery",
        xdr.ScVal.scvBytes(pubkey),
        xdr.ScVal.scvBytes(crypto.randomBytes(1312)),
        xdr.ScVal.scvBytes(crypto.randomBytes(2420)),
        xdr.ScVal.scvBytes(crypto.randomBytes(196)),
        xdr.ScVal.scvBytes(proofBytes)
      )
    )
    .setTimeout(300)
    .build();
  return { hash: Buffer.from(tx.hash()).toString("hex"), xdr: tx.toXDR() };
}

test("Ed25519 clamped scalar * B == pubkey matches random Keypair derivations", () => {
  for (let i = 0; i < 5; i++) {
    const { pubkey, scalar } = deriveRandomAccountInMemory();
    assert.equal(isClampedEd25519Scalar(scalar), true);
    assert.equal(verifyScalarMatchesPubkey(scalar, pubkey), true);
    const bad = Buffer.from(scalar);
    bad[1] ^= 0x01;
    assert.equal(verifyScalarMatchesPubkey(bad, pubkey), false);
  }
});

test("happy path: matching in-memory old and new envelopes pass search and control", () => {
  const { pubkey, scalar } = deriveRandomAccountInMemory();
  const oldTx = buildSyntheticOldEnvelope(pubkey, scalar);
  const newTx = buildSyntheticNewEnvelope(pubkey);
  const cleanMeta = crypto.randomBytes(512);

  const res = compareScalarExposure({
    oldTxHash: oldTx.hash,
    oldEnvelopeXdr: oldTx.xdr,
    oldSuccessful: true,
    newTxHash: newTx.hash,
    newEnvelopeXdr: newTx.xdr,
    newSuccessful: true,
    newMetadataBytes: cleanMeta,
  });

  assert.equal(res.passed, true);
  assert.equal(res.oldHasScalarArg, true);
  assert.equal(res.oldScalarMatchesPubkey, true);
  assert.equal(res.newHasScalarArg, false);
  assert.equal(res.envMatches.length, 0);
  assert.equal(res.metadataMatches.length, 0);
  assert.equal(res.control.detected, res.control.total);
  const text = formatComparisonReport(res);
  assert.match(text, /scalar in arguments: YES/);
  assert.match(text, /scalar in arguments: NO/);
  assert.match(text, /planted scalar found in \d+\/\d+ encodings/);
  assert.doesNotMatch(text, new RegExp(scalar.toString("hex"), "i"));
});

test("old transaction passed as 'new' must fail", () => {
  const { pubkey, scalar } = deriveRandomAccountInMemory();
  const oldTx = buildSyntheticOldEnvelope(pubkey, scalar);
  assert.throws(
    () =>
      compareScalarExposure({
        oldTxHash: oldTx.hash,
        oldEnvelopeXdr: oldTx.xdr,
        oldSuccessful: true,
        newTxHash: oldTx.hash,
        newEnvelopeXdr: oldTx.xdr,
        newSuccessful: true,
      }),
    /Contract mismatch/
  );
});

test("two different accounts must fail", () => {
  const acctA = deriveRandomAccountInMemory();
  const acctB = deriveRandomAccountInMemory();
  const oldTx = buildSyntheticOldEnvelope(acctA.pubkey, acctA.scalar);
  const newTx = buildSyntheticNewEnvelope(acctB.pubkey);
  assert.throws(
    () =>
      compareScalarExposure({
        oldTxHash: oldTx.hash,
        oldEnvelopeXdr: oldTx.xdr,
        oldSuccessful: true,
        newTxHash: newTx.hash,
        newEnvelopeXdr: newTx.xdr,
        newSuccessful: true,
      }),
    /Account mismatch/
  );
});

test("changed envelope (recomputed hash mismatch) must fail", () => {
  const { pubkey, scalar } = deriveRandomAccountInMemory();
  const oldTx = buildSyntheticOldEnvelope(pubkey, scalar);
  const newTx = buildSyntheticNewEnvelope(pubkey);
  const tamperedNewBuf = Buffer.from(newTx.xdr, "base64");
  tamperedNewBuf[Math.floor(tamperedNewBuf.length / 2)] ^= 0xff;
  const tamperedNewXdr = tamperedNewBuf.toString("base64");

  assert.throws(
    () =>
      compareScalarExposure({
        oldTxHash: oldTx.hash,
        oldEnvelopeXdr: oldTx.xdr,
        oldSuccessful: true,
        newTxHash: newTx.hash,
        newEnvelopeXdr: tamperedNewXdr,
        newSuccessful: true,
      }),
    /hash mismatch/i
  );
});

test("non-Testnet network passphrase is refused", () => {
  const { pubkey, scalar } = deriveRandomAccountInMemory();
  const oldTx = buildSyntheticOldEnvelope(pubkey, scalar);
  const newTx = buildSyntheticNewEnvelope(pubkey);
  assert.throws(
    () =>
      compareScalarExposure({
        oldTxHash: oldTx.hash,
        oldEnvelopeXdr: oldTx.xdr,
        oldSuccessful: true,
        newTxHash: newTx.hash,
        newEnvelopeXdr: newTx.xdr,
        newSuccessful: true,
        networkPassphrase: Networks.PUBLIC,
      }),
    /only Stellar Testnet/i
  );
});

test("planted scalar inside new proof or metadata fails exposure check without printing scalar", () => {
  const { pubkey, scalar } = deriveRandomAccountInMemory();
  const oldTx = buildSyntheticOldEnvelope(pubkey, scalar);
  const encodings = buildScalarEncodings(scalar);

  // Plant hex_lower_be inside proof bytes
  const hexBe = encodings.find((e) => e.name === "hex_lower_be").plantSample;
  const taintedProof = Buffer.concat([crypto.randomBytes(512), hexBe, crypto.randomBytes(512)]);
  const newTx = buildSyntheticNewEnvelope(pubkey, taintedProof);

  const res = compareScalarExposure({
    oldTxHash: oldTx.hash,
    oldEnvelopeXdr: oldTx.xdr,
    oldSuccessful: true,
    newTxHash: newTx.hash,
    newEnvelopeXdr: newTx.xdr,
    newSuccessful: true,
    newMetadataBytes: crypto.randomBytes(256),
  });
  assert.equal(res.passed, false);
  assert.ok(res.envMatches.includes("hex_lower_be"));
  const text = formatComparisonReport(res);
  assert.doesNotMatch(text, new RegExp(scalar.toString("hex"), "i"));
});

test("unavailable RPC metadata reports 'no longer available' instead of 'not found'", () => {
  const { pubkey, scalar } = deriveRandomAccountInMemory();
  const oldTx = buildSyntheticOldEnvelope(pubkey, scalar);
  const newTx = buildSyntheticNewEnvelope(pubkey);

  const res = compareScalarExposure({
    oldTxHash: oldTx.hash,
    oldEnvelopeXdr: oldTx.xdr,
    oldSuccessful: true,
    newTxHash: newTx.hash,
    newEnvelopeXdr: newTx.xdr,
    newSuccessful: true,
    newMetadataBytes: null,
  });
  assert.equal(res.metadataAvailable, false);
  const text = formatComparisonReport(res);
  assert.match(text, /metadata\s+no longer available/);
});
