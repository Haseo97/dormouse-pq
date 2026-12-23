import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  BASE_FEE,
  FeeBumpTransaction,
  Keypair,
  Networks,
  SorobanDataBuilder,
  Transaction,
  TransactionBuilder,
  rpc,
} from "@stellar/stellar-sdk";
import {
  MAX_PLAIN_TX_FEE_STROOPS,
  assembleContractTx,
  signContractTx,
} from "../src/lib/submitTx.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const fixture = JSON.parse(
  fs.readFileSync(
    path.resolve(__dirname, "./fixtures/simulate-register-recovery-fixture.json"),
    "utf8"
  )
);
const rawTx = TransactionBuilder.fromXdr(fixture.tx_xdr, Networks.TESTNET);
const payer = Keypair.random();

/** The recorded simulation, optionally with another resource fee. */
function simulation(resourceFee) {
  const sim = rpc.parseRawSimulation(fixture.rpc_result);
  if (resourceFee === undefined) return sim;
  return {
    ...sim,
    minResourceFee: String(resourceFee),
    transactionData: new SorobanDataBuilder(sim.transactionData.build()).setResourceFee(resourceFee),
  };
}

/** Everything in a transaction that must not depend on how its fee is declared. */
function contents(tx) {
  const inner = tx.toEnvelope().value.tx;
  return {
    source: tx.source,
    sequence: tx.sequence,
    timeBounds: tx.timeBounds,
    operations: inner.operations.map((op) => op.toXdr("base64")),
    resources: inner.ext.value.resources.toXdr("base64"),
  };
}

test("a normal fee gives the same transaction as the SDK, without a fee bump", () => {
  const assembled = assembleContractTx(rawTx, simulation());
  assert.equal(assembled.needsFeeBump, false);
  assert.equal(
    assembled.tx.toXdr(),
    rpc.assembleTransaction(rawTx, simulation()).build().toXdr()
  );

  const signed = signContractTx(assembled, payer);
  assert.ok(signed instanceof Transaction);
  assert.equal(signed.signatures.length, 1);
});

test("the fee bump starts one stroop above the uint32 limit", () => {
  const largest = MAX_PLAIN_TX_FEE_STROOPS - BigInt(BASE_FEE);
  const atLimit = assembleContractTx(rawTx, simulation(largest));
  assert.equal(atLimit.needsFeeBump, false);
  assert.equal(BigInt(atLimit.tx.fee), MAX_PLAIN_TX_FEE_STROOPS);
  assert.equal(assembleContractTx(rawTx, simulation(largest + 1n)).needsFeeBump, true);
});

test("a fee above the limit is sent as a signed fee bump around the same call", () => {
  const resourceFee = 5_000_000_000n;
  const sim = simulation(resourceFee);
  assert.throws(() => rpc.assembleTransaction(rawTx, sim).build(), /uint32/);

  const signed = signContractTx(assembleContractTx(rawTx, sim), payer);
  const sent = TransactionBuilder.fromXdr(signed.toXdr(), Networks.TESTNET);
  assert.ok(sent instanceof FeeBumpTransaction);
  assert.equal(BigInt(sent.fee), resourceFee + 2n * BigInt(BASE_FEE));
  assert.equal(sent.feeSource, payer.publicKey());

  const inner = sent.innerTransaction;
  assert.equal(inner.fee, BASE_FEE);
  assert.equal(inner.toEnvelope().value.tx.ext.value.resourceFee, resourceFee);
  assert.deepEqual(
    contents(inner),
    contents(rpc.assembleTransaction(rawTx, simulation()).build())
  );

  for (const tx of [inner, sent]) {
    assert.equal(tx.signatures.length, 1);
    assert.ok(payer.verify(tx.hash(), tx.signatures[0].signature.toBytes()));
  }
});
