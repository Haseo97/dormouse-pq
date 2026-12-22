import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { BASE_FEE, Networks, TransactionBuilder, rpc } from "@stellar/stellar-sdk";
import { TESTNET_TX_CPU_LIMIT, parseSimSuccess } from "../src/lib/simParser.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const fixturePath = path.resolve(
  __dirname,
  "./fixtures/simulate-register-recovery-fixture.json"
);
const fixture = JSON.parse(fs.readFileSync(fixturePath, "utf8"));

test("parseSimSuccess reads real Soroban RPC fixture resources and fee accurately", () => {
  const parsedSim = rpc.parseRawSimulation(fixture.rpc_result);
  assert.equal(rpc.Api.isSimulationSuccess(parsedSim), true);

  const outcome = parseSimSuccess(parsedSim);
  const expectedMinResourceFee = Number(fixture.rpc_result.minResourceFee);
  const expectedTotalFee = expectedMinResourceFee + Number(BASE_FEE);

  assert.equal(outcome.ok, true);
  assert.equal(outcome.cpuInstructions, 37_154_252);
  assert.equal(outcome.writeBytes, 2328);
  assert.equal(outcome.minResourceFeeStroops, expectedMinResourceFee);
  assert.equal(outcome.estimatedTotalFeeStroops, expectedTotalFee);
  assert.equal(Number(BASE_FEE), 100);
  assert.equal(outcome.cpuPctOfLimit.toFixed(1), "9.3");
  assert.equal(
    outcome.cpuPctOfLimit,
    (37_154_252 / TESTNET_TX_CPU_LIMIT) * 100
  );
  assert.equal(outcome.latestLedger, fixture.rpc_result.latestLedger);
});

test("assembleTransaction sets tx fee to minResourceFee + inclusion fee (no double-counting)", () => {
  const rawTx = TransactionBuilder.fromXdr(fixture.tx_xdr, Networks.TESTNET);
  const parsedSim = rpc.parseRawSimulation(fixture.rpc_result);
  assert.equal(rpc.Api.isSimulationSuccess(parsedSim), true);

  const assembled = rpc.assembleTransaction(rawTx, parsedSim).build();
  const expectedMinResourceFee = Number(fixture.rpc_result.minResourceFee);
  const expectedTotalFee = expectedMinResourceFee + Number(BASE_FEE);

  assert.equal(Number(assembled.fee), expectedTotalFee);
  assert.equal(assembled.fee, String(expectedTotalFee));
});
