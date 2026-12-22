import { BASE_FEE, type rpc } from "@stellar/stellar-sdk";

export const TESTNET_TX_CPU_LIMIT = 400_000_000;

export interface ParsedSimulationSuccess {
  ok: true;
  cpuInstructions: number;
  cpuPctOfLimit: number;
  writeBytes: number;
  minResourceFeeStroops: number;
  estimatedTotalFeeStroops: number;
  estimatedTotalXlm: string;
  latestLedger: number;
}

export function formatStroopsToXlm(stroops: number): string {
  return `${(stroops / 1e7).toFixed(5)} XLM`;
}

export function parseSimSuccess(
  sim: rpc.Api.SimulateTransactionSuccessResponse
): ParsedSimulationSuccess {
  const resources = sim.transactionData.build().resources;
  const cpuInstructions = resources.instructions;
  const writeBytes = resources.writeBytes;
  const minResourceFeeStroops = Number(sim.minResourceFee || "0");
  const estimatedTotalFeeStroops = minResourceFeeStroops + Number(BASE_FEE);
  return {
    ok: true,
    cpuInstructions,
    cpuPctOfLimit: (cpuInstructions / TESTNET_TX_CPU_LIMIT) * 100,
    writeBytes,
    minResourceFeeStroops,
    estimatedTotalFeeStroops,
    estimatedTotalXlm: formatStroopsToXlm(estimatedTotalFeeStroops),
    latestLedger: sim.latestLedger,
  };
}
