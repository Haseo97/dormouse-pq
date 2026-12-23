import {
  BASE_FEE,
  SorobanDataBuilder,
  Transaction,
  TransactionBuilder,
  rpc,
  xdr,
  type FeeBumpTransaction,
  type Keypair,
} from "@stellar/stellar-sdk";

/** A plain transaction stores its fee as a uint32, in stroops (about 429.5 XLM). */
export const MAX_PLAIN_TX_FEE_STROOPS = 4_294_967_295n;

export interface AssembledContractTx {
  tx: Transaction;
  needsFeeBump: boolean;
}

/**
 * Applies a successful simulation to `raw`. When the fee fits in a uint32, this is exactly
 * `rpc.assembleTransaction(raw, sim).build()`. When it does not, the SDK throws, so the transaction
 * is assembled with a zero resource fee and the real one is put back into its Soroban data. The
 * network accepts such a transaction only inside a fee bump.
 */
export function assembleContractTx(
  raw: Transaction,
  sim: rpc.Api.SimulateTransactionSuccessResponse
): AssembledContractTx {
  const sorobanData = sim.transactionData.build();
  if (BigInt(raw.fee) + sorobanData.resourceFee <= MAX_PLAIN_TX_FEE_STROOPS) {
    return { tx: rpc.assembleTransaction(raw, sim).build(), needsFeeBump: false };
  }

  const envelope = rpc
    .assembleTransaction(raw, {
      ...sim,
      transactionData: new SorobanDataBuilder(sorobanData).setResourceFee(0),
    })
    .build()
    .toEnvelope();
  if (envelope.type !== "envelopeTypeTx") {
    throw new Error("Expected a v1 transaction envelope");
  }
  const inner = xdr.TransactionEnvelope.envelopeTypeTx(
    new xdr.TransactionV1Envelope({
      tx: new xdr.Transaction({
        ...envelope.value.tx,
        ext: xdr.TransactionExt.sorobanData(sorobanData),
      }),
      signatures: [],
    })
  );
  return { tx: new Transaction(inner, raw.networkPassphrase), needsFeeBump: true };
}

/** Signs an assembled transaction and, when its fee needs one, wraps it in a signed fee bump. */
export function signContractTx(
  { tx, needsFeeBump }: AssembledContractTx,
  payer: Keypair
): Transaction | FeeBumpTransaction {
  tx.sign(payer);
  if (!needsFeeBump) return tx;
  const bump = TransactionBuilder.buildFeeBumpTransaction(
    payer,
    BASE_FEE,
    tx,
    tx.networkPassphrase
  );
  bump.sign(payer);
  return bump;
}
