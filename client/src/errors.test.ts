import test from "node:test";
import assert from "node:assert/strict";
import { mapSorobanRecoveryError, mapStarkSimulationError, submitStateError } from "./errors.ts";

test("maps front-running ML-DSA pubkey mismatch (#10)", () => {
  const mapped = mapSorobanRecoveryError(
    "error: transaction simulation failed: HostError: Error(Contract, #10)"
  );
  assert.equal(mapped.code, "ML_DSA_KEY_MISMATCH");
  assert.equal(mapped.contractCode, 10);
  assert.equal(mapped.layer, "contract_precheck");
  assert.match(mapped.message, /Proof does not match this ML-DSA public key/i);
});

test("maps replayed bundle / stale nonce (#13)", () => {
  const mapped = mapSorobanRecoveryError(
    "HostError: Error(Contract, #13): escalating Ok(ScErrorType::Contract)"
  );
  assert.equal(mapped.code, "NONCE_MISMATCH");
  assert.equal(mapped.contractCode, 13);
  assert.match(mapped.message, /already been used/i);
});

test("maps wrong Stellar network (#11)", () => {
  const mapped = mapSorobanRecoveryError("HostError: Error(Contract, #11)");
  assert.equal(mapped.code, "NETWORK_MISMATCH");
  assert.match(mapped.message, /different Stellar network/i);
});

test("maps cross-registry replay (#12)", () => {
  const mapped = mapSorobanRecoveryError("HostError: Error(Contract, #12)");
  assert.equal(mapped.code, "REGISTRY_MISMATCH");
  assert.match(mapped.message, /different RecoveryRegistry contract/i);
});

test("maps account spoofing / mismatch (#9)", () => {
  const mapped = mapSorobanRecoveryError("HostError: Error(Contract, #9)");
  assert.equal(mapped.code, "ACCOUNT_MISMATCH");
  assert.match(mapped.message, /different Stellar account/i);
});

test("maps forged journal / wrong seed ZK proof failure (#2 and verifier #0)", () => {
  const m2 = mapSorobanRecoveryError("HostError: Error(Contract, #2)");
  assert.equal(m2.code, "INVALID_ZK_PROOF");
  assert.equal(m2.layer, "risc0_verifier");

  const m0 = mapSorobanRecoveryError("HostError: Error(Contract, #0)");
  assert.equal(m0.code, "INVALID_ZK_PROOF");
  assert.equal(m0.contractCode, 0);
});

test("maps CAP-87 ML-DSA-44 HostError Crypto trap (CLI and bare RPC)", () => {
  const mappedCli = mapSorobanRecoveryError(
    "HostError: Error(Crypto, InvalidInput): [failed verification, ML_DSA_44] escalating error to VM trap from failed host function call: verify_sig_ml_dsa_44"
  );
  assert.equal(mappedCli.code, "ML_DSA_SIGNATURE_INVALID");
  assert.equal(mappedCli.layer, "cap87_host");
  assert.match(mappedCli.message, /ML-DSA-44 signature verification failed/i);

  const mappedRpc = mapSorobanRecoveryError("HostError: Error(Crypto, InvalidInput)");
  assert.equal(mappedRpc.code, "ML_DSA_SIGNATURE_INVALID");
  assert.equal(mappedRpc.layer, "cap87_host");
});

test("maps malformed journal (#7), empty seal (#6), and unbound account (#4)", () => {
  assert.equal(mapSorobanRecoveryError("Error(Contract, #7)").code, "MALFORMED_JOURNAL");
  assert.equal(mapSorobanRecoveryError("Error(Contract, #6)").code, "EMPTY_SEAL");
  assert.equal(mapSorobanRecoveryError("Error(Contract, #4)").code, "NOT_BOUND");
});

test("labels STARK proof rejections (#2) as stark_verifier without changing the Groth16 path", () => {
  const stark2 = mapStarkSimulationError("HostError: Error(Contract, #2)");
  assert.equal(stark2.code, "INVALID_ZK_PROOF");
  assert.equal(stark2.layer, "stark_verifier");
  assert.equal(stark2.title, "STARK proof or scalar check rejected");
  assert.match(stark2.message, /StarkVerifierContract rejected the S-two STARK proof/);

  assert.equal(mapSorobanRecoveryError("HostError: Error(Contract, #2)").layer, "risc0_verifier");

  const stark9 = mapStarkSimulationError("HostError: Error(Contract, #9)");
  assert.equal(stark9.code, "ACCOUNT_MISMATCH");
  assert.equal(stark9.layer, "contract_precheck");
});

test("maps browser, Node, and HTTP connectivity failures to NETWORK_RPC_ERROR", () => {
  for (const raw of [
    "Failed to fetch",
    "Load failed",
    "NetworkError when attempting to fetch resource.",
    "Network Error",
    "timeout of 10000ms exceeded",
    "Request failed with status code 429",
    "Request failed with status code 503",
  ]) {
    const mapped = mapSorobanRecoveryError(new Error(raw));
    assert.equal(mapped.code, "NETWORK_RPC_ERROR", raw);
    assert.equal(mapped.layer, "network", raw);
  }
  // A host error is a contract-side result even when its text contains such words or numbers.
  assert.equal(
    mapSorobanRecoveryError("HostError: Error(Storage, MissingValue) ledger 503").code,
    "UNKNOWN_ERROR"
  );
  assert.equal(mapSorobanRecoveryError("Friendbot funding failed (HTTP 429)").code, "FRIENDBOT_ERROR");
});

test("submit states that are not contract rejections never claim one", () => {
  assert.equal(submitStateError("SUBMIT_NOT_ACCEPTED", "TRY_AGAIN_LATER").layer, "network");
  assert.match(submitStateError("SUBMIT_UNCONFIRMED", "NOT_FOUND").message, /on-chain nonce/);
});
