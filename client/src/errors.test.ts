import test from "node:test";
import assert from "node:assert/strict";
import { mapSorobanRecoveryError } from "./errors.ts";

test("maps front-running ML-DSA pubkey mismatch (#10)", () => {
  const mapped = mapSorobanRecoveryError(
    "error: transaction simulation failed: HostError: Error(Contract, #10)"
  );
  assert.equal(mapped.code, "ML_DSA_KEY_MISMATCH");
  assert.equal(mapped.contractCode, 10);
  assert.equal(mapped.layer, "contract_precheck");
  assert.match(mapped.message, /Proof tidak cocok dengan kunci ML-DSA ini/i);
});

test("maps replayed bundle / stale nonce (#13)", () => {
  const mapped = mapSorobanRecoveryError(
    "HostError: Error(Contract, #13): escalating Ok(ScErrorType::Contract)"
  );
  assert.equal(mapped.code, "NONCE_MISMATCH");
  assert.equal(mapped.contractCode, 13);
  assert.match(mapped.message, /Bundle ini sudah pernah dipakai/i);
});

test("maps wrong Stellar network (#11)", () => {
  const mapped = mapSorobanRecoveryError("HostError: Error(Contract, #11)");
  assert.equal(mapped.code, "NETWORK_MISMATCH");
  assert.match(mapped.message, /jaringan lain/i);
});

test("maps cross-registry replay (#12)", () => {
  const mapped = mapSorobanRecoveryError("HostError: Error(Contract, #12)");
  assert.equal(mapped.code, "REGISTRY_MISMATCH");
  assert.match(mapped.message, /kontrak RecoveryRegistry lain/i);
});

test("maps account spoofing / mismatch (#9)", () => {
  const mapped = mapSorobanRecoveryError("HostError: Error(Contract, #9)");
  assert.equal(mapped.code, "ACCOUNT_MISMATCH");
  assert.match(mapped.message, /alamat Stellar lain/i);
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
  assert.match(mappedCli.message, /Tanda tangan ML-DSA-44 atas challenge tidak valid/i);

  const mappedRpc = mapSorobanRecoveryError("HostError: Error(Crypto, InvalidInput)");
  assert.equal(mappedRpc.code, "ML_DSA_SIGNATURE_INVALID");
  assert.equal(mappedRpc.layer, "cap87_host");
});

test("maps malformed journal (#7), empty seal (#6), and unbound account (#4)", () => {
  assert.equal(mapSorobanRecoveryError("Error(Contract, #7)").code, "MALFORMED_JOURNAL");
  assert.equal(mapSorobanRecoveryError("Error(Contract, #6)").code, "EMPTY_SEAL");
  assert.equal(mapSorobanRecoveryError("Error(Contract, #4)").code, "NOT_BOUND");
});
