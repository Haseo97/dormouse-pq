/**
 * Client-side error mapping for Soroban RecoveryRegistry (Protocol 30 / CAP-87)
 * and Nethermind RISC Zero Groth16 verifier errors.
 *
 * Maps both typed contract errors (`Error(Contract, #N)`) and Soroban host traps
 * (`HostError: Error(Crypto, InvalidInput)` from `verify_sig_ml_dsa_44`) into
 * consistent, human-readable English messages ready for CLI and UI layers.
 */

export type RecoveryErrorCode =
  | "NOT_INITIALIZED"
  | "INVALID_ZK_PROOF"
  | "INVALID_STELLAR_ADDRESS"
  | "NOT_BOUND"
  | "NONCE_OVERFLOW"
  | "EMPTY_SEAL"
  | "MALFORMED_JOURNAL"
  | "UNSUPPORTED_JOURNAL_VERSION"
  | "ACCOUNT_MISMATCH"
  | "ML_DSA_KEY_MISMATCH"
  | "NETWORK_MISMATCH"
  | "REGISTRY_MISMATCH"
  | "NONCE_MISMATCH"
  | "ML_DSA_SIGNATURE_INVALID"
  | "HOST_CRYPTO_ERROR"
  | "BUDGET_EXCEEDED"
  | "NETWORK_RPC_ERROR"
  | "FRIENDBOT_ERROR"
  | "SUBMIT_NOT_ACCEPTED"
  | "SUBMIT_UNCONFIRMED"
  | "UNKNOWN_ERROR";

export interface MappedRecoveryError {
  code: RecoveryErrorCode;
  contractCode?: number;
  title: string;
  message: string;
  layer:
    | "contract_precheck"
    | "cap87_host"
    | "risc0_verifier"
    | "stark_verifier"
    | "soroban_runtime"
    | "network";
  raw: string;
}

const CONTRACT_ERROR_MAP: Record<
  number,
  Omit<MappedRecoveryError, "raw" | "contractCode">
> = {
  1: {
    code: "NOT_INITIALIZED",
    title: "Contract not initialized",
    message: "The RecoveryRegistry contract has not been configured with a verifier and image ID.",
    layer: "contract_precheck",
  },
  2: {
    code: "INVALID_ZK_PROOF",
    title: "ZK proof rejected by verifier",
    message:
      "The Groth16 proof does not match the canonical journal, uses the wrong seed or image ID, or the seal was tampered with.",
    layer: "risc0_verifier",
  },
  3: {
    code: "INVALID_STELLAR_ADDRESS",
    title: "Invalid Stellar address",
    message:
      "The Stellar G-address in the journal is invalid or does not match the target Ed25519 public key.",
    layer: "contract_precheck",
  },
  4: {
    code: "NOT_BOUND",
    title: "Account not bound to an ML-DSA key",
    message: "This Stellar account does not have a bound ML-DSA-44 key in the registry yet.",
    layer: "contract_precheck",
  },
  5: {
    code: "NONCE_OVERFLOW",
    title: "Nonce overflow",
    message: "The account nonce counter has reached its maximum value.",
    layer: "contract_precheck",
  },
  6: {
    code: "EMPTY_SEAL",
    title: "Empty proof seal",
    message: "The recovery bundle does not include Groth16 proof seal bytes.",
    layer: "contract_precheck",
  },
  7: {
    code: "MALFORMED_JOURNAL",
    title: "Malformed journal",
    message: "The journal must be an exact 196-byte canonical payload.",
    layer: "contract_precheck",
  },
  8: {
    code: "UNSUPPORTED_JOURNAL_VERSION",
    title: "Unsupported journal version",
    message: "This bundle uses a journal format version not supported by the contract.",
    layer: "contract_precheck",
  },
  9: {
    code: "ACCOUNT_MISMATCH",
    title: "Proof generated for another account",
    message: "This proof bundle belongs to a different Stellar account, not the target account.",
    layer: "contract_precheck",
  },
  10: {
    code: "ML_DSA_KEY_MISMATCH",
    title: "Proof does not match this ML-DSA key",
    message:
      "Proof does not match this ML-DSA public key (ML-DSA pubkey hash mismatch; key substitution / front-running attempt rejected).",
    layer: "contract_precheck",
  },
  11: {
    code: "NETWORK_MISMATCH",
    title: "Wrong Stellar network",
    message: "This proof was generated for a different Stellar network (e.g., Mainnet vs Testnet).",
    layer: "contract_precheck",
  },
  12: {
    code: "REGISTRY_MISMATCH",
    title: "Wrong registry contract",
    message:
      "This proof was generated for a different RecoveryRegistry contract (cross-registry replay rejected).",
    layer: "contract_precheck",
  },
  13: {
    code: "NONCE_MISMATCH",
    title: "Bundle already used or stale nonce",
    message:
      "This bundle has already been used or the account's on-chain nonce has changed (replay rejected).",
    layer: "contract_precheck",
  },
};

/** Browser, Node, and HTTP wordings for "the RPC could not be reached or did not answer". */
const NETWORK_FAILURE =
  /ECONNREFUSED|ECONNRESET|ENOTFOUND|ETIMEDOUT|fetch failed|failed to fetch|load failed|network|time(?:d )?out|\b(?:408|429|50[0-4])\b/i;

function stringifyError(err: unknown): string {
  if (typeof err === "string") return err;
  if (err instanceof Error) return err.message;
  try {
    return JSON.stringify(err);
  } catch {
    return String(err);
  }
}

/**
 * Maps raw Soroban CLI / RPC / SDK errors into structured human-readable messages.
 */
export function mapSorobanRecoveryError(err: unknown): MappedRecoveryError {
  const raw = stringifyError(err);

  // 1. Typed RecoveryRegistry contract errors: `Error(Contract, #10)` or `ContractError(10)`
  const contractMatch = raw.match(/Error\(Contract,\s*#(\d+)\)|ContractError\((\d+)\)/i);
  if (contractMatch) {
    const codeNum = Number(contractMatch[1] ?? contractMatch[2]);
    // Note: #0 from Nethermind RiscZeroGroth16Verifier directly is VerifierError::InvalidProof
    if (codeNum === 0) {
      return {
        ...CONTRACT_ERROR_MAP[2],
        contractCode: 0,
        raw,
      };
    }
    const entry = CONTRACT_ERROR_MAP[codeNum];
    if (entry) {
      return {
        ...entry,
        contractCode: codeNum,
        raw,
      };
    }
  }

  // 2. CAP-87 ML-DSA-44 host trap: `Error(Crypto, InvalidInput)` from `verify_sig_ml_dsa_44`.
  // In Soroban RPC `simulateTransaction`, `sim.error` may omit the host function name and
  // report only `HostError: Error(Crypto, InvalidInput)`. In RecoveryRegistry, `ml_dsa_44_verify`
  // is the sole host crypto function that can trap with `InvalidInput`.
  if (/Error\(Crypto,\s*InvalidInput\)/i.test(raw)) {
    return {
      code: "ML_DSA_SIGNATURE_INVALID",
      title: "Invalid ML-DSA-44 signature",
      message:
        "ML-DSA-44 signature verification failed (applicant does not control this ML-DSA key, signature bytes were corrupted, or FIPS 204 context mismatch).",
      layer: "cap87_host",
      raw,
    };
  }

  // 3. Resource / budget limits
  if (/Budget|ExceededLimit|Error\(Budget/i.test(raw)) {
    return {
      code: "BUDGET_EXCEEDED",
      title: "Soroban resource budget exceeded",
      message: "The transaction exceeded Soroban CPU or memory limits.",
      layer: "soroban_runtime",
      raw,
    };
  }

  // 4. Friendbot (Testnet faucet) refused to fund the ephemeral fee payer; nothing was sent
  if (/^Friendbot funding failed/i.test(raw)) {
    return {
      code: "FRIENDBOT_ERROR",
      title: "Friendbot did not fund the fee payer",
      message: "No transaction was sent and the nonce is unchanged. Wait a moment and try again.",
      layer: "network",
      raw,
    };
  }

  // 5. RPC / network connectivity. Host errors are never connectivity problems.
  if (!/HostError|Error\([A-Za-z]+,/.test(raw) && NETWORK_FAILURE.test(raw)) {
    return {
      code: "NETWORK_RPC_ERROR",
      title: "Failed to reach Stellar RPC",
      message: "Unable to contact the Soroban RPC node. Check your network connection and try again.",
      layer: "network",
      raw,
    };
  }

  return {
    code: "UNKNOWN_ERROR",
    title: "Transaction failed",
    message: "An unexpected error occurred while processing the recovery transaction.",
    layer: "soroban_runtime",
    raw,
  };
}

/**
 * Maps StarkRecoveryContract simulation errors. Error #2 is relabeled because the
 * rejecting contract is StarkVerifierContract (S-two STARK proof / Ed25519 scalar check),
 * not the RISC Zero Groth16 verifier; all other errors use mapSorobanRecoveryError as-is.
 */
export function mapStarkSimulationError(rawErr: unknown): MappedRecoveryError {
  const mapped = mapSorobanRecoveryError(rawErr);
  if (mapped.code === "INVALID_ZK_PROOF") {
    return {
      ...mapped,
      title: "STARK proof or scalar check rejected",
      message:
        "StarkVerifierContract rejected the S-two STARK proof or Ed25519 scalar check (tampered proof, unclamped scalar, wrong public key, or mismatched journal digest).",
      layer: "stark_verifier",
    };
  }
  return mapped;
}

/** Outcomes of a real submission that are neither a success nor a contract rejection. */
export function submitStateError(
  code: "SUBMIT_NOT_ACCEPTED" | "SUBMIT_UNCONFIRMED",
  raw: string
): MappedRecoveryError {
  return code === "SUBMIT_NOT_ACCEPTED"
    ? {
        code,
        title: "Testnet RPC did not accept the transaction",
        message: "The RPC is busy. The transaction was not queued and the nonce is unchanged. Try again.",
        layer: "network",
        raw,
      }
    : {
        code,
        title: "Submission not confirmed yet",
        message:
          "The RPC did not report a final result before the transaction expired. Check the transaction link and the on-chain nonce before trying again.",
        layer: "network",
        raw,
      };
}
