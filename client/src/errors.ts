/**
 * Client-side error mapping for Soroban RecoveryRegistry (Protocol 30 / CAP-87)
 * and Nethermind RISC Zero Groth16 verifier errors.
 *
 * Maps both typed contract errors (`Error(Contract, #N)`) and Soroban host traps
 * (`HostError: Error(Crypto, InvalidInput)` from `verify_sig_ml_dsa_44`) into
 * consistent, human-readable Indonesian messages ready for CLI and UI layers.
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
  | "UNKNOWN_ERROR";

export interface MappedRecoveryError {
  code: RecoveryErrorCode;
  contractCode?: number;
  title: string;
  message: string;
  layer: "contract_precheck" | "cap87_host" | "risc0_verifier" | "soroban_runtime" | "network";
  raw: string;
}

const CONTRACT_ERROR_MAP: Record<
  number,
  Omit<MappedRecoveryError, "raw" | "contractCode">
> = {
  1: {
    code: "NOT_INITIALIZED",
    title: "Kontrak belum diinisialisasi",
    message: "Kontrak RecoveryRegistry belum dikonfigurasi dengan verifier dan image ID.",
    layer: "contract_precheck",
  },
  2: {
    code: "INVALID_ZK_PROOF",
    title: "Proof ZK ditolak verifier",
    message:
      "Proof Groth16 tidak cocok dengan journal kanonik, seed salah, image ID berbeda, atau seal dimanipulasi.",
    layer: "risc0_verifier",
  },
  3: {
    code: "INVALID_STELLAR_ADDRESS",
    title: "Alamat Stellar tidak valid",
    message:
      "Alamat G pada journal tidak valid atau tidak sesuai dengan kunci publik Ed25519 target.",
    layer: "contract_precheck",
  },
  4: {
    code: "NOT_BOUND",
    title: "Akun belum terikat kunci ML-DSA",
    message: "Akun Stellar ini belum memiliki binding kunci ML-DSA-44 di registry.",
    layer: "contract_precheck",
  },
  5: {
    code: "NONCE_OVERFLOW",
    title: "Nonce melampaui batas",
    message: "Counter nonce akun sudah mencapai nilai maksimum.",
    layer: "contract_precheck",
  },
  6: {
    code: "EMPTY_SEAL",
    title: "Seal proof kosong",
    message: "Bundle tidak menyertakan byte proof Groth16 (seal).",
    layer: "contract_precheck",
  },
  7: {
    code: "MALFORMED_JOURNAL",
    title: "Format journal rusak",
    message: "Journal harus berupa payload kanonik tepat 196 byte.",
    layer: "contract_precheck",
  },
  8: {
    code: "UNSUPPORTED_JOURNAL_VERSION",
    title: "Versi journal tidak didukung",
    message: "Bundle menggunakan versi format journal yang tidak didukung kontrak ini.",
    layer: "contract_precheck",
  },
  9: {
    code: "ACCOUNT_MISMATCH",
    title: "Proof untuk akun lain",
    message: "Proof pada bundle ini dibuat untuk alamat Stellar lain, bukan akun target.",
    layer: "contract_precheck",
  },
  10: {
    code: "ML_DSA_KEY_MISMATCH",
    title: "Kunci ML-DSA tidak cocok dengan proof",
    message:
      "Proof tidak cocok dengan kunci ML-DSA ini (hash pubkey ML-DSA berbeda; percobaan substitusi kunci / front-running ditolak).",
    layer: "contract_precheck",
  },
  11: {
    code: "NETWORK_MISMATCH",
    title: "Jaringan Stellar tidak cocok",
    message: "Proof dibuat untuk jaringan lain (misalnya Testnet vs Mainnet).",
    layer: "contract_precheck",
  },
  12: {
    code: "REGISTRY_MISMATCH",
    title: "Kontrak registry tidak cocok",
    message: "Proof dibuat untuk kontrak RecoveryRegistry lain (cross-registry replay ditolak).",
    layer: "contract_precheck",
  },
  13: {
    code: "NONCE_MISMATCH",
    title: "Bundle sudah dipakai / nonce usang",
    message:
      "Bundle ini sudah pernah dipakai atau nonce akun di on-chain sudah berubah (replay ditolak).",
    layer: "contract_precheck",
  },
};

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
      title: "Tanda tangan ML-DSA-44 tidak valid",
      message:
        "Tanda tangan ML-DSA-44 atas challenge tidak valid (kunci ML-DSA bukan milik pemohon, signature rusak, atau context FIPS 204 salah).",
      layer: "cap87_host",
      raw,
    };
  }

  // 3. Resource / budget limits
  if (/Budget|ExceededLimit|Error\(Budget/i.test(raw)) {
    return {
      code: "BUDGET_EXCEEDED",
      title: "Batas resource Soroban terlampaui",
      message: "Transaksi melebihi batas CPU atau memori Soroban.",
      layer: "soroban_runtime",
      raw,
    };
  }

  // 4. RPC / network connectivity
  if (/ECONNREFUSED|ETIMEDOUT|fetch failed|network|502|503|504/i.test(raw)) {
    return {
      code: "NETWORK_RPC_ERROR",
      title: "Gagal terhubung ke RPC Stellar",
      message: "Tidak dapat menghubungi node Soroban RPC. Periksa koneksi jaringan lalu coba lagi.",
      layer: "network",
      raw,
    };
  }

  return {
    code: "UNKNOWN_ERROR",
    title: "Transaksi gagal",
    message: "Terjadi error tak dikenal saat memproses transaksi pemulihan.",
    layer: "soroban_runtime",
    raw,
  };
}
