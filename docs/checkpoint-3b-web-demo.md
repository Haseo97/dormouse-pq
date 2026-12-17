# Checkpoint 3b — Dormouse Web Demo (Theme B: Dark Terminal / Cryptographic Vault)

> **Status:** Selesai & terverifikasi E2E langsung ke Stellar Testnet RPC (`soroban-testnet.stellar.org`).  
> **Tema terpilih:** **Tema B — Dark Terminal / Cryptographic Vault** (`#090D16` / `#101724`, aksen `#10B981` + `#38BDF8`, font `JetBrains Mono` + `Space Grotesk`).  
> **Bundle demo:** `demo/testnet-demo-bundle.json` (`GD5BDZGASBEOJ2HOZBGGJ2U3GELJ5ORBA427WURFVVN4FNCUCCBVW4YB`) tetap **UNSPENT (`nonce = 0`)**.

---

## 1. Struktur Aplikasi Web (`web/`)

| File | Fungsi |
|---|---|
| `web/index.html` | Entry point HTML dengan metadata Dormouse & Google Fonts (`Space Grotesk`, `JetBrains Mono`). |
| `web/vite.config.ts` | Konfigurasi Vite + React, alias `@client` ke `../client/src` dan `@demo` ke `../demo` (sehingga UI memakai modul `client/src/errors.ts` dan `demo/testnet-demo-bundle.json` langsung tanpa duplikasi). |
| `web/src/styles.css` | Styling Tema B (Dark Terminal / Cryptographic Vault), termasuk badge `SIMULATION` vs `RECORDED ON TESTNET`, kartu metrik, panel serangan, dan responsivitas layout (`min-width: 0`, `overflow-wrap: anywhere`). |
| `web/src/data/recordedEvidence.ts` | Konstanta kontrak v2 (`CCN7EQRN...2O4V`), verifier v3.2.0 (`CAE74CV5...CFRM`), `IMAGE_ID`, link Stellar Expert untuk TX tercatat, serta vektor publik `GDAYWOPT...` (tanpa private key) untuk demo `verify_bound_signature`. |
| `web/src/lib/soroban.ts` | Klien Soroban RPC v14 (`@stellar/stellar-sdk`): baca nonce & binding on-chain, `simulateTransaction` untuk `register_recovery`, 7 skenario serangan live, `verify_bound_signature`, serta `submitRegisterRecoveryWithEphemeralTestnetPayer` (via Friendbot) untuk tombol **Submit for real**. |
| `web/src/App.tsx` | Halaman utama interaktif Dormouse dengan 6 bagian utama. |

---

## 2. Cakupan Fitur Sesuai Spesifikasi Checkpoint 3

1. **Penjelasan singkat masalah (Q-Day & Preimage SHA-512):**
   - Menjelaskan kenapa akun dorman rentan terhadap komputer kuantum (Shor dapat menurunkan private scalar Ed25519 dari pubkey), namun tidak dapat membalik SHA-512, sehingga proof membuktikan kepemilikan **seed asli**: `pubkey == Ed25519_basepoint * clamp(SHA-512(seed)[0..32])`.
2. **Alur Recovery Utama (`Simulate on Testnet` vs `Submit for real`):**
   - **Label eksplisit** membedakan badge `SIMULATION · READ-ONLY` dan `RECORDED ON TESTNET`.
   - **`Simulate on Testnet`**: menjalankan `simulateTransaction` `register_recovery` dengan bundle demo (`GD5BDZGASB...CCBVW4YB`) atau file bundle JSON unggahan pengguna terhadap kontrak v2 `CCN7EQRNENGX5DDA4YJ46BJYYEZ3CGNU6E363SHMFH4USIPMAVAY2O4V`. Menampilkan ledger, CPU instructions + persentase budget, perkiraan fee (stroops & XLM), dan write bytes. Nonce tetap `0`, sehingga dapat diulang.
   - **`Submit for real`**: hanya aktif jika `onchain_nonce == 0` (menggunakan keypair payer Testnet sementara yang didanai Friendbot). Begitu terpakai (`nonce >= 1`), tombol otomatis beralih menjadi demo **Replay Attack** (`#13 NONCE_MISMATCH`) dengan pesan jelas dari `client/src/errors.ts`.
   - Mendukung **Upload custom bundle JSON** hasil CLI lokal (`scripts/prove-recovery.mjs`).
3. **Panel Serangan Ditolak (7 Skenario Live ke Testnet RPC):**
   - Semua serangan disimulasikan langsung ke kontrak v2 di Stellar Testnet dan diterjemahkan oleh `client/src/errors.ts`:
     - Front-running (pubkey ML-DSA berbeda) -> `#10 ML_DSA_KEY_MISMATCH`
     - Replay (nonce salah / sudah terpakai) -> `#13 NONCE_MISMATCH`
     - Seed / akun lain -> `#9 ACCOUNT_MISMATCH`
     - Jaringan lain (Mainnet/network ID salah) -> `#11 NETWORK_MISMATCH`
     - Registry lain (contract ID salah) -> `#12 REGISTRY_MISMATCH`
     - Tanda tangan ML-DSA-44 palsu -> `ML_DSA_SIGNATURE_INVALID` (CAP-87 host crypto trap)
     - Seal Groth16 rusak -> `#2 INVALID_ZK_PROOF`
4. **Verifikasi Tanda Tangan ML-DSA-44 Pasca-Recovery (`verify_bound_signature`):**
   - Simulasi live terhadap akun tercatat `GDAYWOPTPQWBRBDPBPK5TO6I2XMJXJTMTNTUR5CB6SCVCPKOK3ZOIXAW` (yang sudah diikat secara nyata di ledger `6293375`):
     - Tanda tangan ML-DSA-44 valid -> **PASS** (CAP-87 host function).
     - Tanda tangan diubah 1 bit -> **REJECTED** (`ML_DSA_SIGNATURE_INVALID`).
5. **Transaksi Tercatat di Testnet (Selalu Tampil + Link Explorer):**
   - Menampilkan tabel kontrak dan transaksi tercatat permanen (`register_recovery` TX `2b7fc90c...`, `verify_bound_signature` TX `94860b85...`, deploy v2 TX `851e7531...`, deploy Verifier v3.2.0 TX `fffc7661...`) dengan tautan langsung ke Stellar Expert Testnet.
6. **Bikin Proof Sendiri (CLI) & Batasan Kejujuran:**
   - Perintah satu baris `node scripts/prove-recovery.mjs`, syarat lokal (Linux/WSL2, Docker, RAM 16 GB, ~6–7 menit), penjelasan SEP-5 (derivasi lokal di luar guest, cek saldo mainnet mengirim alamat `G...` publik ke Horizon), dan peringatan keras untuk tidak pernah memakai seed Mainnet asli.
   - Panel **Batasan Kejujuran**: lapisan wrap **Groth16/BN254 TIDAK tahan kuantum**, Stage 2 protokol Stellar belum live, dan kontrak ini adalah implementasi acuan (*reference implementation*).

---

## 3. Hasil Verifikasi & Polish

### A. Build & Unit Test
- `cargo test --offline`: **19/19 passed** (`ml-dsa-spike` 4/4, `pq-recovery-core` 3/3, `recovery-registry` 12/12).
- `node --test client/src/errors.test.ts`: **8/8 passed** (termasuk pemetaan `HostError: Error(Crypto, InvalidInput)` tanpa nama fungsi host di respons Soroban RPC).
- `node --test scripts/prove-recovery.test.mjs`: **5/5 passed**.
- `npm.cmd run build` (di `web/`): `tsc --noEmit && vite build` **sukses (0 error)**.

### B. Live Browser E2E (Stellar Testnet RPC)
Diperiksa langsung pada `http://127.0.0.1:4173` melalui browser headless dengan 0 console error dan 0 network error:
- Status on-chain bundle demo terbaca live: `onchain_nonce = 0 (UNSPENT · READY)`.
- **`Simulate on Testnet`** berhasil live (`LEDGER 6293685`, `37,154,252` CPU insns / `37.2%`, `1,111,988` stroops / `0.11120 XLM`, `2,328` write bytes; `nonce` tetap `0`).
- **7/7 skenario serangan** ditolak live oleh kontrak v2 di Testnet.
- **`verify_bound_signature`** pada `GDAYWOPT...`: valid lolos (`2,344,885` CPU insns, `12,949` stroops), tanda tangan termodifikasi ditolak live.
- Tombol `Submit for real` sengaja tidak ditekan sehingga `demo/testnet-demo-bundle.json` tetap di `nonce = 0`.

### C. Perbaikan Pasca-Inspeksi Screenshot
1. `client/src/errors.ts`: Soroban RPC meringkas trap CAP-87 menjadi `HostError: Error(Crypto, InvalidInput)` tanpa menyertakan string `verify_sig_ml_dsa_44`; pemetaan diperbaiki agar langsung mengembalikan `ML_DSA_SIGNATURE_INVALID` yang jelas di UI (dan diuji di `client/src/errors.test.ts`).
2. `web/src/styles.css`: Ditambahkan `min-width: 0; overflow: hidden` pada `.card` dan `overflow-wrap: anywhere` pada `.kv-val` agar alamat Stellar 56 karakter tidak melampaui lebar kartu pada layar sempit (800px).
