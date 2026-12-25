# Stellar Dormant Account Market Sizing (Hubble BigQuery)

This directory contains the reproducible BigQuery SQL queries used to measure the scale of inactive classic Stellar accounts (`G...`) on Stellar Mainnet using SDF's public **Hubble** dataset (`crypto-stellar`).

- **Main query:** [`dormant_accounts.sql`](./dormant_accounts.sql)
- **Diagnostics query:** [`diagnostics.sql`](./diagnostics.sql)
- **Recorded snapshot CSV:** [`docs/market/dormant-snapshot-2026-12-17.csv`](../../docs/market/dormant-snapshot-2026-12-17.csv) (`2026-12-17 16:49:58 UTC`)
- **Primary table:** `` `crypto-stellar.crypto_stellar_dbt.accounts_current` ``
- **Official Hubble references:**
  - [Silver: `accounts_current`](https://developers.stellar.org/docs/data/analytics/hubble/data-catalog/data-dictionary/silver/accounts-current)
  - [Bronze: `accounts` column dictionary](https://developers.stellar.org/docs/data/analytics/hubble/data-catalog/data-dictionary/bronze/accounts)
  - [`stellar-dbt-public` `accounts_current.sql`](https://github.com/stellar/stellar-dbt-public/blob/master/models/marts/ledger_current_state/accounts_current.sql)
  - [Protocol 19 Mainnet activation (June 8, 2022, 15:00 UTC)](https://stellar.org/blog/developers/protocol-19-upgrade-complete)
- **Privacy:** Both queries output **aggregates only** — no `account_id` / `G...` addresses are selected or exported.

---

## How to Run in BigQuery Sandbox (Free Tier)

You do not need a billing card to run these queries in **Google Cloud BigQuery Sandbox** (includes 1 TB/month of free query processing; scanning `accounts_current` processes only a few hundred MB):

1. Open [Google Cloud BigQuery Console](https://console.cloud.google.com/bigquery) and select or create a free Sandbox project.
2. *(Optional)* Pin the public Hubble project: in the Explorer panel click **+ Add** → **Star a project by name** → enter `crypto-stellar` → **Star**.
3. Click **+ SQL query**, paste the full contents of [`dormant_accounts.sql`](./dormant_accounts.sql), and click **Run**.
4. Export the result table as CSV: click **Save results** → **CSV (local file)**.

---

## Metric & Cohort Definitions

All counts explicitly deduplicate to 1 latest row per `account_id` (`QUALIFY ROW_NUMBER() OVER (PARTITION BY account_id ORDER BY closed_at DESC, last_modified_ledger DESC) = 1`), exclude deleted accounts (`WHERE deleted IS FALSE`), and sum native **XLM** balances (`balance` is already stored in XLM, not stroops). Primary counts strictly cover **`master_weight > 0`**.

| Cohort | Included in Partition Sum? | Definition |
|---|---|---|
| `active_within_1y` | Yes | `master_weight > 0` and `sequence_time >= snapshot_date - 1 year`. |
| `no_outgoing_gt_1y` | Yes | `master_weight > 0` and `2022-06-08 15:00 UTC <= sequence_time < snapshot_date - 1 year`. |
| `no_outgoing_gt_3y` | No *(cumulative subset of `no_outgoing_gt_1y`)* | `master_weight > 0` and `2022-06-08 15:00 UTC <= sequence_time < snapshot_date - 3 years`. |
| `no_outgoing_since_p19` | Yes | `master_weight > 0`, `sequence_time = 1970-01-01 00:00:00 UTC` (or `< P19`), and `account_creation_date < 2022-06-08 15:00 UTC` — no recorded transaction as a transaction source since Protocol 19 (≥ 4.5 years). |
| `never_sent_created_after_p19` | Yes | `master_weight > 0`, `sequence_time = 1970-01-01 00:00:00 UTC` (or `< P19`), and `account_creation_date >= 2022-06-08 15:00 UTC` — created after Protocol 19 and never used as a transaction source; **not counted as long-term dormant**. |
| `total_master_weight_gt_0` | — | Ground-truth total across all live deduplicated `master_weight > 0` accounts. |
| `reconciliation_check_partition_sum` | — | Sum of the 4 mutually exclusive cohorts (`active_within_1y` + `no_outgoing_gt_1y` + `no_outgoing_since_p19` + `never_sent_created_after_p19`) reconciled against `total_master_weight_gt_0` (differences `<= 0.01 XLM` pass as `OK` due to `FLOAT64` rounding). |
| `excluded_master_weight_eq_0_locked` | — | Excluded from primary counts: live accounts with `master_weight = 0` (includes SDF's 2019 ~55.44B XLM burn address and locked issuers/multisigs). |

Each cohort also reports `accounts_gt_100_xlm` and `xlm_in_accounts_gt_100` to separate non-dust accounts (`balance > 100 XLM`) from dust/spam accounts.

---

## Note on `dormant-snapshot-2026-12-17.csv` Reconciliation Label

In the archived raw snapshot [`docs/market/dormant-snapshot-2026-12-17.csv`](../../docs/market/dormant-snapshot-2026-12-17.csv) (saved verbatim as exported from BigQuery before widening the float tolerance), row 7 (`reconciliation_check_partition_sum`) shows `diff_accounts_vs_total = 0` and `diff_xlm_vs_total = 0.01` with a `MISMATCH` label because the earlier SQL check used strict `< 0.01` instead of `<= 0.01`. That `0.01 XLM` difference across `47,531,386,129.45 XLM` (`10,523,149` rows) is purely IEEE-754 `FLOAT64` summation rounding (`2e-13` relative error). [`dormant_accounts.sql`](./dormant_accounts.sql) has been updated to treat `ROUND(ABS(diff), 2) <= 0.01` as `OK`.

---

## Live Address Checker Rules (Web Demo)

The web demo's read-only **Dormancy & Recovery Checker** (the `ⓘ` button) applies the cohorts above to one public Mainnet `G...` address through public Horizon (`GET https://horizon.stellar.org/accounts/{G}`). A separate Testnet tab reads `get_binding_by_g` and `get_nonce` from Registry v2.

- **Inactivity uses `sequence_time`**, never `last_modified_time`, which also changes on incoming payments.
- **When `sequence_time` is missing or `"0"`:** the approximate creation ledger is `BigInt(sequence) >> 32n`, compared with the first Protocol 19 Mainnet ledger [`41232715`](https://stellar.expert/explorer/public/ledger/41232715) (closed `2022-06-08 15:00:07 UTC`; the ledger before it, [`41232714`](https://stellar.expert/explorer/public/ledger/41232714), still ran Protocol 18). `bump_sequence` can shift this value. `/operations?order=asc` is not used, because public Horizon does not keep full operation history.
- **Privacy:** the web CSP `connect-src` includes `https://horizon.stellar.org` only for this lookup. Secret keys (`S...`) and recovery phrases are blocked locally before any request is sent.

## Honest Limitations & Caveats

1. **Upper bound — `sequence_time` only tracks transaction source activity:**
   - `sequence_time` updates only when an account is used as a **transaction source** (or executes `Bump Sequence`). An account can remain actively used as an **operation source** (for example, submitted via a channel account) or as a **signer** on another account without ever updating its own `sequence_time`.
2. **Inactive ≠ lost:**
   - Having no recorded outgoing transaction since Protocol 19 (or >1y / >3y) does **not** prove an account is lost or abandoned. Many high-balance inactive accounts are deliberate cold storage, custodial reserves, or long-term holdings. Always describe these counts as *"accounts that have not been used as a transaction source since ..."*, never *"lost accounts"*.
3. **Epoch-0 (`1970-01-01`) storage in Hubble & Protocol 19:**
   - Diagnostics (`diagnostics.sql`) confirmed that `sequence_time` is never `NULL` in `accounts_current`: unset/pre-Protocol-19 values are stored as Unix epoch 0 (`1970-01-01 00:00:00 UTC`), and the earliest non-epoch value is `2022-06-08` (Protocol 19 activation). We therefore split epoch-0 accounts using `account_creation_date` (`MIN(batch_run_date)`) at `2022-06-08 15:00 UTC` so post-Protocol-19 never-sent accounts (`never_sent_created_after_p19`) are never inflated into long-term dormancy.
4. **XLM only — non-XLM assets excluded:**
   - `accounts_current.balance` reports native **XLM** only. Issued assets (USDC, EURC, tokenized RWAs, etc.) live in `trust_lines` / `trust_lines_current`, and Soroban SEP-41 tokens live in contract state; none are counted here.
5. **Nightly snapshot lag:**
   - `accounts_current` is updated nightly and does not include intraday ledger state changes.
