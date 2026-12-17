# Stellar Dormant Account Market Sizing (Hubble BigQuery)

This directory contains the reproducible BigQuery SQL query used to measure the scale of inactive classic Stellar accounts (`G...`) on Stellar Mainnet using SDF's public **Hubble** dataset (`crypto-stellar`).

- **Query file:** [`dormant_accounts.sql`](./dormant_accounts.sql)
- **Primary table:** `` `crypto-stellar.crypto_stellar_dbt.accounts_current` ``
- **Official Hubble references:**
  - [Silver: `accounts_current`](https://developers.stellar.org/docs/data/analytics/hubble/data-catalog/data-dictionary/silver/accounts-current)
  - [Bronze: `accounts` column dictionary](https://developers.stellar.org/docs/data/analytics/hubble/data-catalog/data-dictionary/bronze/accounts)
  - [`stellar-dbt-public` model SQL](https://github.com/stellar/stellar-dbt-public/blob/master/models/marts/ledger_current_state/accounts_current.sql)
- **Privacy:** The query outputs **aggregates only** — no `account_id` / `G...` addresses are selected or exported.

---

## How to Run in BigQuery Sandbox (Free Tier)

You do not need a billing card to run this query in **Google Cloud BigQuery Sandbox** (includes 1 TB/month of free query processing; scanning `accounts_current` processes only a few hundred MB):

1. Open [Google Cloud BigQuery Console](https://console.cloud.google.com/bigquery) and select or create a free Sandbox project.
2. *(Optional)* Pin the public Hubble project: in the Explorer panel click **+ Add** → **Star a project by name** → enter `crypto-stellar` → **Star**.
3. Click **+ SQL query**, paste the full contents of [`dormant_accounts.sql`](./dormant_accounts.sql), and check the validator estimate in the top-right corner (should be well under 1 GB).
4. Click **Run**.
5. Export the result table as CSV: click **Save results** → **CSV (local file)** and save it as:
   ```text
   docs/market/dormant-snapshot-YYYY-MM-DD.csv
   ```
   (using the `snapshot_date` returned in column 1).

> **Quick schema verification (optional):** If you want to inspect the exact live BigQuery column types of `accounts_current` before running, execute:
> ```sql
> SELECT column_name, data_type, is_nullable
> FROM `crypto-stellar.crypto_stellar_dbt`.INFORMATION_SCHEMA.COLUMNS
> WHERE table_name = 'accounts_current'
> ORDER BY ordinal_position;
> ```
> *(Note: If your environment mirrors `accounts_current` from raw Parquet where `sequence_time` is stored as `INT64` Unix seconds instead of `TIMESTAMP`, wrap `sequence_time` with `TIMESTAMP_SECONDS(sequence_time)`.)*

---

## Metric & Cohort Definitions

All counts exclude deleted accounts (`WHERE deleted IS FALSE`) and sum native **XLM** balances (`balance` is already stored in XLM, not stroops).

### Key Status Split (`key_status`)
- **`master_weight_gt_0_primary` (Primary count):** Accounts whose master Ed25519 key still has non-zero signing weight (`master_weight > 0`). These are the classic accounts directly relevant to Dormouse's Ed25519 seed-preimage recovery path.
- **`master_weight_eq_0_locked` (Separated out):** Accounts with `master_weight = 0`. Setting `master_weight = 0` disables the master Ed25519 key — typically either permanently locked accounts (e.g., locked asset issuers) or multisig/custodial accounts controlled exclusively by secondary signers. They are excluded from the primary counts and reported in their own rows for transparency.

### Dormancy Cohorts (`cohort`)
Dormancy is measured using **`sequence_time`** (the last time the account touched its sequence number via an outgoing transaction or `Bump Sequence`), **not** `last_modified_ledger` (which also changes when an account passively receives incoming payments or sponsorships).

| Cohort | Definition |
|---|---|
| `all_live_accounts` | All non-deleted accounts in the given `key_status` group. |
| `active_within_1y` | `sequence_time IS NOT NULL` and within the last 1 calendar year before `snapshot_date`. |
| `dormant_gt_1y` | Cumulative: `sequence_time IS NOT NULL` and older than 1 calendar year before `snapshot_date`. |
| `dormant_gt_3y` | Cumulative: `sequence_time IS NOT NULL` and older than 3 calendar years before `snapshot_date`. |
| `dormant_gt_5y` | Cumulative: `sequence_time IS NOT NULL` and older than 5 calendar years before `snapshot_date`. |
| `sequence_time_null_all` | Separate group: all live accounts where `sequence_time IS NULL` (see honest explanation below). |
| `sequence_time_null_created_gt_1y` / `_gt_3y` / `_gt_5y` | Diagnostic subsets of `sequence_time IS NULL` segmented by `account_creation_date` (from `accounts_current`) so reviewers can distinguish newly funded receive-only accounts from multi-year untouched accounts. |

---

## Honest Limitations & Caveats

1. **What `sequence_time IS NULL` actually means (Protocol 19 caveat):**
   - Stellar Core introduced `seqTime` (`AccountEntryExtensionV3`) in **Protocol 19 (June 2022)** via CAP-21. When `seqTime = 0` on-chain, `stellar-etl` (`zero.IntFrom(0)`) exports `sequence_time` as `NULL`.
   - Therefore, `sequence_time IS NULL` combines **two distinct cases**:
     1. Accounts that have **never** submitted an outgoing transaction or `Bump Sequence` (including newly created or receive-only accounts), **and**
     2. Accounts created before Protocol 19 that have **not touched their sequence number since June 2022** (even if they were active years earlier).
   - For the same reason, `dormant_gt_5y` (requiring `sequence_time IS NOT NULL` and >5 years old) will be **0 until June 2027**; accounts genuinely untouched for >5 years appear inside `sequence_time_null_created_gt_5y`.
2. **Inactive ≠ lost:**
   - Having no outgoing transaction for 1, 3, or 5+ years does **not** prove an account is lost or abandoned. Many long-inactive accounts with significant XLM balances are deliberate **cold storage**, institutional reserves, or long-term holders. Always describe these figures as *"accounts with no outgoing transaction since ..."*, never as *"lost accounts"*.
3. **XLM only — non-XLM assets are excluded:**
   - The `accounts_current.balance` column records native **XLM** only. Issued assets (e.g., USDC, EURC, tokenized RWAs) live in `trust_lines` / `trust_lines_current`, and Soroban SEP-41 token balances live in `contract_data_current`; none of those are included in `total_xlm`.
4. **Nightly snapshot lag:**
   - Per Hubble documentation, `accounts_current` is updated nightly and does not include intraday ledger state changes. The exact cutoff is recorded in `snapshot_date` and `snapshot_max_closed_at_utc`.
5. **`master_weight = 0` nuance:**
   - Separating `master_weight = 0` avoids counting locked issuers or master-disabled multisigs as standard master-key dormant accounts, though some `master_weight > 0` accounts may also have additional signers or high thresholds configured in `account_signers_current`.
