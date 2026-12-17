-- Dormouse — Hubble BigQuery Diagnostics for `accounts_current` (Step A)
--
-- Purpose:
--   Diagnose two anomalies observed in the first run of `dormant_accounts.sql`:
--   1. Why total XLM across groups was ~104.6B vs ~50B circulating/active supply
--      (checks duplicate rows per `account_id` AND checks `master_weight = 0` locked/burn accounts,
--      such as Stellar's 2019 ~55B XLM burn address `GALAXYVOID...` which has `master_weight = 0`).
--   2. Why `sequence_time IS NULL` returned 0 while `dormant_gt_5y` had ~8.1M accounts
--      (checks exact BigQuery data type, MIN/MAX, NULL count, epoch-0 `1970-01-01 00:00:00 UTC` count,
--      and count strictly before Protocol 19 Mainnet activation on 2022-06-08 15:00:00 UTC).
--
-- Verified primary references:
--   - Hubble Silver `accounts_current`:
--     https://developers.stellar.org/docs/data/analytics/hubble/data-catalog/data-dictionary/silver/accounts-current
--   - Hubble Bronze `accounts` (`sequence_time` = TIMESTAMP):
--     https://developers.stellar.org/docs/data/analytics/hubble/data-catalog/data-dictionary/bronze/accounts
--   - Protocol 19 Mainnet activation (June 8, 2022, 15:00 UTC):
--     https://stellar.org/blog/developers/protocol-19-upgrade-complete
--
-- Privacy: Aggregate diagnostics only (no `account_id` addresses are returned).

WITH schema_info AS (
  SELECT
    ANY_VALUE(data_type) AS sequence_time_data_type,
    ANY_VALUE(is_nullable) AS sequence_time_is_nullable
  FROM `crypto-stellar.crypto_stellar_dbt`.INFORMATION_SCHEMA.COLUMNS
  WHERE table_name = 'accounts_current'
    AND column_name = 'sequence_time'
),

raw_stats AS (
  SELECT
    COUNT(*) AS raw_rows_all_incl_deleted,
    COUNTIF(deleted IS FALSE) AS raw_rows_live,
    COUNT(DISTINCT IF(deleted IS FALSE, account_id, NULL)) AS distinct_accounts_live,
    SUM(IF(deleted IS FALSE, balance, 0)) AS raw_sum_xlm_all_live,
    MAX(IF(deleted IS FALSE, closed_at, NULL)) AS snapshot_max_closed_at_utc
  FROM `crypto-stellar.crypto_stellar_dbt.accounts_current`
),

-- Explicit deduplication: strictly 1 latest row per account_id, then keep live accounts only
dedup_latest AS (
  SELECT
    account_id,
    balance,
    master_weight,
    deleted,
    sequence_time,
    closed_at,
    last_modified_ledger
  FROM `crypto-stellar.crypto_stellar_dbt.accounts_current`
  QUALIFY ROW_NUMBER() OVER (
    PARTITION BY account_id
    ORDER BY closed_at DESC, last_modified_ledger DESC
  ) = 1
),

dedup_live AS (
  SELECT *
  FROM dedup_latest
  WHERE deleted IS FALSE
),

dedup_stats AS (
  SELECT
    COUNT(*) AS dedup_live_accounts,
    COUNTIF(master_weight > 0) AS dedup_accounts_master_gt_0,
    COUNTIF(master_weight = 0) AS dedup_accounts_master_eq_0,
    SUM(balance) AS dedup_sum_xlm_all_live,
    SUM(IF(master_weight > 0, balance, 0)) AS dedup_sum_xlm_master_gt_0,
    SUM(IF(master_weight = 0, balance, 0)) AS dedup_sum_xlm_master_eq_0,
    MAX(IF(master_weight = 0, balance, 0)) AS max_single_locked_account_xlm,
    -- sequence_time distribution on deduplicated live accounts
    MIN(sequence_time) AS seq_time_min_raw,
    MIN(IF(sequence_time > TIMESTAMP('1970-01-01 00:00:00 UTC'), sequence_time, NULL)) AS seq_time_min_gt_epoch0,
    MAX(sequence_time) AS seq_time_max,
    COUNTIF(sequence_time IS NULL) AS seq_time_null_count,
    COUNTIF(sequence_time = TIMESTAMP('1970-01-01 00:00:00 UTC')) AS seq_time_epoch0_count,
    COUNTIF(
      sequence_time IS NOT NULL
      AND sequence_time < TIMESTAMP('2022-06-08 15:00:00 UTC')
    ) AS seq_time_lt_p19_count_incl_epoch0,
    COUNTIF(
      sequence_time > TIMESTAMP('1970-01-01 00:00:00 UTC')
      AND sequence_time < TIMESTAMP('2022-06-08 15:00:00 UTC')
    ) AS seq_time_between_epoch0_and_p19_count,
    COUNTIF(sequence_time >= TIMESTAMP('2022-06-08 15:00:00 UTC')) AS seq_time_gte_p19_count
  FROM dedup_live
),

combined AS (
  SELECT *
  FROM schema_info
  CROSS JOIN raw_stats
  CROSS JOIN dedup_stats
)

SELECT
  row_item.section,
  row_item.metric,
  row_item.value
FROM combined,
UNNEST([
  STRUCT('1_table' AS section, 'table_name' AS metric, 'crypto-stellar.crypto_stellar_dbt.accounts_current' AS value),
  STRUCT('1_table', 'snapshot_max_closed_at_utc', CAST(snapshot_max_closed_at_utc AS STRING)),
  STRUCT('1_table', 'sequence_time_data_type', COALESCE(sequence_time_data_type, 'UNKNOWN')),
  STRUCT('1_table', 'sequence_time_is_nullable', COALESCE(sequence_time_is_nullable, 'UNKNOWN')),

  STRUCT('2_dedup', 'raw_rows_all_incl_deleted', CAST(raw_rows_all_incl_deleted AS STRING)),
  STRUCT('2_dedup', 'raw_rows_live (deleted IS FALSE)', CAST(raw_rows_live AS STRING)),
  STRUCT('2_dedup', 'distinct_accounts_live', CAST(distinct_accounts_live AS STRING)),
  STRUCT('2_dedup', 'duplicate_live_rows', CAST(raw_rows_live - distinct_accounts_live AS STRING)),
  STRUCT('2_dedup', 'dedup_live_accounts (latest row per account, live)', CAST(dedup_live_accounts AS STRING)),

  STRUCT('3_supply_xlm', 'raw_sum_xlm_all_live', CAST(ROUND(raw_sum_xlm_all_live, 2) AS STRING)),
  STRUCT('3_supply_xlm', 'dedup_sum_xlm_all_live', CAST(ROUND(dedup_sum_xlm_all_live, 2) AS STRING)),
  STRUCT('3_supply_xlm', 'dedup_sum_xlm_master_gt_0', CAST(ROUND(dedup_sum_xlm_master_gt_0, 2) AS STRING)),
  STRUCT('3_supply_xlm', 'dedup_sum_xlm_master_eq_0 (locked/burn)', CAST(ROUND(dedup_sum_xlm_master_eq_0, 2) AS STRING)),
  STRUCT('3_supply_xlm', 'max_single_locked_account_xlm (burn check)', CAST(ROUND(max_single_locked_account_xlm, 2) AS STRING)),
  STRUCT('3_supply_xlm', 'dedup_accounts_master_gt_0', CAST(dedup_accounts_master_gt_0 AS STRING)),
  STRUCT('3_supply_xlm', 'dedup_accounts_master_eq_0', CAST(dedup_accounts_master_eq_0 AS STRING)),

  STRUCT('4_sequence_time', 'protocol_19_mainnet_activation_utc', '2022-06-08 15:00:00 UTC'),
  STRUCT('4_sequence_time', 'seq_time_min_raw', COALESCE(CAST(seq_time_min_raw AS STRING), 'NULL')),
  STRUCT('4_sequence_time', 'seq_time_min_gt_epoch0', COALESCE(CAST(seq_time_min_gt_epoch0 AS STRING), 'NULL')),
  STRUCT('4_sequence_time', 'seq_time_max', COALESCE(CAST(seq_time_max AS STRING), 'NULL')),
  STRUCT('4_sequence_time', 'seq_time_null_count', CAST(seq_time_null_count AS STRING)),
  STRUCT('4_sequence_time', 'seq_time_epoch0_count (1970-01-01)', CAST(seq_time_epoch0_count AS STRING)),
  STRUCT('4_sequence_time', 'seq_time_lt_p19_count_incl_epoch0', CAST(seq_time_lt_p19_count_incl_epoch0 AS STRING)),
  STRUCT('4_sequence_time', 'seq_time_between_epoch0_and_p19_count', CAST(seq_time_between_epoch0_and_p19_count AS STRING)),
  STRUCT('4_sequence_time', 'seq_time_gte_p19_count', CAST(seq_time_gte_p19_count AS STRING))
]) AS row_item;
