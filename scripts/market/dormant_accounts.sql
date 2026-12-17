-- Dormouse — Stellar Mainnet Dormant Account Market Sizing Query (Aggregates Only, v2)
--
-- Target table (verified via Hubble Data Dictionary & stellar/stellar-dbt-public):
--   `crypto-stellar.crypto_stellar_dbt.accounts_current`
--   - Official docs: https://developers.stellar.org/docs/data/analytics/hubble/data-catalog/data-dictionary/silver/accounts-current
--   - Model source:  https://github.com/stellar/stellar-dbt-public/blob/master/models/marts/ledger_current_state/accounts_current.sql
--   - Column docs:   https://github.com/stellar/stellar-dbt-public/blob/master/models/docs/marts/ledger_current_state/accounts_current.md
--
-- Findings verified by `scripts/market/diagnostics.sql`:
--   - `accounts_current` has 0 duplicate `account_id` rows (deduplication still enforced explicitly via QUALIFY).
--   - `balance` (FLOAT64) is native XLM only (non-XLM assets live in `trust_lines` / `trust_lines_current`).
--   - ~55.44B XLM resides in a single `master_weight = 0` account (SDF's 2019 burn account); primary counts
--     strictly cover live accounts with `master_weight > 0` (~47.53B XLM across ~10.52M accounts).
--   - `sequence_time` (TIMESTAMP) is never NULL in Hubble: unset/pre-Protocol-19 values are stored as
--     Unix epoch 0 (`1970-01-01 00:00:00 UTC`), and the earliest non-epoch value is 2022-06-08 (Protocol 19
--     Mainnet activation: 2022-06-08 15:00:00 UTC — https://stellar.org/blog/developers/protocol-19-upgrade-complete).
--   - `account_creation_date` (DATETIME) is `MIN(batch_run_date)` in `accounts_current.sql` (earliest batch on
--     which the account appears in Hubble history; accounts older than captured history get the earliest batch date).
--
-- Privacy: Aggregate outputs only — NO `account_id` / `G...` addresses are selected or returned.

WITH params AS (
  SELECT
    TIMESTAMP('1970-01-01 00:00:00 UTC') AS epoch0_utc,
    TIMESTAMP('2022-06-08 15:00:00 UTC') AS p19_utc
),

-- Explicit deduplication: strictly 1 latest row per account_id before filtering live accounts
dedup_latest AS (
  SELECT
    account_id,
    balance,
    master_weight,
    deleted,
    sequence_time,
    account_creation_date,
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

snapshot_meta AS (
  SELECT
    MAX(closed_at) AS snapshot_max_closed_at_utc,
    DATE(MAX(closed_at)) AS snapshot_date
  FROM dedup_live
),

primary_accounts AS (
  SELECT
    a.balance,
    a.sequence_time,
    TIMESTAMP(a.account_creation_date, 'UTC') AS account_creation_utc,
    m.snapshot_date,
    m.snapshot_max_closed_at_utc,
    TIMESTAMP(DATE_SUB(m.snapshot_date, INTERVAL 1 YEAR)) AS cutoff_1y_utc,
    TIMESTAMP(DATE_SUB(m.snapshot_date, INTERVAL 3 YEAR)) AS cutoff_3y_utc,
    p.epoch0_utc,
    p.p19_utc
  FROM dedup_live AS a
  CROSS JOIN snapshot_meta AS m
  CROSS JOIN params AS p
  WHERE a.master_weight > 0
),

primary_totals AS (
  SELECT
    ANY_VALUE(snapshot_date) AS snapshot_date,
    ANY_VALUE(snapshot_max_closed_at_utc) AS snapshot_max_closed_at_utc,
    COUNT(*) AS total_accounts,
    SUM(balance) AS total_xlm,
    COUNTIF(balance > 100) AS total_accounts_gt_100,
    SUM(IF(balance > 100, balance, 0)) AS total_xlm_gt_100
  FROM primary_accounts
),

locked_totals AS (
  SELECT
    m.snapshot_date,
    m.snapshot_max_closed_at_utc,
    COUNT(*) AS locked_accounts,
    COALESCE(SUM(a.balance), 0) AS locked_xlm,
    COUNTIF(a.balance > 100) AS locked_accounts_gt_100,
    COALESCE(SUM(IF(a.balance > 100, a.balance, 0)), 0) AS locked_xlm_gt_100
  FROM dedup_live AS a
  CROSS JOIN snapshot_meta AS m
  WHERE a.master_weight = 0
  GROUP BY m.snapshot_date, m.snapshot_max_closed_at_utc
),

-- Mutually exclusive partition (cohorts 1, 2, 4, 5) + cumulative subset (cohort 3)
primary_cohorts AS (
  -- 1. Active within last 1 year
  SELECT
    1 AS sort_order,
    'active_within_1y' AS cohort,
    TRUE AS included_in_partition_sum,
    COUNTIF(sequence_time >= cutoff_1y_utc) AS account_count,
    COALESCE(SUM(IF(sequence_time >= cutoff_1y_utc, balance, 0)), 0) AS total_xlm,
    COUNTIF(sequence_time >= cutoff_1y_utc AND balance > 100) AS accounts_gt_100_xlm,
    COALESCE(SUM(IF(sequence_time >= cutoff_1y_utc AND balance > 100, balance, 0)), 0) AS xlm_in_accounts_gt_100,
    'master_weight > 0 AND sequence_time >= snapshot_date - 1 year' AS definition
  FROM primary_accounts

  UNION ALL

  -- 2. No outgoing tx for > 1 year (since Protocol 19)
  SELECT
    2 AS sort_order,
    'no_outgoing_gt_1y' AS cohort,
    TRUE AS included_in_partition_sum,
    COUNTIF(sequence_time >= p19_utc AND sequence_time < cutoff_1y_utc),
    COALESCE(SUM(IF(sequence_time >= p19_utc AND sequence_time < cutoff_1y_utc, balance, 0)), 0),
    COUNTIF(sequence_time >= p19_utc AND sequence_time < cutoff_1y_utc AND balance > 100),
    COALESCE(SUM(IF(sequence_time >= p19_utc AND sequence_time < cutoff_1y_utc AND balance > 100, balance, 0)), 0),
    'master_weight > 0 AND Protocol 19 (2022-06-08 15:00 UTC) <= sequence_time < snapshot_date - 1 year'
  FROM primary_accounts

  UNION ALL

  -- 3. No outgoing tx for > 3 years (cumulative subset of cohort 2)
  SELECT
    3 AS sort_order,
    'no_outgoing_gt_3y' AS cohort,
    FALSE AS included_in_partition_sum,
    COUNTIF(sequence_time >= p19_utc AND sequence_time < cutoff_3y_utc),
    COALESCE(SUM(IF(sequence_time >= p19_utc AND sequence_time < cutoff_3y_utc, balance, 0)), 0),
    COUNTIF(sequence_time >= p19_utc AND sequence_time < cutoff_3y_utc AND balance > 100),
    COALESCE(SUM(IF(sequence_time >= p19_utc AND sequence_time < cutoff_3y_utc AND balance > 100, balance, 0)), 0),
    'Cumulative subset of no_outgoing_gt_1y: Protocol 19 <= sequence_time < snapshot_date - 3 years'
  FROM primary_accounts

  UNION ALL

  -- 4. No recorded outgoing tx since Protocol 19 (>= 4.5 years dormant)
  SELECT
    4 AS sort_order,
    'no_outgoing_since_p19' AS cohort,
    TRUE AS included_in_partition_sum,
    COUNTIF((sequence_time IS NULL OR sequence_time < p19_utc) AND account_creation_utc < p19_utc),
    COALESCE(SUM(IF((sequence_time IS NULL OR sequence_time < p19_utc) AND account_creation_utc < p19_utc, balance, 0)), 0),
    COUNTIF((sequence_time IS NULL OR sequence_time < p19_utc) AND account_creation_utc < p19_utc AND balance > 100),
    COALESCE(SUM(IF((sequence_time IS NULL OR sequence_time < p19_utc) AND account_creation_utc < p19_utc AND balance > 100, balance, 0)), 0),
    'master_weight > 0 AND sequence_time = 1970-01-01 (or < P19) AND account_creation_date < 2022-06-08 15:00 UTC (no outgoing tx >= 4.5 years)'
  FROM primary_accounts

  UNION ALL

  -- 5. Never sent an outgoing tx, created on/after Protocol 19 (NOT long-term dormant)
  SELECT
    5 AS sort_order,
    'never_sent_created_after_p19' AS cohort,
    TRUE AS included_in_partition_sum,
    COUNTIF((sequence_time IS NULL OR sequence_time < p19_utc) AND account_creation_utc >= p19_utc),
    COALESCE(SUM(IF((sequence_time IS NULL OR sequence_time < p19_utc) AND account_creation_utc >= p19_utc, balance, 0)), 0),
    COUNTIF((sequence_time IS NULL OR sequence_time < p19_utc) AND account_creation_utc >= p19_utc AND balance > 100),
    COALESCE(SUM(IF((sequence_time IS NULL OR sequence_time < p19_utc) AND account_creation_utc >= p19_utc AND balance > 100, balance, 0)), 0),
    'master_weight > 0 AND sequence_time = 1970-01-01 (or < P19) AND account_creation_date >= 2022-06-08 15:00 UTC (never sent outgoing tx; do not classify as long-term dormant)'
  FROM primary_accounts
),

partition_sum AS (
  SELECT
    SUM(account_count) AS sum_accounts,
    SUM(total_xlm) AS sum_xlm,
    SUM(accounts_gt_100_xlm) AS sum_accounts_gt_100,
    SUM(xlm_in_accounts_gt_100) AS sum_xlm_gt_100
  FROM primary_cohorts
  WHERE included_in_partition_sum IS TRUE
),

final_rows AS (
  -- Cohorts 1..5
  SELECT
    c.sort_order,
    t.snapshot_date,
    t.snapshot_max_closed_at_utc,
    c.cohort,
    c.included_in_partition_sum,
    c.account_count,
    ROUND(c.total_xlm, 2) AS total_xlm,
    c.accounts_gt_100_xlm,
    ROUND(c.xlm_in_accounts_gt_100, 2) AS xlm_in_accounts_gt_100,
    ROUND(SAFE_DIVIDE(c.account_count, t.total_accounts) * 100, 2) AS pct_of_primary_accounts,
    ROUND(SAFE_DIVIDE(c.total_xlm, t.total_xlm) * 100, 2) AS pct_of_primary_xlm,
    CAST(NULL AS INT64) AS diff_accounts_vs_total,
    CAST(NULL AS FLOAT64) AS diff_xlm_vs_total,
    c.definition
  FROM primary_cohorts AS c
  CROSS JOIN primary_totals AS t

  UNION ALL

  -- Row 6: Ground-truth total for all live master_weight > 0 accounts
  SELECT
    6 AS sort_order,
    t.snapshot_date,
    t.snapshot_max_closed_at_utc,
    'total_master_weight_gt_0' AS cohort,
    FALSE AS included_in_partition_sum,
    t.total_accounts,
    ROUND(t.total_xlm, 2),
    t.total_accounts_gt_100,
    ROUND(t.total_xlm_gt_100, 2),
    100.00,
    100.00,
    CAST(NULL AS INT64),
    CAST(NULL AS FLOAT64),
    'Ground-truth total: all live deduplicated accounts with master_weight > 0 (XLM only; excludes trust_lines and master_weight = 0)'
  FROM primary_totals AS t

  UNION ALL

  -- Row 7: Reconciliation check (sum of mutually exclusive cohorts 1+2+4+5 vs total_master_weight_gt_0)
  SELECT
    7 AS sort_order,
    t.snapshot_date,
    t.snapshot_max_closed_at_utc,
    'reconciliation_check_partition_sum' AS cohort,
    FALSE AS included_in_partition_sum,
    p.sum_accounts,
    ROUND(p.sum_xlm, 2),
    p.sum_accounts_gt_100,
    ROUND(p.sum_xlm_gt_100, 2),
    ROUND(SAFE_DIVIDE(p.sum_accounts, t.total_accounts) * 100, 2),
    ROUND(SAFE_DIVIDE(p.sum_xlm, t.total_xlm) * 100, 2),
    p.sum_accounts - t.total_accounts AS diff_accounts_vs_total,
    ROUND(p.sum_xlm - t.total_xlm, 2) AS diff_xlm_vs_total,
    CASE
      WHEN p.sum_accounts = t.total_accounts AND ROUND(ABS(p.sum_xlm - t.total_xlm), 2) <= 0.01
        THEN 'OK: sum(cohorts 1+2+4+5) == total_master_weight_gt_0 (within <= 0.01 XLM float rounding tolerance)'
      ELSE 'MISMATCH: inspect diff_accounts_vs_total and diff_xlm_vs_total'
    END AS definition
  FROM partition_sum AS p
  CROSS JOIN primary_totals AS t

  UNION ALL

  -- Row 8: Excluded context row (master_weight = 0 locked/burn accounts)
  SELECT
    8 AS sort_order,
    l.snapshot_date,
    l.snapshot_max_closed_at_utc,
    'excluded_master_weight_eq_0_locked' AS cohort,
    FALSE AS included_in_partition_sum,
    l.locked_accounts,
    ROUND(l.locked_xlm, 2),
    l.locked_accounts_gt_100,
    ROUND(l.locked_xlm_gt_100, 2),
    CAST(NULL AS FLOAT64),
    CAST(NULL AS FLOAT64),
    CAST(NULL AS INT64),
    CAST(NULL AS FLOAT64),
    'Excluded from primary counts: live accounts with master_weight = 0 (includes SDF 2019 ~55.44B XLM burn address and locked issuers/multisigs)'
  FROM locked_totals AS l
)

SELECT
  snapshot_date,
  snapshot_max_closed_at_utc,
  cohort,
  included_in_partition_sum,
  account_count,
  total_xlm,
  accounts_gt_100_xlm,
  xlm_in_accounts_gt_100,
  pct_of_primary_accounts,
  pct_of_primary_xlm,
  diff_accounts_vs_total,
  diff_xlm_vs_total,
  definition
FROM final_rows
ORDER BY sort_order;
