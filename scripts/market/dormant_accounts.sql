-- Dormouse — Stellar Mainnet Dormant Account Market Sizing Query (Aggregates Only)
--
-- Target dataset / table (verified against Stellar Hubble Data Dictionary & stellar-dbt-public):
--   `crypto-stellar.crypto_stellar_dbt.accounts_current`
--   - Official docs: https://developers.stellar.org/docs/data/analytics/hubble/data-catalog/data-dictionary/silver/accounts-current
--   - Column schema: https://developers.stellar.org/docs/data/analytics/hubble/data-catalog/data-dictionary/bronze/accounts
--   - Model source:  https://github.com/stellar/stellar-dbt-public/blob/master/models/marts/ledger_current_state/accounts_current.sql
--
-- Key schema facts verified from Hubble documentation & stellar-etl:
--   - `deleted` (BOOL): accounts_current includes both live and deleted accounts -> filter `deleted IS FALSE`.
--   - `balance` (FLOAT64): native XLM balance already expressed in XLM (NOT stroops).
--     Non-XLM assets (USDC, tokenized RWAs, etc.) live in `trust_lines` / `trust_lines_current` and are NOT counted here.
--   - `master_weight` (INT64, 0..255): `0` means the master Ed25519 key has zero signing weight (locked master key;
--     may still be controlled by secondary signers). Separated from primary `master_weight > 0` counts.
--   - `sequence_time` (TIMESTAMP, nullable): last time the account touched its sequence number (outgoing tx or
--     Bump Sequence). Used instead of `last_modified_ledger`, which also changes on incoming payments/sponsorships.
--   - `sequence_time IS NULL`: counted in a separate group. In Stellar Core, `seqTime` (AccountEntryExtensionV3)
--     was introduced in Protocol 19 (June 2022), so NULL means EITHER the account has never submitted an outgoing
--     transaction / Bump Sequence OR it has not touched its sequence number since before Protocol 19.
--   - Privacy: NO account addresses (`account_id`) are returned — aggregate totals only.

WITH snapshot_meta AS (
  SELECT
    MAX(closed_at) AS snapshot_max_closed_at_utc,
    DATE(MAX(closed_at)) AS snapshot_date
  FROM `crypto-stellar.crypto_stellar_dbt.accounts_current`
  WHERE deleted IS FALSE
),

live_accounts AS (
  SELECT
    CASE
      WHEN master_weight = 0 THEN 'master_weight_eq_0_locked'
      ELSE 'master_weight_gt_0_primary'
    END AS key_status,
    balance,
    sequence_time,
    account_creation_date,
    m.snapshot_date,
    m.snapshot_max_closed_at_utc,
    TIMESTAMP(DATE_SUB(m.snapshot_date, INTERVAL 1 YEAR)) AS cutoff_1y_utc,
    TIMESTAMP(DATE_SUB(m.snapshot_date, INTERVAL 3 YEAR)) AS cutoff_3y_utc,
    TIMESTAMP(DATE_SUB(m.snapshot_date, INTERVAL 5 YEAR)) AS cutoff_5y_utc,
    DATE_SUB(m.snapshot_date, INTERVAL 1 YEAR) AS cutoff_1y_date,
    DATE_SUB(m.snapshot_date, INTERVAL 3 YEAR) AS cutoff_3y_date,
    DATE_SUB(m.snapshot_date, INTERVAL 5 YEAR) AS cutoff_5y_date
  FROM `crypto-stellar.crypto_stellar_dbt.accounts_current`
  CROSS JOIN snapshot_meta AS m
  WHERE deleted IS FALSE
),

group_totals AS (
  SELECT
    key_status,
    COUNT(*) AS group_accounts,
    SUM(balance) AS group_xlm
  FROM live_accounts
  GROUP BY key_status
),

cohorts AS (
  -- 1. Total live (non-deleted) accounts in each key_status group
  SELECT
    1 AS sort_order,
    key_status,
    'all_live_accounts' AS cohort,
    'All non-deleted accounts in this key_status group (XLM balance only)' AS definition,
    ANY_VALUE(snapshot_date) AS snapshot_date,
    ANY_VALUE(snapshot_max_closed_at_utc) AS snapshot_max_closed_at_utc,
    COUNT(*) AS account_count,
    SUM(balance) AS total_xlm
  FROM live_accounts
  GROUP BY key_status

  UNION ALL

  -- 2. Active within last 1 year (sequence_time non-NULL and >= 1y cutoff)
  SELECT
    2 AS sort_order,
    key_status,
    'active_within_1y' AS cohort,
    'sequence_time IS NOT NULL AND sequence_time >= snapshot_date - 1 year' AS definition,
    ANY_VALUE(snapshot_date),
    ANY_VALUE(snapshot_max_closed_at_utc),
    COUNTIF(sequence_time IS NOT NULL AND sequence_time >= cutoff_1y_utc),
    COALESCE(SUM(IF(sequence_time IS NOT NULL AND sequence_time >= cutoff_1y_utc, balance, 0)), 0)
  FROM live_accounts
  GROUP BY key_status

  UNION ALL

  -- 3. Cumulative dormant > 1 year (known sequence_time older than 1 year)
  SELECT
    3 AS sort_order,
    key_status,
    'dormant_gt_1y' AS cohort,
    'sequence_time IS NOT NULL AND sequence_time < snapshot_date - 1 year (cumulative)' AS definition,
    ANY_VALUE(snapshot_date),
    ANY_VALUE(snapshot_max_closed_at_utc),
    COUNTIF(sequence_time IS NOT NULL AND sequence_time < cutoff_1y_utc),
    COALESCE(SUM(IF(sequence_time IS NOT NULL AND sequence_time < cutoff_1y_utc, balance, 0)), 0)
  FROM live_accounts
  GROUP BY key_status

  UNION ALL

  -- 4. Cumulative dormant > 3 years (known sequence_time older than 3 years)
  SELECT
    4 AS sort_order,
    key_status,
    'dormant_gt_3y' AS cohort,
    'sequence_time IS NOT NULL AND sequence_time < snapshot_date - 3 years (cumulative)' AS definition,
    ANY_VALUE(snapshot_date),
    ANY_VALUE(snapshot_max_closed_at_utc),
    COUNTIF(sequence_time IS NOT NULL AND sequence_time < cutoff_3y_utc),
    COALESCE(SUM(IF(sequence_time IS NOT NULL AND sequence_time < cutoff_3y_utc, balance, 0)), 0)
  FROM live_accounts
  GROUP BY key_status

  UNION ALL

  -- 5. Cumulative dormant > 5 years (known sequence_time older than 5 years)
  -- Note: Protocol 19 introduced seqTime in June 2022, so non-NULL values older than 5y
  -- will be 0 until June 2027; older untouched accounts appear in `sequence_time_null`.
  SELECT
    5 AS sort_order,
    key_status,
    'dormant_gt_5y' AS cohort,
    'sequence_time IS NOT NULL AND sequence_time < snapshot_date - 5 years (cumulative; 0 before June 2027 due to Protocol 19)' AS definition,
    ANY_VALUE(snapshot_date),
    ANY_VALUE(snapshot_max_closed_at_utc),
    COUNTIF(sequence_time IS NOT NULL AND sequence_time < cutoff_5y_utc),
    COALESCE(SUM(IF(sequence_time IS NOT NULL AND sequence_time < cutoff_5y_utc, balance, 0)), 0)
  FROM live_accounts
  GROUP BY key_status

  UNION ALL

  -- 6. Separate group: sequence_time IS NULL (all creation ages)
  SELECT
    6 AS sort_order,
    key_status,
    'sequence_time_null_all' AS cohort,
    'sequence_time IS NULL (never submitted an outgoing tx/BumpSequence OR untouched since before Protocol 19 in June 2022)' AS definition,
    ANY_VALUE(snapshot_date),
    ANY_VALUE(snapshot_max_closed_at_utc),
    COUNTIF(sequence_time IS NULL),
    COALESCE(SUM(IF(sequence_time IS NULL, balance, 0)), 0)
  FROM live_accounts
  GROUP BY key_status

  UNION ALL

  -- 7. Diagnostic subset of sequence_time IS NULL: created > 1 year ago
  SELECT
    7 AS sort_order,
    key_status,
    'sequence_time_null_created_gt_1y' AS cohort,
    'Subset of sequence_time IS NULL where account_creation_date < snapshot_date - 1 year' AS definition,
    ANY_VALUE(snapshot_date),
    ANY_VALUE(snapshot_max_closed_at_utc),
    COUNTIF(sequence_time IS NULL AND DATE(account_creation_date) < cutoff_1y_date),
    COALESCE(SUM(IF(sequence_time IS NULL AND DATE(account_creation_date) < cutoff_1y_date, balance, 0)), 0)
  FROM live_accounts
  GROUP BY key_status

  UNION ALL

  -- 8. Diagnostic subset of sequence_time IS NULL: created > 3 years ago
  SELECT
    8 AS sort_order,
    key_status,
    'sequence_time_null_created_gt_3y' AS cohort,
    'Subset of sequence_time IS NULL where account_creation_date < snapshot_date - 3 years' AS definition,
    ANY_VALUE(snapshot_date),
    ANY_VALUE(snapshot_max_closed_at_utc),
    COUNTIF(sequence_time IS NULL AND DATE(account_creation_date) < cutoff_3y_date),
    COALESCE(SUM(IF(sequence_time IS NULL AND DATE(account_creation_date) < cutoff_3y_date, balance, 0)), 0)
  FROM live_accounts
  GROUP BY key_status

  UNION ALL

  -- 9. Diagnostic subset of sequence_time IS NULL: created > 5 years ago
  SELECT
    9 AS sort_order,
    key_status,
    'sequence_time_null_created_gt_5y' AS cohort,
    'Subset of sequence_time IS NULL where account_creation_date < snapshot_date - 5 years (pre-Protocol-19 untouched accounts)' AS definition,
    ANY_VALUE(snapshot_date),
    ANY_VALUE(snapshot_max_closed_at_utc),
    COUNTIF(sequence_time IS NULL AND DATE(account_creation_date) < cutoff_5y_date),
    COALESCE(SUM(IF(sequence_time IS NULL AND DATE(account_creation_date) < cutoff_5y_date, balance, 0)), 0)
  FROM live_accounts
  GROUP BY key_status
)

SELECT
  c.snapshot_date,
  c.snapshot_max_closed_at_utc,
  c.key_status,
  c.cohort,
  c.account_count,
  ROUND(c.total_xlm, 2) AS total_xlm,
  ROUND(SAFE_DIVIDE(c.account_count, gt.group_accounts) * 100, 2) AS pct_of_group_accounts,
  ROUND(SAFE_DIVIDE(c.total_xlm, gt.group_xlm) * 100, 2) AS pct_of_group_xlm,
  c.definition
FROM cohorts AS c
JOIN group_totals AS gt
  ON c.key_status = gt.key_status
ORDER BY
  CASE c.key_status
    WHEN 'master_weight_gt_0_primary' THEN 1
    ELSE 2
  END,
  c.sort_order;
