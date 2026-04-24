-- =============================================================================
-- MODULE 5: VALUE DEMONSTRATION
-- File 1 of 3: Analyst Productivity & Platform Usage Metrics
-- =============================================================================
-- PURPOSE:
--   Measure how analysts are using the Snowflake security platform.
--   These queries mine ACCOUNT_USAGE views and operational tables to quantify
--   analyst efficiency, data access patterns, and training impact.
--
-- PREREQUISITES:
--   - ROLE must have access to SNOWFLAKE.ACCOUNT_USAGE views
--   - ANALYTICS_DEV_DB.STAGING tables populated with security data
--
-- TEACHING NOTES:
--   ACCOUNT_USAGE views have ~45-minute latency. For real-time data,
--   use INFORMATION_SCHEMA equivalents (limited to 7 days).
-- =============================================================================

USE ROLE ACCOUNTADMIN;
USE WAREHOUSE INGEST;
USE DATABASE ANALYTICS_DEV_DB;
USE SCHEMA STAGING;

-- ─────────────────────────────────────────────────────────────────────────────
-- SET parameterized date filters — never hardcode date ranges
-- ─────────────────────────────────────────────────────────────────────────────
SET lookback_days = 30;
SET analysis_start = DATEADD('day', -$lookback_days, CURRENT_DATE());
SET analysis_end   = CURRENT_DATE();


-- ─────────────────────────────────────────────────────────────────────────────
-- QUERY 1: Total Queries by User (Platform Adoption)
-- ─────────────────────────────────────────────────────────────────────────────
-- WHY: Identifies which analysts are actively using the platform.
--      Low query counts may signal training gaps or tooling issues.
-- NOTE: SNOWFLAKE.ACCOUNT_USAGE.QUERY_HISTORY has ~45-min latency.
-- ─────────────────────────────────────────────────────────────────────────────
SELECT
    user_name,
    COUNT(*)                                    AS total_queries,
    COUNT(DISTINCT DATE_TRUNC('day', start_time)) AS active_days,
    ROUND(COUNT(*) / NULLIF(COUNT(DISTINCT DATE_TRUNC('day', start_time)), 0), 1)
                                                AS avg_queries_per_active_day
FROM SNOWFLAKE.ACCOUNT_USAGE.QUERY_HISTORY
WHERE start_time BETWEEN $analysis_start AND $analysis_end
  AND execution_status = 'SUCCESS'
GROUP BY user_name
ORDER BY total_queries DESC;


-- ─────────────────────────────────────────────────────────────────────────────
-- QUERY 2: Average Execution Time by User
-- ─────────────────────────────────────────────────────────────────────────────
-- WHY: Analysts writing more efficient queries over time indicates
--      growing proficiency. Compare early weeks vs. recent weeks.
-- ─────────────────────────────────────────────────────────────────────────────
SELECT
    user_name,
    COUNT(*)                                            AS total_queries,
    ROUND(AVG(total_elapsed_time) / 1000, 2)            AS avg_elapsed_sec,
    ROUND(MEDIAN(total_elapsed_time) / 1000, 2)         AS median_elapsed_sec,
    ROUND(MAX(total_elapsed_time) / 1000, 2)            AS max_elapsed_sec,
    ROUND(AVG(bytes_scanned) / (1024*1024), 2)          AS avg_mb_scanned
FROM SNOWFLAKE.ACCOUNT_USAGE.QUERY_HISTORY
WHERE start_time BETWEEN $analysis_start AND $analysis_end
  AND execution_status = 'SUCCESS'
  AND query_type = 'SELECT'
GROUP BY user_name
ORDER BY avg_elapsed_sec DESC;


-- ─────────────────────────────────────────────────────────────────────────────
-- QUERY 3: Warehouse Credit Usage
-- ─────────────────────────────────────────────────────────────────────────────
-- WHY: Track compute cost attribution. Security analytics should
--      run on the INGEST warehouse; other usage signals misconfiguration.
-- ─────────────────────────────────────────────────────────────────────────────
SELECT
    warehouse_name,
    DATE_TRUNC('week', start_time)::DATE                AS usage_week,
    ROUND(SUM(credits_used_cloud_services), 4)          AS cloud_credits,
    ROUND(SUM(credits_used_compute), 4)                 AS compute_credits,
    ROUND(SUM(credits_used_compute + credits_used_cloud_services), 4)
                                                        AS total_credits
FROM SNOWFLAKE.ACCOUNT_USAGE.WAREHOUSE_METERING_HISTORY
WHERE start_time BETWEEN $analysis_start AND $analysis_end
GROUP BY warehouse_name, usage_week
ORDER BY usage_week DESC, total_credits DESC;


-- ─────────────────────────────────────────────────────────────────────────────
-- QUERY 4: Analyst Efficiency — Incidents Resolved per Analyst
-- ─────────────────────────────────────────────────────────────────────────────
-- WHY: Core productivity metric. Pair with MTTR to distinguish
--      "fast but sloppy" from "thorough and efficient."
-- ─────────────────────────────────────────────────────────────────────────────
WITH analyst_metrics AS (
    SELECT
        user_id,
        COUNT(*)                                        AS total_incidents,
        COUNT(CASE WHEN status IN ('RESOLVED', 'CONTAINED') THEN 1 END)  AS resolved_incidents,
        AVG(CASE
            WHEN status IN ('RESOLVED', 'CONTAINED') AND closed_at IS NOT NULL
            THEN DATEDIFF('hour', incident_timestamp, closed_at)
        END)                                            AS avg_hours_to_close
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    WHERE incident_timestamp BETWEEN $analysis_start AND $analysis_end
    GROUP BY user_id
)
SELECT
    user_id,
    total_incidents,
    resolved_incidents,
    ROUND(resolved_incidents * 100.0 / NULLIF(total_incidents, 0), 1)
                                                        AS resolution_rate_pct,
    ROUND(avg_hours_to_close, 1)                        AS avg_hours_to_close
FROM analyst_metrics
ORDER BY resolved_incidents DESC;


-- ─────────────────────────────────────────────────────────────────────────────
-- QUERY 5: Training Impact — Query Complexity Over Time
-- ─────────────────────────────────────────────────────────────────────────────
-- WHY: As analysts progress through training, their queries should
--      show increasing use of JOINs, CTEs, window functions, and
--      Cortex AI functions — signals of growing sophistication.
-- ─────────────────────────────────────────────────────────────────────────────
SELECT
    DATE_TRUNC('week', start_time)::DATE                AS query_week,
    COUNT(*)                                            AS total_queries,
    -- Count queries that use JOINs (indicator of multi-table analysis)
    COUNT(CASE WHEN LOWER(query_text) LIKE '%join%' THEN 1 END)
                                                        AS queries_with_joins,
    -- Count queries using CTEs (indicator of structured thinking)
    COUNT(CASE WHEN LOWER(query_text) LIKE '%with %' THEN 1 END)
                                                        AS queries_with_ctes,
    -- Count queries calling Cortex AI functions
    COUNT(CASE WHEN LOWER(query_text) LIKE '%cortex%' THEN 1 END)
                                                        AS queries_with_ai,
    -- Compute "complexity ratio" — % of queries using advanced features
    ROUND(
        COUNT(CASE
            WHEN LOWER(query_text) LIKE '%join%'
              OR LOWER(query_text) LIKE '%with %'
              OR LOWER(query_text) LIKE '%cortex%'
            THEN 1
        END) * 100.0 / NULLIF(COUNT(*), 0), 1
    )                                                   AS advanced_query_pct
FROM SNOWFLAKE.ACCOUNT_USAGE.QUERY_HISTORY
WHERE start_time BETWEEN $analysis_start AND $analysis_end
  AND execution_status = 'SUCCESS'
  AND query_type = 'SELECT'
GROUP BY query_week
ORDER BY query_week;


-- ─────────────────────────────────────────────────────────────────────────────
-- QUERY 6: Data Access Patterns — Most Queried Tables
-- ─────────────────────────────────────────────────────────────────────────────
-- WHY: Reveals which security datasets analysts rely on most.
--      Under-used tables may need better documentation or training.
-- ─────────────────────────────────────────────────────────────────────────────
SELECT
    ao.object_name                                      AS table_name,
    ao.object_schema                                    AS schema_name,
    COUNT(DISTINCT qh.query_id)                         AS query_count,
    COUNT(DISTINCT qh.user_name)                        AS distinct_users,
    MAX(qh.start_time)                                  AS last_accessed
FROM SNOWFLAKE.ACCOUNT_USAGE.ACCESS_HISTORY ah
    INNER JOIN SNOWFLAKE.ACCOUNT_USAGE.QUERY_HISTORY qh
        ON ah.query_id = qh.query_id
    , LATERAL FLATTEN(input => ah.base_objects_accessed) ao_flat
    , LATERAL (
        SELECT
            ao_flat.value:"objectName"::STRING   AS object_name,
            ao_flat.value:"objectDomain"::STRING  AS object_domain,
            ao_flat.value:"schemaName"::STRING    AS object_schema
      ) ao
WHERE qh.start_time BETWEEN $analysis_start AND $analysis_end
  AND ao.object_domain = 'Table'
  AND ao.object_schema = 'STAGING'
GROUP BY ao.object_name, ao.object_schema
ORDER BY query_count DESC
LIMIT 20;


-- ─────────────────────────────────────────────────────────────────────────────
-- QUERY 7: Peak Usage Hours — When Analysts Are Most Active
-- ─────────────────────────────────────────────────────────────────────────────
-- WHY: Helps capacity planning and shows if analysts work outside
--      normal hours (potential burnout signal for leadership).
-- ─────────────────────────────────────────────────────────────────────────────
SELECT
    HOUR(start_time)                                    AS hour_of_day,
    DAYNAME(start_time)                                 AS day_of_week,
    COUNT(*)                                            AS query_count,
    ROUND(AVG(total_elapsed_time) / 1000, 2)            AS avg_elapsed_sec
FROM SNOWFLAKE.ACCOUNT_USAGE.QUERY_HISTORY
WHERE start_time BETWEEN $analysis_start AND $analysis_end
  AND execution_status = 'SUCCESS'
GROUP BY hour_of_day, day_of_week
ORDER BY query_count DESC
LIMIT 20;

-- =============================================================================
-- END OF MODULE 5.1: ANALYST PRODUCTIVITY
-- =============================================================================
