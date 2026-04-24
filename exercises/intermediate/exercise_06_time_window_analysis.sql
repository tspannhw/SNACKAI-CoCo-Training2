-- =============================================================================
-- EXERCISE 6: Time-Based Security Analysis (Intermediate)
-- =============================================================================
-- OBJECTIVE:
--   Practice time-series analysis techniques: DATE_TRUNC, DATEDIFF,
--   window functions (moving averages), and period comparisons.
--   Time analysis is the backbone of trend detection in security ops.
--
-- TABLES USED:
--   ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
--   ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
--
-- TIPS:
--   - DATE_TRUNC('day', timestamp) truncates to midnight of that day
--   - DATEDIFF('unit', start, end) computes difference in specified units
--   - Window functions: AVG(...) OVER (ORDER BY ... ROWS BETWEEN ...)
--   - Use SET variables for parameterized date ranges
-- =============================================================================

USE ROLE ACCOUNTADMIN;
USE WAREHOUSE INGEST;
USE DATABASE ANALYTICS_DEV_DB;
USE SCHEMA STAGING;

SET lookback_days = 60;
SET analysis_start = DATEADD('day', -$lookback_days, CURRENT_DATE());


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 1: Calculate incidents per day using DATE_TRUNC.
-- HINT: SELECT DATE_TRUNC('day', incident_timestamp)::DATE AS incident_date,
--       COUNT(*) AS daily_count. GROUP BY incident_date. ORDER BY date.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 2: Calculate Mean Time to Resolve (MTTR) for resolved incidents.
-- HINT: Filter WHERE status IN ('RESOLVED', 'CONTAINED') AND closed_at IS NOT NULL.
--       Use DATEDIFF('hour', incident_timestamp, closed_at) for each row.
--       Then compute AVG, MEDIAN, MIN, MAX of that duration.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 3: Find the busiest hour of the day for network security events.
-- HINT: Use HOUR(event_timestamp) to extract the hour (0-23).
--       GROUP BY hour, COUNT(*), ORDER BY count DESC.
--       This reveals when attackers are most active.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 4: Calculate a 7-day moving average of incident counts.
-- HINT: First build a CTE with daily incident counts (like Task 1).
--       Then use a window function:
--       AVG(daily_count) OVER (
--           ORDER BY incident_date
--           ROWS BETWEEN 6 PRECEDING AND CURRENT ROW
--       ) AS moving_avg_7d
--       This smooths out daily spikes to show the true trend.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 5: Compare this week's metrics to last week's.
-- HINT: Build two CTEs:
--   this_week: incidents WHERE incident_timestamp >= DATE_TRUNC('week', CURRENT_DATE())
--   last_week: incidents in the 7 days before this_week starts.
--   Final SELECT: show this_week totals, last_week totals, and
--   the percent change: (this - last) / last * 100.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- =============================================================================
-- END OF EXERCISE 6
-- When finished, check your answers against:
--   exercises/answer_keys/answers_04_through_06.sql
-- =============================================================================
