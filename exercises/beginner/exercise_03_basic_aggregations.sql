-- =============================================================================
-- EXERCISE 3: Aggregating Security Metrics (Beginner)
-- =============================================================================
-- OBJECTIVE:
--   Practice GROUP BY, aggregate functions (COUNT, AVG, SUM), and HAVING.
--   Aggregation is the foundation of every security dashboard.
--
-- TABLES USED:
--   ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
--   ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
--   ANALYTICS_DEV_DB.STAGING.ANOMALIES
--   ANALYTICS_DEV_DB.STAGING.USER_ACTIVITY
--   ANALYTICS_DEV_DB.STAGING.ASSETS
--
-- TIPS:
--   - GROUP BY must include every non-aggregated column in SELECT
--   - HAVING filters on aggregated results (WHERE filters before grouping)
--   - Common aggregates: COUNT(*), AVG(), SUM(), MIN(), MAX()
--   - ORDER BY can reference aliases or aggregate expressions
-- =============================================================================

USE ROLE ACCOUNTADMIN;
USE WAREHOUSE INGEST;
USE DATABASE ANALYTICS_DEV_DB;
USE SCHEMA STAGING;


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 1: Calculate the average CVSS score for each vulnerability severity.
-- HINT: GROUP BY severity, use AVG(cvss_score). Round to 1 decimal.
-- Expected output: One row per severity with avg CVSS.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 2: Calculate total bytes transferred (sent + received) by protocol.
-- HINT: GROUP BY protocol, SUM both bytes_sent and bytes_received.
-- Order by total bytes descending.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 3: Count anomalies per anomaly_type, ordered by count descending.
-- HINT: GROUP BY anomaly_type, COUNT(*), ORDER BY count DESC.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 4: For each user_id, count their failed login attempts.
-- HINT: Filter WHERE activity_type = 'LOGIN' AND success = FALSE.
--       GROUP BY user_id, COUNT(*). Order by count descending.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 5: Find departments with more than 5 non-compliant assets.
-- HINT: Filter WHERE compliance_status != 'COMPLIANT' (or similar),
--       GROUP BY department, use HAVING COUNT(*) > 5.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- =============================================================================
-- END OF EXERCISE 3
-- When finished, check your answers against:
--   exercises/answer_keys/answers_01_through_03.sql
-- =============================================================================
