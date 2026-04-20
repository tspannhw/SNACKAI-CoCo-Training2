-- =============================================================================
-- EXERCISE 7: Build an Anomaly Detection Pipeline (Advanced)
-- =============================================================================
-- OBJECTIVE:
--   Build a statistical anomaly detection pipeline from scratch using
--   SQL. You'll calculate baselines, detect deviations, correlate with
--   known incidents, build a composite risk score, and generate an
--   alert priority queue.
--
-- TABLES USED:
--   ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
--   ANALYTICS_DEV_DB.STAGING.ANOMALIES
--   ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
--   ANALYTICS_DEV_DB.STAGING.INCIDENT_ANOMALIES
--   ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
--
-- TIPS:
--   - STDDEV() calculates standard deviation — key for anomaly detection
--   - Z-score = (observed - mean) / stddev
--   - Chain CTEs to build pipeline stages incrementally
--   - Use QUALIFY for window-function-based filtering
-- =============================================================================

USE ROLE ACCOUNTADMIN;
USE WAREHOUSE INGEST;
USE DATABASE ANALYTICS_DEV_DB;
USE SCHEMA STAGING;

SET lookback_days = 30;
SET analysis_start = DATEADD('day', -$lookback_days, CURRENT_DATE());
SET deviation_threshold = 2.0;  -- flag anything > 2 standard deviations


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 1: Calculate baseline metrics per source_ip (avg, stddev of bytes).
-- HINT: GROUP BY source_ip from NETWORK_TRAFFIC. Compute:
--       AVG(bytes_sent), STDDEV(bytes_sent), COUNT(*) as sample_count.
--       Filter to IPs with at least 10 observations for statistical validity.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 2: Flag observations that deviate > 2 standard deviations.
-- HINT: CTE 1 = baselines (from Task 1)
--       CTE 2 = all traffic rows joined to baselines on source_ip.
--       Calculate z_score = (bytes_sent - avg_bytes) / NULLIF(stddev_bytes, 0).
--       Filter WHERE ABS(z_score) > $deviation_threshold.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 3: Correlate flagged anomalies with known incidents.
-- HINT: CTE 1+2 from above (baselines + deviations).
--       CTE 3: LEFT JOIN flagged source_ips to SECURITY_INCIDENTS
--              on source_ip. Also LEFT JOIN to ANOMALIES
--              and INCIDENT_ANOMALIES for richer correlation.
--       Show: source_ip, z_score, related incident_id (if any),
--             incident severity, anomaly risk_score.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 4: Build a risk scoring model.
-- HINT: Combine multiple signals into a composite score:
--       - deviation_score: ABS(z_score) * 10, capped at 40
--       - frequency_score: LOG(10, event_count) * 10, capped at 30
--       - threat_score: 30 if IP found in THREAT_INTEL, else 0
--       composite = deviation_score + frequency_score + threat_score
--       Use LEAST() to cap individual scores.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 5: Generate an alert priority queue ordered by composite risk.
-- HINT: Build on Task 4. Add:
--       - ROW_NUMBER() OVER (ORDER BY composite_score DESC) as priority_rank
--       - A CASE statement for alert_level: >= 70 'CRITICAL',
--         >= 50 'HIGH', >= 30 'MEDIUM', else 'LOW'
--       - Include recommended_action based on alert_level
--       Order by priority_rank, LIMIT 25 for the top alerts.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- =============================================================================
-- END OF EXERCISE 7
-- When finished, check your answers against:
--   exercises/answer_keys/answers_07_through_09.sql
-- =============================================================================
