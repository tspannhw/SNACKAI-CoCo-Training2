-- =============================================================================
-- EXERCISE 5: CTE-Based Threat Correlation (Intermediate)
-- =============================================================================
-- OBJECTIVE:
--   Build multi-step analytical pipelines using Common Table Expressions
--   (CTEs). CTEs make complex queries readable and maintainable — a
--   critical skill for security investigations.
--
-- TABLES USED:
--   ANALYTICS_DEV_DB.STAGING.USER_ACTIVITY
--   ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
--   ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
--   ANALYTICS_DEV_DB.STAGING.INCIDENT_VULNERABILITIES
--   ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
--   ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_IPS
--   ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
--
-- TIPS:
--   - CTEs start with WITH and can be chained with commas
--   - Each CTE is like a named temporary result set
--   - Later CTEs can reference earlier ones
--   - The final SELECT reads from one or more CTEs
-- =============================================================================

USE ROLE ACCOUNTADMIN;
USE WAREHOUSE INGEST;
USE DATABASE ANALYTICS_DEV_DB;
USE SCHEMA STAGING;

SET lookback_days = 30;
SET analysis_start = DATEADD('day', -$lookback_days, CURRENT_DATE());


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 1: Build a CTE that identifies "high risk" users.
-- HINT: A user is "high risk" if they have > 3 failed authentication
--       attempts. Query USER_ACTIVITY WHERE activity_type = 'LOGIN'
--       AND success = FALSE. GROUP BY user_id, HAVING COUNT(*) > 3.
-- Show: user_id, failed_attempts.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 2: Chain CTEs — high risk users → their incidents → related vulns.
-- HINT: CTE 1 = high_risk_users (from Task 1)
--       CTE 2 = their_incidents (JOIN high_risk_users to SECURITY_INCIDENTS
--               ON user_id)
--       CTE 3 = their_vulns (JOIN their_incidents to VULNERABILITIES
--               via INCIDENT_VULNERABILITIES)
--       Final SELECT: show user_id, incident count, vuln count, max CVSS.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 3: Cross-reference internal THREAT_INTEL against OSINT_THREAT_IPS.
-- HINT: CTE 1 = internal_iocs (SELECT ioc_value FROM THREAT_INTEL
--               WHERE ioc_type = 'IP')
--       CTE 2 = osint_ips (SELECT ioc_value FROM OSINT_THREAT_IPS)
--       Final: INNER JOIN to find overlapping IPs. Count matches.
-- WHY: Shows how much of the external threat landscape you already track.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 4: CTE pipeline — suspicious IPs → threat intel → geo enrichment.
-- HINT: CTE 1 = suspicious_ips: source_ips from NETWORK_TRAFFIC where
--               action = 'BLOCKED' or threat_category IS NOT NULL,
--               with COUNT(*) as hit_count.
--       CTE 2 = enriched_ips: LEFT JOIN suspicious_ips to THREAT_INTEL
--               on source_ip = ioc_value.
--       CTE 3 = geo_enriched: add geo_source from NETWORK_TRAFFIC.
--       Final SELECT: show IP, hit count, threat info, geo data.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 5: Create a "threat correlation score" combining multiple signals.
-- HINT: Build CTEs for each signal dimension:
--       CTE 1 = ip_reputation: blocked count per source_ip from traffic
--       CTE 2 = intel_match: whether IP appears in THREAT_INTEL (0 or 1)
--       CTE 3 = anomaly_link: whether IP is linked to anomalies
--       Final: COALESCE and combine into a weighted score:
--              (blocked_count * 10) + (intel_match * 40) + (anomaly_link * 30)
--       Order by score DESC, LIMIT 20.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- =============================================================================
-- END OF EXERCISE 5
-- When finished, check your answers against:
--   exercises/answer_keys/answers_04_through_06.sql
-- =============================================================================
