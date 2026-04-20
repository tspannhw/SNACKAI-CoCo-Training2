-- =============================================================================
-- EXERCISE 2: Filtering and Sorting Security Data (Beginner)
-- =============================================================================
-- OBJECTIVE:
--   Practice WHERE clauses with multiple conditions, comparison operators,
--   LIKE patterns, boolean filters, and ORDER BY for sorting results.
--
-- TABLES USED:
--   ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
--   ANALYTICS_DEV_DB.STAGING.ASSETS
--   ANALYTICS_DEV_DB.STAGING.USER_ACTIVITY
--   ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
--   ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
--
-- TIPS:
--   - Combine conditions with AND / OR
--   - LIKE uses % for wildcard matching
--   - ORDER BY column ASC (ascending) or DESC (descending)
--   - Boolean columns: WHERE column = TRUE or WHERE column = FALSE
-- =============================================================================

USE ROLE ACCOUNTADMIN;
USE WAREHOUSE INGEST;
USE DATABASE ANALYTICS_DEV_DB;
USE SCHEMA STAGING;


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 1: Find all vulnerabilities with CVSS score > 8 that have exploits.
-- HINT: Use WHERE cvss_score > 8 AND exploit_available = TRUE.
-- Show: vuln_id, cve_id, vulnerability_name, cvss_score, exploit_available.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 2: List all assets sorted by criticality (CRITICAL first).
-- HINT: Use CASE in ORDER BY to define custom sort order:
--       CRITICAL=1, HIGH=2, MEDIUM=3, LOW=4.
-- Show: asset_id, asset_name, asset_type, criticality, department.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 3: Find all failed user activities, ordered newest first.
-- HINT: Filter WHERE success = FALSE, ORDER BY event_timestamp DESC.
-- Show: activity_id, event_timestamp, user_id, activity_type, source_ip.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 4: Find threat intel from a specific threat actor using LIKE.
-- HINT: Use WHERE threat_actor LIKE '%APT%' to find APT-related actors.
-- Show: ioc_id, ioc_type, ioc_value, threat_actor, confidence_level.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 5: Find blocked network traffic with large data transfer.
-- HINT: WHERE action = 'BLOCKED' AND bytes_sent > 10000.
-- Show: log_id, event_timestamp, source_ip, destination_ip,
--       bytes_sent, threat_category.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- =============================================================================
-- END OF EXERCISE 2
-- When finished, check your answers against:
--   exercises/answer_keys/answers_01_through_03.sql
-- =============================================================================
