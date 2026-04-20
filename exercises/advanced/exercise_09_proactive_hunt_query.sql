-- =============================================================================
-- EXERCISE 9: Proactive Threat Hunting (Advanced)
-- =============================================================================
-- OBJECTIVE:
--   Build proactive threat hunting queries that detect adversary behavior
--   patterns BEFORE they trigger alerts. These are the queries a senior
--   analyst runs during a hunt session — not reactive, but predictive.
--
-- TABLES USED:
--   ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
--   ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
--   ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_IPS
--   ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
--   ANALYTICS_DEV_DB.STAGING.USER_ACTIVITY
--   ANALYTICS_DEV_DB.STAGING.ANOMALIES
--
-- HUNTING TECHNIQUES COVERED:
--   1. Beaconing detection (C2 callback patterns)
--   2. Lateral movement indicators
--   3. OSINT correlation
--   4. Data exfiltration indicators
--   5. Composite hunt scoring
--
-- TIPS:
--   - Beaconing: regular-interval connections (low stddev of time between)
--   - Lateral movement: same source IP in multiple incident types
--   - Exfiltration: abnormal outbound data volume vs. baseline
--   - Use window functions for time-series pattern detection
-- =============================================================================

USE ROLE ACCOUNTADMIN;
USE WAREHOUSE INGEST;
USE DATABASE ANALYTICS_DEV_DB;
USE SCHEMA STAGING;

SET lookback_days = 14;
SET analysis_start = DATEADD('day', -$lookback_days, CURRENT_DATE());


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 1: Hunt for beaconing patterns (C2 callback indicators).
-- HINT: Beaconing = regular-interval outbound connections to the same dest.
--   CTE 1: For each (source_ip, destination_ip) pair, calculate:
--          - connection_count
--          - AVG time between connections (use LAG + DATEDIFF)
--          - STDDEV of time between connections
--   CTE 2: Flag pairs where stddev is LOW (< 60 sec) and count is HIGH (> 5).
--          Low stddev = regular interval = likely automated/C2.
--   Show: source_ip, destination_ip, connection_count, avg_interval_sec,
--         stddev_interval_sec.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 2: Hunt for lateral movement indicators.
-- HINT: Lateral movement = one source IP appearing across MULTIPLE
--       distinct incident types, destinations, or network segments.
--   CTE 1: From SECURITY_INCIDENTS, group by source_ip and count
--          DISTINCT incident_type, DISTINCT destination_ip.
--   CTE 2: Flag source_ips with >= 3 distinct incident types OR
--          >= 5 distinct destination_ips.
--   Show: source_ip, distinct_incident_types, distinct_destinations,
--         earliest_incident, latest_incident.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 3: Correlate OSINT threat IPs with internal network traffic.
-- HINT: CTE 1 = known_bad_ips (SELECT DISTINCT ioc_value FROM OSINT_THREAT_IPS)
--       CTE 2 = matches: JOIN NETWORK_TRAFFIC source_ip OR destination_ip
--               against known_bad_ips. Include traffic details.
--       Show: matched IP, direction (source/dest), traffic details,
--             total_matches, first_seen, last_seen.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 4: Identify potential data exfiltration.
-- HINT: Exfiltration = abnormal outbound data volume from an IP.
--   CTE 1 = baselines: AVG and STDDEV of bytes_sent per source_ip.
--   CTE 2 = current_session: bytes_sent per source_ip in last 24 hours.
--   CTE 3 = exfil_candidates: JOIN and flag where current bytes_sent
--           > baseline_avg + (3 * baseline_stddev).
--   Show: source_ip, current_bytes_sent, baseline_avg, z_score,
--         destination_ips (LISTAGG of distinct destinations).
--   Order by z_score DESC.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 5: Comprehensive hunt — combine all signals into ranked output.
-- HINT: This is the capstone query. Build CTEs for each signal:
--   CTE 1 = beacon_score: from Task 1 logic (0-25 points)
--   CTE 2 = lateral_score: from Task 2 logic (0-25 points)
--   CTE 3 = osint_score: from Task 3 logic (0-25 points)
--   CTE 4 = exfil_score: from Task 4 logic (0-25 points)
--   Final: FULL OUTER JOIN all CTEs on source_ip.
--          composite_hunt_score = COALESCE(beacon,0) + COALESCE(lateral,0)
--                               + COALESCE(osint,0) + COALESCE(exfil,0)
--          Add hunt_priority: CRITICAL (>75), HIGH (>50), MEDIUM (>25), LOW.
--          ROW_NUMBER() for ranking.
--          LIMIT 25 top targets.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- =============================================================================
-- END OF EXERCISE 9
-- When finished, check your answers against:
--   exercises/answer_keys/answers_07_through_09.sql
-- =============================================================================
