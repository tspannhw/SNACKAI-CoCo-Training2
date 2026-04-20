-- =============================================================================
-- MODULE 2, LESSON 1: BASIC SQL QUERIES FOR SECURITY ANALYSTS
-- =============================================================================
-- Skill Level: BEGINNER
-- Estimated Time: 45-60 minutes
-- Prerequisites: Snowflake account access, basic SQL familiarity
--
-- In this lesson you will learn:
--   1. SELECT basics with security data
--   2. Filtering with WHERE, IN, BETWEEN, LIKE, IS NULL
--   3. Sorting with ORDER BY and LIMIT
--   4. Finding unique values with DISTINCT
--   5. Aggregations: COUNT, SUM, AVG, MIN, MAX
--   6. Grouping with GROUP BY and HAVING
--
-- All queries use fully qualified table names per project standards.
-- =============================================================================

-- ---------------------------------------------------------------------------
-- SETUP: Set session context so you know which role and warehouse you are using
-- ---------------------------------------------------------------------------
USE ROLE ACCOUNTADMIN;
USE WAREHOUSE INGEST;
USE SCHEMA ANALYTICS_DEV_DB.STAGING;

-- ---------------------------------------------------------------------------
-- PARAMETERIZED DATE RANGES
-- We use SET to create session variables instead of hardcoding dates.
-- Reference them with $variable_name in queries.
-- ---------------------------------------------------------------------------
SET analysis_start = '2024-01-01'::TIMESTAMP;
SET analysis_end   = CURRENT_TIMESTAMP();

-- =============================================================================
-- SECTION 1: SELECT BASICS
-- =============================================================================
-- The SELECT statement is your primary tool for querying data.
-- Always specify the columns you need — avoid SELECT * in production queries
-- because it reads every column, increasing I/O and cost.

-- Example 1a: Retrieve specific columns from the incidents table
-- Scenario: "Show me recent security incidents with their severity."
SELECT
    incident_id,
    incident_timestamp,
    incident_type,
    severity,
    status,
    source_ip
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
LIMIT 20;

-- Example 1b: Use aliases to make output analyst-friendly
SELECT
    incident_id        AS id,
    incident_type      AS type,
    severity           AS sev,
    source_ip          AS attacker_ip,
    destination_ip     AS target_ip,
    incident_timestamp AS event_time
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
LIMIT 10;

-- =============================================================================
-- SECTION 2: FILTERING WITH WHERE
-- =============================================================================
-- WHERE filters rows before they reach your result set.
-- Think of it as the analyst's search filter.

-- Example 2a: Find all CRITICAL incidents that are still OPEN
-- Scenario: "What critical incidents need immediate attention?"
SELECT
    incident_id,
    incident_type,
    severity,
    status,
    source_ip,
    description
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
WHERE severity = 'Critical'
AND status = 'Open'
ORDER BY incident_timestamp DESC;

-- Example 2b: The IN operator — match against a list of values
-- Scenario: "Show incidents that are either CRITICAL or HIGH severity."
SELECT
    incident_id,
    incident_type,
    severity,
    status
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
WHERE severity IN ('Critical', 'High')
  AND incident_timestamp BETWEEN $analysis_start AND $analysis_end
ORDER BY incident_timestamp DESC;

-- Example 2c: BETWEEN for range filtering
-- Scenario: "Find vulnerabilities with CVSS scores in the critical range (9.0-10.0)."
SELECT
    vuln_id,
    cve_id,
    vulnerability_name,
    cvss_score,
    exploit_available,
    remediation_status
FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
WHERE cvss_score BETWEEN 9.0 AND 10.0
ORDER BY cvss_score DESC;

-- Example 2d: LIKE for pattern matching
-- Scenario: "Find all incidents involving ransomware."
-- The % wildcard matches any sequence of characters.
SELECT
    incident_id,
    incident_type,
    description
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
WHERE description ILIKE '%ransomware%'
   OR incident_type ILIKE '%ransomware%';
-- NOTE: ILIKE is case-insensitive LIKE — crucial for security data where
-- case is inconsistent across sources.

-- Example 2e: IS NULL — finding missing data
-- Scenario: "Which incidents have no resolution yet?"
-- NULL means 'unknown' or 'missing'. You CANNOT use = NULL; you MUST use IS NULL.
SELECT
    incident_id,
    incident_type,
    severity,
    status,
    resolution
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
WHERE resolution IS NULL
  AND status NOT IN ('Resolved', 'Contained')
ORDER BY severity DESC, incident_timestamp ASC;

-- =============================================================================
-- SECTION 3: SORTING AND LIMITING
-- =============================================================================
-- ORDER BY sorts results. LIMIT caps the row count.

-- Example 3a: Top 10 highest-risk anomalies
-- Scenario: "What are the most dangerous anomalies detected today?"
SELECT
    anomaly_id,
    anomaly_type,
    risk_score,
    entity_type,
    entity_id,
    detected_at
FROM ANALYTICS_DEV_DB.STAGING.ANOMALIES
WHERE detected_at >= $analysis_start
ORDER BY risk_score DESC
LIMIT 10;

-- =============================================================================
-- SECTION 4: DISTINCT VALUES
-- =============================================================================
-- DISTINCT removes duplicate rows. Useful for understanding the unique values
-- in your security data — what types of incidents exist, what protocols appear, etc.

-- Example 4a: What types of incidents do we see?
SELECT DISTINCT incident_type
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
ORDER BY incident_type;

-- Example 4b: What protocols appear in our network traffic?
SELECT DISTINCT protocol
FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
ORDER BY protocol;

-- Example 4c: Count distinct source IPs involved in incidents
-- Scenario: "How many unique attacker IPs have we seen?"
SELECT COUNT(DISTINCT source_ip) AS unique_attacker_ips
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
WHERE incident_timestamp BETWEEN $analysis_start AND $analysis_end;

-- =============================================================================
-- SECTION 5: AGGREGATIONS
-- =============================================================================
-- Aggregate functions collapse many rows into summary values.
-- COUNT = how many, SUM = total, AVG = average, MIN/MAX = extremes.

-- Example 5a: Basic counts
-- Scenario: "Give me a quick security posture snapshot."
SELECT
    COUNT(*)                                                   AS total_incidents,
    COUNT(CASE WHEN severity = 'Critical' THEN 1 END)         AS critical_count,
    COUNT(CASE WHEN severity = 'High' THEN 1 END)             AS high_count,
    COUNT(CASE WHEN status = 'Open' THEN 1 END)               AS open_count,
    COUNT(CASE WHEN status IN ('Resolved', 'Contained') THEN 1 END)  AS closed_count
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
WHERE incident_timestamp BETWEEN $analysis_start AND $analysis_end;

-- Example 5b: Vulnerability statistics
-- Scenario: "What's our vulnerability landscape look like?"
SELECT
    COUNT(*)                                                   AS total_vulns,
    AVG(cvss_score)                                            AS avg_cvss,
    MAX(cvss_score)                                            AS max_cvss,
    MIN(cvss_score)                                            AS min_cvss,
    COUNT(CASE WHEN exploit_available = TRUE THEN 1 END)       AS exploitable_count,
    COUNT(CASE WHEN patch_available = TRUE THEN 1 END)         AS patchable_count
FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES;

-- =============================================================================
-- SECTION 6: GROUP BY AND HAVING
-- =============================================================================
-- GROUP BY partitions rows into groups, then aggregates run per group.
-- HAVING filters groups AFTER aggregation (WHERE filters BEFORE).

-- Example 6a: Incidents per type
-- Scenario: "How many incidents do we have of each type?"
SELECT
    incident_type,
    COUNT(*)           AS incident_count,
    COUNT(CASE WHEN severity = 'Critical' THEN 1 END) AS critical_count
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
WHERE incident_timestamp BETWEEN $analysis_start AND $analysis_end
GROUP BY incident_type
ORDER BY incident_count DESC;

-- Example 6b: Assets with the most vulnerabilities
-- Scenario: "Which assets have more than 5 vulnerabilities?"
-- HAVING filters after GROUP BY, so we can filter on the aggregate.
SELECT
    asset_id,
    asset_type,
    COUNT(*)       AS vuln_count,
    AVG(cvss_score) AS avg_cvss
FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
GROUP BY asset_id, asset_type
HAVING COUNT(*) > 5
ORDER BY vuln_count DESC;

-- Example 6c: Top talkers in network traffic
-- Scenario: "Which source IPs are sending the most data?"
SELECT
    source_ip,
    geo_source,
    COUNT(*)                AS connection_count,
    SUM(bytes_sent)         AS total_bytes_sent,
    SUM(packets_sent)       AS total_packets_sent
FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
WHERE event_timestamp BETWEEN $analysis_start AND $analysis_end
GROUP BY source_ip, geo_source
HAVING SUM(bytes_sent) > 1000000  -- more than 1 MB
ORDER BY total_bytes_sent DESC
LIMIT 20;

-- Example 6d: Failed login attempts per user
-- Scenario: "Which users have the most failed logins? Possible brute force?"
SELECT
    user_id,
    user_email,
    COUNT(*)                                           AS total_attempts,
    COUNT(CASE WHEN success = FALSE THEN 1 END)        AS failed_attempts,
    ROUND(
        COUNT(CASE WHEN success = FALSE THEN 1 END) * 100.0 / COUNT(*), 2
    )                                                  AS failure_rate_pct
FROM ANALYTICS_DEV_DB.STAGING.USER_ACTIVITY
WHERE activity_type = 'LOGIN'
  AND event_timestamp BETWEEN $analysis_start AND $analysis_end
GROUP BY user_id, user_email
HAVING COUNT(CASE WHEN success = FALSE THEN 1 END) > 3
ORDER BY failed_attempts DESC;

-- =============================================================================
-- EXERCISES
-- =============================================================================
-- Try these on your own before looking at answers:
--
-- 1. Find all HIGH or CRITICAL vulnerabilities that have exploits available
--    but no patch available. How many are there?
--
-- 2. Which threat intel sources (source_feed) have the most IOCs with
--    confidence_level = 'HIGH'?
--
-- 3. What are the top 10 destination ports in blocked network traffic?
--    (Hint: WHERE action = 'BLOCKED')
--
-- 4. Calculate the average risk_score from ANOMALIES grouped by anomaly_type.
--    Only show types with an average risk_score above 70.
--
-- 5. How many distinct users accessed resources from more than 3 different
--    locations? (GROUP BY user_id, HAVING on COUNT(DISTINCT location))
-- =============================================================================
