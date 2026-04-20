-- =============================================================================
-- ANSWER KEY: Exercises 1-3 (Beginner)
-- =============================================================================
-- These are complete, working answers. Try the exercises yourself first!
-- =============================================================================

USE ROLE ACCOUNTADMIN;
USE WAREHOUSE INGEST;
USE DATABASE ANALYTICS_DEV_DB;
USE SCHEMA STAGING;


-- =============================================================================
-- EXERCISE 1: Explore the SECURITY_INCIDENTS Table
-- =============================================================================

-- ── Exercise 1, Task 1: Count total incidents ───────────────────────────────
SELECT
    COUNT(*) AS total_incidents
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS;


-- ── Exercise 1, Task 2: List all distinct incident types ────────────────────
SELECT DISTINCT
    incident_type
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
ORDER BY incident_type;


-- ── Exercise 1, Task 3: Find all CRITICAL severity incidents ────────────────
SELECT
    incident_id,
    incident_type,
    incident_timestamp,
    status
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
WHERE severity = 'Critical'
ORDER BY incident_timestamp DESC;


-- ── Exercise 1, Task 4: Find incidents from the last 7 days ────────────────
SELECT
    incident_id,
    incident_type,
    severity,
    incident_timestamp
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
WHERE incident_timestamp >= DATEADD('day', -7, CURRENT_DATE())
ORDER BY incident_timestamp DESC;


-- ── Exercise 1, Task 5: Count incidents by status ──────────────────────────
SELECT
    status,
    COUNT(*) AS incident_count
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
GROUP BY status
ORDER BY incident_count DESC;


-- =============================================================================
-- EXERCISE 2: Filtering and Sorting Security Data
-- =============================================================================

-- ── Exercise 2, Task 1: High-CVSS vulns with exploits ──────────────────────
SELECT
    vuln_id,
    cve_id,
    vulnerability_name,
    cvss_score,
    exploit_available
FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
WHERE cvss_score > 8
  AND exploit_available = TRUE
ORDER BY cvss_score DESC;


-- ── Exercise 2, Task 2: Assets sorted by criticality ───────────────────────
-- CASE in ORDER BY defines custom sort priority
SELECT
    asset_id,
    asset_name,
    asset_type,
    criticality,
    department
FROM ANALYTICS_DEV_DB.STAGING.ASSETS
ORDER BY
    CASE criticality
        WHEN 'CRITICAL' THEN 1
        WHEN 'HIGH'     THEN 2
        WHEN 'MEDIUM'   THEN 3
        WHEN 'LOW'      THEN 4
        ELSE 5
    END;


-- ── Exercise 2, Task 3: Failed user activities ─────────────────────────────
SELECT
    activity_id,
    event_timestamp,
    user_id,
    activity_type,
    source_ip
FROM ANALYTICS_DEV_DB.STAGING.USER_ACTIVITY
WHERE success = FALSE
ORDER BY event_timestamp DESC;


-- ── Exercise 2, Task 4: Threat intel from APT-related actors ────────────────
-- LIKE '%APT%' matches any threat_actor containing "APT"
SELECT
    ioc_id,
    ioc_type,
    ioc_value,
    threat_actor,
    confidence_level
FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
WHERE threat_actor LIKE '%APT%'
ORDER BY confidence_level DESC;


-- ── Exercise 2, Task 5: Blocked traffic with large transfers ───────────────
SELECT
    log_id,
    event_timestamp,
    source_ip,
    destination_ip,
    bytes_sent,
    threat_category
FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
WHERE action = 'BLOCKED'
  AND bytes_sent > 10000
ORDER BY bytes_sent DESC;


-- =============================================================================
-- EXERCISE 3: Aggregating Security Metrics
-- =============================================================================

-- ── Exercise 3, Task 1: Average CVSS by severity ───────────────────────────
SELECT
    severity,
    ROUND(AVG(cvss_score), 1)   AS avg_cvss_score,
    COUNT(*)                    AS vuln_count
FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
GROUP BY severity
ORDER BY avg_cvss_score DESC;


-- ── Exercise 3, Task 2: Total bytes by protocol ────────────────────────────
SELECT
    protocol,
    SUM(bytes_sent)                             AS total_bytes_sent,
    SUM(bytes_received)                         AS total_bytes_received,
    SUM(bytes_sent + bytes_received)            AS total_bytes_transferred
FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
GROUP BY protocol
ORDER BY total_bytes_transferred DESC;


-- ── Exercise 3, Task 3: Anomaly count by type ──────────────────────────────
SELECT
    anomaly_type,
    COUNT(*) AS anomaly_count
FROM ANALYTICS_DEV_DB.STAGING.ANOMALIES
GROUP BY anomaly_type
ORDER BY anomaly_count DESC;


-- ── Exercise 3, Task 4: Failed login attempts per user ─────────────────────
SELECT
    user_id,
    COUNT(*) AS failed_login_count
FROM ANALYTICS_DEV_DB.STAGING.USER_ACTIVITY
WHERE activity_type = 'LOGIN'
  AND success = FALSE
GROUP BY user_id
ORDER BY failed_login_count DESC;


-- ── Exercise 3, Task 5: Departments with > 5 non-compliant assets ──────────
-- HAVING filters after GROUP BY — use it to filter aggregated results
SELECT
    department,
    COUNT(*) AS non_compliant_count
FROM ANALYTICS_DEV_DB.STAGING.ASSETS
WHERE compliance_status != 'COMPLIANT'
GROUP BY department
HAVING COUNT(*) > 5
ORDER BY non_compliant_count DESC;


-- =============================================================================
-- END OF BEGINNER ANSWER KEY
-- =============================================================================
