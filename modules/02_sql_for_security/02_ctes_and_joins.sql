-- =============================================================================
-- MODULE 2, LESSON 2: CTEs AND JOINS FOR SECURITY ANALYSIS
-- =============================================================================
-- Skill Level: INTERMEDIATE
-- Estimated Time: 60-75 minutes
-- Prerequisites: Lesson 01 (basic queries)
--
-- In this lesson you will learn:
--   1. JOIN types: INNER, LEFT, CROSS
--   2. Link table patterns (many-to-many relationships)
--   3. Multi-table joins for correlated security analysis
--   4. CTEs (Common Table Expressions) for readable, multi-step queries
--   5. Cross-referencing internal threat intel with OSINT data
--
-- WHY CTEs OVER SUBQUERIES?
--   CTEs make complex queries readable by naming each logical step.
--   Security investigations often chain 3-5 steps — CTEs let you read
--   them top-to-bottom like an investigation narrative.
-- =============================================================================

USE ROLE ACCOUNTADMIN;
USE WAREHOUSE INGEST;
USE SCHEMA ANALYTICS_DEV_DB.STAGING;

SET analysis_start = '2024-01-01'::TIMESTAMP;
SET analysis_end   = CURRENT_TIMESTAMP();

-- =============================================================================
-- SECTION 1: JOIN FUNDAMENTALS
-- =============================================================================

-- ---------------------------------------------------------------------------
-- INNER JOIN: Returns only rows that match in BOTH tables.
-- Think of it as "give me records that exist on both sides."
-- ---------------------------------------------------------------------------

-- Example 1a: Join assets to their vulnerabilities
-- Scenario: "Show me each vulnerability alongside its affected asset details."
SELECT
    v.vuln_id,
    v.cve_id,
    v.vulnerability_name,
    v.cvss_score,
    a.asset_name,
    a.asset_type,
    a.criticality,
    a.department
FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES v
INNER JOIN ANALYTICS_DEV_DB.STAGING.ASSETS a
    ON v.asset_id = a.asset_id
WHERE v.cvss_score >= 7.0
ORDER BY v.cvss_score DESC;

-- ---------------------------------------------------------------------------
-- LEFT JOIN: Returns ALL rows from the left table, plus matches from the right.
-- Rows with no match get NULLs for right-side columns.
-- Useful for finding "missing" relationships.
-- ---------------------------------------------------------------------------

-- Example 1b: Find assets with NO vulnerabilities
-- Scenario: "Which assets haven't been scanned or have no known vulns?"
SELECT
    a.asset_id,
    a.asset_name,
    a.asset_type,
    a.last_scan_date,
    v.vuln_id
FROM ANALYTICS_DEV_DB.STAGING.ASSETS a
LEFT JOIN ANALYTICS_DEV_DB.STAGING.VULNERABILITIES v
    ON a.asset_id = v.asset_id
WHERE v.vuln_id IS NULL
ORDER BY a.last_scan_date ASC;
-- The WHERE v.vuln_id IS NULL trick turns a LEFT JOIN into an "anti-join" —
-- returning only rows that DON'T have a match.

-- ---------------------------------------------------------------------------
-- CROSS JOIN: Every row from table A combined with every row from table B.
-- Use sparingly — it creates A×B rows. Useful for generating comparison grids.
-- ---------------------------------------------------------------------------

-- Example 1c: Compare every threat actor against every critical asset
-- Scenario: "Generate a risk matrix of threat actors vs critical assets."
SELECT
    t.threat_actor,
    t.threat_type,
    a.asset_name,
    a.criticality
FROM (
    SELECT DISTINCT threat_actor, threat_type
    FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
    WHERE threat_actor IS NOT NULL
    LIMIT 10
) t
CROSS JOIN (
    SELECT asset_name, criticality
    FROM ANALYTICS_DEV_DB.STAGING.ASSETS
    WHERE criticality = 'CRITICAL'
    LIMIT 10
) a
ORDER BY t.threat_actor, a.asset_name;

-- =============================================================================
-- SECTION 2: LINK TABLES (MANY-TO-MANY RELATIONSHIPS)
-- =============================================================================
-- In security data, one incident can relate to MANY vulnerabilities,
-- and one vulnerability can appear in MANY incidents. Link tables
-- (also called junction/bridge tables) connect them.

-- Example 2a: Join incidents to vulnerabilities via the link table
-- Scenario: "Which vulnerabilities were exploited in each incident?"
SELECT
    si.incident_id,
    si.incident_type,
    si.severity        AS incident_severity,
    v.cve_id,
    v.vulnerability_name,
    v.cvss_score,
    v.exploit_available
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS si
INNER JOIN ANALYTICS_DEV_DB.STAGING.INCIDENT_VULNERABILITIES iv
    ON si.incident_id = iv.incident_id
INNER JOIN ANALYTICS_DEV_DB.STAGING.VULNERABILITIES v
    ON iv.vuln_id = v.vuln_id
WHERE si.severity IN ('CRITICAL', 'HIGH')
ORDER BY si.incident_timestamp DESC, v.cvss_score DESC;

-- Example 2b: Join incidents to anomalies via the link table
-- Scenario: "Which anomalies triggered or correlate with incidents?"
SELECT
    si.incident_id,
    si.incident_type,
    si.severity,
    an.anomaly_id,
    an.anomaly_type,
    an.risk_score,
    an.deviation_pct,
    an.description     AS anomaly_description
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS si
INNER JOIN ANALYTICS_DEV_DB.STAGING.INCIDENT_ANOMALIES ia
    ON si.incident_id = ia.incident_id
INNER JOIN ANALYTICS_DEV_DB.STAGING.ANOMALIES an
    ON ia.anomaly_id = an.anomaly_id
ORDER BY an.risk_score DESC;

-- =============================================================================
-- SECTION 3: MULTI-TABLE JOINS
-- =============================================================================

-- Example 3a: Full incident context — incident + vulnerability + asset
-- Scenario: "For each critical incident, show the exploited vuln AND the affected asset."
SELECT
    si.incident_id,
    si.incident_type,
    si.severity        AS incident_severity,
    si.status,
    v.cve_id,
    v.vulnerability_name,
    v.cvss_score,
    a.asset_name,
    a.criticality      AS asset_criticality,
    a.department,
    a.owner            AS asset_owner
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS si
INNER JOIN ANALYTICS_DEV_DB.STAGING.INCIDENT_VULNERABILITIES iv
    ON si.incident_id = iv.incident_id
INNER JOIN ANALYTICS_DEV_DB.STAGING.VULNERABILITIES v
    ON iv.vuln_id = v.vuln_id
INNER JOIN ANALYTICS_DEV_DB.STAGING.ASSETS a
    ON v.asset_id = a.asset_id
WHERE si.severity = 'Critical'
  AND a.criticality = 'CRITICAL'
ORDER BY v.cvss_score DESC;

-- =============================================================================
-- SECTION 4: CTEs — COMMON TABLE EXPRESSIONS
-- =============================================================================
-- A CTE is a named temporary result set defined with WITH ... AS (...).
-- CTEs make complex queries readable by breaking them into named steps.
-- Rule: prefer CTEs over nested subqueries (per project standards).

-- Example 4a: Simple CTE — find critical assets with exploitable vulnerabilities
-- Scenario: "Which critical assets have exploitable vulns with no patch?"
WITH exploitable_vulns AS (
    -- Step 1: Find vulnerabilities that can be exploited and have no fix
    SELECT
        vuln_id,
        asset_id,
        cve_id,
        vulnerability_name,
        cvss_score
    FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
    WHERE exploit_available = TRUE
      AND patch_available = FALSE
      AND cvss_score >= 7.0
),
critical_assets AS (
    -- Step 2: Identify assets classified as critical
    SELECT
        asset_id,
        asset_name,
        department,
        owner
    FROM ANALYTICS_DEV_DB.STAGING.ASSETS
    WHERE criticality = 'CRITICAL'
)
-- Step 3: Join the two sets to find the intersection
SELECT
    ca.asset_name,
    ca.department,
    ca.owner,
    ev.cve_id,
    ev.vulnerability_name,
    ev.cvss_score
FROM exploitable_vulns ev
INNER JOIN critical_assets ca
    ON ev.asset_id = ca.asset_id
ORDER BY ev.cvss_score DESC;

-- Example 4b: Multi-step CTE — incident correlation analysis
-- Scenario: "Find incidents that are correlated with BOTH anomalies AND vulnerabilities."
WITH incidents_with_vulns AS (
    -- Step 1: Incidents that have linked vulnerabilities
    SELECT DISTINCT si.incident_id
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS si
    INNER JOIN ANALYTICS_DEV_DB.STAGING.INCIDENT_VULNERABILITIES iv
        ON si.incident_id = iv.incident_id
),
incidents_with_anomalies AS (
    -- Step 2: Incidents that have linked anomalies
    SELECT DISTINCT si.incident_id
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS si
    INNER JOIN ANALYTICS_DEV_DB.STAGING.INCIDENT_ANOMALIES ia
        ON si.incident_id = ia.incident_id
),
correlated_incidents AS (
    -- Step 3: Incidents that appear in BOTH sets (have vulns AND anomalies)
    SELECT iwv.incident_id
    FROM incidents_with_vulns iwv
    INNER JOIN incidents_with_anomalies iwa
        ON iwv.incident_id = iwa.incident_id
)
-- Step 4: Pull full details for those correlated incidents
SELECT
    si.incident_id,
    si.incident_type,
    si.severity,
    si.status,
    si.description,
    si.incident_timestamp
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS si
INNER JOIN correlated_incidents ci
    ON si.incident_id = ci.incident_id
ORDER BY si.severity DESC, si.incident_timestamp DESC;

-- =============================================================================
-- SECTION 5: CROSS-REFERENCING INTERNAL INTEL WITH OSINT
-- =============================================================================

-- Example 5a: Match internal threat intel IOCs against OSINT feeds
-- Scenario: "Do any of our internal IOCs appear in OSINT threat data?"
WITH internal_ip_iocs AS (
    -- Our internally tracked malicious IPs
    SELECT
        ioc_id,
        ioc_value       AS ip_address,
        threat_type,
        threat_actor,
        confidence_level
    FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
    WHERE ioc_type = 'IP'
)
SELECT
    ii.ip_address,
    ii.threat_type      AS internal_classification,
    ii.threat_actor,
    ii.confidence_level AS internal_confidence,
    oti.threat_level    AS osint_threat_level,
    oti.source          AS osint_source
FROM internal_ip_iocs ii
INNER JOIN ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_IPS oti
    ON ii.ip_address = oti.ip_address
ORDER BY ii.confidence_level DESC;

-- Example 5b: Find network traffic from OSINT-flagged IPs
-- Scenario: "Is any of our network traffic coming from known-bad IPs?"
WITH bad_ips AS (
    SELECT DISTINCT ip_address
    FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_IPS
)
SELECT
    nt.event_timestamp,
    nt.source_ip,
    nt.destination_ip,
    nt.destination_port,
    nt.protocol,
    nt.bytes_sent,
    nt.action,
    nt.threat_category
FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC nt
INNER JOIN bad_ips bi
    ON nt.source_ip = bi.ip_address
WHERE nt.event_timestamp BETWEEN $analysis_start AND $analysis_end
ORDER BY nt.event_timestamp DESC
LIMIT 100;

-- Example 5c: Cross-reference CVEs in vulns against OSINT vulnerability data
-- Scenario: "Which of our vulnerabilities are being actively discussed in OSINT?"
WITH our_cves AS (
    SELECT DISTINCT
        cve_id,
        vulnerability_name,
        cvss_score,
        exploit_available
    FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
    WHERE cve_id IS NOT NULL
)
SELECT
    oc.cve_id,
    oc.vulnerability_name,
    oc.cvss_score,
    oc.exploit_available,
    ov.vendor              AS osint_vendor,
    ov.product             AS osint_product
FROM our_cves oc
INNER JOIN ANALYTICS_DEV_DB.STAGING.OSINT_VULNERABILITIES ov
    ON oc.cve_id = ov.cve_id
ORDER BY oc.cvss_score DESC;

-- =============================================================================
-- EXERCISES
-- =============================================================================
-- 1. Write a LEFT JOIN to find threat intel IOCs that do NOT appear in any
--    OSINT feed. (Hint: use the IS NULL anti-join pattern from Example 1b.)
--
-- 2. Using CTEs, find all users whose activity originated from an IP that
--    also appears in SECURITY_INCIDENTS as a source_ip. Name each CTE step.
--
-- 3. Build a 3-table join: SECURITY_INCIDENTS → INCIDENT_ANOMALIES → ANOMALIES,
--    filtered to anomalies with risk_score > 80. Show the incident details
--    alongside the anomaly risk_score and recommended_action.
--
-- 4. Create a CTE pipeline that:
--    a) Finds all CRITICAL vulns with exploits
--    b) Joins to ASSETS to get department
--    c) Aggregates to show vuln count per department
--    d) Orders by count descending
-- =============================================================================
