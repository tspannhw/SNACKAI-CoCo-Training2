-- =============================================================================
-- MODULE 1.3: SCHEMA EXPLORATION OF THE SECURITY DATA LAKE
-- =============================================================================
--
-- OBJECTIVE:
--   Perform a guided exploration of every table in the security data lake.
--   Understand the entity-relationship model, key columns, data volumes,
--   date ranges, and data quality before writing analytical queries.
--
-- WHY THIS MATTERS:
--   Security analysts who don't understand their data model waste hours
--   writing queries that join incorrectly, miss records, or produce
--   misleading counts. This module prevents that.
--
-- PREREQUISITES:
--   - Completed Module 1.1 (Snowflake Navigation)
--   - Context set: ROLE=ACCOUNTADMIN, WAREHOUSE=INGEST
--
-- DURATION: ~45 minutes (instructor-led)
-- =============================================================================

-- Set context for this module.
USE ROLE ACCOUNTADMIN;
USE WAREHOUSE INGEST;
USE DATABASE ANALYTICS_DEV_DB;
USE SCHEMA STAGING;


-- =============================================================================
-- SECTION 1: THE ENTITY-RELATIONSHIP MODEL
-- =============================================================================
-- Our security data lake has 15 tables organized into four domains:
--
-- CORE SECURITY OPERATIONS:
--   SECURITY_INCIDENTS    — The central fact table. Every investigation starts here.
--   VULNERABILITIES       — Known weaknesses in systems (linked to ASSETS).
--   ANOMALIES             — Unusual behavior detected by ML/rules engines.
--
-- BRIDGE TABLES (many-to-many relationships):
--   INCIDENT_VULNERABILITIES — Links incidents to the vulnerabilities involved.
--   INCIDENT_ANOMALIES      — Links incidents to the anomalies that triggered them.
--
-- OPERATIONAL DATA:
--   NETWORK_TRAFFIC   — Raw network flow records (source/dest IPs, ports, bytes).
--   USER_ACTIVITY     — User login, access, and action logs.
--   ASSETS            — Inventory of servers, endpoints, applications.
--
-- THREAT INTELLIGENCE:
--   THREAT_INTEL          — Internal/commercial threat feeds.
--   OSINT_THREAT_INTEL    — Open-source threat intelligence.
--   OSINT_THREAT_IPS      — Known malicious IP addresses.
--   OSINT_THREAT_URLS     — Known malicious URLs.
--   OSINT_VULNERABILITIES — Public vulnerability disclosures (CVE-like).
--
-- RISK SCORING:
--   CYBER_500_SCORES   — Cybersecurity risk scores for organizations.
--   COUNTRY_RISK_INDEX — Geopolitical/cyber risk by country.
--
-- KEY RELATIONSHIPS:
--   SECURITY_INCIDENTS ──┬──> INCIDENT_VULNERABILITIES ──> VULNERABILITIES
--                        └──> INCIDENT_ANOMALIES       ──> ANOMALIES
--   VULNERABILITIES ─────────> ASSETS (via asset_id)
--   NETWORK_TRAFFIC ─────────> ASSETS (via source/dest IPs)
--   USER_ACTIVITY ───────────> ASSETS (via asset_id)
-- =============================================================================


-- =============================================================================
-- SECTION 2: ROW COUNTS AND DATE RANGES FOR ALL TABLES
-- =============================================================================
-- This is your "data census" — know how much data you have and how fresh it is.
-- =============================================================================

-- ---- CORE SECURITY OPERATIONS ----

-- SECURITY_INCIDENTS: The heart of the security data lake.
SELECT
    'SECURITY_INCIDENTS'        AS table_name,
    COUNT(*)                    AS row_count,
    MIN(created_at)             AS earliest_record,
    MAX(created_at)             AS latest_record,
    DATEDIFF('day', MIN(created_at), MAX(created_at)) AS span_days
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS;

-- VULNERABILITIES: Known weaknesses tied to assets.
SELECT
    'VULNERABILITIES'           AS table_name,
    COUNT(*)                    AS row_count,
    MIN(discovered_date)        AS earliest_record,
    MAX(discovered_date)        AS latest_record,
    DATEDIFF('day', MIN(discovered_date), MAX(discovered_date)) AS span_days
FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES;

-- ANOMALIES: Behavioral deviations flagged by detection systems.
SELECT
    'ANOMALIES'                 AS table_name,
    COUNT(*)                    AS row_count,
    MIN(detected_at)            AS earliest_record,
    MAX(detected_at)            AS latest_record,
    DATEDIFF('day', MIN(detected_at), MAX(detected_at)) AS span_days
FROM ANALYTICS_DEV_DB.STAGING.ANOMALIES;

-- NETWORK_TRAFFIC: Raw network flow data (often the largest table).
SELECT
    'NETWORK_TRAFFIC'           AS table_name,
    COUNT(*)                    AS row_count,
    MIN(event_timestamp)        AS earliest_record,
    MAX(event_timestamp)        AS latest_record,
    DATEDIFF('day', MIN(event_timestamp), MAX(event_timestamp)) AS span_days
FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC;

-- USER_ACTIVITY: User actions and access events.
SELECT
    'USER_ACTIVITY'             AS table_name,
    COUNT(*)                    AS row_count,
    MIN(event_timestamp)        AS earliest_record,
    MAX(event_timestamp)        AS latest_record,
    DATEDIFF('day', MIN(event_timestamp), MAX(event_timestamp)) AS span_days
FROM ANALYTICS_DEV_DB.STAGING.USER_ACTIVITY;

-- ASSETS: System inventory (typically no timestamp, check for last_seen).
SELECT
    'ASSETS'                    AS table_name,
    COUNT(*)                    AS row_count
FROM ANALYTICS_DEV_DB.STAGING.ASSETS;

-- THREAT_INTEL: Internal and commercial threat feeds.
SELECT
    'THREAT_INTEL'              AS table_name,
    COUNT(*)                    AS row_count
FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL;


-- ---- BRIDGE TABLES ----

-- INCIDENT_VULNERABILITIES: How many incident-vulnerability links exist?
SELECT
    'INCIDENT_VULNERABILITIES'  AS table_name,
    COUNT(*)                    AS row_count
FROM ANALYTICS_DEV_DB.STAGING.INCIDENT_VULNERABILITIES;

-- INCIDENT_ANOMALIES: How many incident-anomaly links exist?
SELECT
    'INCIDENT_ANOMALIES'        AS table_name,
    COUNT(*)                    AS row_count
FROM ANALYTICS_DEV_DB.STAGING.INCIDENT_ANOMALIES;


-- ---- OSINT (OPEN SOURCE INTELLIGENCE) ----

SELECT
    'OSINT_THREAT_INTEL'        AS table_name,
    COUNT(*)                    AS row_count
FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_INTEL;

SELECT
    'OSINT_THREAT_IPS'          AS table_name,
    COUNT(*)                    AS row_count
FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_IPS;

SELECT
    'OSINT_THREAT_URLS'         AS table_name,
    COUNT(*)                    AS row_count
FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_URLS;

SELECT
    'OSINT_VULNERABILITIES'     AS table_name,
    COUNT(*)                    AS row_count
FROM ANALYTICS_DEV_DB.STAGING.OSINT_VULNERABILITIES;


-- ---- RISK SCORING ----

SELECT
    'CYBER_500_SCORES'          AS table_name,
    COUNT(*)                    AS row_count
FROM ANALYTICS_DEV_DB.STAGING.CYBER_500_SCORES;

SELECT
    'COUNTRY_RISK_INDEX'        AS table_name,
    COUNT(*)                    AS row_count
FROM ANALYTICS_DEV_DB.STAGING.COUNTRY_RISK_INDEX;


-- =============================================================================
-- SECTION 3: UNDERSTANDING RELATIONSHIPS VIA BRIDGE TABLES
-- =============================================================================
-- Bridge tables are the glue of your data model. They answer questions like:
--   "Which vulnerabilities were exploited in this incident?"
--   "Which anomalies triggered this incident?"
-- =============================================================================

-- How are incidents linked to vulnerabilities?
-- This query shows incidents with the count of associated vulnerabilities.
-- An incident with many linked vulns may indicate a coordinated attack.
WITH incident_vuln_counts AS (
    SELECT
        iv.incident_id,
        COUNT(iv.vuln_id) AS vuln_count
    FROM ANALYTICS_DEV_DB.STAGING.INCIDENT_VULNERABILITIES iv
    GROUP BY iv.incident_id
)
SELECT
    si.incident_id,
    si.severity,
    si.status,
    si.incident_type,
    ivc.vuln_count
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS si
JOIN incident_vuln_counts ivc
    ON si.incident_id = ivc.incident_id
ORDER BY ivc.vuln_count DESC
LIMIT 20;

-- How are incidents linked to anomalies?
-- This shows which incidents were triggered by behavioral anomalies.
WITH incident_anomaly_counts AS (
    SELECT
        ia.incident_id,
        COUNT(ia.anomaly_id) AS anomaly_count
    FROM ANALYTICS_DEV_DB.STAGING.INCIDENT_ANOMALIES ia
    GROUP BY ia.incident_id
)
SELECT
    si.incident_id,
    si.severity,
    si.status,
    si.incident_type,
    iac.anomaly_count
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS si
JOIN incident_anomaly_counts iac
    ON si.incident_id = iac.incident_id
ORDER BY iac.anomaly_count DESC
LIMIT 20;

-- How are vulnerabilities linked to assets?
-- This shows which assets have the most vulnerabilities — your riskiest systems.
WITH asset_vuln_counts AS (
    SELECT
        asset_id,
        COUNT(*)          AS vuln_count,
        SUM(CASE WHEN severity = 'CRITICAL' THEN 1 ELSE 0 END) AS critical_count,
        SUM(CASE WHEN severity = 'HIGH' THEN 1 ELSE 0 END)     AS high_count
    FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
    GROUP BY asset_id
)
SELECT
    a.asset_id,
    a.asset_name,
    avc.vuln_count,
    avc.critical_count,
    avc.high_count
FROM ANALYTICS_DEV_DB.STAGING.ASSETS a
JOIN asset_vuln_counts avc
    ON a.asset_id = avc.asset_id
ORDER BY avc.vuln_count DESC
LIMIT 20;


-- =============================================================================
-- SECTION 4: DISTINCT VALUES FOR KEY CATEGORICAL COLUMNS
-- =============================================================================
-- Before filtering on a column, you need to know what values it contains.
-- This prevents typos in WHERE clauses and reveals unexpected categories.
-- =============================================================================

-- SECURITY_INCIDENTS: What severity levels exist?
SELECT severity, COUNT(*) AS cnt
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
GROUP BY severity
ORDER BY cnt DESC;

-- SECURITY_INCIDENTS: What statuses exist?
-- Common lifecycle: OPEN → INVESTIGATING → CONTAINED → RESOLVED → CLOSED
SELECT status, COUNT(*) AS cnt
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
GROUP BY status
ORDER BY cnt DESC;

-- SECURITY_INCIDENTS: What types of incidents do we see?
SELECT incident_type, COUNT(*) AS cnt
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
GROUP BY incident_type
ORDER BY cnt DESC;

-- VULNERABILITIES: What severity levels exist?
SELECT severity, COUNT(*) AS cnt
FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
GROUP BY severity
ORDER BY cnt DESC;

-- ANOMALIES: What types of anomalies are detected?
SELECT anomaly_type, COUNT(*) AS cnt
FROM ANALYTICS_DEV_DB.STAGING.ANOMALIES
GROUP BY anomaly_type
ORDER BY cnt DESC;

-- USER_ACTIVITY: What types of user actions are logged?
SELECT activity_type, COUNT(*) AS cnt
FROM ANALYTICS_DEV_DB.STAGING.USER_ACTIVITY
GROUP BY activity_type
ORDER BY cnt DESC;

-- ASSETS: What types of assets exist in our inventory?
SELECT asset_type, COUNT(*) AS cnt
FROM ANALYTICS_DEV_DB.STAGING.ASSETS
GROUP BY asset_type
ORDER BY cnt DESC;


-- =============================================================================
-- SECTION 5: SAMPLE DATA FROM EACH TABLE
-- =============================================================================
-- Seeing actual data helps you understand what each column represents.
-- We sample 5 rows from each table to keep output manageable.
-- =============================================================================

-- SECURITY_INCIDENTS: The central incident register.
SELECT * FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS LIMIT 5;

-- VULNERABILITIES: Known weaknesses in your infrastructure.
SELECT * FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES LIMIT 5;

-- ANOMALIES: Deviations from normal behavior patterns.
SELECT * FROM ANALYTICS_DEV_DB.STAGING.ANOMALIES LIMIT 5;

-- NETWORK_TRAFFIC: Raw network flow records.
SELECT * FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC LIMIT 5;

-- USER_ACTIVITY: User action and access logs.
SELECT * FROM ANALYTICS_DEV_DB.STAGING.USER_ACTIVITY LIMIT 5;

-- ASSETS: Your system inventory.
SELECT * FROM ANALYTICS_DEV_DB.STAGING.ASSETS LIMIT 5;

-- THREAT_INTEL: Threat intelligence indicators.
SELECT * FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL LIMIT 5;

-- INCIDENT_VULNERABILITIES: Bridge linking incidents to vulnerabilities.
SELECT * FROM ANALYTICS_DEV_DB.STAGING.INCIDENT_VULNERABILITIES LIMIT 5;

-- INCIDENT_ANOMALIES: Bridge linking incidents to anomalies.
SELECT * FROM ANALYTICS_DEV_DB.STAGING.INCIDENT_ANOMALIES LIMIT 5;

-- OSINT_THREAT_INTEL: Open source threat intelligence.
SELECT * FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_INTEL LIMIT 5;

-- OSINT_THREAT_IPS: Known malicious IP addresses.
SELECT * FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_IPS LIMIT 5;

-- OSINT_THREAT_URLS: Known malicious URLs.
SELECT * FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_URLS LIMIT 5;

-- OSINT_VULNERABILITIES: Public vulnerability disclosures.
SELECT * FROM ANALYTICS_DEV_DB.STAGING.OSINT_VULNERABILITIES LIMIT 5;

-- CYBER_500_SCORES: Organizational cybersecurity risk scores.
SELECT * FROM ANALYTICS_DEV_DB.STAGING.CYBER_500_SCORES LIMIT 5;

-- COUNTRY_RISK_INDEX: Country-level cyber risk indicators.
SELECT * FROM ANALYTICS_DEV_DB.STAGING.COUNTRY_RISK_INDEX LIMIT 5;


-- =============================================================================
-- SECTION 6: DATA QUALITY CHECKS
-- =============================================================================
-- Before trusting your data for investigations, verify its quality.
-- NULL values, duplicates, and unexpected categories can lead to
-- incorrect conclusions — dangerous in a security context.
-- =============================================================================

-- Check for NULL values in critical columns of SECURITY_INCIDENTS.
-- Any NULLs in incident_id, severity, or status are red flags.
SELECT
    COUNT(*)                                              AS total_rows,
    COUNT(incident_id)                                    AS non_null_incident_id,
    COUNT(*) - COUNT(incident_id)                         AS null_incident_id,
    COUNT(*) - COUNT(severity)                            AS null_severity,
    COUNT(*) - COUNT(status)                              AS null_status,
    COUNT(*) - COUNT(incident_type)                       AS null_incident_type,
    COUNT(*) - COUNT(created_at)                          AS null_created_at
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS;

-- Check for duplicate incident IDs — should be zero.
-- Duplicates could mean a data pipeline bug or replay issue.
SELECT
    incident_id,
    COUNT(*) AS duplicate_count
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
GROUP BY incident_id
HAVING COUNT(*) > 1
ORDER BY duplicate_count DESC
LIMIT 10;

-- Check for NULL values in VULNERABILITIES critical columns.
SELECT
    COUNT(*)                                              AS total_rows,
    COUNT(*) - COUNT(vulnerability_id)                    AS null_vuln_id,
    COUNT(*) - COUNT(severity)                            AS null_severity,
    COUNT(*) - COUNT(asset_id)                            AS null_asset_id,
    COUNT(*) - COUNT(discovered_at)                       AS null_discovered_at
FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES;

-- Check for duplicate vulnerability IDs.
SELECT
    vulnerability_id,
    COUNT(*) AS duplicate_count
FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
GROUP BY vulnerability_id
HAVING COUNT(*) > 1
ORDER BY duplicate_count DESC
LIMIT 10;

-- Check for orphaned bridge table records.
-- An orphan is a link record where the parent (incident or vulnerability) is missing.
-- These indicate data integrity issues in the pipeline.

-- Orphaned incident_vulnerabilities: incident_id exists in bridge but not in incidents.
SELECT COUNT(*) AS orphaned_incident_vuln_links
FROM ANALYTICS_DEV_DB.STAGING.INCIDENT_VULNERABILITIES iv
LEFT JOIN ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS si
    ON iv.incident_id = si.incident_id
WHERE si.incident_id IS NULL;

-- Orphaned incident_vulnerabilities: vulnerability_id in bridge but not in vulnerabilities.
SELECT COUNT(*) AS orphaned_vuln_links
FROM ANALYTICS_DEV_DB.STAGING.INCIDENT_VULNERABILITIES iv
LEFT JOIN ANALYTICS_DEV_DB.STAGING.VULNERABILITIES v
    ON iv.vulnerability_id = v.vulnerability_id
WHERE v.vulnerability_id IS NULL;

-- Orphaned incident_anomalies: anomaly_id in bridge but not in anomalies.
SELECT COUNT(*) AS orphaned_anomaly_links
FROM ANALYTICS_DEV_DB.STAGING.INCIDENT_ANOMALIES ia
LEFT JOIN ANALYTICS_DEV_DB.STAGING.ANOMALIES a
    ON ia.anomaly_id = a.anomaly_id
WHERE a.anomaly_id IS NULL;

-- Distinct value counts for key columns across core tables.
-- This gives a quick "cardinality" view of your data.
SELECT
    'SECURITY_INCIDENTS'    AS table_name,
    'incident_id'           AS column_name,
    COUNT(DISTINCT incident_id) AS distinct_values
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
UNION ALL
SELECT 'SECURITY_INCIDENTS', 'severity', COUNT(DISTINCT severity)
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
UNION ALL
SELECT 'SECURITY_INCIDENTS', 'status', COUNT(DISTINCT status)
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
UNION ALL
SELECT 'SECURITY_INCIDENTS', 'incident_type', COUNT(DISTINCT incident_type)
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
UNION ALL
SELECT 'VULNERABILITIES', 'vulnerability_id', COUNT(DISTINCT vulnerability_id)
FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
UNION ALL
SELECT 'VULNERABILITIES', 'severity', COUNT(DISTINCT severity)
FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
UNION ALL
SELECT 'VULNERABILITIES', 'asset_id', COUNT(DISTINCT asset_id)
FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
UNION ALL
SELECT 'ANOMALIES', 'anomaly_id', COUNT(DISTINCT anomaly_id)
FROM ANALYTICS_DEV_DB.STAGING.ANOMALIES
UNION ALL
SELECT 'ANOMALIES', 'anomaly_type', COUNT(DISTINCT anomaly_type)
FROM ANALYTICS_DEV_DB.STAGING.ANOMALIES
UNION ALL
SELECT 'ASSETS', 'asset_id', COUNT(DISTINCT asset_id)
FROM ANALYTICS_DEV_DB.STAGING.ASSETS
UNION ALL
SELECT 'ASSETS', 'asset_type', COUNT(DISTINCT asset_type)
FROM ANALYTICS_DEV_DB.STAGING.ASSETS
ORDER BY table_name, column_name;


-- =============================================================================
-- SECTION 7: NETWORK TRAFFIC DEEP DIVE
-- =============================================================================
-- Network traffic is typically the highest-volume table. Let's understand
-- its shape before attempting joins or aggregations.
-- =============================================================================

-- What protocols are present?
SELECT protocol, COUNT(*) AS flow_count
FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
GROUP BY protocol
ORDER BY flow_count DESC;

-- What are the top source IPs by volume?
-- High-volume sources could be legitimate servers or potential attackers.
SELECT
    source_ip,
    COUNT(*)          AS flow_count,
    SUM(bytes_sent)   AS total_bytes_sent
FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
GROUP BY source_ip
ORDER BY flow_count DESC
LIMIT 20;

-- What are the top destination ports?
-- Unexpected ports (not 80, 443, 22, etc.) may indicate lateral movement.
SELECT
    destination_port,
    COUNT(*) AS flow_count
FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
GROUP BY destination_port
ORDER BY flow_count DESC
LIMIT 20;


-- =============================================================================
-- SECTION 8: USER ACTIVITY DEEP DIVE
-- =============================================================================
-- User activity logs are essential for insider threat detection,
-- access auditing, and incident response.
-- =============================================================================

-- How many distinct users are in the activity log?
SELECT
    COUNT(DISTINCT user_id) AS distinct_users
FROM ANALYTICS_DEV_DB.STAGING.USER_ACTIVITY;

-- Who are the most active users?
-- Extremely high activity could indicate automated processes or compromise.
SELECT
    user_id,
    COUNT(*) AS activity_count
FROM ANALYTICS_DEV_DB.STAGING.USER_ACTIVITY
GROUP BY user_id
ORDER BY activity_count DESC
LIMIT 20;


-- =============================================================================
-- SECTION 9: THREAT INTELLIGENCE OVERVIEW
-- =============================================================================
-- Threat intelligence feeds are used to correlate internal events with
-- known threats. Understanding their coverage helps you set expectations.
-- =============================================================================

-- What types of OSINT threat intelligence do we have?
SELECT
    'OSINT_THREAT_IPS'   AS source,
    COUNT(*)             AS record_count
FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_IPS
UNION ALL
SELECT 'OSINT_THREAT_URLS', COUNT(*)
FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_URLS
UNION ALL
SELECT 'OSINT_VULNERABILITIES', COUNT(*)
FROM ANALYTICS_DEV_DB.STAGING.OSINT_VULNERABILITIES
UNION ALL
SELECT 'OSINT_THREAT_INTEL', COUNT(*)
FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_INTEL
ORDER BY record_count DESC;

-- Preview OSINT threat IPs — these are known-bad IP addresses.
-- You'll cross-reference these with NETWORK_TRAFFIC in later modules.
SELECT *
FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_IPS
LIMIT 10;

-- Preview OSINT threat URLs — known malicious URLs.
SELECT *
FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_URLS
LIMIT 10;


-- =============================================================================
-- SECTION 10: RISK SCORING TABLES
-- =============================================================================
-- These tables provide organizational and geopolitical risk context
-- for your security investigations.
-- =============================================================================

-- CYBER_500_SCORES: Cybersecurity ratings for organizations.
-- Useful for third-party risk management.
SELECT *
FROM ANALYTICS_DEV_DB.STAGING.CYBER_500_SCORES
LIMIT 10;

-- COUNTRY_RISK_INDEX: Geopolitical cyber risk by country.
-- Useful for correlating attack sources with high-risk regions.
SELECT *
FROM ANALYTICS_DEV_DB.STAGING.COUNTRY_RISK_INDEX
ORDER BY 1
LIMIT 10;


-- =============================================================================
-- SECTION 11: HANDS-ON EXERCISES
-- =============================================================================
-- Complete these exercises to solidify your understanding of the schema.
-- =============================================================================

-- EXERCISE 1: Incident-Vulnerability Full Join
-- Write a query that shows each incident with its associated vulnerability
-- details (severity, description). Use the bridge table to join them.
-- Use a CTE for the bridge join, then join to incidents.
-- HINT: SECURITY_INCIDENTS → INCIDENT_VULNERABILITIES → VULNERABILITIES

-- EXERCISE 2: Data Freshness Report
-- Create a single result set showing the table name, row count,
-- and latest timestamp for ALL core tables (incidents, vulns, anomalies,
-- network_traffic, user_activity). Which table is most stale?

-- EXERCISE 3: NULL Audit
-- Pick any 3 tables and check for NULLs in their primary key and
-- most important columns. Report the NULL percentage for each.

-- EXERCISE 4: Cross-Reference Threat Intelligence
-- How many distinct IPs in OSINT_THREAT_IPS also appear as source_ip
-- in NETWORK_TRAFFIC? This is a basic threat correlation query.
-- (We'll build more sophisticated versions in later modules.)


-- =============================================================================
-- RECAP
-- =============================================================================
-- In this module you learned:
--   1. The entity-relationship model of the security data lake
--   2. Row counts and date ranges for all 15 tables
--   3. How bridge tables connect incidents to vulnerabilities and anomalies
--   4. Distinct categorical values for filtering (severity, status, types)
--   5. Data quality checks: NULLs, duplicates, orphaned records
--   6. Network traffic and user activity patterns
--   7. Threat intelligence coverage
--
-- KEY TAKEAWAY:
--   Always explore your data before analyzing it. Know the volume, freshness,
--   quality, and relationships. This prevents incorrect conclusions that
--   could impact real security decisions.
--
-- NEXT: Module 2 — SQL Fundamentals for Security Analysis
-- =============================================================================
