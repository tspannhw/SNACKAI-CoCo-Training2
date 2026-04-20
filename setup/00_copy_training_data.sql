-- =============================================================================
-- 00_copy_training_data.sql
-- =============================================================================
-- Purpose:  Copy production security data into the ANALYTICS_DEV_DB.STAGING
--           training schema so analysts can learn SQL, Cortex AI functions,
--           and dashboard building without touching production tables.
--
-- Sources:
--   - SECURITY_LAKEHOUSE.SECURITY_DATA  (incidents, vulns, anomalies, etc.)
--   - OSINT_DB.OSINT                    (open-source threat intelligence)
--   - OSINT_DB.WORLD_MONITOR            (country risk index)
--   - SECURITYSCORECARD_CYBER_500__CYBERSECURITY_RATINGS_BY_DOMAIN.PUBLIC
--                                        (cyber 500 scores)
--
-- Target:   ANALYTICS_DEV_DB.STAGING.*
--
-- Rules:
--   - Fully qualified table names everywhere
--   - CREATE OR REPLACE (never DROP + CREATE)
--   - snake_case for all object names
--   - No GRANT / REVOKE (RBAC managed by platform team)
--
-- Usage:    Run once before the training day to seed the training schema.
-- =============================================================================

USE ROLE ACCOUNTADMIN;
USE WAREHOUSE INGEST;

-- -------------------------------------------------------------------------
-- Schema setup
-- -------------------------------------------------------------------------
CREATE SCHEMA IF NOT EXISTS ANALYTICS_DEV_DB.STAGING;

-- =========================================================================
-- 1. SECURITY_LAKEHOUSE.SECURITY_DATA  →  ANALYTICS_DEV_DB.STAGING
-- =========================================================================

-- 1a. security_incidents  (≈499 rows)
CREATE OR REPLACE TABLE ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS AS
SELECT
    INCIDENT_ID,
    INCIDENT_TIMESTAMP,
    INCIDENT_TYPE,
    SEVERITY,
    STATUS,
    SOURCE_IP,
    DESTINATION_IP,
    SOURCE_HOST,
    DESTINATION_HOST,
    USER_ID,
    AFFECTED_ASSET,
    DESCRIPTION,
    INVESTIGATION_NOTES,
    RESOLUTION,
    CREATED_AT,
    UPDATED_AT,
    CLOSED_AT
FROM SECURITY_LAKEHOUSE.SECURITY_DATA.SECURITY_INCIDENTS;

-- 1b. vulnerabilities  (≈1056 rows)
CREATE OR REPLACE TABLE ANALYTICS_DEV_DB.STAGING.VULNERABILITIES AS
SELECT
    VULN_ID,
    CVE_ID,
    ASSET_ID,
    ASSET_TYPE,
    VULNERABILITY_NAME,
    SEVERITY,
    CVSS_SCORE,
    ATTACK_VECTOR,
    EXPLOIT_AVAILABLE,
    PATCH_AVAILABLE,
    DISCOVERED_DATE,
    REMEDIATION_STATUS,
    REMEDIATION_DUE_DATE,
    AFFECTED_SOFTWARE,
    AFFECTED_VERSION,
    FIXED_VERSION,
    SOURCE_FEED
FROM SECURITY_LAKEHOUSE.SECURITY_DATA.VULNERABILITIES;

-- 1c. anomalies  (≈790 rows)
CREATE OR REPLACE TABLE ANALYTICS_DEV_DB.STAGING.ANOMALIES AS
SELECT
    ANOMALY_ID,
    DETECTED_AT,
    ANOMALY_TYPE,
    RISK_SCORE,
    ENTITY_TYPE,
    ENTITY_ID,
    BASELINE_VALUE,
    OBSERVED_VALUE,
    DEVIATION_PCT,
    CONFIDENCE_SCORE,
    RELATED_INCIDENTS,
    DESCRIPTION,
    RECOMMENDED_ACTION
FROM SECURITY_LAKEHOUSE.SECURITY_DATA.ANOMALIES;

-- 1d. network_traffic  (≈2000 rows)
CREATE OR REPLACE TABLE ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC AS
SELECT
    LOG_ID,
    EVENT_TIMESTAMP,
    SOURCE_IP,
    DESTINATION_IP,
    SOURCE_PORT,
    DESTINATION_PORT,
    PROTOCOL,
    BYTES_SENT,
    BYTES_RECEIVED,
    PACKETS_SENT,
    PACKETS_RECEIVED,
    ACTION,
    THREAT_CATEGORY,
    GEO_SOURCE,
    GEO_DESTINATION
FROM SECURITY_LAKEHOUSE.SECURITY_DATA.NETWORK_TRAFFIC;

-- 1e. user_activity  (≈1500 rows)
CREATE OR REPLACE TABLE ANALYTICS_DEV_DB.STAGING.USER_ACTIVITY AS
SELECT
    ACTIVITY_ID,
    EVENT_TIMESTAMP,
    USER_ID,
    USER_EMAIL,
    ACTIVITY_TYPE,
    RESOURCE_ACCESSED,
    SOURCE_IP,
    DEVICE_TYPE,
    BROWSER,
    LOCATION,
    SUCCESS,
    RISK_INDICATORS
FROM SECURITY_LAKEHOUSE.SECURITY_DATA.USER_ACTIVITY;

-- 1f. assets  (≈518 rows)
CREATE OR REPLACE TABLE ANALYTICS_DEV_DB.STAGING.ASSETS AS
SELECT
    ASSET_ID,
    ASSET_NAME,
    ASSET_TYPE,
    OPERATING_SYSTEM,
    IP_ADDRESS,
    MAC_ADDRESS,
    LOCATION,
    DEPARTMENT,
    OWNER,
    CRITICALITY,
    LAST_SCAN_DATE,
    COMPLIANCE_STATUS
FROM SECURITY_LAKEHOUSE.SECURITY_DATA.ASSETS;

-- 1g. threat_intel  (≈515 rows)
CREATE OR REPLACE TABLE ANALYTICS_DEV_DB.STAGING.THREAT_INTEL AS
SELECT
    IOC_ID,
    IOC_TYPE,
    IOC_VALUE,
    THREAT_TYPE,
    THREAT_ACTOR,
    CONFIDENCE_LEVEL,
    FIRST_SEEN,
    LAST_SEEN,
    SOURCE_FEED,
    TAGS,
    DESCRIPTION
FROM SECURITY_LAKEHOUSE.SECURITY_DATA.THREAT_INTEL;

-- 1h. incident_vulnerabilities  (≈500 rows)
CREATE OR REPLACE TABLE ANALYTICS_DEV_DB.STAGING.INCIDENT_VULNERABILITIES AS
SELECT *
FROM SECURITY_LAKEHOUSE.SECURITY_DATA.INCIDENT_VULNERABILITIES;

-- 1i. incident_anomalies  (≈600 rows)
CREATE OR REPLACE TABLE ANALYTICS_DEV_DB.STAGING.INCIDENT_ANOMALIES AS
SELECT *
FROM SECURITY_LAKEHOUSE.SECURITY_DATA.INCIDENT_ANOMALIES;

-- =========================================================================
-- 2. OSINT_DB.OSINT  →  ANALYTICS_DEV_DB.STAGING
-- =========================================================================

-- 2a. osint_threat_intel  (≈1754 rows)
CREATE OR REPLACE TABLE ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_INTEL AS
SELECT *
FROM OSINT_DB.OSINT.THREAT_INTEL;

-- 2b. osint_threat_ips  (≈401 rows)
CREATE OR REPLACE TABLE ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_IPS AS
SELECT *
FROM OSINT_DB.OSINT.THREAT_IPS;

-- 2c. osint_threat_urls  (≈100 rows)
CREATE OR REPLACE TABLE ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_URLS AS
SELECT *
FROM OSINT_DB.OSINT.THREAT_URLS;

-- 2d. osint_vulnerabilities  (≈1573 rows)
CREATE OR REPLACE TABLE ANALYTICS_DEV_DB.STAGING.OSINT_VULNERABILITIES AS
SELECT *
FROM OSINT_DB.OSINT.VULNERABILITIES;

-- =========================================================================
-- 3. SECURITYSCORECARD  →  ANALYTICS_DEV_DB.STAGING
-- =========================================================================

-- 3a. cyber_500_scores  (≈500 rows)
CREATE OR REPLACE TABLE ANALYTICS_DEV_DB.STAGING.CYBER_500_SCORES AS
SELECT *
FROM SECURITYSCORECARD_CYBER_500__CYBERSECURITY_RATINGS_BY_DOMAIN.PUBLIC.CYBER_500_SCORES;

-- =========================================================================
-- 4. OSINT_DB.WORLD_MONITOR  →  ANALYTICS_DEV_DB.STAGING
-- =========================================================================

-- 4a. country_risk_index  (≈250 rows)
CREATE OR REPLACE TABLE ANALYTICS_DEV_DB.STAGING.COUNTRY_RISK_INDEX AS
SELECT *
FROM OSINT_DB.WORLD_MONITOR.COUNTRY_RISK_INDEX;

-- =========================================================================
-- Verification: row counts for all copied tables
-- =========================================================================
SELECT 'security_incidents'     AS table_name, COUNT(*) AS row_count FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
UNION ALL
SELECT 'vulnerabilities',                      COUNT(*)              FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
UNION ALL
SELECT 'anomalies',                            COUNT(*)              FROM ANALYTICS_DEV_DB.STAGING.ANOMALIES
UNION ALL
SELECT 'network_traffic',                      COUNT(*)              FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
UNION ALL
SELECT 'user_activity',                        COUNT(*)              FROM ANALYTICS_DEV_DB.STAGING.USER_ACTIVITY
UNION ALL
SELECT 'assets',                               COUNT(*)              FROM ANALYTICS_DEV_DB.STAGING.ASSETS
UNION ALL
SELECT 'threat_intel',                         COUNT(*)              FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
UNION ALL
SELECT 'incident_vulnerabilities',             COUNT(*)              FROM ANALYTICS_DEV_DB.STAGING.INCIDENT_VULNERABILITIES
UNION ALL
SELECT 'incident_anomalies',                   COUNT(*)              FROM ANALYTICS_DEV_DB.STAGING.INCIDENT_ANOMALIES
UNION ALL
SELECT 'osint_threat_intel',                   COUNT(*)              FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_INTEL
UNION ALL
SELECT 'osint_threat_ips',                     COUNT(*)              FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_IPS
UNION ALL
SELECT 'osint_threat_urls',                    COUNT(*)              FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_URLS
UNION ALL
SELECT 'osint_vulnerabilities',                COUNT(*)              FROM ANALYTICS_DEV_DB.STAGING.OSINT_VULNERABILITIES
UNION ALL
SELECT 'cyber_500_scores',                     COUNT(*)              FROM ANALYTICS_DEV_DB.STAGING.CYBER_500_SCORES
UNION ALL
SELECT 'country_risk_index',                   COUNT(*)              FROM ANALYTICS_DEV_DB.STAGING.COUNTRY_RISK_INDEX
ORDER BY table_name;
