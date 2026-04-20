-- =============================================================================
-- EXERCISE 4: Joining Incidents to Vulnerabilities (Intermediate)
-- =============================================================================
-- OBJECTIVE:
--   Master JOIN operations to correlate security incidents with their
--   related vulnerabilities and assets. Multi-table joins are essential
--   for building a complete picture of security events.
--
-- TABLES USED:
--   ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS      (si)
--   ANALYTICS_DEV_DB.STAGING.VULNERABILITIES          (v)
--   ANALYTICS_DEV_DB.STAGING.INCIDENT_VULNERABILITIES (iv)  -- bridge table
--   ANALYTICS_DEV_DB.STAGING.ASSETS                   (a)
--
-- TIPS:
--   - INCIDENT_VULNERABILITIES is a bridge/junction table linking
--     incidents to vulns via incident_id and vuln_id
--   - Use table aliases (si, v, iv, a) for readability
--   - LEFT JOIN preserves all rows from the left table even without matches
-- =============================================================================

USE ROLE ACCOUNTADMIN;
USE WAREHOUSE INGEST;
USE DATABASE ANALYTICS_DEV_DB;
USE SCHEMA STAGING;


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 1: Join incidents to their related vulnerabilities.
-- HINT: SECURITY_INCIDENTS → INCIDENT_VULNERABILITIES → VULNERABILITIES
--       Join on si.incident_id = iv.incident_id AND iv.vuln_id = v.vuln_id.
-- Show: si.incident_id, si.incident_type, si.severity AS incident_severity,
--       v.vuln_id, v.cve_id, v.cvss_score.
-- Limit to 20 rows.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 2: For each incident, show the count and max CVSS of related vulns.
-- HINT: Same join as Task 1, but GROUP BY incident fields.
--       Use COUNT(v.vuln_id) and MAX(v.cvss_score).
-- Show: si.incident_id, si.incident_type, si.severity,
--       vuln_count, max_cvss_score.
-- Order by max_cvss_score DESC.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 3: Find assets that appear in incidents AND have critical vulns.
-- HINT: Join SECURITY_INCIDENTS to VULNERABILITIES through the bridge
--       table, then filter WHERE v.severity = 'CRITICAL'.
--       Match on affected_asset = asset_id (or asset_name).
-- Show: si.incident_id, si.affected_asset, v.cve_id, v.cvss_score.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 4: Find incidents with NO related vulnerabilities (LEFT JOIN).
-- HINT: LEFT JOIN to INCIDENT_VULNERABILITIES, then filter
--       WHERE iv.vuln_id IS NULL — this gives you unmatched rows.
-- Show: si.incident_id, si.incident_type, si.severity, si.status.
-- WHY THIS MATTERS: Incidents without linked vulns may have
--       incomplete investigations.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 5: Multi-table join — incidents + vulns + assets.
-- HINT: Four-table join chain:
--   SECURITY_INCIDENTS si
--   → INCIDENT_VULNERABILITIES iv ON si.incident_id = iv.incident_id
--   → VULNERABILITIES v ON iv.vuln_id = v.vuln_id
--   → ASSETS a ON v.asset_id = a.asset_id
-- Show: si.incident_id, si.incident_type, v.cve_id, v.cvss_score,
--       a.asset_name, a.criticality, a.department.
-- Order by a.criticality (CRITICAL first), v.cvss_score DESC.
-- Limit to 25 rows.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- =============================================================================
-- END OF EXERCISE 4
-- When finished, check your answers against:
--   exercises/answer_keys/answers_04_through_06.sql
-- =============================================================================
