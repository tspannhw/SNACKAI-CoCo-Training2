-- =============================================================================
-- EXERCISE 1: Explore the SECURITY_INCIDENTS Table (Beginner)
-- =============================================================================
-- OBJECTIVE:
--   Get comfortable querying the core incident table. You'll practice
--   SELECT, WHERE, COUNT, DISTINCT, and date filtering.
--
-- TABLE: ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
-- COLUMNS:
--   incident_id, incident_timestamp, incident_type, severity, status,
--   source_ip, destination_ip, user_id, affected_asset, description,
--   investigation_notes, resolution, created_at, updated_at, closed_at
--
-- TIPS:
--   - Always qualify table names: ANALYTICS_DEV_DB.STAGING.TABLE_NAME
--   - Use CURRENT_DATE() for dynamic date filtering
--   - End each query with a semicolon
-- =============================================================================

USE ROLE ACCOUNTADMIN;
USE WAREHOUSE INGEST;
USE DATABASE ANALYTICS_DEV_DB;
USE SCHEMA STAGING;


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 1: Count the total number of security incidents in the table.
-- HINT: Use COUNT(*) with no WHERE clause.
-- Expected output: A single number showing total row count.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 2: List all distinct incident types in the data.
-- HINT: Use SELECT DISTINCT on the incident_type column.
-- Expected output: One row per unique incident type.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 3: Find all incidents with CRITICAL severity.
-- HINT: Use WHERE severity = 'Critical'. Show incident_id, incident_type,
--       incident_timestamp, and status.
-- Expected output: All CRITICAL-severity rows with those 4 columns.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 4: Find incidents from the last 7 days.
-- HINT: Use WHERE incident_timestamp >= DATEADD('day', -7, CURRENT_DATE()).
-- Show incident_id, incident_type, severity, and incident_timestamp.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 5: Count the number of incidents grouped by status.
-- HINT: Use GROUP BY status with COUNT(*). Order by count descending.
-- Expected output: One row per status value with its count.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- =============================================================================
-- END OF EXERCISE 1
-- When finished, check your answers against:
--   exercises/answer_keys/answers_01_through_03.sql
-- =============================================================================
