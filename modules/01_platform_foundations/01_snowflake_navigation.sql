-- =============================================================================
-- MODULE 1.1: SNOWFLAKE NAVIGATION FOR SECURITY ANALYSTS
-- =============================================================================
-- 
-- OBJECTIVE:
--   Learn to navigate the Snowflake platform — databases, schemas, tables,
--   warehouses, and roles — so you can find and explore your cybersecurity
--   data lake with confidence.
--
-- PREREQUISITES:
--   - A Snowflake account with ACCOUNTADMIN access
--   - The INGEST warehouse provisioned
--   - Training data loaded into ANALYTICS_DEV_DB.STAGING
--
-- DURATION: ~30 minutes (instructor-led)
-- =============================================================================


-- =============================================================================
-- SECTION 1: SETTING YOUR CONTEXT
-- =============================================================================
-- Before running any queries, you need to tell Snowflake which role and
-- warehouse to use. Think of this as "logging in" to the right environment.
--
-- ROLE determines what you can SEE and DO.
-- WAREHOUSE determines the compute engine that runs your queries.
-- =============================================================================

-- Set your role — ACCOUNTADMIN has full visibility for training purposes.
-- In production, analysts would use a least-privilege role like SECURITY_ANALYST.
USE ROLE ACCOUNTADMIN;

-- Set your warehouse — INGEST is our training compute cluster.
-- Warehouses can be XS through 6XL; INGEST is sized for our workload.
USE WAREHOUSE INGEST;

-- Set the database and schema we'll work in for the rest of this module.
-- This means you won't need to type the full path every time.
USE DATABASE ANALYTICS_DEV_DB;
USE SCHEMA STAGING;


-- =============================================================================
-- SECTION 2: DISCOVERING DATABASES
-- =============================================================================
-- Snowflake organizes data in a three-level hierarchy:
--   DATABASE → SCHEMA → TABLE (or VIEW)
--
-- Let's see what databases exist in this account.
-- =============================================================================

-- List all databases you have access to.
-- Look for ANALYTICS_DEV_DB — that's our security data lake.
SHOW DATABASES;

-- You can filter the results with a LIKE pattern.
-- The '%' wildcard matches any characters.
SHOW DATABASES LIKE 'ANALYTICS%';


-- =============================================================================
-- SECTION 3: DISCOVERING SCHEMAS
-- =============================================================================
-- A schema is a logical grouping of tables within a database.
-- Our security data lives in the STAGING schema.
-- =============================================================================

-- List all schemas in our training database.
SHOW SCHEMAS IN DATABASE ANALYTICS_DEV_DB;

-- Every database has two built-in schemas:
--   INFORMATION_SCHEMA — metadata about the database (read-only, system-managed)
--   PUBLIC             — default schema for new objects
-- We added STAGING for our security data lake.


-- =============================================================================
-- SECTION 4: DISCOVERING TABLES
-- =============================================================================
-- Now let's see what security tables are available.
-- These are the tables you'll query throughout the training.
-- =============================================================================

-- List all tables in the STAGING schema.
SHOW TABLES IN ANALYTICS_DEV_DB.STAGING;

-- Filter to see only tables with "INCIDENT" in the name.
SHOW TABLES LIKE '%INCIDENT%' IN ANALYTICS_DEV_DB.STAGING;

-- Filter for OSINT (Open Source Intelligence) tables.
SHOW TABLES LIKE 'OSINT%' IN ANALYTICS_DEV_DB.STAGING;


-- =============================================================================
-- SECTION 5: UNDERSTANDING TABLE STRUCTURE WITH DESCRIBE
-- =============================================================================
-- DESCRIBE TABLE shows you every column, its data type, and whether it
-- allows NULLs. This is your first step when you encounter a new table.
-- =============================================================================

-- Examine the structure of the SECURITY_INCIDENTS table.
-- KEY COLUMNS TO NOTE:
--   incident_id    — unique identifier for each incident
--   severity       — how critical (e.g., CRITICAL, HIGH, MEDIUM, LOW)
--   status         — lifecycle state (e.g., OPEN, INVESTIGATING, RESOLVED)
--   incident_type  — category of incident (e.g., MALWARE, PHISHING, DATA_BREACH)
--   created_at     — when the incident was first recorded
DESCRIBE TABLE ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS;

-- Examine the VULNERABILITIES table.
-- Vulnerabilities are weaknesses in systems that could be exploited.
DESCRIBE TABLE ANALYTICS_DEV_DB.STAGING.VULNERABILITIES;

-- Examine NETWORK_TRAFFIC — raw network flow data.
-- This is typically your highest-volume table.
DESCRIBE TABLE ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC;

-- Examine USER_ACTIVITY — tracks what users are doing.
-- Critical for insider threat detection and access auditing.
DESCRIBE TABLE ANALYTICS_DEV_DB.STAGING.USER_ACTIVITY;

-- Examine ASSETS — your inventory of systems, servers, endpoints.
-- Every vulnerability and incident ties back to an asset.
DESCRIBE TABLE ANALYTICS_DEV_DB.STAGING.ASSETS;

-- Examine THREAT_INTEL — external threat intelligence feeds.
-- Used to correlate internal events with known threats.
DESCRIBE TABLE ANALYTICS_DEV_DB.STAGING.THREAT_INTEL;


-- =============================================================================
-- SECTION 6: EXPLORING COLUMNS WITH SHOW COLUMNS
-- =============================================================================
-- SHOW COLUMNS gives a different view of table metadata — useful for
-- quickly scanning data types across multiple tables.
-- =============================================================================

-- Show columns for the bridge table that links incidents to vulnerabilities.
-- Bridge tables (also called junction/associative tables) connect many-to-many
-- relationships. An incident can involve multiple vulnerabilities, and a
-- vulnerability can appear in multiple incidents.
SHOW COLUMNS IN TABLE ANALYTICS_DEV_DB.STAGING.INCIDENT_VULNERABILITIES;

-- Show columns for the incidents-to-anomalies bridge table.
SHOW COLUMNS IN TABLE ANALYTICS_DEV_DB.STAGING.INCIDENT_ANOMALIES;


-- =============================================================================
-- SECTION 7: USING INFORMATION_SCHEMA FOR METADATA QUERIES
-- =============================================================================
-- INFORMATION_SCHEMA is a special schema that contains views about your
-- database objects. Unlike SHOW commands (which return result sets you can't
-- easily filter), INFORMATION_SCHEMA views can be queried with full SQL.
-- =============================================================================

-- List all tables in STAGING with their row counts and sizes.
-- This helps you understand the scale of your security data lake.
SELECT
    table_name,
    table_type,
    row_count,
    bytes,
    -- Convert bytes to megabytes for readability
    ROUND(bytes / (1024 * 1024), 2) AS size_mb,
    created,
    last_altered
FROM ANALYTICS_DEV_DB.INFORMATION_SCHEMA.TABLES
WHERE table_schema = 'STAGING'
    AND table_type = 'BASE TABLE'
ORDER BY row_count DESC NULLS LAST;

-- List all columns across all STAGING tables, with their data types.
-- This is a powerful way to search for a column name across the entire schema.
SELECT
    table_name,
    column_name,
    data_type,
    is_nullable,
    column_default,
    ordinal_position
FROM ANALYTICS_DEV_DB.INFORMATION_SCHEMA.COLUMNS
WHERE table_schema = 'STAGING'
ORDER BY table_name, ordinal_position;

-- EXERCISE: Find all columns that contain the word "severity" across all tables.
-- This helps you understand which tables track severity and how they name it.
SELECT
    table_name,
    column_name,
    data_type
FROM ANALYTICS_DEV_DB.INFORMATION_SCHEMA.COLUMNS
WHERE table_schema = 'STAGING'
    AND LOWER(column_name) LIKE '%severity%'
ORDER BY table_name;

-- EXERCISE: Find all timestamp/date columns — these are your time-series anchors.
-- Security analysis is almost always time-based: "What happened between X and Y?"
SELECT
    table_name,
    column_name,
    data_type
FROM ANALYTICS_DEV_DB.INFORMATION_SCHEMA.COLUMNS
WHERE table_schema = 'STAGING'
    AND data_type IN ('TIMESTAMP_NTZ', 'TIMESTAMP_LTZ', 'TIMESTAMP_TZ', 'DATE')
ORDER BY table_name, column_name;


-- =============================================================================
-- SECTION 8: BASIC ROW COUNTS AND STATISTICS
-- =============================================================================
-- Before diving into analysis, always understand the volume and freshness
-- of your data. Stale or empty tables will waste your investigation time.
-- =============================================================================

-- Quick row counts for the core security tables.
-- We use UNION ALL to combine counts from multiple tables into one result set.
SELECT 'SECURITY_INCIDENTS'    AS table_name, COUNT(*) AS row_count FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
UNION ALL
SELECT 'VULNERABILITIES',       COUNT(*) FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
UNION ALL
SELECT 'ANOMALIES',             COUNT(*) FROM ANALYTICS_DEV_DB.STAGING.ANOMALIES
UNION ALL
SELECT 'NETWORK_TRAFFIC',       COUNT(*) FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
UNION ALL
SELECT 'USER_ACTIVITY',         COUNT(*) FROM ANALYTICS_DEV_DB.STAGING.USER_ACTIVITY
UNION ALL
SELECT 'ASSETS',                COUNT(*) FROM ANALYTICS_DEV_DB.STAGING.ASSETS
UNION ALL
SELECT 'THREAT_INTEL',          COUNT(*) FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
ORDER BY row_count DESC;

-- Check the freshness of the SECURITY_INCIDENTS table.
-- If MAX(created_at) is weeks old, your data pipeline may be broken.
SELECT
    COUNT(*)                    AS total_rows,
    MIN(created_at)             AS earliest_record,
    MAX(created_at)             AS latest_record,
    DATEDIFF('day', MIN(created_at), MAX(created_at)) AS date_span_days
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS;


-- =============================================================================
-- SECTION 9: PREVIEWING DATA WITH LIMIT
-- =============================================================================
-- Always preview a few rows before writing complex queries.
-- LIMIT keeps things fast and prevents accidentally scanning millions of rows.
-- =============================================================================

-- Preview the first 10 security incidents.
SELECT *
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
LIMIT 10;

-- Preview the first 10 vulnerabilities.
SELECT *
FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
LIMIT 10;

-- Preview network traffic — this table is often the largest.
SELECT *
FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
LIMIT 10;


-- =============================================================================
-- SECTION 10: CHECKING YOUR CURRENT CONTEXT
-- =============================================================================
-- These functions tell you what role, warehouse, database, and schema
-- you're currently using. Useful for debugging "access denied" errors.
-- =============================================================================

SELECT
    CURRENT_ROLE()      AS my_role,
    CURRENT_WAREHOUSE() AS my_warehouse,
    CURRENT_DATABASE()  AS my_database,
    CURRENT_SCHEMA()    AS my_schema,
    CURRENT_USER()      AS my_user,
    CURRENT_ACCOUNT()   AS my_account,
    CURRENT_TIMESTAMP() AS current_time;


-- =============================================================================
-- RECAP
-- =============================================================================
-- In this module you learned:
--   1. How to set your ROLE and WAREHOUSE context
--   2. SHOW commands to discover databases, schemas, tables, and columns
--   3. DESCRIBE TABLE to understand a table's structure
--   4. INFORMATION_SCHEMA queries for flexible metadata exploration
--   5. Basic row counts and freshness checks
--   6. LIMIT to safely preview data
--   7. Context functions to verify your session settings
--
-- NEXT: Module 1.2 — Cortex Code CLI for Security Analysts
-- =============================================================================
