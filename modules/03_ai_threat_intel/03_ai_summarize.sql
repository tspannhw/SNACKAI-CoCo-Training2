-- =============================================================================
-- MODULE 3, LESSON 3: SUMMARIZE for Executive Reporting
-- =============================================================================
-- OBJECTIVE: Learn to use SNOWFLAKE.CORTEX.SUMMARIZE to condense
-- security data into actionable summaries — for SOC handoffs, executive
-- briefings, and shift reports.
--
-- SUMMARIZE takes a text input and returns a concise summary.
-- Syntax: SNOWFLAKE.CORTEX.SUMMARIZE(text)
--
-- COST NOTE: SUMMARIZE consumes Cortex credits per call. Longer inputs
-- cost more. Always use LIMIT during training and consider pre-filtering
-- data before summarizing in production.
-- =============================================================================

USE ROLE ACCOUNTADMIN;
USE WAREHOUSE INGEST;
USE SCHEMA ANALYTICS_DEV_DB.STAGING;

-- ---------------------------------------------------------------------------
-- EXERCISE 1: Summarize individual incident descriptions
-- ---------------------------------------------------------------------------
-- Start simple: take a verbose incident description and get a one-liner.

SELECT
    incident_id,
    severity,
    LEFT(description, 80) AS original_preview,
    SNOWFLAKE.CORTEX.SUMMARIZE(description) AS ai_summary
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
WHERE description IS NOT NULL
LIMIT 5;  -- COST CONTROL: limit rows during training (summarization is expensive)

-- ---------------------------------------------------------------------------
-- EXERCISE 2: Summarize investigation notes for shift handoffs
-- ---------------------------------------------------------------------------
-- Analysts leaving a shift need to hand off context quickly.
-- Summarizing investigation notes saves the next analyst 15+ minutes.

SELECT
    incident_id,
    severity,
    status,
    SNOWFLAKE.CORTEX.SUMMARIZE(investigation_notes) AS handoff_summary
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
WHERE investigation_notes IS NOT NULL
  AND status IN ('OPEN', 'INVESTIGATING')
LIMIT 5;  -- COST CONTROL: limit rows during training

-- ---------------------------------------------------------------------------
-- EXERCISE 3: Generate a daily threat briefing
-- ---------------------------------------------------------------------------
-- Concatenate today's incident descriptions into one block, then summarize.
-- This simulates a "morning briefing" for SOC leadership.
-- NOTE: LISTAGG has a 16MB limit; for large datasets, filter aggressively.

WITH daily_incidents AS (
    SELECT
        incident_timestamp::DATE AS incident_date,
        LISTAGG(
            severity || ': ' || description,
            ' | '
        ) WITHIN GROUP (ORDER BY incident_timestamp) AS combined_descriptions
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    WHERE incident_timestamp::DATE = CURRENT_DATE() - 1
    GROUP BY incident_timestamp::DATE
)
SELECT
    incident_date,
    SNOWFLAKE.CORTEX.SUMMARIZE(combined_descriptions) AS daily_briefing
FROM daily_incidents
LIMIT 1;  -- COST CONTROL: one summary per day during training

-- ---------------------------------------------------------------------------
-- EXERCISE 4: Summarize vulnerability clusters by severity
-- ---------------------------------------------------------------------------
-- Group vulnerabilities by severity, aggregate their names, then summarize
-- each cluster. Useful for executive reports that need "what's critical?"

WITH vuln_clusters AS (
    SELECT
        severity,
        COUNT(*) AS vuln_count,
        LISTAGG(
            vulnerability_name || ' (CVSS: ' || cvss_score || ')',
            '; '
        ) WITHIN GROUP (ORDER BY cvss_score DESC) AS vuln_list
    FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
    GROUP BY severity
)
SELECT
    severity,
    vuln_count,
    SNOWFLAKE.CORTEX.SUMMARIZE(vuln_list) AS cluster_summary
FROM vuln_clusters
LIMIT 5;  -- COST CONTROL: limit rows during training

-- ---------------------------------------------------------------------------
-- EXERCISE 5: Morning briefing — yesterday's key events in 60 seconds
-- ---------------------------------------------------------------------------
-- A production-ready pattern: combine incidents, anomalies, and threat intel
-- from the past 24 hours into a single executive-ready briefing.

WITH yesterday_incidents AS (
    SELECT LISTAGG(
        'INCIDENT [' || severity || ']: ' || description,
        ' || '
    ) WITHIN GROUP (ORDER BY severity DESC) AS incident_text
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    WHERE incident_timestamp >= DATEADD('day', -1, CURRENT_TIMESTAMP())
    LIMIT 20  -- Cap input size for cost control
),
yesterday_anomalies AS (
    SELECT LISTAGG(
        'ANOMALY [risk=' || risk_score || ']: ' || description,
        ' || '
    ) WITHIN GROUP (ORDER BY risk_score DESC) AS anomaly_text
    FROM ANALYTICS_DEV_DB.STAGING.ANOMALIES
    LIMIT 10  -- Cap input size for cost control
),
combined_briefing AS (
    SELECT
        COALESCE(i.incident_text, 'No incidents reported.') ||
        ' ||| ANOMALIES: ' ||
        COALESCE(a.anomaly_text, 'No anomalies detected.') AS full_text
    FROM yesterday_incidents i
    CROSS JOIN yesterday_anomalies a
)
SELECT
    CURRENT_DATE() AS briefing_date,
    SNOWFLAKE.CORTEX.SUMMARIZE(full_text) AS morning_briefing
FROM combined_briefing
LIMIT 1;  -- COST CONTROL: single summary

-- ---------------------------------------------------------------------------
-- EXERCISE 6: Weekly threat landscape summary
-- ---------------------------------------------------------------------------
-- Aggregate an entire week of threat intel into a landscape overview.
-- This is what a CISO wants on Monday morning.

WITH weekly_threats AS (
    SELECT LISTAGG(
        ioc_type || ' - ' || threat_type || ': ' || description,
        ' || '
    ) WITHIN GROUP (ORDER BY confidence_level DESC) AS threat_text
    FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
    LIMIT 30  -- Cap to top 30 threats by confidence for cost control
),
weekly_vulns AS (
    SELECT LISTAGG(
        cve_id || ' (' || severity || ', CVSS ' || cvss_score || '): ' || vulnerability_name,
        ' || '
    ) WITHIN GROUP (ORDER BY cvss_score DESC) AS vuln_text
    FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
    WHERE cvss_score >= 7.0
    LIMIT 20  -- Cap to high-severity vulns for cost control
),
landscape AS (
    SELECT
        'THREATS: ' || COALESCE(t.threat_text, 'None') ||
        ' ||| CRITICAL VULNERABILITIES: ' || COALESCE(v.vuln_text, 'None') AS full_landscape
    FROM weekly_threats t
    CROSS JOIN weekly_vulns v
)
SELECT
    DATEADD('day', -7, CURRENT_DATE()) AS week_start,
    CURRENT_DATE() AS week_end,
    SNOWFLAKE.CORTEX.SUMMARIZE(full_landscape) AS weekly_landscape_summary
FROM landscape
LIMIT 1;  -- COST CONTROL: single summary

-- ---------------------------------------------------------------------------
-- EXERCISE 7: Summarize with severity context side-by-side
-- ---------------------------------------------------------------------------
-- Show the original severity alongside the AI summary so analysts can
-- quickly scan both the human rating and the AI digest.

SELECT
    incident_id,
    severity,
    status,
    SNOWFLAKE.CORTEX.SUMMARIZE(
        description || ' Investigation: ' || COALESCE(investigation_notes, 'None')
    ) AS full_summary
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
WHERE severity IN ('CRITICAL', 'HIGH')
LIMIT 5;  -- COST CONTROL: limit rows during training

-- =============================================================================
-- KEY TAKEAWAYS:
-- 1. SUMMARIZE condenses verbose text into actionable summaries.
-- 2. Use LISTAGG to combine multiple rows before summarizing — turns many
--    records into one briefing paragraph.
-- 3. Build "morning briefing" and "weekly landscape" queries as saved views
--    or scheduled tasks for production SOC operations.
-- 4. Pre-filter and cap input size (LIMIT inside CTEs) to control costs.
-- 5. Combine SUMMARIZE with severity/status columns for rich reporting.
-- =============================================================================
