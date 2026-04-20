-- =============================================================================
-- MODULE 2, LESSON 4: TIME SERIES ANALYSIS FOR SECURITY OPERATIONS
-- =============================================================================
-- Skill Level: ADVANCED
-- Estimated Time: 60-75 minutes
-- Prerequisites: Lessons 01-03
--
-- In this lesson you will learn:
--   1. DATE_TRUNC for time-based aggregation
--   2. TIME_SLICE for custom time buckets
--   3. MTTR (Mean Time to Resolve) calculation
--   4. MTTD (Mean Time to Detect) patterns
--   5. Incident velocity trending
--   6. Vulnerability aging analysis
--   7. SLA compliance measurement
--   8. Period-over-period comparison
--
-- WHY TIME SERIES MATTERS IN SECURITY:
--   Security is all about detecting change over time. Is attack volume
--   increasing? Are we resolving incidents faster? Are vulns aging out?
--   Time series queries answer these questions with data.
-- =============================================================================

USE ROLE ACCOUNTADMIN;
USE WAREHOUSE INGEST;
USE SCHEMA ANALYTICS_DEV_DB.STAGING;

-- ---------------------------------------------------------------------------
-- PARAMETERIZED DATE RANGES — never hardcode dates in production queries
-- Change these variables to adjust the analysis window without editing queries.
-- ---------------------------------------------------------------------------
SET analysis_start   = '2024-01-01'::TIMESTAMP;
SET analysis_end     = CURRENT_TIMESTAMP();
SET compare_start    = '2023-01-01'::TIMESTAMP;
SET compare_end      = '2023-12-31'::TIMESTAMP;
SET sla_critical_hrs = 4;    -- SLA: critical vulns must be fixed in 4 hours
SET sla_high_hrs     = 24;   -- SLA: high vulns must be fixed in 24 hours
SET sla_medium_days  = 30;   -- SLA: medium vulns must be fixed in 30 days

-- =============================================================================
-- SECTION 1: DATE_TRUNC — TIME-BASED AGGREGATION
-- =============================================================================
-- DATE_TRUNC truncates a timestamp to a specified precision.
-- DATE_TRUNC('day', '2024-03-15 14:30:00') → '2024-03-15 00:00:00'
-- This groups events into daily/weekly/monthly buckets for trending.

-- Example 1a: Daily incident counts
-- Scenario: "Show me daily incident volume — are attacks increasing?"
SELECT
    DATE_TRUNC('day', incident_timestamp)   AS incident_date,
    COUNT(*)                                AS total_incidents,
    COUNT(CASE WHEN severity = 'Critical' THEN 1 END) AS critical_count,
    COUNT(CASE WHEN severity = 'High' THEN 1 END)     AS high_count
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
WHERE incident_timestamp BETWEEN $analysis_start AND $analysis_end
GROUP BY 1
ORDER BY 1;

-- Example 1b: Weekly network traffic volume
-- Scenario: "What does our weekly traffic pattern look like?"
SELECT
    DATE_TRUNC('week', event_timestamp)     AS traffic_week,
    COUNT(*)                                AS total_connections,
    SUM(bytes_sent)                         AS total_bytes_sent,
    SUM(bytes_received)                     AS total_bytes_received,
    COUNT(CASE WHEN action = 'BLOCKED' THEN 1 END) AS blocked_count
FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
WHERE event_timestamp BETWEEN $analysis_start AND $analysis_end
GROUP BY 1
ORDER BY 1;

-- Example 1c: Monthly vulnerability discovery rate
SELECT
    DATE_TRUNC('month', discovered_date)    AS discovery_month,
    COUNT(*)                                AS vulns_discovered,
    AVG(cvss_score)                         AS avg_cvss,
    COUNT(CASE WHEN exploit_available = TRUE THEN 1 END) AS with_exploits
FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
GROUP BY 1
ORDER BY 1;

-- =============================================================================
-- SECTION 2: TIME_SLICE — CUSTOM TIME BUCKETS
-- =============================================================================
-- TIME_SLICE creates fixed-size time windows. Unlike DATE_TRUNC which aligns
-- to calendar boundaries, TIME_SLICE lets you use any interval.

-- Example 2a: 15-minute buckets for network traffic analysis
-- Scenario: "Show me traffic patterns in 15-minute windows for spike detection."
SELECT
    TIME_SLICE(event_timestamp, 15, 'MINUTE') AS time_bucket,
    COUNT(*)                                  AS connection_count,
    SUM(bytes_sent + bytes_received)          AS total_bytes,
    COUNT(DISTINCT source_ip)                 AS unique_sources
FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
WHERE event_timestamp BETWEEN $analysis_start AND $analysis_end
GROUP BY 1
ORDER BY 1;

-- Example 2b: 4-hour buckets for shift-based incident analysis
-- Scenario: "Which 4-hour shift window has the most incidents?"
SELECT
    TIME_SLICE(incident_timestamp, 4, 'HOUR') AS shift_window,
    COUNT(*)                                  AS incident_count,
    COUNT(CASE WHEN severity IN ('CRITICAL', 'HIGH') THEN 1 END) AS severe_count
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
WHERE incident_timestamp BETWEEN $analysis_start AND $analysis_end
GROUP BY 1
ORDER BY incident_count DESC
LIMIT 20;

-- =============================================================================
-- SECTION 3: MTTR — MEAN TIME TO RESOLVE
-- =============================================================================
-- MTTR measures how fast your SOC closes incidents.
-- Formula: AVG(closed_at - created_at) for resolved incidents.
-- Lower MTTR = faster response = better security posture.

-- Example 3a: Overall MTTR by severity
-- Scenario: "What's our average resolution time? Are we meeting SLAs?"
SELECT
    severity,
    COUNT(*)                                            AS resolved_count,
    AVG(DATEDIFF('hour', created_at, closed_at))        AS avg_mttr_hours,
    MEDIAN(DATEDIFF('hour', created_at, closed_at))     AS median_mttr_hours,
    MIN(DATEDIFF('hour', created_at, closed_at))        AS fastest_resolution_hrs,
    MAX(DATEDIFF('hour', created_at, closed_at))        AS slowest_resolution_hrs
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
WHERE closed_at IS NOT NULL
  AND created_at IS NOT NULL
  AND incident_timestamp BETWEEN $analysis_start AND $analysis_end
GROUP BY severity
ORDER BY
    CASE severity
        WHEN 'CRITICAL' THEN 1
        WHEN 'HIGH' THEN 2
        WHEN 'MEDIUM' THEN 3
        WHEN 'LOW' THEN 4
        ELSE 5
    END;

-- Example 3b: Monthly MTTR trend — are we getting faster or slower?
SELECT
    DATE_TRUNC('month', closed_at)                      AS resolution_month,
    severity,
    COUNT(*)                                            AS resolved_count,
    AVG(DATEDIFF('hour', created_at, closed_at))        AS avg_mttr_hours
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
WHERE closed_at IS NOT NULL
  AND created_at IS NOT NULL
  AND incident_timestamp BETWEEN $analysis_start AND $analysis_end
GROUP BY 1, 2
ORDER BY 1, 2;

-- =============================================================================
-- SECTION 4: MTTD — MEAN TIME TO DETECT
-- =============================================================================
-- MTTD measures how quickly anomalies/events become incidents.
-- Lower MTTD = faster detection = attackers have less dwell time.

-- Example 4a: Detection delay — time from anomaly to linked incident
-- Scenario: "How long does it take us to escalate an anomaly into an incident?"
WITH detection_delay AS (
    SELECT
        si.incident_id,
        si.incident_type,
        si.severity,
        si.incident_timestamp,
        an.detected_at                                         AS anomaly_detected_at,
        DATEDIFF('minute', an.detected_at, si.incident_timestamp) AS detection_delay_min
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS si
    INNER JOIN ANALYTICS_DEV_DB.STAGING.INCIDENT_ANOMALIES ia
        ON si.incident_id = ia.incident_id
    INNER JOIN ANALYTICS_DEV_DB.STAGING.ANOMALIES an
        ON ia.anomaly_id = an.anomaly_id
    WHERE si.incident_timestamp BETWEEN $analysis_start AND $analysis_end
)
SELECT
    severity,
    COUNT(*)                         AS incident_count,
    AVG(detection_delay_min)         AS avg_mttd_minutes,
    MEDIAN(detection_delay_min)      AS median_mttd_minutes,
    PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY detection_delay_min)
                                     AS p95_mttd_minutes
FROM detection_delay
WHERE detection_delay_min >= 0  -- Filter out data quality issues
GROUP BY severity
ORDER BY avg_mttd_minutes DESC;

-- =============================================================================
-- SECTION 5: INCIDENT VELOCITY TRENDING
-- =============================================================================
-- Velocity = rate of change. Are incidents accelerating or decelerating?

-- Example 5a: Week-over-week incident velocity with percent change
WITH weekly_incidents AS (
    SELECT
        DATE_TRUNC('week', incident_timestamp) AS incident_week,
        COUNT(*)                               AS weekly_count
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    WHERE incident_timestamp BETWEEN $analysis_start AND $analysis_end
    GROUP BY 1
)
SELECT
    incident_week,
    weekly_count,
    LAG(weekly_count) OVER (ORDER BY incident_week)    AS prev_week_count,
    weekly_count - LAG(weekly_count) OVER (ORDER BY incident_week) AS week_delta,
    ROUND(
        (weekly_count - LAG(weekly_count) OVER (ORDER BY incident_week))
        * 100.0
        / NULLIF(LAG(weekly_count) OVER (ORDER BY incident_week), 0),
        2
    ) AS pct_change
FROM weekly_incidents
ORDER BY incident_week;

-- =============================================================================
-- SECTION 6: VULNERABILITY AGING ANALYSIS
-- =============================================================================
-- Aging = how long a vulnerability has been open without remediation.
-- Older unpatched vulns = higher risk exposure.

-- Example 6a: Vulnerability age distribution
-- Scenario: "How many vulns are older than 30/60/90 days?"
SELECT
    CASE
        WHEN DATEDIFF('day', discovered_date, CURRENT_DATE()) <= 7   THEN '0-7 days'
        WHEN DATEDIFF('day', discovered_date, CURRENT_DATE()) <= 30  THEN '8-30 days'
        WHEN DATEDIFF('day', discovered_date, CURRENT_DATE()) <= 60  THEN '31-60 days'
        WHEN DATEDIFF('day', discovered_date, CURRENT_DATE()) <= 90  THEN '61-90 days'
        ELSE '90+ days'
    END AS age_bucket,
    COUNT(*)       AS vuln_count,
    AVG(cvss_score) AS avg_cvss
FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
WHERE remediation_status != 'REMEDIATED'
GROUP BY 1
ORDER BY
    CASE age_bucket
        WHEN '0-7 days'   THEN 1
        WHEN '8-30 days'  THEN 2
        WHEN '31-60 days' THEN 3
        WHEN '61-90 days' THEN 4
        ELSE 5
    END;

-- Example 6b: Top 10 oldest unpatched critical vulnerabilities
SELECT
    vuln_id,
    cve_id,
    vulnerability_name,
    cvss_score,
    discovered_date,
    DATEDIFF('day', discovered_date, CURRENT_DATE()) AS age_days,
    remediation_status,
    remediation_due_date,
    CASE
        WHEN remediation_due_date < CURRENT_DATE() THEN 'OVERDUE'
        ELSE 'WITHIN SLA'
    END AS sla_status
FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
WHERE remediation_status != 'REMEDIATED'
  AND severity = 'CRITICAL'
ORDER BY age_days DESC
LIMIT 10;

-- =============================================================================
-- SECTION 7: SLA COMPLIANCE
-- =============================================================================
-- SLA = Service Level Agreement. What % of vulns are fixed before their due date?

-- Example 7a: SLA compliance rate by severity
WITH vuln_sla AS (
    SELECT
        vuln_id,
        severity,
        discovered_date,
        remediation_due_date,
        remediation_status,
        CASE
            WHEN remediation_status = 'REMEDIATED'
                 AND remediation_due_date IS NOT NULL
                 THEN CASE
                     WHEN remediation_due_date >= discovered_date THEN 'MET'
                     ELSE 'BREACHED'
                 END
            WHEN remediation_status != 'REMEDIATED'
                 AND remediation_due_date IS NOT NULL
                 AND remediation_due_date < CURRENT_DATE()
                 THEN 'BREACHED'
            WHEN remediation_status != 'REMEDIATED'
                 AND remediation_due_date IS NOT NULL
                 AND remediation_due_date >= CURRENT_DATE()
                 THEN 'AT RISK'
            ELSE 'NO SLA'
        END AS sla_status
    FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
)
SELECT
    severity,
    COUNT(*)                                                   AS total_vulns,
    COUNT(CASE WHEN sla_status = 'MET' THEN 1 END)            AS sla_met,
    COUNT(CASE WHEN sla_status = 'BREACHED' THEN 1 END)       AS sla_breached,
    COUNT(CASE WHEN sla_status = 'AT RISK' THEN 1 END)        AS sla_at_risk,
    ROUND(
        COUNT(CASE WHEN sla_status = 'MET' THEN 1 END) * 100.0
        / NULLIF(COUNT(CASE WHEN sla_status IN ('MET', 'BREACHED') THEN 1 END), 0),
        2
    ) AS compliance_pct
FROM vuln_sla
GROUP BY severity
ORDER BY
    CASE severity
        WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2
        WHEN 'MEDIUM' THEN 3   WHEN 'LOW' THEN 4
        ELSE 5
    END;

-- =============================================================================
-- SECTION 8: PERIOD-OVER-PERIOD COMPARISON
-- =============================================================================
-- Compare current period to a previous period to identify trends.

-- Example 8a: Current period vs comparison period incident summary
WITH current_period AS (
    SELECT
        incident_type,
        COUNT(*)          AS current_count
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    WHERE incident_timestamp BETWEEN $analysis_start AND $analysis_end
    GROUP BY incident_type
),
previous_period AS (
    SELECT
        incident_type,
        COUNT(*)          AS previous_count
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    WHERE incident_timestamp BETWEEN $compare_start AND $compare_end
    GROUP BY incident_type
)
SELECT
    COALESCE(c.incident_type, p.incident_type) AS incident_type,
    COALESCE(c.current_count, 0)               AS current_period_count,
    COALESCE(p.previous_count, 0)              AS previous_period_count,
    COALESCE(c.current_count, 0) - COALESCE(p.previous_count, 0) AS delta,
    ROUND(
        (COALESCE(c.current_count, 0) - COALESCE(p.previous_count, 0))
        * 100.0
        / NULLIF(COALESCE(p.previous_count, 0), 0),
        2
    ) AS pct_change
FROM current_period c
FULL OUTER JOIN previous_period p
    ON c.incident_type = p.incident_type
ORDER BY ABS(COALESCE(c.current_count, 0) - COALESCE(p.previous_count, 0)) DESC;

-- =============================================================================
-- EXERCISES
-- =============================================================================
-- 1. Calculate monthly MTTR for CRITICAL incidents only. Is it improving?
--    Plot the trend (or output data suitable for a chart).
--
-- 2. Build a vulnerability aging report that shows age_bucket, severity,
--    vuln_count, and avg_cvss. Use both GROUP BY dimensions.
--
-- 3. Create a week-over-week comparison of blocked network connections.
--    Show the weekly count, previous week count, and percent change.
--
-- 4. Calculate SLA compliance for each department by joining VULNERABILITIES
--    to ASSETS. Which department has the worst compliance rate?
--
-- 5. Using TIME_SLICE with 1-hour buckets, find the hour of day with the
--    most anomaly detections. Does this suggest off-hours attacks?
-- =============================================================================
