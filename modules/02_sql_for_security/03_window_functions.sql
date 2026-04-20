-- =============================================================================
-- MODULE 2, LESSON 3: WINDOW FUNCTIONS FOR SECURITY ANALYSIS
-- =============================================================================
-- Skill Level: ADVANCED
-- Estimated Time: 60-75 minutes
-- Prerequisites: Lessons 01 and 02 (basic queries, CTEs, joins)
--
-- In this lesson you will learn:
--   1. ROW_NUMBER — ranking and deduplication
--   2. LAG / LEAD — comparing sequential events
--   3. Running totals with SUM() OVER
--   4. NTILE — bucketing risk scores
--   5. FIRST_VALUE / LAST_VALUE — timeline analysis
--   6. RANK / DENSE_RANK — leaderboards
--   7. Partitioned windows — per-entity analysis
--
-- WHAT IS A WINDOW FUNCTION?
--   A window function performs a calculation across a SET of rows
--   related to the current row — without collapsing them into a group.
--   Unlike GROUP BY, window functions keep every row in your result.
--   Syntax: FUNCTION() OVER (PARTITION BY ... ORDER BY ...)
-- =============================================================================

USE ROLE ACCOUNTADMIN;
USE WAREHOUSE INGEST;
USE SCHEMA ANALYTICS_DEV_DB.STAGING;

SET analysis_start = '2024-01-01'::TIMESTAMP;
SET analysis_end   = CURRENT_TIMESTAMP();

-- =============================================================================
-- SECTION 1: ROW_NUMBER — RANKING AND DEDUPLICATION
-- =============================================================================
-- ROW_NUMBER() assigns a unique sequential integer to each row within
-- its partition. Ties get different numbers (arbitrary order for ties).

-- Example 1a: Rank incidents by severity within each incident type
-- Scenario: "For each incident type, show the most recent critical incident."
WITH ranked_incidents AS (
    SELECT
        incident_id,
        incident_type,
        severity,
        incident_timestamp,
        source_ip,
        description,
        ROW_NUMBER() OVER (
            PARTITION BY incident_type
            ORDER BY incident_timestamp DESC
        ) AS rn
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    WHERE severity = 'Critical'
      AND incident_timestamp BETWEEN $analysis_start AND $analysis_end
)
SELECT
    incident_id,
    incident_type,
    severity,
    incident_timestamp,
    source_ip,
    description
FROM ranked_incidents
WHERE rn = 1  -- Only the most recent per type
ORDER BY incident_timestamp DESC;

-- Example 1b: Deduplicate — keep only the latest vuln record per CVE per asset
-- Scenario: "Some scanners create duplicate entries. Show only the latest per CVE."
WITH deduped_vulns AS (
    SELECT
        vuln_id,
        cve_id,
        asset_id,
        cvss_score,
        discovered_date,
        remediation_status,
        ROW_NUMBER() OVER (
            PARTITION BY cve_id, asset_id
            ORDER BY discovered_date DESC
        ) AS rn
    FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
)
SELECT *
FROM deduped_vulns
WHERE rn = 1
ORDER BY cvss_score DESC;

-- =============================================================================
-- SECTION 2: LAG / LEAD — SEQUENTIAL EVENT COMPARISON
-- =============================================================================
-- LAG(col, n) looks BACK n rows; LEAD(col, n) looks FORWARD n rows.
-- Essential for measuring time between events.

-- Example 2a: Time between consecutive incidents on the same asset
-- Scenario: "How quickly are repeat incidents hitting the same asset?"
WITH incident_gaps AS (
    SELECT
        incident_id,
        affected_asset,
        incident_timestamp,
        severity,
        LAG(incident_timestamp) OVER (
            PARTITION BY affected_asset
            ORDER BY incident_timestamp
        ) AS prev_incident_time,
        DATEDIFF(
            'minute',
            LAG(incident_timestamp) OVER (
                PARTITION BY affected_asset
                ORDER BY incident_timestamp
            ),
            incident_timestamp
        ) AS minutes_since_last_incident
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    WHERE incident_timestamp BETWEEN $analysis_start AND $analysis_end
)
SELECT
    incident_id,
    affected_asset,
    incident_timestamp,
    severity,
    prev_incident_time,
    minutes_since_last_incident
FROM incident_gaps
WHERE minutes_since_last_incident IS NOT NULL  -- Exclude the first incident per asset
ORDER BY minutes_since_last_incident ASC       -- Shortest gaps first = most concerning
LIMIT 20;

-- Example 2b: Detect escalation — is the next incident on the same asset worse?
-- Scenario: "Find cases where severity escalated on the same asset."
WITH severity_sequence AS (
    SELECT
        incident_id,
        affected_asset,
        severity,
        incident_timestamp,
        LEAD(severity) OVER (
            PARTITION BY affected_asset
            ORDER BY incident_timestamp
        ) AS next_severity
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
)
SELECT *
FROM severity_sequence
WHERE severity = 'Medium'
  AND next_severity IN ('High', 'Critical')
ORDER BY incident_timestamp DESC;

-- =============================================================================
-- SECTION 3: RUNNING TOTALS
-- =============================================================================
-- SUM() OVER (ORDER BY ...) creates a cumulative sum.
-- Shows how incidents accumulate over time.

-- Example 3a: Running total of incidents per day
-- Scenario: "Show cumulative incident count — are we accelerating or decelerating?"
WITH daily_counts AS (
    SELECT
        DATE_TRUNC('day', incident_timestamp) AS incident_date,
        COUNT(*)                              AS daily_count
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    WHERE incident_timestamp BETWEEN $analysis_start AND $analysis_end
    GROUP BY 1
)
SELECT
    incident_date,
    daily_count,
    SUM(daily_count) OVER (
        ORDER BY incident_date
        ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW
    ) AS running_total
FROM daily_counts
ORDER BY incident_date;

-- Example 3b: Running total of bytes transferred per source IP
-- Scenario: "Track cumulative data exfiltration per IP over time."
WITH ip_traffic AS (
    SELECT
        source_ip,
        DATE_TRUNC('hour', event_timestamp)  AS traffic_hour,
        SUM(bytes_sent)                      AS hourly_bytes
    FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
    WHERE event_timestamp BETWEEN $analysis_start AND $analysis_end
    GROUP BY 1, 2
)
SELECT
    source_ip,
    traffic_hour,
    hourly_bytes,
    SUM(hourly_bytes) OVER (
        PARTITION BY source_ip
        ORDER BY traffic_hour
    ) AS cumulative_bytes
FROM ip_traffic
ORDER BY source_ip, traffic_hour;

-- =============================================================================
-- SECTION 4: NTILE — RISK SCORE BUCKETING
-- =============================================================================
-- NTILE(n) divides the result set into n roughly equal groups.
-- Group 1 = lowest, Group n = highest (or vice versa depending on ORDER BY).

-- Example 4a: Bucket anomalies into risk quartiles
-- Scenario: "Classify anomalies into Low/Medium/High/Critical risk tiers."
SELECT
    anomaly_id,
    anomaly_type,
    risk_score,
    NTILE(4) OVER (ORDER BY risk_score ASC) AS risk_quartile,
    CASE NTILE(4) OVER (ORDER BY risk_score ASC)
        WHEN 1 THEN 'LOW'
        WHEN 2 THEN 'MEDIUM'
        WHEN 3 THEN 'HIGH'
        WHEN 4 THEN 'CRITICAL'
    END AS risk_tier
FROM ANALYTICS_DEV_DB.STAGING.ANOMALIES
WHERE detected_at BETWEEN $analysis_start AND $analysis_end
ORDER BY risk_score DESC;

-- =============================================================================
-- SECTION 5: FIRST_VALUE / LAST_VALUE — TIMELINE ANALYSIS
-- =============================================================================
-- FIRST_VALUE returns the first value in the window frame.
-- LAST_VALUE returns the last. Useful for finding the earliest/latest events.

-- Example 5a: For each user, show their first and latest activity
-- Scenario: "When did each user first appear, and what was their last action?"
SELECT DISTINCT
    user_id,
    user_email,
    FIRST_VALUE(event_timestamp) OVER (
        PARTITION BY user_id
        ORDER BY event_timestamp
        ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING
    ) AS first_activity,
    LAST_VALUE(event_timestamp) OVER (
        PARTITION BY user_id
        ORDER BY event_timestamp
        ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING
    ) AS latest_activity,
    FIRST_VALUE(activity_type) OVER (
        PARTITION BY user_id
        ORDER BY event_timestamp
        ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING
    ) AS first_action,
    LAST_VALUE(activity_type) OVER (
        PARTITION BY user_id
        ORDER BY event_timestamp
        ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING
    ) AS latest_action
FROM ANALYTICS_DEV_DB.STAGING.USER_ACTIVITY
WHERE event_timestamp BETWEEN $analysis_start AND $analysis_end
ORDER BY latest_activity DESC;
-- NOTE: LAST_VALUE requires ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING.
-- Without it, the default frame ends at the CURRENT ROW, which is rarely what you want.

-- =============================================================================
-- SECTION 6: RANK / DENSE_RANK — LEADERBOARDS
-- =============================================================================
-- RANK() leaves gaps after ties (1, 2, 2, 4).
-- DENSE_RANK() does not (1, 2, 2, 3).
-- Use RANK when you care about position, DENSE_RANK when you care about tiers.

-- Example 6a: Rank users by total risk indicators
-- Scenario: "Who are our riskiest users?"
WITH user_risk AS (
    SELECT
        user_id,
        user_email,
        COUNT(*)                                             AS total_activities,
        COUNT(CASE WHEN success = FALSE THEN 1 END)          AS failed_attempts,
        COUNT(DISTINCT source_ip)                            AS unique_ips,
        COUNT(DISTINCT location)                             AS unique_locations
    FROM ANALYTICS_DEV_DB.STAGING.USER_ACTIVITY
    WHERE event_timestamp BETWEEN $analysis_start AND $analysis_end
    GROUP BY user_id, user_email
)
SELECT
    user_id,
    user_email,
    total_activities,
    failed_attempts,
    unique_ips,
    unique_locations,
    -- Composite risk: more failures + more locations = higher risk
    (failed_attempts * 2 + unique_locations * 3) AS risk_points,
    DENSE_RANK() OVER (
        ORDER BY (failed_attempts * 2 + unique_locations * 3) DESC
    ) AS risk_rank
FROM user_risk
ORDER BY risk_rank
LIMIT 25;

-- Example 6b: Rank vulnerabilities by CVSS within each severity category
SELECT
    vuln_id,
    cve_id,
    vulnerability_name,
    severity,
    cvss_score,
    RANK() OVER (
        PARTITION BY severity
        ORDER BY cvss_score DESC
    ) AS rank_within_severity
FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
ORDER BY severity, rank_within_severity;

-- =============================================================================
-- SECTION 7: PARTITIONED WINDOWS — PER-ENTITY ANALYSIS
-- =============================================================================
-- Combining PARTITION BY with window functions gives you per-group analytics
-- while keeping all rows visible.

-- Example 7a: Running count of vulns discovered per week, partitioned by severity
WITH weekly_vulns AS (
    SELECT
        DATE_TRUNC('week', discovered_date)  AS discovery_week,
        severity,
        COUNT(*)                             AS weekly_count
    FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
    GROUP BY 1, 2
)
SELECT
    discovery_week,
    severity,
    weekly_count,
    SUM(weekly_count) OVER (
        PARTITION BY severity
        ORDER BY discovery_week
    ) AS running_total_by_severity
FROM weekly_vulns
ORDER BY severity, discovery_week;

-- =============================================================================
-- EXERCISES
-- =============================================================================
-- 1. Use ROW_NUMBER to find the top 3 highest-CVSS vulnerabilities per department
--    (join VULNERABILITIES → ASSETS to get department).
--
-- 2. Use LAG to calculate the time gap between consecutive anomaly detections
--    for the same entity_id. Which entity has the shortest gap?
--
-- 3. Create a running total of blocked network connections per day.
--    (WHERE action = 'BLOCKED', then SUM OVER ORDER BY date)
--
-- 4. Use DENSE_RANK to rank companies in CYBER_500_SCORES by total_score
--    within each industry. Who's #1 in each industry?
--
-- 5. Combine NTILE(5) with COUNTRY_RISK_INDEX to create 5 risk tiers
--    based on composite_risk_score. How many countries per tier?
-- =============================================================================
