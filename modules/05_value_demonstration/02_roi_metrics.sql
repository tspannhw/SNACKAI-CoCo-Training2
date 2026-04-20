-- =============================================================================
-- MODULE 5: VALUE DEMONSTRATION
-- File 2 of 3: ROI Metrics & Leadership KPIs
-- =============================================================================
-- PURPOSE:
--   Build a quantitative ROI framework that leadership can use to
--   justify the security analytics investment. Every metric here ties
--   directly to business outcomes: faster response, lower risk, better
--   coverage, and controlled cost.
--
-- TEACHING NOTES:
--   These queries demonstrate how to turn raw security data into
--   executive-ready KPIs. Use SET variables so date ranges are
--   parameterized — leadership will want to compare periods.
-- =============================================================================

USE ROLE ACCOUNTADMIN;
USE WAREHOUSE INGEST;
USE DATABASE ANALYTICS_DEV_DB;
USE SCHEMA STAGING;

-- ─────────────────────────────────────────────────────────────────────────────
-- Parameterized date filters for before/after comparison
-- ─────────────────────────────────────────────────────────────────────────────
SET baseline_start = '2025-01-01'::DATE;   -- "Before" period start
SET baseline_end   = '2025-03-31'::DATE;   -- "Before" period end
SET current_start  = '2025-04-01'::DATE;   -- "After" period start
SET current_end    = CURRENT_DATE();       -- "After" period end


-- ─────────────────────────────────────────────────────────────────────────────
-- METRIC 1: MTTR Improvement Tracking (Mean Time to Resolve by Week)
-- ─────────────────────────────────────────────────────────────────────────────
-- WHY: MTTR is the single most important incident response KPI.
--      A shrinking MTTR directly reduces breach exposure window.
-- HOW: We compute MTTR per week, then show the trend.
-- ─────────────────────────────────────────────────────────────────────────────
WITH weekly_mttr AS (
    SELECT
        DATE_TRUNC('week', incident_timestamp)::DATE    AS incident_week,
        COUNT(*)                                        AS resolved_count,
        AVG(DATEDIFF('hour', incident_timestamp, closed_at))
                                                        AS avg_hours_to_resolve,
        MEDIAN(DATEDIFF('hour', incident_timestamp, closed_at))
                                                        AS median_hours_to_resolve
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    WHERE status IN ('Resolved', 'Contained')
      AND closed_at IS NOT NULL
      AND incident_timestamp >= $baseline_start
    GROUP BY incident_week
)
SELECT
    incident_week,
    resolved_count,
    ROUND(avg_hours_to_resolve, 1)                      AS mttr_avg_hours,
    ROUND(median_hours_to_resolve, 1)                   AS mttr_median_hours,
    -- Week-over-week change (negative = improvement)
    ROUND(avg_hours_to_resolve - LAG(avg_hours_to_resolve)
        OVER (ORDER BY incident_week), 1)               AS wow_change_hours
FROM weekly_mttr
ORDER BY incident_week;


-- ─────────────────────────────────────────────────────────────────────────────
-- METRIC 2: Before/After MTTR Comparison
-- ─────────────────────────────────────────────────────────────────────────────
-- WHY: Direct comparison of baseline vs. current period proves
--      training and platform adoption drove measurable improvement.
-- ─────────────────────────────────────────────────────────────────────────────
WITH period_mttr AS (
    SELECT
        CASE
            WHEN incident_timestamp BETWEEN $baseline_start AND $baseline_end
                THEN 'BASELINE'
            WHEN incident_timestamp BETWEEN $current_start AND $current_end
                THEN 'CURRENT'
        END                                             AS period_label,
        DATEDIFF('hour', incident_timestamp, closed_at) AS hours_to_resolve
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    WHERE status IN ('Resolved', 'Contained')
      AND closed_at IS NOT NULL
      AND incident_timestamp >= $baseline_start
)
SELECT
    period_label,
    COUNT(*)                                            AS incidents_resolved,
    ROUND(AVG(hours_to_resolve), 1)                     AS avg_mttr_hours,
    ROUND(MEDIAN(hours_to_resolve), 1)                  AS median_mttr_hours,
    ROUND(PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY hours_to_resolve), 1)
                                                        AS p95_mttr_hours
FROM period_mttr
WHERE period_label IS NOT NULL
GROUP BY period_label
ORDER BY period_label;


-- ─────────────────────────────────────────────────────────────────────────────
-- METRIC 3: Vulnerability SLA Compliance Trending
-- ─────────────────────────────────────────────────────────────────────────────
-- WHY: Shows whether the team is meeting remediation deadlines.
--      Trending up = better discipline; trending down = resource gap.
-- ─────────────────────────────────────────────────────────────────────────────
WITH vuln_sla AS (
    SELECT
        DATE_TRUNC('week', discovered_date)::DATE       AS discovery_week,
        severity,
        COUNT(*)                                        AS total_vulns,
        COUNT(CASE
            WHEN remediation_status = 'REMEDIATED'
             AND remediation_due_date IS NOT NULL
             -- Approximate SLA check: due date not yet past
             AND remediation_due_date >= discovered_date
            THEN 1
        END)                                            AS within_sla,
        COUNT(CASE
            WHEN remediation_status = 'REMEDIATED'
            THEN 1
        END)                                            AS total_remediated
    FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
    WHERE discovered_date >= $baseline_start
    GROUP BY discovery_week, severity
)
SELECT
    discovery_week,
    severity,
    total_vulns,
    total_remediated,
    ROUND(total_remediated * 100.0 / NULLIF(total_vulns, 0), 1)
                                                        AS remediation_rate_pct,
    within_sla,
    ROUND(within_sla * 100.0 / NULLIF(total_remediated, 0), 1)
                                                        AS sla_compliance_pct
FROM vuln_sla
ORDER BY discovery_week, severity;


-- ─────────────────────────────────────────────────────────────────────────────
-- METRIC 4: Threat Coverage — IOC Match Rate
-- ─────────────────────────────────────────────────────────────────────────────
-- WHY: What percentage of known threat indicators from OSINT feeds
--      have we actually observed in our environment? High match rate
--      means our detection is working; low rate means blind spots.
-- ─────────────────────────────────────────────────────────────────────────────
WITH osint_ips AS (
    SELECT DISTINCT ip_address AS ioc_value
    FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_IPS
),
internal_matches AS (
    SELECT DISTINCT nt.source_ip AS matched_ip
    FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC nt
        INNER JOIN osint_ips oi
            ON nt.source_ip = oi.ioc_value
    WHERE nt.event_timestamp >= $current_start
),
threat_intel_matches AS (
    SELECT DISTINCT ti.ioc_value AS matched_ioc
    FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL ti
        INNER JOIN osint_ips oi
            ON ti.ioc_value = oi.ioc_value
)
SELECT
    (SELECT COUNT(*) FROM osint_ips)                    AS total_osint_iocs,
    (SELECT COUNT(*) FROM internal_matches)             AS iocs_seen_in_traffic,
    (SELECT COUNT(*) FROM threat_intel_matches)         AS iocs_in_threat_intel,
    ROUND(
        (SELECT COUNT(*) FROM internal_matches) * 100.0
        / NULLIF((SELECT COUNT(*) FROM osint_ips), 0), 1
    )                                                   AS traffic_coverage_pct,
    ROUND(
        (SELECT COUNT(*) FROM threat_intel_matches) * 100.0
        / NULLIF((SELECT COUNT(*) FROM osint_ips), 0), 1
    )                                                   AS intel_coverage_pct;


-- ─────────────────────────────────────────────────────────────────────────────
-- METRIC 5: Cost per Investigation (Credits / Incidents Resolved)
-- ─────────────────────────────────────────────────────────────────────────────
-- WHY: Demonstrates platform ROI. If cost-per-investigation is low
--      and decreasing, the platform is paying for itself.
-- ─────────────────────────────────────────────────────────────────────────────
WITH credit_usage AS (
    SELECT
        DATE_TRUNC('month', start_time)::DATE           AS usage_month,
        ROUND(SUM(credits_used_compute), 4)             AS compute_credits
    FROM SNOWFLAKE.ACCOUNT_USAGE.WAREHOUSE_METERING_HISTORY
    WHERE warehouse_name = 'INGEST'
      AND start_time BETWEEN $current_start AND $current_end
    GROUP BY usage_month
),
incident_counts AS (
    SELECT
        DATE_TRUNC('month', closed_at)::DATE            AS close_month,
        COUNT(*)                                        AS incidents_resolved
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    WHERE status IN ('Resolved', 'Contained')
      AND closed_at BETWEEN $current_start AND $current_end
    GROUP BY close_month
)
SELECT
    cu.usage_month,
    cu.compute_credits,
    ic.incidents_resolved,
    ROUND(cu.compute_credits / NULLIF(ic.incidents_resolved, 0), 4)
                                                        AS credits_per_incident
FROM credit_usage cu
    LEFT JOIN incident_counts ic
        ON cu.usage_month = ic.close_month
ORDER BY cu.usage_month;


-- ─────────────────────────────────────────────────────────────────────────────
-- METRIC 6: Risk Reduction Score — Composite Formula
-- ─────────────────────────────────────────────────────────────────────────────
-- WHY: A single number that leadership can track over time.
--      Combines three dimensions of security posture improvement.
--
-- FORMULA (weights sum to 1.0):
--   0.40 × vuln_remediation_rate
-- + 0.35 × incident_response_score (inverse of MTTR, normalized)
-- + 0.25 × anomaly_detection_coverage
-- ─────────────────────────────────────────────────────────────────────────────
WITH vuln_score AS (
    -- % of vulnerabilities remediated in current period
    SELECT
        ROUND(
            COUNT(CASE WHEN remediation_status = 'REMEDIATED' THEN 1 END) * 100.0
            / NULLIF(COUNT(*), 0), 1
        )                                               AS remediation_rate
    FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
    WHERE discovered_date BETWEEN $current_start AND $current_end
),
incident_score AS (
    -- Inverse MTTR normalized to 0-100 scale
    -- Assume 168 hours (1 week) is worst case = 0, instant = 100
    SELECT
        ROUND(
            GREATEST(0, 100 - (AVG(DATEDIFF('hour', incident_timestamp, closed_at))
            * 100.0 / 168)), 1
        )                                               AS response_score
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    WHERE status IN ('Resolved', 'Contained')
      AND closed_at IS NOT NULL
      AND incident_timestamp BETWEEN $current_start AND $current_end
),
anomaly_score AS (
    -- % of anomalies that were investigated (linked to an incident)
    SELECT
        ROUND(
            COUNT(DISTINCT ia.anomaly_id) * 100.0
            / NULLIF(COUNT(DISTINCT a.anomaly_id), 0), 1
        )                                               AS detection_coverage
    FROM ANALYTICS_DEV_DB.STAGING.ANOMALIES a
        LEFT JOIN ANALYTICS_DEV_DB.STAGING.INCIDENT_ANOMALIES ia
            ON a.anomaly_id = ia.anomaly_id
    WHERE a.detected_at BETWEEN $current_start AND $current_end
)
SELECT
    vs.remediation_rate                                 AS vuln_remediation_pct,
    isc.response_score                                  AS incident_response_score,
    ans.detection_coverage                              AS anomaly_coverage_pct,
    ROUND(
        (0.40 * vs.remediation_rate)
      + (0.35 * isc.response_score)
      + (0.25 * ans.detection_coverage), 1
    )                                                   AS composite_risk_reduction_score
FROM vuln_score vs, incident_score isc, anomaly_score ans;

-- =============================================================================
-- END OF MODULE 5.2: ROI METRICS
-- =============================================================================
