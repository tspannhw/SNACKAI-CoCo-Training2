-- =============================================================================
-- Module 4: Dashboards and Reports
-- File: 02_executive_views.sql
-- Description: Executive-level dashboard views for leadership reporting
-- =============================================================================
-- Uses: ANALYTICS_DEV_DB.STAGING tables + KPI views from 01_kpi_views.sql
-- Prerequisites: Run 01_kpi_views.sql first
-- =============================================================================

USE ROLE ACCOUNTADMIN;
USE WAREHOUSE INGEST;
USE SCHEMA ANALYTICS_DEV_DB.STAGING;

-- -----------------------------------------------------------------------------
-- VW_EXEC_SECURITY_POSTURE: Overall security posture score
-- Combines incident, vulnerability, and anomaly metrics into a single score.
-- Score range: 0-100 (higher = better posture)
-- -----------------------------------------------------------------------------
CREATE OR REPLACE VIEW ANALYTICS_DEV_DB.STAGING.VW_EXEC_SECURITY_POSTURE AS
WITH incident_score AS (
    -- Lower open critical/high incidents = better score
    SELECT
        COUNT(*) AS total_incidents,
        COUNT_IF(severity = 'CRITICAL' AND status NOT IN ('CLOSED', 'RESOLVED')) AS open_critical,
        COUNT_IF(severity = 'HIGH' AND status NOT IN ('CLOSED', 'RESOLVED')) AS open_high,
        COUNT_IF(status IN ('CLOSED', 'RESOLVED'))::FLOAT
            / NULLIF(COUNT(*), 0) * 100 AS resolution_rate,
        -- Score: start at 100, deduct for open critical/high
        GREATEST(0, 100
            - (COUNT_IF(severity = 'CRITICAL' AND status NOT IN ('CLOSED', 'RESOLVED')) * 10)
            - (COUNT_IF(severity = 'HIGH' AND status NOT IN ('CLOSED', 'RESOLVED')) * 5)
        ) AS incident_posture_score
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
),
vuln_score AS (
    -- Higher remediation rate and SLA compliance = better score
    SELECT
        COUNT(*) AS total_vulns,
        COUNT_IF(remediation_status IN ('REMEDIATED', 'MITIGATED'))::FLOAT
            / NULLIF(COUNT(*), 0) * 100 AS remediation_rate,
        COUNT_IF(
            remediation_status NOT IN ('REMEDIATED', 'MITIGATED')
            AND severity = 'CRITICAL'
        ) AS open_critical_vulns,
        GREATEST(0, 100
            - (COUNT_IF(remediation_status NOT IN ('REMEDIATED', 'MITIGATED') AND severity = 'CRITICAL') * 8)
            - (COUNT_IF(remediation_status NOT IN ('REMEDIATED', 'MITIGATED') AND severity = 'HIGH') * 4)
        ) AS vuln_posture_score
    FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
),
anomaly_score AS (
    -- Fewer high-risk anomalies in recent period = better score
    SELECT
        COUNT(*) AS total_anomalies_30d,
        COUNT_IF(risk_score >= 80) AS critical_anomalies,
        ROUND(AVG(risk_score), 2) AS avg_risk_score,
        GREATEST(0, 100
            - (COUNT_IF(risk_score >= 80) * 6)
            - (COUNT_IF(risk_score >= 60 AND risk_score < 80) * 3)
        ) AS anomaly_posture_score
    FROM ANALYTICS_DEV_DB.STAGING.ANOMALIES
    WHERE detected_at >= DATEADD('DAY', -30, CURRENT_TIMESTAMP())
)
SELECT
    CURRENT_TIMESTAMP() AS calculated_at,
    -- Individual component scores
    i.incident_posture_score,
    v.vuln_posture_score,
    a.anomaly_posture_score,
    -- Weighted composite score (incidents 40%, vulns 35%, anomalies 25%)
    ROUND(
        (i.incident_posture_score * 0.40)
        + (v.vuln_posture_score * 0.35)
        + (a.anomaly_posture_score * 0.25),
        1
    ) AS overall_posture_score,
    -- Supporting metrics
    i.total_incidents,
    i.open_critical AS open_critical_incidents,
    i.open_high AS open_high_incidents,
    ROUND(i.resolution_rate, 1) AS incident_resolution_rate_pct,
    v.total_vulns,
    v.open_critical_vulns,
    ROUND(v.remediation_rate, 1) AS vuln_remediation_rate_pct,
    a.total_anomalies_30d,
    a.critical_anomalies AS critical_anomalies_30d,
    a.avg_risk_score AS avg_anomaly_risk_30d,
    -- Posture grade
    CASE
        WHEN ROUND((i.incident_posture_score * 0.40) + (v.vuln_posture_score * 0.35) + (a.anomaly_posture_score * 0.25), 1) >= 90 THEN 'A'
        WHEN ROUND((i.incident_posture_score * 0.40) + (v.vuln_posture_score * 0.35) + (a.anomaly_posture_score * 0.25), 1) >= 80 THEN 'B'
        WHEN ROUND((i.incident_posture_score * 0.40) + (v.vuln_posture_score * 0.35) + (a.anomaly_posture_score * 0.25), 1) >= 70 THEN 'C'
        WHEN ROUND((i.incident_posture_score * 0.40) + (v.vuln_posture_score * 0.35) + (a.anomaly_posture_score * 0.25), 1) >= 60 THEN 'D'
        ELSE 'F'
    END AS posture_grade
FROM incident_score i
CROSS JOIN vuln_score v
CROSS JOIN anomaly_score a
;

-- -----------------------------------------------------------------------------
-- VW_EXEC_INDUSTRY_BENCHMARK: Compare against Cyber 500 industry averages
-- Shows how our security posture compares to peers.
-- -----------------------------------------------------------------------------
CREATE OR REPLACE VIEW ANALYTICS_DEV_DB.STAGING.VW_EXEC_INDUSTRY_BENCHMARK AS
WITH industry_averages AS (
    SELECT
        industry,
        COUNT(*) AS companies_in_industry,
        ROUND(AVG(total_score), 2) AS avg_total_score,
        ROUND(AVG(application_security), 2) AS avg_application_security,
        ROUND(AVG(endpoint_security), 2) AS avg_endpoint_security,
        ROUND(AVG(network_security), 2) AS avg_network_security,
        ROUND(AVG(ip_reputation), 2) AS avg_ip_reputation,
        ROUND(AVG(patching_cadence), 2) AS avg_patching_cadence,
        ROUND(MEDIAN(total_score), 2) AS median_total_score,
        ROUND(PERCENTILE_CONT(0.75) WITHIN GROUP (ORDER BY total_score), 2) AS p75_total_score,
        ROUND(PERCENTILE_CONT(0.25) WITHIN GROUP (ORDER BY total_score), 2) AS p25_total_score
    FROM ANALYTICS_DEV_DB.STAGING.CYBER_500_SCORES
    GROUP BY industry
),
overall_averages AS (
    SELECT
        'ALL_INDUSTRIES' AS industry,
        COUNT(*) AS companies_in_industry,
        ROUND(AVG(total_score), 2) AS avg_total_score,
        ROUND(AVG(application_security), 2) AS avg_application_security,
        ROUND(AVG(endpoint_security), 2) AS avg_endpoint_security,
        ROUND(AVG(network_security), 2) AS avg_network_security,
        ROUND(AVG(ip_reputation), 2) AS avg_ip_reputation,
        ROUND(AVG(patching_cadence), 2) AS avg_patching_cadence,
        ROUND(MEDIAN(total_score), 2) AS median_total_score,
        ROUND(PERCENTILE_CONT(0.75) WITHIN GROUP (ORDER BY total_score), 2) AS p75_total_score,
        ROUND(PERCENTILE_CONT(0.25) WITHIN GROUP (ORDER BY total_score), 2) AS p25_total_score
    FROM ANALYTICS_DEV_DB.STAGING.CYBER_500_SCORES
)
SELECT * FROM industry_averages
UNION ALL
SELECT * FROM overall_averages
;

-- -----------------------------------------------------------------------------
-- VW_EXEC_TREND_SUMMARY: Month-over-month improvement metrics
-- Shows whether security posture is improving or degrading.
-- -----------------------------------------------------------------------------
CREATE OR REPLACE VIEW ANALYTICS_DEV_DB.STAGING.VW_EXEC_TREND_SUMMARY AS
WITH monthly_incidents AS (
    SELECT
        DATE_TRUNC('MONTH', incident_timestamp)::DATE AS month_start,
        COUNT(*) AS total_incidents,
        COUNT_IF(severity = 'CRITICAL') AS critical_incidents,
        COUNT_IF(severity = 'HIGH') AS high_incidents,
        COUNT_IF(status IN ('CLOSED', 'RESOLVED'))::FLOAT
            / NULLIF(COUNT(*), 0) * 100 AS resolution_rate
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    GROUP BY 1
),
monthly_vulns AS (
    SELECT
        DATE_TRUNC('MONTH', discovered_date)::DATE AS month_start,
        COUNT(*) AS new_vulns_discovered,
        COUNT_IF(severity = 'CRITICAL') AS critical_vulns,
        COUNT_IF(remediation_status IN ('REMEDIATED', 'MITIGATED'))::FLOAT
            / NULLIF(COUNT(*), 0) * 100 AS remediation_rate
    FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
    GROUP BY 1
),
monthly_anomalies AS (
    SELECT
        DATE_TRUNC('MONTH', detected_at)::DATE AS month_start,
        COUNT(*) AS total_anomalies,
        ROUND(AVG(risk_score), 2) AS avg_risk_score
    FROM ANALYTICS_DEV_DB.STAGING.ANOMALIES
    GROUP BY 1
)
SELECT
    i.month_start,
    -- Incident metrics
    i.total_incidents,
    i.critical_incidents,
    i.high_incidents,
    ROUND(i.resolution_rate, 1) AS incident_resolution_rate_pct,
    LAG(i.total_incidents) OVER (ORDER BY i.month_start) AS prev_month_incidents,
    CASE
        WHEN LAG(i.total_incidents) OVER (ORDER BY i.month_start) > 0 THEN
            ROUND(
                (i.total_incidents - LAG(i.total_incidents) OVER (ORDER BY i.month_start))::FLOAT
                / LAG(i.total_incidents) OVER (ORDER BY i.month_start) * 100, 1
            )
        ELSE NULL
    END AS incident_mom_change_pct,
    -- Vulnerability metrics
    COALESCE(v.new_vulns_discovered, 0) AS new_vulns_discovered,
    COALESCE(v.critical_vulns, 0) AS critical_vulns_discovered,
    ROUND(COALESCE(v.remediation_rate, 0), 1) AS vuln_remediation_rate_pct,
    -- Anomaly metrics
    COALESCE(a.total_anomalies, 0) AS total_anomalies,
    COALESCE(a.avg_risk_score, 0) AS avg_anomaly_risk_score,
    -- Direction indicators (negative = improving for incidents/vulns/anomalies)
    CASE
        WHEN i.total_incidents < LAG(i.total_incidents) OVER (ORDER BY i.month_start) THEN 'IMPROVING'
        WHEN i.total_incidents = LAG(i.total_incidents) OVER (ORDER BY i.month_start) THEN 'STABLE'
        WHEN i.total_incidents > LAG(i.total_incidents) OVER (ORDER BY i.month_start) THEN 'DEGRADING'
        ELSE 'NO_DATA'
    END AS incident_trend
FROM monthly_incidents i
LEFT JOIN monthly_vulns v ON i.month_start = v.month_start
LEFT JOIN monthly_anomalies a ON i.month_start = a.month_start
;

-- -----------------------------------------------------------------------------
-- VW_EXEC_RISK_HEATMAP: Assets by criticality vs vulnerability severity
-- Identifies high-risk areas where critical assets have severe vulnerabilities.
-- -----------------------------------------------------------------------------
CREATE OR REPLACE VIEW ANALYTICS_DEV_DB.STAGING.VW_EXEC_RISK_HEATMAP AS
WITH asset_vuln_matrix AS (
    SELECT
        a.asset_id,
        a.asset_name,
        a.asset_type,
        a.criticality,
        a.compliance_status,
        v.severity AS vuln_severity,
        v.remediation_status,
        v.cvss_score,
        v.exploit_available,
        v.patch_available
    FROM ANALYTICS_DEV_DB.STAGING.ASSETS a
    LEFT JOIN ANALYTICS_DEV_DB.STAGING.VULNERABILITIES v
        ON a.asset_id = v.asset_id
),
heatmap_cells AS (
    SELECT
        criticality,
        vuln_severity,
        COUNT(DISTINCT asset_id) AS affected_assets,
        COUNT(*) AS total_vulns,
        COUNT_IF(exploit_available = TRUE) AS exploitable_vulns,
        COUNT_IF(patch_available = TRUE AND remediation_status NOT IN ('REMEDIATED', 'MITIGATED')) AS patchable_unpatched,
        ROUND(AVG(cvss_score), 2) AS avg_cvss_score,
        -- Risk score: higher criticality + higher severity = higher risk
        ROUND(
            (CASE criticality
                WHEN 'CRITICAL' THEN 4
                WHEN 'HIGH' THEN 3
                WHEN 'MEDIUM' THEN 2
                WHEN 'LOW' THEN 1
                ELSE 0
            END
            *
            CASE vuln_severity
                WHEN 'CRITICAL' THEN 4
                WHEN 'HIGH' THEN 3
                WHEN 'MEDIUM' THEN 2
                WHEN 'LOW' THEN 1
                ELSE 0
            END)::FLOAT / 16 * 100, 1
        ) AS composite_risk_score
    FROM asset_vuln_matrix
    WHERE vuln_severity IS NOT NULL
    GROUP BY criticality, vuln_severity
)
SELECT
    criticality,
    vuln_severity,
    affected_assets,
    total_vulns,
    exploitable_vulns,
    patchable_unpatched,
    avg_cvss_score,
    composite_risk_score,
    CASE
        WHEN composite_risk_score >= 75 THEN 'CRITICAL_RISK'
        WHEN composite_risk_score >= 50 THEN 'HIGH_RISK'
        WHEN composite_risk_score >= 25 THEN 'MEDIUM_RISK'
        ELSE 'LOW_RISK'
    END AS risk_tier
FROM heatmap_cells
;
