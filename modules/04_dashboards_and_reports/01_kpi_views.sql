-- =============================================================================
-- Module 4: Dashboards and Reports
-- File: 01_kpi_views.sql
-- Description: KPI views for operational security dashboards
-- =============================================================================
-- Uses: ANALYTICS_DEV_DB.STAGING tables
-- Prerequisites: Module 1-3 tables must exist
-- =============================================================================

USE ROLE ACCOUNTADMIN;
USE WAREHOUSE INGEST;
USE SCHEMA ANALYTICS_DEV_DB.STAGING;

-- -----------------------------------------------------------------------------
-- VW_KPI_MTTR: Mean Time to Resolve by severity and incident type
-- Calculates average resolution time for closed incidents.
-- Used for operational efficiency tracking.
-- -----------------------------------------------------------------------------
CREATE OR REPLACE VIEW ANALYTICS_DEV_DB.STAGING.VW_KPI_MTTR AS
WITH closed_incidents AS (
    SELECT
        incident_id,
        incident_type,
        severity,
        incident_timestamp,
        closed_at,
        TIMESTAMPDIFF('HOUR', incident_timestamp, closed_at) AS hours_to_resolve
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    WHERE status IN ('Resolved', 'Contained')
      AND closed_at IS NOT NULL
),
mttr_by_severity AS (
    SELECT
        severity,
        COUNT(*) AS incidents_resolved,
        ROUND(AVG(hours_to_resolve), 2) AS avg_hours_to_resolve,
        ROUND(MEDIAN(hours_to_resolve), 2) AS median_hours_to_resolve,
        ROUND(MIN(hours_to_resolve), 2) AS min_hours_to_resolve,
        ROUND(MAX(hours_to_resolve), 2) AS max_hours_to_resolve
    FROM closed_incidents
    GROUP BY severity
),
mttr_by_type AS (
    SELECT
        incident_type,
        severity,
        COUNT(*) AS incidents_resolved,
        ROUND(AVG(hours_to_resolve), 2) AS avg_hours_to_resolve,
        ROUND(MEDIAN(hours_to_resolve), 2) AS median_hours_to_resolve
    FROM closed_incidents
    GROUP BY incident_type, severity
)
SELECT
    t.incident_type,
    t.severity,
    t.incidents_resolved,
    t.avg_hours_to_resolve,
    t.median_hours_to_resolve,
    s.avg_hours_to_resolve AS severity_avg_hours,
    s.median_hours_to_resolve AS severity_median_hours
FROM mttr_by_type t
JOIN mttr_by_severity s
    ON t.severity = s.severity
;

-- -----------------------------------------------------------------------------
-- VW_KPI_INCIDENT_VELOCITY: Daily/weekly incident counts with trend
-- Shows new incident creation velocity and 7-day moving average.
-- -----------------------------------------------------------------------------
CREATE OR REPLACE VIEW ANALYTICS_DEV_DB.STAGING.VW_KPI_INCIDENT_VELOCITY AS
WITH daily_counts AS (
    SELECT
        DATE_TRUNC('DAY', incident_timestamp)::DATE AS incident_date,
        COUNT(*) AS daily_incident_count,
    COUNT_IF(severity = 'Critical') AS daily_critical_count,
    COUNT_IF(severity = 'High') AS daily_high_count,
        COUNT_IF(severity = 'Medium') AS daily_medium_count,
        COUNT_IF(severity = 'Low') AS daily_low_count
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    GROUP BY 1
),
with_trend AS (
    SELECT
        incident_date,
        daily_incident_count,
        daily_critical_count,
        daily_high_count,
        daily_medium_count,
        daily_low_count,
        ROUND(AVG(daily_incident_count) OVER (
            ORDER BY incident_date
            ROWS BETWEEN 6 PRECEDING AND CURRENT ROW
        ), 2) AS moving_avg_7d,
        SUM(daily_incident_count) OVER (
            ORDER BY incident_date
            ROWS BETWEEN 6 PRECEDING AND CURRENT ROW
        ) AS weekly_total,
        LAG(daily_incident_count, 1) OVER (ORDER BY incident_date) AS prev_day_count,
        LAG(daily_incident_count, 7) OVER (ORDER BY incident_date) AS same_day_last_week
    FROM daily_counts
)
SELECT
    incident_date,
    daily_incident_count,
    daily_critical_count,
    daily_high_count,
    daily_medium_count,
    daily_low_count,
    moving_avg_7d,
    weekly_total,
    prev_day_count,
    same_day_last_week,
    CASE
        WHEN prev_day_count > 0 THEN
            ROUND((daily_incident_count - prev_day_count)::FLOAT / prev_day_count * 100, 1)
        ELSE NULL
    END AS day_over_day_pct_change,
    CASE
        WHEN same_day_last_week > 0 THEN
            ROUND((daily_incident_count - same_day_last_week)::FLOAT / same_day_last_week * 100, 1)
        ELSE NULL
    END AS week_over_week_pct_change
FROM with_trend
;

-- -----------------------------------------------------------------------------
-- VW_KPI_OPEN_CRITICAL: Current open critical incidents and vulnerabilities
-- Real-time view of outstanding critical-severity items requiring attention.
-- -----------------------------------------------------------------------------
CREATE OR REPLACE VIEW ANALYTICS_DEV_DB.STAGING.VW_KPI_OPEN_CRITICAL AS
WITH open_critical_incidents AS (
    SELECT
        'INCIDENT' AS item_type,
        incident_id AS item_id,
        incident_type AS category,
        severity,
        status,
        incident_timestamp AS opened_at,
        TIMESTAMPDIFF('HOUR', incident_timestamp, CURRENT_TIMESTAMP()) AS hours_open,
        source_ip,
        destination_ip,
        description
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
WHERE severity IN ('Critical', 'High')
AND status NOT IN ('Resolved', 'Contained')
),
open_critical_vulns AS (
    SELECT
        'VULNERABILITY' AS item_type,
        vuln_id::VARCHAR AS item_id,
        vulnerability_name AS category,
        severity,
        remediation_status AS status,
        discovered_date AS opened_at,
        TIMESTAMPDIFF('HOUR', discovered_date, CURRENT_TIMESTAMP()) AS hours_open,
        NULL AS source_ip,
        NULL AS destination_ip,
        cve_id AS description
    FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
    WHERE severity IN ('CRITICAL', 'HIGH')
      AND remediation_status NOT IN ('REMEDIATED', 'MITIGATED')
)
SELECT * FROM open_critical_incidents
UNION ALL
SELECT * FROM open_critical_vulns
;

-- -----------------------------------------------------------------------------
-- VW_KPI_VULN_SLA: Vulnerability SLA compliance
-- Tracks percentage of vulnerabilities remediated before their due date.
-- -----------------------------------------------------------------------------
CREATE OR REPLACE VIEW ANALYTICS_DEV_DB.STAGING.VW_KPI_VULN_SLA AS
WITH vuln_sla AS (
    SELECT
        v.severity,
        v.remediation_status,
        v.discovered_date,
        v.remediation_due_date,
        a.criticality AS asset_criticality,
        CASE
            WHEN v.remediation_status IN ('REMEDIATED', 'MITIGATED')
                 AND v.remediation_due_date IS NOT NULL
                 AND CURRENT_DATE() <= v.remediation_due_date
            THEN 'WITHIN_SLA'
            WHEN v.remediation_status IN ('REMEDIATED', 'MITIGATED')
                 AND v.remediation_due_date IS NOT NULL
                 AND CURRENT_DATE() > v.remediation_due_date
            THEN 'LATE_BUT_RESOLVED'
            WHEN v.remediation_status NOT IN ('REMEDIATED', 'MITIGATED')
                 AND v.remediation_due_date IS NOT NULL
                 AND CURRENT_DATE() > v.remediation_due_date
            THEN 'SLA_BREACHED'
            WHEN v.remediation_status NOT IN ('REMEDIATED', 'MITIGATED')
                 AND v.remediation_due_date IS NOT NULL
                 AND CURRENT_DATE() <= v.remediation_due_date
            THEN 'WITHIN_SLA_PENDING'
            ELSE 'NO_SLA_DEFINED'
        END AS sla_status
    FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES v
    LEFT JOIN ANALYTICS_DEV_DB.STAGING.ASSETS a
        ON v.asset_id = a.asset_id
)
SELECT
    severity,
    asset_criticality,
    COUNT(*) AS total_vulns,
    COUNT_IF(sla_status = 'WITHIN_SLA') AS within_sla,
    COUNT_IF(sla_status = 'LATE_BUT_RESOLVED') AS late_but_resolved,
    COUNT_IF(sla_status = 'SLA_BREACHED') AS sla_breached,
    COUNT_IF(sla_status = 'WITHIN_SLA_PENDING') AS pending_within_sla,
    COUNT_IF(sla_status = 'NO_SLA_DEFINED') AS no_sla_defined,
    ROUND(
        COUNT_IF(sla_status IN ('WITHIN_SLA', 'WITHIN_SLA_PENDING'))::FLOAT
        / NULLIF(COUNT_IF(sla_status != 'NO_SLA_DEFINED'), 0) * 100,
        1
    ) AS sla_compliance_pct
FROM vuln_sla
GROUP BY severity, asset_criticality
;

-- -----------------------------------------------------------------------------
-- VW_KPI_ANOMALY_TREND: Anomaly detection trends by type and risk level
-- Tracks anomaly volume and risk score distribution over time.
-- -----------------------------------------------------------------------------
CREATE OR REPLACE VIEW ANALYTICS_DEV_DB.STAGING.VW_KPI_ANOMALY_TREND AS
WITH daily_anomalies AS (
    SELECT
        DATE_TRUNC('DAY', detected_at)::DATE AS detection_date,
        anomaly_type,
        CASE
            WHEN risk_score >= 80 THEN 'CRITICAL'
            WHEN risk_score >= 60 THEN 'HIGH'
            WHEN risk_score >= 40 THEN 'MEDIUM'
            ELSE 'LOW'
        END AS risk_level,
        COUNT(*) AS anomaly_count,
        ROUND(AVG(risk_score), 2) AS avg_risk_score,
        MAX(risk_score) AS max_risk_score
    FROM ANALYTICS_DEV_DB.STAGING.ANOMALIES
    GROUP BY 1, 2, 3
)
SELECT
    detection_date,
    anomaly_type,
    risk_level,
    anomaly_count,
    avg_risk_score,
    max_risk_score,
    SUM(anomaly_count) OVER (
        PARTITION BY anomaly_type
        ORDER BY detection_date
        ROWS BETWEEN 6 PRECEDING AND CURRENT ROW
    ) AS rolling_7d_count,
    ROUND(AVG(avg_risk_score) OVER (
        PARTITION BY anomaly_type
        ORDER BY detection_date
        ROWS BETWEEN 6 PRECEDING AND CURRENT ROW
    ), 2) AS rolling_7d_avg_risk
FROM daily_anomalies
;
