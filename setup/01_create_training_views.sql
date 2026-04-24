-- =============================================================================
-- 01_create_training_views.sql
-- =============================================================================
-- Purpose:  Create analytical views on top of the training data copies in
--           ANALYTICS_DEV_DB.STAGING.  These views power dashboards, training
--           exercises, and Cortex AI function demos.
--
-- Depends:  00_copy_training_data.sql  (must be run first)
--
-- Rules:
--   - Fully qualified ANALYTICS_DEV_DB.STAGING.* references throughout
--   - CTEs over nested subqueries
--   - CREATE OR REPLACE (never DROP + CREATE)
--   - snake_case for all object names
--   - No GRANT / REVOKE
-- =============================================================================

USE ROLE ACCOUNTADMIN;
USE WAREHOUSE INGEST;

-- =========================================================================
-- 1. VW_SECURITY_METRICS
--    Daily incident counts by severity for trend analysis.
-- =========================================================================
CREATE OR REPLACE VIEW ANALYTICS_DEV_DB.STAGING.VW_SECURITY_METRICS AS
WITH daily_incidents AS (
    SELECT
        DATE_TRUNC('DAY', incident_timestamp)   AS metric_date,
        severity,
        status,
        COUNT(*)                                 AS incident_count
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    GROUP BY 1, 2, 3
)
SELECT
    metric_date,
    severity,
    status,
    incident_count,
    SUM(incident_count) OVER (
        PARTITION BY severity
        ORDER BY metric_date
        ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW
    ) AS cumulative_count
FROM daily_incidents;

-- =========================================================================
-- 2. VW_INCIDENT_DETAILS
--    Incidents enriched with related vulnerability and anomaly counts.
-- =========================================================================
CREATE OR REPLACE VIEW ANALYTICS_DEV_DB.STAGING.VW_INCIDENT_DETAILS AS
WITH vuln_agg AS (
    SELECT
        iv.incident_id,
        COUNT(DISTINCT iv.vuln_id)                            AS linked_vuln_count,
        LISTAGG(DISTINCT v.cve_id, ', ')
            WITHIN GROUP (ORDER BY v.cve_id)                  AS linked_cves,
        MAX(v.cvss_score)                                     AS max_cvss_score,
        BOOLOR_AGG(v.exploit_available)                       AS any_exploit_available
    FROM ANALYTICS_DEV_DB.STAGING.INCIDENT_VULNERABILITIES iv
    JOIN ANALYTICS_DEV_DB.STAGING.VULNERABILITIES v
        ON iv.vuln_id = v.vuln_id
    GROUP BY iv.incident_id
),
anomaly_agg AS (
    SELECT
        ia.incident_id,
        COUNT(DISTINCT ia.anomaly_id)                         AS linked_anomaly_count,
        MAX(a.risk_score)                                     AS max_anomaly_risk_score,
        LISTAGG(DISTINCT a.anomaly_type, ', ')
            WITHIN GROUP (ORDER BY a.anomaly_type)            AS anomaly_types
    FROM ANALYTICS_DEV_DB.STAGING.INCIDENT_ANOMALIES ia
    JOIN ANALYTICS_DEV_DB.STAGING.ANOMALIES a
        ON ia.anomaly_id = a.anomaly_id
    GROUP BY ia.incident_id
)
SELECT
    si.incident_id,
    si.incident_timestamp,
    si.incident_type,
    si.severity,
    si.status,
    si.source_ip,
    si.destination_ip,
    si.source_host,
    si.destination_host,
    si.user_id,
    si.affected_asset,
    si.description,
    si.investigation_notes,
    si.resolution,
    si.created_at,
    si.updated_at,
    si.closed_at,
    COALESCE(va.linked_vuln_count, 0)         AS linked_vuln_count,
    va.linked_cves,
    va.max_cvss_score,
    COALESCE(va.any_exploit_available, FALSE)  AS any_exploit_available,
    COALESCE(aa.linked_anomaly_count, 0)       AS linked_anomaly_count,
    aa.max_anomaly_risk_score,
    aa.anomaly_types
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS si
LEFT JOIN vuln_agg va
    ON si.incident_id = va.incident_id
LEFT JOIN anomaly_agg aa
    ON si.incident_id = aa.incident_id;

-- =========================================================================
-- 3. VW_THREAT_INTEL_SUMMARY
--    Threat intelligence grouped by type, actor, and source feed.
-- =========================================================================
CREATE OR REPLACE VIEW ANALYTICS_DEV_DB.STAGING.VW_THREAT_INTEL_SUMMARY AS
WITH threat_stats AS (
    SELECT
        ioc_type,
        threat_type,
        threat_actor,
        source_feed,
        confidence_level,
        COUNT(*)                            AS ioc_count,
        MIN(first_seen)                     AS earliest_seen,
        MAX(last_seen)                      AS latest_seen,
        DATEDIFF('DAY', MIN(first_seen),
                        MAX(last_seen))     AS active_days
    FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
    GROUP BY 1, 2, 3, 4, 5
)
SELECT
    ioc_type,
    threat_type,
    threat_actor,
    source_feed,
    confidence_level,
    ioc_count,
    earliest_seen,
    latest_seen,
    active_days,
    ROUND(ioc_count * 100.0 / SUM(ioc_count) OVER (), 2) AS pct_of_total
FROM threat_stats;

-- =========================================================================
-- 4. VW_USER_RISK_SCORES
--    Risk scoring per user based on activity patterns.
-- =========================================================================
CREATE OR REPLACE VIEW ANALYTICS_DEV_DB.STAGING.VW_USER_RISK_SCORES AS
WITH activity_stats AS (
    SELECT
        user_id,
        user_email,
        COUNT(*)                                                    AS total_events,
        SUM(CASE WHEN success = FALSE THEN 1 ELSE 0 END)           AS failed_events,
        COUNT(DISTINCT source_ip)                                   AS distinct_source_ips,
        COUNT(DISTINCT device_type)                                 AS distinct_devices,
        COUNT(DISTINCT location)                                    AS distinct_locations,
        SUM(CASE WHEN activity_type = 'LOGIN' AND success = FALSE
                 THEN 1 ELSE 0 END)                                AS failed_logins,
        SUM(CASE WHEN risk_indicators IS NOT NULL
                  AND ARRAY_SIZE(risk_indicators) > 0
                 THEN 1 ELSE 0 END)                                AS flagged_events,
        MIN(event_timestamp)                                        AS first_activity,
        MAX(event_timestamp)                                        AS last_activity
    FROM ANALYTICS_DEV_DB.STAGING.USER_ACTIVITY
    GROUP BY user_id, user_email
),
incident_stats AS (
    SELECT
        user_id,
        COUNT(*)                                                    AS user_incident_count,
        SUM(CASE WHEN severity IN ('CRITICAL', 'HIGH')
                 THEN 1 ELSE 0 END)                                AS critical_high_incidents
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    GROUP BY user_id
),
risk_calc AS (
    SELECT
        a.user_id,
        a.user_email,
        a.total_events,
        a.failed_events,
        a.distinct_source_ips,
        a.distinct_devices,
        a.distinct_locations,
        a.failed_logins,
        a.flagged_events,
        a.first_activity,
        a.last_activity,
        COALESCE(i.user_incident_count, 0)      AS user_incident_count,
        COALESCE(i.critical_high_incidents, 0)   AS critical_high_incidents,
        -- Composite risk score  (0-100 scale, higher = riskier)
        LEAST(100, GREATEST(0,
              (COALESCE(i.critical_high_incidents, 0) * 15)
            + (a.failed_logins * 5)
            + (a.flagged_events * 3)
            + (CASE WHEN a.distinct_locations > 5 THEN 10 ELSE 0 END)
            + (CASE WHEN a.distinct_source_ips > 10 THEN 10 ELSE 0 END)
            + (CASE WHEN a.failed_events > a.total_events * 0.3
                    THEN 15 ELSE 0 END)
        )) AS risk_score
    FROM activity_stats a
    LEFT JOIN incident_stats i
        ON a.user_id = i.user_id
)
SELECT
    user_id,
    user_email,
    total_events,
    failed_events,
    distinct_source_ips,
    distinct_devices,
    distinct_locations,
    failed_logins,
    flagged_events,
    first_activity,
    last_activity,
    user_incident_count,
    critical_high_incidents,
    risk_score,
    CASE
        WHEN risk_score >= 75 THEN 'CRITICAL'
        WHEN risk_score >= 50 THEN 'HIGH'
        WHEN risk_score >= 25 THEN 'MEDIUM'
        ELSE                       'LOW'
    END AS risk_tier
FROM risk_calc;

-- =========================================================================
-- 5. VW_VULN_RISK_MATRIX
--    Vulnerability risk matrix by severity, remediation status, and exploit
--    availability.
-- =========================================================================
CREATE OR REPLACE VIEW ANALYTICS_DEV_DB.STAGING.VW_VULN_RISK_MATRIX AS
WITH vuln_base AS (
    SELECT
        severity,
        remediation_status,
        exploit_available,
        patch_available,
        attack_vector,
        COUNT(*)                            AS vuln_count,
        AVG(cvss_score)                     AS avg_cvss,
        MAX(cvss_score)                     AS max_cvss,
        SUM(CASE WHEN remediation_status = 'OPEN'
                 THEN 1 ELSE 0 END)         AS open_count,
        SUM(CASE WHEN exploit_available = TRUE
                  AND remediation_status = 'OPEN'
                 THEN 1 ELSE 0 END)         AS exploitable_open_count
    FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
    GROUP BY 1, 2, 3, 4, 5
)
SELECT
    severity,
    remediation_status,
    exploit_available,
    patch_available,
    attack_vector,
    vuln_count,
    ROUND(avg_cvss, 2)                       AS avg_cvss,
    max_cvss,
    open_count,
    exploitable_open_count,
    ROUND(vuln_count * 100.0
          / SUM(vuln_count) OVER (), 2)      AS pct_of_total
FROM vuln_base;

-- =========================================================================
-- 6. VW_NETWORK_TRAFFIC_SUMMARY
--    Network traffic aggregated by protocol, action, and geography.
-- =========================================================================
CREATE OR REPLACE VIEW ANALYTICS_DEV_DB.STAGING.VW_NETWORK_TRAFFIC_SUMMARY AS
WITH traffic_base AS (
    SELECT
        DATE_TRUNC('HOUR', event_timestamp)  AS traffic_hour,
        protocol,
        action,
        threat_category,
        geo_source,
        geo_destination,
        COUNT(*)                              AS event_count,
        SUM(bytes_sent)                       AS total_bytes_sent,
        SUM(bytes_received)                   AS total_bytes_received,
        SUM(packets_sent)                     AS total_packets_sent,
        SUM(packets_received)                 AS total_packets_received
    FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
    GROUP BY 1, 2, 3, 4, 5, 6
)
SELECT
    traffic_hour,
    protocol,
    action,
    threat_category,
    geo_source,
    geo_destination,
    event_count,
    total_bytes_sent,
    total_bytes_received,
    total_bytes_sent + total_bytes_received   AS total_bytes,
    total_packets_sent,
    total_packets_received,
    ROUND(event_count * 100.0
          / SUM(event_count) OVER (
                PARTITION BY traffic_hour
          ), 2)                               AS pct_of_hour_traffic
FROM traffic_base;

-- =========================================================================
-- 7. VW_ASSET_RISK_PROFILE
--    Assets enriched with vulnerability and incident counts.
-- =========================================================================
CREATE OR REPLACE VIEW ANALYTICS_DEV_DB.STAGING.VW_ASSET_RISK_PROFILE AS
WITH asset_vulns AS (
    SELECT
        asset_id,
        COUNT(*)                                                     AS total_vulns,
        SUM(CASE WHEN severity IN ('CRITICAL', 'HIGH')
                 THEN 1 ELSE 0 END)                                 AS critical_high_vulns,
        SUM(CASE WHEN exploit_available = TRUE
                  AND remediation_status = 'OPEN'
                 THEN 1 ELSE 0 END)                                 AS exploitable_open_vulns,
        MAX(cvss_score)                                              AS max_cvss,
        AVG(cvss_score)                                              AS avg_cvss
    FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
    GROUP BY asset_id
),
asset_incidents AS (
    SELECT
        affected_asset                                               AS asset_id,
        COUNT(*)                                                     AS total_incidents,
        SUM(CASE WHEN severity IN ('CRITICAL', 'HIGH')
                 THEN 1 ELSE 0 END)                                 AS critical_high_incidents,
        SUM(CASE WHEN status = 'OPEN'
                 THEN 1 ELSE 0 END)                                 AS open_incidents
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    GROUP BY affected_asset
),
risk_calc AS (
    SELECT
        a.asset_id,
        a.asset_name,
        a.asset_type,
        a.operating_system,
        a.ip_address,
        a.location,
        a.department,
        a.owner,
        a.criticality,
        a.last_scan_date,
        a.compliance_status,
        COALESCE(v.total_vulns, 0)               AS total_vulns,
        COALESCE(v.critical_high_vulns, 0)        AS critical_high_vulns,
        COALESCE(v.exploitable_open_vulns, 0)     AS exploitable_open_vulns,
        v.max_cvss,
        ROUND(COALESCE(v.avg_cvss, 0), 2)        AS avg_cvss,
        COALESCE(i.total_incidents, 0)            AS total_incidents,
        COALESCE(i.critical_high_incidents, 0)    AS critical_high_incidents,
        COALESCE(i.open_incidents, 0)             AS open_incidents
    FROM ANALYTICS_DEV_DB.STAGING.ASSETS a
    LEFT JOIN asset_vulns v
        ON a.asset_id = v.asset_id
    LEFT JOIN asset_incidents i
        ON a.asset_id = i.asset_id
)
SELECT
    *,
    -- Composite asset risk score  (0-100)
    LEAST(100, GREATEST(0,
          (critical_high_vulns * 8)
        + (exploitable_open_vulns * 12)
        + (critical_high_incidents * 10)
        + (open_incidents * 5)
        + (CASE criticality
               WHEN 'CRITICAL' THEN 15
               WHEN 'HIGH'     THEN 10
               WHEN 'MEDIUM'   THEN 5
               ELSE 0
           END)
        + (CASE WHEN compliance_status != 'COMPLIANT'
                THEN 10 ELSE 0 END)
    )) AS asset_risk_score,
    CASE
        WHEN LEAST(100, GREATEST(0,
              (critical_high_vulns * 8)
            + (exploitable_open_vulns * 12)
            + (critical_high_incidents * 10)
            + (open_incidents * 5)
            + (CASE criticality
                   WHEN 'CRITICAL' THEN 15
                   WHEN 'HIGH'     THEN 10
                   WHEN 'MEDIUM'   THEN 5
                   ELSE 0
               END)
            + (CASE WHEN compliance_status != 'COMPLIANT'
                    THEN 10 ELSE 0 END)
        )) >= 75 THEN 'CRITICAL'
        WHEN LEAST(100, GREATEST(0,
              (critical_high_vulns * 8)
            + (exploitable_open_vulns * 12)
            + (critical_high_incidents * 10)
            + (open_incidents * 5)
            + (CASE criticality
                   WHEN 'CRITICAL' THEN 15
                   WHEN 'HIGH'     THEN 10
                   WHEN 'MEDIUM'   THEN 5
                   ELSE 0
               END)
            + (CASE WHEN compliance_status != 'COMPLIANT'
                    THEN 10 ELSE 0 END)
        )) >= 50 THEN 'HIGH'
        WHEN LEAST(100, GREATEST(0,
              (critical_high_vulns * 8)
            + (exploitable_open_vulns * 12)
            + (critical_high_incidents * 10)
            + (open_incidents * 5)
            + (CASE criticality
                   WHEN 'CRITICAL' THEN 15
                   WHEN 'HIGH'     THEN 10
                   WHEN 'MEDIUM'   THEN 5
                   ELSE 0
               END)
            + (CASE WHEN compliance_status != 'COMPLIANT'
                    THEN 10 ELSE 0 END)
        )) >= 25 THEN 'MEDIUM'
        ELSE 'LOW'
    END AS asset_risk_tier
FROM risk_calc;

-- =========================================================================
-- 8. VW_EXECUTIVE_DASHBOARD
--    High-level KPIs for executive / SOC-manager dashboards.
-- =========================================================================
CREATE OR REPLACE VIEW ANALYTICS_DEV_DB.STAGING.VW_EXECUTIVE_DASHBOARD AS
WITH incident_kpis AS (
    SELECT
        COUNT(*)                                                     AS total_incidents,
        SUM(CASE WHEN status = 'OPEN' AND severity = 'CRITICAL'
                 THEN 1 ELSE 0 END)                                 AS open_critical_incidents,
        SUM(CASE WHEN status = 'OPEN' AND severity IN ('CRITICAL', 'HIGH')
                 THEN 1 ELSE 0 END)                                 AS open_critical_high_incidents,
        SUM(CASE WHEN status = 'OPEN'
                 THEN 1 ELSE 0 END)                                 AS total_open_incidents,
        SUM(CASE WHEN status IN ('RESOLVED', 'CONTAINED')
                 THEN 1 ELSE 0 END)                                 AS total_closed_incidents,
        AVG(CASE WHEN closed_at IS NOT NULL
                 THEN DATEDIFF('HOUR', created_at, closed_at)
                 ELSE NULL END)                                      AS avg_resolution_hours
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
),
vuln_kpis AS (
    SELECT
        COUNT(*)                                                     AS total_vulns,
        SUM(CASE WHEN remediation_status = 'OPEN'
                  AND severity IN ('CRITICAL', 'HIGH')
                 THEN 1 ELSE 0 END)                                 AS unpatched_critical_high_vulns,
        SUM(CASE WHEN exploit_available = TRUE
                  AND remediation_status = 'OPEN'
                 THEN 1 ELSE 0 END)                                 AS exploitable_unpatched_vulns,
        ROUND(AVG(cvss_score), 2)                                   AS mean_cvss_score
    FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
),
anomaly_kpis AS (
    SELECT
        COUNT(*)                                                     AS total_anomalies,
        ROUND(AVG(risk_score), 2)                                   AS mean_anomaly_risk_score,
        SUM(CASE WHEN risk_score >= 80
                 THEN 1 ELSE 0 END)                                 AS high_risk_anomalies
    FROM ANALYTICS_DEV_DB.STAGING.ANOMALIES
),
asset_kpis AS (
    SELECT
        COUNT(*)                                                     AS total_assets,
        SUM(CASE WHEN compliance_status != 'COMPLIANT'
                 THEN 1 ELSE 0 END)                                 AS non_compliant_assets,
        SUM(CASE WHEN criticality = 'CRITICAL'
                 THEN 1 ELSE 0 END)                                 AS critical_assets
    FROM ANALYTICS_DEV_DB.STAGING.ASSETS
),
threat_kpis AS (
    SELECT
        COUNT(DISTINCT ioc_value)                                    AS unique_iocs,
        COUNT(DISTINCT threat_actor)                                 AS unique_threat_actors
    FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
),
user_kpis AS (
    SELECT
        COUNT(DISTINCT user_id)                                      AS active_users,
        SUM(CASE WHEN success = FALSE THEN 1 ELSE 0 END)            AS total_failed_events,
        ROUND(SUM(CASE WHEN success = FALSE THEN 1 ELSE 0 END)
              * 100.0 / NULLIF(COUNT(*), 0), 2)                     AS failure_rate_pct
    FROM ANALYTICS_DEV_DB.STAGING.USER_ACTIVITY
)
SELECT
    -- Incidents
    i.total_incidents,
    i.open_critical_incidents,
    i.open_critical_high_incidents,
    i.total_open_incidents,
    i.total_closed_incidents,
    ROUND(i.avg_resolution_hours, 1)                 AS avg_resolution_hours,
    -- Vulnerabilities
    v.total_vulns,
    v.unpatched_critical_high_vulns,
    v.exploitable_unpatched_vulns,
    v.mean_cvss_score,
    -- Anomalies
    a.total_anomalies,
    a.mean_anomaly_risk_score,
    a.high_risk_anomalies,
    -- Assets
    ast.total_assets,
    ast.non_compliant_assets,
    ast.critical_assets,
    -- Threat Intel
    t.unique_iocs,
    t.unique_threat_actors,
    -- User Activity
    u.active_users,
    u.total_failed_events,
    u.failure_rate_pct,
    -- Timestamp
    CURRENT_TIMESTAMP()                              AS snapshot_timestamp
FROM incident_kpis i
CROSS JOIN vuln_kpis v
CROSS JOIN anomaly_kpis a
CROSS JOIN asset_kpis ast
CROSS JOIN threat_kpis t
CROSS JOIN user_kpis u;
