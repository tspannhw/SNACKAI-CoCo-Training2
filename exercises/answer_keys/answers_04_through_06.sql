-- =============================================================================
-- ANSWER KEY: Exercises 4-6 (Intermediate)
-- =============================================================================
-- These are complete, working answers. Try the exercises yourself first!
-- =============================================================================

USE ROLE ACCOUNTADMIN;
USE WAREHOUSE INGEST;
USE DATABASE ANALYTICS_DEV_DB;
USE SCHEMA STAGING;


-- =============================================================================
-- EXERCISE 4: Joining Incidents to Vulnerabilities
-- =============================================================================

-- ── Exercise 4, Task 1: Join incidents to related vulnerabilities ────────────
SELECT
    si.incident_id,
    si.incident_type,
    si.severity        AS incident_severity,
    v.vuln_id,
    v.cve_id,
    v.cvss_score
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS si
    INNER JOIN ANALYTICS_DEV_DB.STAGING.INCIDENT_VULNERABILITIES iv
        ON si.incident_id = iv.incident_id
    INNER JOIN ANALYTICS_DEV_DB.STAGING.VULNERABILITIES v
        ON iv.vuln_id = v.vuln_id
ORDER BY si.incident_id, v.cvss_score DESC
LIMIT 20;


-- ── Exercise 4, Task 2: Count and max CVSS per incident ────────────────────
SELECT
    si.incident_id,
    si.incident_type,
    si.severity,
    COUNT(v.vuln_id)            AS vuln_count,
    MAX(v.cvss_score)           AS max_cvss_score
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS si
    INNER JOIN ANALYTICS_DEV_DB.STAGING.INCIDENT_VULNERABILITIES iv
        ON si.incident_id = iv.incident_id
    INNER JOIN ANALYTICS_DEV_DB.STAGING.VULNERABILITIES v
        ON iv.vuln_id = v.vuln_id
GROUP BY si.incident_id, si.incident_type, si.severity
ORDER BY max_cvss_score DESC;


-- ── Exercise 4, Task 3: Assets in incidents with critical vulns ─────────────
SELECT
    si.incident_id,
    si.affected_asset,
    v.cve_id,
    v.cvss_score
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS si
    INNER JOIN ANALYTICS_DEV_DB.STAGING.INCIDENT_VULNERABILITIES iv
        ON si.incident_id = iv.incident_id
    INNER JOIN ANALYTICS_DEV_DB.STAGING.VULNERABILITIES v
        ON iv.vuln_id = v.vuln_id
WHERE v.severity = 'CRITICAL'
ORDER BY v.cvss_score DESC;


-- ── Exercise 4, Task 4: Incidents with NO related vulnerabilities ───────────
-- LEFT JOIN + WHERE NULL = anti-join pattern (find unmatched rows)
SELECT
    si.incident_id,
    si.incident_type,
    si.severity,
    si.status
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS si
    LEFT JOIN ANALYTICS_DEV_DB.STAGING.INCIDENT_VULNERABILITIES iv
        ON si.incident_id = iv.incident_id
WHERE iv.vuln_id IS NULL
ORDER BY si.incident_timestamp DESC;


-- ── Exercise 4, Task 5: Multi-table join — incidents + vulns + assets ───────
SELECT
    si.incident_id,
    si.incident_type,
    v.cve_id,
    v.cvss_score,
    a.asset_name,
    a.criticality,
    a.department
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS si
    INNER JOIN ANALYTICS_DEV_DB.STAGING.INCIDENT_VULNERABILITIES iv
        ON si.incident_id = iv.incident_id
    INNER JOIN ANALYTICS_DEV_DB.STAGING.VULNERABILITIES v
        ON iv.vuln_id = v.vuln_id
    INNER JOIN ANALYTICS_DEV_DB.STAGING.ASSETS a
        ON v.asset_id = a.asset_id
ORDER BY
    CASE a.criticality
        WHEN 'CRITICAL' THEN 1
        WHEN 'HIGH'     THEN 2
        WHEN 'MEDIUM'   THEN 3
        WHEN 'LOW'      THEN 4
        ELSE 5
    END,
    v.cvss_score DESC
LIMIT 25;


-- =============================================================================
-- EXERCISE 5: CTE-Based Threat Correlation
-- =============================================================================

SET lookback_days = 30;
SET analysis_start = DATEADD('day', -$lookback_days, CURRENT_DATE());

-- ── Exercise 5, Task 1: Identify high risk users ────────────────────────────
WITH high_risk_users AS (
    SELECT
        user_id,
        COUNT(*) AS failed_attempts
    FROM ANALYTICS_DEV_DB.STAGING.USER_ACTIVITY
    WHERE activity_type = 'LOGIN'
      AND success = FALSE
    GROUP BY user_id
    HAVING COUNT(*) > 3
)
SELECT
    user_id,
    failed_attempts
FROM high_risk_users
ORDER BY failed_attempts DESC;


-- ── Exercise 5, Task 2: Chain CTEs — users → incidents → vulns ──────────────
WITH high_risk_users AS (
    SELECT
        user_id,
        COUNT(*) AS failed_attempts
    FROM ANALYTICS_DEV_DB.STAGING.USER_ACTIVITY
    WHERE activity_type = 'LOGIN'
      AND success = FALSE
    GROUP BY user_id
    HAVING COUNT(*) > 3
),
their_incidents AS (
    SELECT
        hru.user_id,
        hru.failed_attempts,
        si.incident_id,
        si.incident_type,
        si.severity
    FROM high_risk_users hru
        INNER JOIN ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS si
            ON hru.user_id = si.user_id
),
their_vulns AS (
    SELECT
        ti.user_id,
        ti.incident_id,
        v.vuln_id,
        v.cve_id,
        v.cvss_score
    FROM their_incidents ti
        INNER JOIN ANALYTICS_DEV_DB.STAGING.INCIDENT_VULNERABILITIES iv
            ON ti.incident_id = iv.incident_id
        INNER JOIN ANALYTICS_DEV_DB.STAGING.VULNERABILITIES v
            ON iv.vuln_id = v.vuln_id
)
SELECT
    user_id,
    COUNT(DISTINCT incident_id)     AS incident_count,
    COUNT(DISTINCT vuln_id)         AS vuln_count,
    MAX(cvss_score)                 AS max_cvss_score
FROM their_vulns
GROUP BY user_id
ORDER BY max_cvss_score DESC;


-- ── Exercise 5, Task 3: Cross-reference internal intel vs OSINT IPs ─────────
WITH internal_iocs AS (
    SELECT DISTINCT
        ioc_value
    FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
    WHERE ioc_type = 'IP'
),
osint_ips AS (
    SELECT DISTINCT
        ip_address AS ioc_value
    FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_IPS
)
SELECT
    ii.ioc_value                    AS matched_ip,
    'BOTH_SOURCES'                  AS match_type
FROM internal_iocs ii
    INNER JOIN osint_ips oi
        ON ii.ioc_value = oi.ioc_value
ORDER BY matched_ip;


-- ── Exercise 5, Task 4: Suspicious IPs → threat intel → geo enrichment ──────
WITH suspicious_ips AS (
    SELECT
        source_ip,
        COUNT(*)                    AS hit_count,
        MAX(event_timestamp)        AS last_seen
    FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
    WHERE action = 'BLOCKED'
       OR threat_category IS NOT NULL
    GROUP BY source_ip
    HAVING COUNT(*) >= 3
),
enriched_ips AS (
    SELECT
        si.source_ip,
        si.hit_count,
        si.last_seen,
        ti.threat_type,
        ti.threat_actor,
        ti.confidence_level
    FROM suspicious_ips si
        LEFT JOIN ANALYTICS_DEV_DB.STAGING.THREAT_INTEL ti
            ON si.source_ip = ti.ioc_value
),
geo_enriched AS (
    SELECT DISTINCT
        ei.source_ip,
        ei.hit_count,
        ei.last_seen,
        ei.threat_type,
        ei.threat_actor,
        ei.confidence_level,
        nt.geo_source
    FROM enriched_ips ei
        LEFT JOIN ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC nt
            ON ei.source_ip = nt.source_ip
)
SELECT
    source_ip,
    hit_count,
    last_seen,
    threat_type,
    threat_actor,
    confidence_level,
    geo_source
FROM geo_enriched
ORDER BY hit_count DESC
LIMIT 20;


-- ── Exercise 5, Task 5: Threat correlation score ────────────────────────────
WITH ip_reputation AS (
    SELECT
        source_ip,
        COUNT(*)                    AS blocked_count
    FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
    WHERE action = 'BLOCKED'
    GROUP BY source_ip
),
intel_match AS (
    SELECT DISTINCT
        ioc_value                   AS source_ip,
        1                           AS has_intel_match
    FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
    WHERE ioc_type = 'IP'
),
anomaly_link AS (
    SELECT DISTINCT
        nt.source_ip,
        1                           AS has_anomaly_link
    FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC nt
        INNER JOIN ANALYTICS_DEV_DB.STAGING.ANOMALIES a
            ON nt.source_ip = a.entity_id
               AND a.entity_type = 'IP'
)
SELECT
    COALESCE(ir.source_ip, im.source_ip, al.source_ip) AS source_ip,
    COALESCE(ir.blocked_count, 0)                       AS blocked_count,
    -- Weighted scoring formula
    LEAST(COALESCE(ir.blocked_count, 0) * 10, 30)      AS reputation_score,
    COALESCE(im.has_intel_match, 0) * 40                AS intel_score,
    COALESCE(al.has_anomaly_link, 0) * 30               AS anomaly_score,
    LEAST(COALESCE(ir.blocked_count, 0) * 10, 30)
        + COALESCE(im.has_intel_match, 0) * 40
        + COALESCE(al.has_anomaly_link, 0) * 30         AS threat_correlation_score
FROM ip_reputation ir
    FULL OUTER JOIN intel_match im ON ir.source_ip = im.source_ip
    FULL OUTER JOIN anomaly_link al
        ON COALESCE(ir.source_ip, im.source_ip) = al.source_ip
ORDER BY threat_correlation_score DESC
LIMIT 20;


-- =============================================================================
-- EXERCISE 6: Time-Based Security Analysis
-- =============================================================================

SET lookback_days = 60;
SET analysis_start = DATEADD('day', -$lookback_days, CURRENT_DATE());

-- ── Exercise 6, Task 1: Incidents per day ──────────────────────────────────
SELECT
    DATE_TRUNC('day', incident_timestamp)::DATE AS incident_date,
    COUNT(*)                                    AS daily_count
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
WHERE incident_timestamp >= $analysis_start
GROUP BY incident_date
ORDER BY incident_date;


-- ── Exercise 6, Task 2: Mean Time to Resolve (MTTR) ────────────────────────
SELECT
    ROUND(AVG(DATEDIFF('hour', incident_timestamp, closed_at)), 1)
                                                AS avg_mttr_hours,
    ROUND(MEDIAN(DATEDIFF('hour', incident_timestamp, closed_at)), 1)
                                                AS median_mttr_hours,
    ROUND(MIN(DATEDIFF('hour', incident_timestamp, closed_at)), 1)
                                                AS min_mttr_hours,
    ROUND(MAX(DATEDIFF('hour', incident_timestamp, closed_at)), 1)
                                                AS max_mttr_hours,
    COUNT(*)                                    AS resolved_count
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
WHERE status IN ('Resolved', 'Contained')
  AND closed_at IS NOT NULL
  AND incident_timestamp >= $analysis_start;


-- ── Exercise 6, Task 3: Busiest hour of day for network events ──────────────
SELECT
    HOUR(event_timestamp)                       AS hour_of_day,
    COUNT(*)                                    AS event_count,
    COUNT(CASE WHEN action = 'BLOCKED' THEN 1 END)
                                                AS blocked_count,
    COUNT(CASE WHEN threat_category IS NOT NULL THEN 1 END)
                                                AS threat_count
FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
WHERE event_timestamp >= $analysis_start
GROUP BY hour_of_day
ORDER BY event_count DESC;


-- ── Exercise 6, Task 4: 7-day moving average of incident counts ─────────────
WITH daily_counts AS (
    SELECT
        DATE_TRUNC('day', incident_timestamp)::DATE AS incident_date,
        COUNT(*)                                    AS daily_count
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    WHERE incident_timestamp >= $analysis_start
    GROUP BY incident_date
)
SELECT
    incident_date,
    daily_count,
    ROUND(
        AVG(daily_count) OVER (
            ORDER BY incident_date
            ROWS BETWEEN 6 PRECEDING AND CURRENT ROW
        ), 1
    )                                               AS moving_avg_7d
FROM daily_counts
ORDER BY incident_date;


-- ── Exercise 6, Task 5: This week vs. last week comparison ──────────────────
WITH this_week AS (
    SELECT
        COUNT(*)                                    AS incident_count,
        COUNT(CASE WHEN severity = 'Critical' THEN 1 END)
                                                    AS critical_count,
        AVG(CASE
            WHEN status IN ('Resolved', 'Contained') AND closed_at IS NOT NULL
            THEN DATEDIFF('hour', incident_timestamp, closed_at)
        END)                                        AS avg_mttr_hours
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    WHERE incident_timestamp >= DATE_TRUNC('week', CURRENT_DATE())
),
last_week AS (
    SELECT
        COUNT(*)                                    AS incident_count,
        COUNT(CASE WHEN severity = 'Critical' THEN 1 END)
                                                    AS critical_count,
        AVG(CASE
            WHEN status IN ('Resolved', 'Contained') AND closed_at IS NOT NULL
            THEN DATEDIFF('hour', incident_timestamp, closed_at)
        END)                                        AS avg_mttr_hours
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    WHERE incident_timestamp >= DATEADD('week', -1, DATE_TRUNC('week', CURRENT_DATE()))
      AND incident_timestamp <  DATE_TRUNC('week', CURRENT_DATE())
)
SELECT
    tw.incident_count                               AS this_week_incidents,
    lw.incident_count                               AS last_week_incidents,
    ROUND(
        (tw.incident_count - lw.incident_count) * 100.0
        / NULLIF(lw.incident_count, 0), 1
    )                                               AS incident_change_pct,
    tw.critical_count                               AS this_week_critical,
    lw.critical_count                               AS last_week_critical,
    ROUND(tw.avg_mttr_hours, 1)                     AS this_week_mttr,
    ROUND(lw.avg_mttr_hours, 1)                     AS last_week_mttr
FROM this_week tw, last_week lw;


-- =============================================================================
-- END OF INTERMEDIATE ANSWER KEY
-- =============================================================================
