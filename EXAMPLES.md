# SQL Cookbook -- Security Analyst Quick Reference

A practical collection of query patterns for day-to-day cybersecurity analysis
in Snowflake. Every query uses fully qualified table names and is ready to run
against `ANALYTICS_DEV_DB.STAGING`.

---

## Incident Analysis Patterns

### 1. Open critical incidents with asset details

Pull every open Critical incident and enrich it with asset metadata such as
operating system, department, and criticality tier.

```sql
WITH open_critical AS (
    SELECT
        i.incident_id,
        i.incident_timestamp,
        i.incident_type,
        i.description,
        i.affected_asset,
        i.source_ip,
        i.user_id
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS i
    WHERE i.severity  = 'CRITICAL'
      AND i.status    = 'OPEN'
)
SELECT
    oc.incident_id,
    oc.incident_timestamp,
    oc.incident_type,
    oc.description,
    a.asset_name,
    a.asset_type,
    a.operating_system,
    a.department,
    a.criticality,
    a.owner           AS asset_owner
FROM open_critical oc
LEFT JOIN ANALYTICS_DEV_DB.STAGING.ASSETS a
    ON oc.affected_asset = a.asset_id
ORDER BY oc.incident_timestamp DESC;
```

**Customize:** Change the `severity` and `status` filters to match your current
triage focus. Add `i.source_ip` or `i.user_id` predicates to narrow scope.

---

### 2. Incident timeline -- daily counts by severity

Generate a daily time series of incident counts broken out by severity for trend
dashboards and briefing slides.

```sql
SELECT
    DATE_TRUNC('day', incident_timestamp) AS incident_date,
    severity,
    COUNT(*)                              AS incident_count
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
GROUP BY 1, 2
ORDER BY 1 DESC, 2;
```

**Customize:** Switch `'day'` to `'week'` or `'month'` for coarser granularity.
Add a `WHERE incident_timestamp >= DATEADD('day', -30, CURRENT_TIMESTAMP())`
clause to restrict the window.

---

### 3. Mean time to resolution (MTTR) by severity

Compute MTTR in hours for resolved incidents, handling the case where
`closed_at` may be NULL.

```sql
SELECT
    severity,
    COUNT(*)                                                       AS resolved_count,
    ROUND(AVG(DATEDIFF('hour', created_at, closed_at)), 2)        AS avg_mttr_hours,
    ROUND(MEDIAN(DATEDIFF('hour', created_at, closed_at)), 2)     AS median_mttr_hours,
    ROUND(MAX(DATEDIFF('hour', created_at, closed_at)), 2)        AS max_mttr_hours
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
WHERE closed_at IS NOT NULL
GROUP BY severity
ORDER BY
    CASE severity
        WHEN 'CRITICAL' THEN 1
        WHEN 'HIGH'     THEN 2
        WHEN 'MEDIUM'   THEN 3
        WHEN 'LOW'      THEN 4
    END;
```

**Customize:** Replace `'hour'` with `'minute'` for high-frequency SOCs. Add a
date-range filter to trend MTTR over specific reporting periods.

---

### 4. Incidents with the most linked vulnerabilities

Identify incidents that have the highest number of correlated vulnerabilities,
which often signals a systemic weakness.

```sql
SELECT
    iv.incident_id,
    si.incident_type,
    si.severity,
    si.status,
    COUNT(iv.vuln_id)                       AS linked_vuln_count,
    ROUND(AVG(iv.correlation_confidence), 2) AS avg_confidence
FROM ANALYTICS_DEV_DB.STAGING.INCIDENT_VULNERABILITIES iv
JOIN ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS si
    ON iv.incident_id = si.incident_id
GROUP BY iv.incident_id, si.incident_type, si.severity, si.status
HAVING COUNT(iv.vuln_id) >= 3
ORDER BY linked_vuln_count DESC;
```

**Customize:** Adjust the `HAVING` threshold to surface only incidents with a
vulnerability count that exceeds your SLA threshold.

---

## Vulnerability Management Patterns

### 5. Unpatched critical vulns with exploit available

Find critical and high-severity vulnerabilities that have a known exploit but no
patch applied yet -- the highest-risk remediation backlog.

```sql
SELECT
    v.vuln_id,
    v.cve_id,
    v.vulnerability_name,
    v.severity,
    v.cvss_score,
    v.attack_vector,
    v.asset_id,
    v.discovered_date,
    v.remediation_due_date,
    DATEDIFF('day', CURRENT_DATE(), v.remediation_due_date) AS days_until_due
FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES v
WHERE v.severity IN ('CRITICAL', 'HIGH')
  AND v.exploit_available  = TRUE
  AND v.remediation_status <> 'Remediated'
ORDER BY v.cvss_score DESC, days_until_due ASC;
```

**Customize:** Join to `ASSETS` on `v.asset_id = a.asset_id` to add owner and
department context for remediation assignment.

---

### 6. Vulnerability SLA compliance tracking

Check which vulnerabilities are overdue relative to their remediation due date
and bucket them by how far past the deadline they are.

```sql
WITH sla_status AS (
    SELECT
        vuln_id,
        cve_id,
        severity,
        remediation_status,
        remediation_due_date,
        DATEDIFF('day', remediation_due_date, CURRENT_DATE()) AS days_overdue,
        CASE
            WHEN remediation_status = 'Remediated'                        THEN 'Compliant'
            WHEN remediation_due_date >= CURRENT_DATE()                   THEN 'On Track'
            WHEN DATEDIFF('day', remediation_due_date, CURRENT_DATE()) <= 7  THEN 'Overdue 1-7d'
            WHEN DATEDIFF('day', remediation_due_date, CURRENT_DATE()) <= 30 THEN 'Overdue 8-30d'
            ELSE 'Overdue 30d+'
        END AS sla_bucket
    FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
)
SELECT
    severity,
    sla_bucket,
    COUNT(*) AS vuln_count
FROM sla_status
GROUP BY severity, sla_bucket
ORDER BY
    CASE severity
        WHEN 'CRITICAL' THEN 1
        WHEN 'HIGH'     THEN 2
        WHEN 'MEDIUM'   THEN 3
        WHEN 'LOW'      THEN 4
    END,
    CASE sla_bucket
        WHEN 'Overdue 30d+' THEN 1
        WHEN 'Overdue 8-30d' THEN 2
        WHEN 'Overdue 1-7d'  THEN 3
        WHEN 'On Track'      THEN 4
        WHEN 'Compliant'     THEN 5
    END;
```

**Customize:** Adjust the day-range buckets to match your organization's SLA
tiers (e.g., CRITICAL = 15 days, HIGH = 30 days).

---

### 7. Top assets by vulnerability density

Rank assets by the number of open vulnerabilities, weighted by CVSS score, to
prioritize patching effort.

```sql
SELECT
    v.asset_id,
    a.asset_name,
    a.asset_type,
    a.department,
    a.criticality,
    COUNT(*)                          AS open_vuln_count,
    ROUND(AVG(v.cvss_score), 1)      AS avg_cvss,
    MAX(v.cvss_score)                 AS max_cvss,
    SUM(CASE WHEN v.exploit_available = TRUE THEN 1 ELSE 0 END) AS exploitable_count
FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES v
JOIN ANALYTICS_DEV_DB.STAGING.ASSETS a
    ON v.asset_id = a.asset_id
WHERE v.remediation_status <> 'Remediated'
GROUP BY v.asset_id, a.asset_name, a.asset_type, a.department, a.criticality
ORDER BY open_vuln_count DESC, avg_cvss DESC
LIMIT 20;
```

**Customize:** Filter by `a.department` to produce team-specific patching
reports. Adjust `LIMIT` for longer lists.

---

## Threat Intelligence Patterns

### 8. OSINT cross-reference -- match internal IOCs to external feeds

Compare your internal threat intel IOC values against the OSINT feed to find
confirmed matches and enrich context.

```sql
WITH internal_iocs AS (
    SELECT
        ioc_id,
        ioc_type,
        ioc_value,
        threat_type,
        threat_actor,
        confidence_level
    FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
),
osint_matches AS (
    SELECT
        o.indicator,
        o.indicator_type,
        o.threat_type     AS osint_threat_type,
        o.confidence      AS osint_confidence,
        o.source          AS osint_source
    FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_INTEL o
)
SELECT
    i.ioc_id,
    i.ioc_type,
    i.ioc_value,
    i.threat_actor,
    i.confidence_level    AS internal_confidence,
    om.osint_confidence,
    om.osint_source,
    om.osint_threat_type
FROM internal_iocs i
INNER JOIN osint_matches om
    ON i.ioc_value = om.indicator
ORDER BY i.confidence_level DESC;
```

**Customize:** Add a `WHERE i.ioc_type = 'ip'` filter to narrow to a specific
indicator category. Join to `OSINT_THREAT_IPS` for IP-specific enrichment.

---

### 9. Threat actor activity summary

Aggregate threat intel by actor to understand who is most active, their
preferred tactics, and how recently they were observed.

```sql
SELECT
    threat_actor,
    COUNT(*)                            AS ioc_count,
    COUNT(DISTINCT ioc_type)            AS indicator_types_used,
    COUNT(DISTINCT threat_type)         AS threat_types,
    MIN(first_seen)                     AS earliest_sighting,
    MAX(last_seen)                      AS latest_sighting,
    DATEDIFF('day', MAX(last_seen), CURRENT_DATE()) AS days_since_last_seen
FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
WHERE threat_actor IS NOT NULL
GROUP BY threat_actor
ORDER BY ioc_count DESC;
```

**Customize:** Add `HAVING MAX(last_seen) >= DATEADD('day', -30, CURRENT_DATE())`
to focus on recently active actors only.

---

### 10. Country risk correlation

Correlate network traffic source countries with the country risk index to
identify traffic originating from high-risk regions.

```sql
WITH traffic_by_country AS (
    SELECT
        geo_source                      AS country,
        COUNT(*)                        AS connection_count,
        SUM(bytes_sent + bytes_received) AS total_bytes,
        SUM(CASE WHEN action = 'Block' THEN 1 ELSE 0 END) AS blocked_count
    FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
    GROUP BY geo_source
)
SELECT
    t.country,
    t.connection_count,
    t.total_bytes,
    t.blocked_count,
    c.cyber_threat_score,
    c.political_stability_score,
    c.composite_risk_score,
    c.risk_level
FROM traffic_by_country t
JOIN ANALYTICS_DEV_DB.STAGING.COUNTRY_RISK_INDEX c
    ON t.country = c.country_name
WHERE c.risk_level IN ('HIGH', 'CRITICAL')
ORDER BY c.composite_risk_score DESC;
```

**Customize:** Adjust the `risk_level` filter. Use `geo_destination` instead of
`geo_source` to analyze outbound data flows to risky countries.

---

## Anomaly Detection Patterns

### 11. Statistical baseline with z-scores

Compute z-scores for network traffic volume per source IP to flag outliers that
deviate significantly from the mean.

```sql
WITH ip_daily_stats AS (
    SELECT
        source_ip,
        DATE_TRUNC('day', event_timestamp) AS traffic_date,
        SUM(bytes_sent)                    AS daily_bytes
    FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
    GROUP BY source_ip, DATE_TRUNC('day', event_timestamp)
),
baselines AS (
    SELECT
        source_ip,
        AVG(daily_bytes)    AS mean_bytes,
        STDDEV(daily_bytes) AS stddev_bytes
    FROM ip_daily_stats
    GROUP BY source_ip
    HAVING COUNT(*) >= 3
)
SELECT
    s.source_ip,
    s.traffic_date,
    s.daily_bytes,
    b.mean_bytes,
    b.stddev_bytes,
    CASE
        WHEN b.stddev_bytes = 0 THEN 0
        ELSE ROUND((s.daily_bytes - b.mean_bytes) / b.stddev_bytes, 2)
    END AS z_score
FROM ip_daily_stats s
JOIN baselines b ON s.source_ip = b.source_ip
WHERE CASE
        WHEN b.stddev_bytes = 0 THEN 0
        ELSE (s.daily_bytes - b.mean_bytes) / b.stddev_bytes
      END > 3
ORDER BY z_score DESC;
```

**Customize:** Change the z-score threshold (currently `> 3`) to tune
sensitivity. Use `bytes_received` instead of `bytes_sent` for inbound analysis.

---

### 12. Beaconing detection -- repeated connections

Detect potential C2 beaconing by finding source-destination pairs with
suspiciously regular connection intervals.

```sql
WITH connection_pairs AS (
    SELECT
        source_ip,
        destination_ip,
        destination_port,
        event_timestamp,
        LAG(event_timestamp) OVER (
            PARTITION BY source_ip, destination_ip, destination_port
            ORDER BY event_timestamp
        ) AS prev_timestamp
    FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
),
intervals AS (
    SELECT
        source_ip,
        destination_ip,
        destination_port,
        DATEDIFF('second', prev_timestamp, event_timestamp) AS interval_seconds
    FROM connection_pairs
    WHERE prev_timestamp IS NOT NULL
)
SELECT
    source_ip,
    destination_ip,
    destination_port,
    COUNT(*)                             AS connection_count,
    ROUND(AVG(interval_seconds), 0)      AS avg_interval_sec,
    ROUND(STDDEV(interval_seconds), 0)   AS stddev_interval_sec,
    ROUND(MIN(interval_seconds), 0)      AS min_interval_sec,
    ROUND(MAX(interval_seconds), 0)      AS max_interval_sec
FROM intervals
GROUP BY source_ip, destination_ip, destination_port
HAVING COUNT(*) >= 5
   AND STDDEV(interval_seconds) < AVG(interval_seconds) * 0.3
ORDER BY connection_count DESC;
```

**Customize:** The `STDDEV < AVG * 0.3` heuristic defines "regular." Lower the
multiplier for stricter detection; raise it for noisier environments.

---

### 13. Lateral movement detection -- user-to-many-assets pattern

Flag users who accessed an unusually high number of distinct assets in a short
window, a hallmark of lateral movement.

```sql
WITH daily_asset_access AS (
    SELECT
        user_id,
        DATE_TRUNC('day', event_timestamp) AS access_date,
        COUNT(DISTINCT resource_accessed)   AS distinct_assets
    FROM ANALYTICS_DEV_DB.STAGING.USER_ACTIVITY
    GROUP BY user_id, DATE_TRUNC('day', event_timestamp)
),
user_baselines AS (
    SELECT
        user_id,
        AVG(distinct_assets)    AS avg_assets,
        STDDEV(distinct_assets) AS stddev_assets
    FROM daily_asset_access
    GROUP BY user_id
    HAVING COUNT(*) >= 3
)
SELECT
    d.user_id,
    d.access_date,
    d.distinct_assets,
    b.avg_assets,
    CASE
        WHEN b.stddev_assets = 0 THEN 0
        ELSE ROUND((d.distinct_assets - b.avg_assets) / b.stddev_assets, 2)
    END AS z_score
FROM daily_asset_access d
JOIN user_baselines b ON d.user_id = b.user_id
WHERE d.distinct_assets > b.avg_assets + 2 * COALESCE(NULLIF(b.stddev_assets, 0), 1)
ORDER BY z_score DESC;
```

**Customize:** Add `JOIN ANALYTICS_DEV_DB.STAGING.ASSETS` to correlate accessed
resources to asset criticality. Narrow with `WHERE activity_type = 'login'`.

---

## AI Function Patterns

### 14. Auto-triage pipeline (AI_CLASSIFY, AI_EXTRACT, AI_COMPLETE)

Classify incident severity with AI, extract key IOCs from the description, then
generate a recommended next step -- all in a single query.

```sql
WITH classified AS (
    SELECT
        incident_id,
        incident_type,
        description,
        SNOWFLAKE.CORTEX.AI_CLASSIFY(
            description,
            ['Critical - Active Exploitation',
             'High - Immediate Risk',
             'Medium - Needs Investigation',
             'Low - Informational']
        ) AS ai_severity
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    WHERE status = 'OPEN'
    LIMIT 20
),
extracted AS (
    SELECT
        c.incident_id,
        c.incident_type,
        c.description,
        c.ai_severity,
        SNOWFLAKE.CORTEX.AI_EXTRACT(
            c.description,
            ['ip_address', 'hostname', 'cve_id', 'user_account']
        ) AS extracted_iocs
    FROM classified c
    LIMIT 20
)
SELECT
    e.incident_id,
    e.incident_type,
    e.ai_severity,
    e.extracted_iocs,
    SNOWFLAKE.CORTEX.AI_COMPLETE(
        'llama3.1-8b',
        'You are a SOC analyst. Given this incident, suggest the single most '
        || 'important next step. Incident type: ' || e.incident_type
        || '. Description: ' || LEFT(e.description, 500)
    ) AS ai_next_step
FROM extracted e
LIMIT 20;
```

**Customize:** Adjust the classification labels to match your organization's
severity taxonomy. Expand the `AI_EXTRACT` keys for domain-specific IOC types.

---

### 15. Executive briefing generator (SUMMARIZE)

Produce a concise summary of recent high-severity incidents suitable for
leadership reporting.

```sql
WITH recent_critical AS (
    SELECT
        LISTAGG(
            severity || ' | ' || incident_type || ' | ' || LEFT(description, 200),
            ' --- '
        ) WITHIN GROUP (ORDER BY incident_timestamp DESC) AS combined_text
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    WHERE severity IN ('CRITICAL', 'HIGH')
      AND incident_timestamp >= DATEADD('day', -7, CURRENT_TIMESTAMP())
    LIMIT 50
)
SELECT
    SNOWFLAKE.CORTEX.SUMMARIZE(combined_text) AS executive_briefing
FROM recent_critical
LIMIT 1;
```

**Customize:** Adjust the date window and severity filter. Change `LISTAGG`
delimiter if your downstream tool expects a different separator.

---

### 16. IOC extraction and cross-reference pipeline

Use AI to extract indicators of compromise from incident descriptions, then
match them against the threat intel database.

```sql
WITH extracted AS (
    SELECT
        incident_id,
        description,
        SNOWFLAKE.CORTEX.AI_EXTRACT(
            description,
            ['ip_address', 'domain', 'file_hash', 'url']
        ) AS iocs
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    WHERE status IN ('OPEN', 'INVESTIGATING')
    LIMIT 30
),
flattened AS (
    SELECT
        e.incident_id,
        f.key   AS ioc_type,
        f.value::STRING AS ioc_value
    FROM extracted e,
        LATERAL FLATTEN(input => e.iocs) f
    WHERE f.value::STRING IS NOT NULL
      AND f.value::STRING <> ''
)
SELECT
    fl.incident_id,
    fl.ioc_type,
    fl.ioc_value,
    ti.threat_type,
    ti.threat_actor,
    ti.confidence_level
FROM flattened fl
LEFT JOIN ANALYTICS_DEV_DB.STAGING.THREAT_INTEL ti
    ON fl.ioc_value = ti.ioc_value
ORDER BY ti.confidence_level DESC NULLS LAST
LIMIT 50;
```

**Customize:** Extend the `AI_EXTRACT` key list with organization-specific
indicator types (e.g., `email_address`, `registry_key`).

---

## Dashboard and Reporting Patterns

### 17. Weekly MTTR trend with week-over-week change

Track MTTR by week and compute the delta from the prior week using `LAG` for
trend analysis in dashboards.

```sql
WITH weekly_mttr AS (
    SELECT
        DATE_TRUNC('week', closed_at)              AS week_start,
        ROUND(AVG(DATEDIFF('hour', created_at, closed_at)), 2) AS avg_mttr_hours,
        COUNT(*)                                    AS resolved_count
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    WHERE closed_at IS NOT NULL
    GROUP BY DATE_TRUNC('week', closed_at)
)
SELECT
    week_start,
    avg_mttr_hours,
    resolved_count,
    LAG(avg_mttr_hours) OVER (ORDER BY week_start)  AS prev_week_mttr,
    ROUND(
        avg_mttr_hours
        - LAG(avg_mttr_hours) OVER (ORDER BY week_start),
        2
    ) AS mttr_change_hours,
    CASE
        WHEN LAG(avg_mttr_hours) OVER (ORDER BY week_start) IS NULL THEN NULL
        WHEN LAG(avg_mttr_hours) OVER (ORDER BY week_start) = 0    THEN NULL
        ELSE ROUND(
            (avg_mttr_hours - LAG(avg_mttr_hours) OVER (ORDER BY week_start))
            / LAG(avg_mttr_hours) OVER (ORDER BY week_start) * 100,
            1
        )
    END AS pct_change
FROM weekly_mttr
ORDER BY week_start DESC;
```

**Customize:** Add a `WHERE severity = 'CRITICAL'` inside the CTE to track MTTR
trends for a specific severity tier.

---

### 18. Security posture score (composite weighted metric)

Build a single 0-100 score from vulnerability, incident, and anomaly KPIs to
display as a headline metric.

```sql
WITH vuln_score AS (
    SELECT ROUND(
        100.0 * SUM(CASE WHEN remediation_status = 'Remediated' THEN 1 ELSE 0 END)
        / NULLIF(COUNT(*), 0),
        1
    ) AS pct_remediated
    FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
),
incident_score AS (
    SELECT ROUND(
        100.0 * SUM(CASE WHEN status = 'RESOLVED' THEN 1 ELSE 0 END)
        / NULLIF(COUNT(*), 0),
        1
    ) AS pct_resolved
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
),
anomaly_score AS (
    SELECT ROUND(AVG(100 - LEAST(risk_score, 100)), 1) AS avg_safety
    FROM ANALYTICS_DEV_DB.STAGING.ANOMALIES
)
SELECT
    v.pct_remediated        AS vuln_remediation_pct,
    i.pct_resolved          AS incident_resolution_pct,
    a.avg_safety            AS anomaly_safety_pct,
    ROUND(
          v.pct_remediated * 0.40
        + i.pct_resolved   * 0.35
        + a.avg_safety     * 0.25,
        1
    ) AS composite_posture_score
FROM vuln_score v
CROSS JOIN incident_score i
CROSS JOIN anomaly_score a;
```

**Customize:** Adjust the weights (0.40 / 0.35 / 0.25) to reflect your
organization's risk priorities. Add additional KPI CTEs as needed.

---

### 19. Industry benchmark comparison (Cyber 500)

Compare your organization's security sub-scores against industry averages from
the Cyber 500 dataset.

```sql
WITH our_scores AS (
    SELECT
        total_score,
        application_security,
        dns_health,
        endpoint_security,
        network_security,
        patching_cadence,
        ip_reputation
    FROM ANALYTICS_DEV_DB.STAGING.CYBER_500_SCORES
    WHERE company_name = 'Your Company Name'
    LIMIT 1
),
industry_avg AS (
    SELECT
        ROUND(AVG(total_score), 1)           AS avg_total,
        ROUND(AVG(application_security), 1)  AS avg_app_sec,
        ROUND(AVG(dns_health), 1)            AS avg_dns,
        ROUND(AVG(endpoint_security), 1)     AS avg_endpoint,
        ROUND(AVG(network_security), 1)      AS avg_network,
        ROUND(AVG(patching_cadence), 1)      AS avg_patching,
        ROUND(AVG(ip_reputation), 1)         AS avg_ip_rep
    FROM ANALYTICS_DEV_DB.STAGING.CYBER_500_SCORES
)
SELECT
    'Total Score'          AS metric,  o.total_score           AS ours, ia.avg_total    AS industry_avg FROM our_scores o CROSS JOIN industry_avg ia
UNION ALL
SELECT 'App Security',                o.application_security,         ia.avg_app_sec   FROM our_scores o CROSS JOIN industry_avg ia
UNION ALL
SELECT 'DNS Health',                  o.dns_health,                   ia.avg_dns       FROM our_scores o CROSS JOIN industry_avg ia
UNION ALL
SELECT 'Endpoint Security',          o.endpoint_security,            ia.avg_endpoint  FROM our_scores o CROSS JOIN industry_avg ia
UNION ALL
SELECT 'Network Security',           o.network_security,             ia.avg_network   FROM our_scores o CROSS JOIN industry_avg ia
UNION ALL
SELECT 'Patching Cadence',           o.patching_cadence,             ia.avg_patching  FROM our_scores o CROSS JOIN industry_avg ia
UNION ALL
SELECT 'IP Reputation',              o.ip_reputation,                ia.avg_ip_rep    FROM our_scores o CROSS JOIN industry_avg ia
ORDER BY metric;
```

**Customize:** Replace `'Your Company Name'` with your organization's entry in
the Cyber 500 dataset. Filter `industry_avg` by `INDUSTRY` for sector-specific
comparison.

---

### 20. AI-generated executive summary from KPI data

Feed real-time KPI numbers into an AI prompt to produce a paragraph-form
executive summary suitable for email or slides.

```sql
WITH kpis AS (
    SELECT
        (SELECT COUNT(*) FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
         WHERE status = 'OPEN')                                       AS open_incidents,
        (SELECT COUNT(*) FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
         WHERE severity = 'CRITICAL' AND status = 'OPEN')             AS critical_open,
        (SELECT COUNT(*) FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
         WHERE severity = 'CRITICAL' AND remediation_status <> 'Remediated') AS unpatched_critical,
        (SELECT ROUND(AVG(DATEDIFF('hour', created_at, closed_at)), 1)
         FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
         WHERE closed_at IS NOT NULL
           AND closed_at >= DATEADD('day', -7, CURRENT_TIMESTAMP()))  AS mttr_hours_7d,
        (SELECT COUNT(*) FROM ANALYTICS_DEV_DB.STAGING.ANOMALIES
         WHERE risk_score >= 80)                                      AS high_risk_anomalies
)
SELECT
    SNOWFLAKE.CORTEX.AI_COMPLETE(
        'llama3.1-8b',
        'You are a cybersecurity executive advisor. Write a 3-sentence security '
        || 'posture summary for the CISO based on these KPIs from the past week: '
        || 'Open incidents: '           || open_incidents::STRING
        || '. Critical open incidents: ' || critical_open::STRING
        || '. Unpatched critical vulns: ' || unpatched_critical::STRING
        || '. Average MTTR (hours, last 7 days): ' || COALESCE(mttr_hours_7d::STRING, 'N/A')
        || '. High-risk anomalies: '    || high_risk_anomalies::STRING
        || '. Be specific, cite the numbers, and recommend one priority action.'
    ) AS executive_summary
FROM kpis
LIMIT 1;
```

**Customize:** Add or remove KPI sub-selects to match the metrics your
leadership cares about. Adjust the prompt tone for different audiences (board
vs. SOC lead).

---

## Quick Reference -- Function Cheat Sheet

| Function | Syntax | Notes |
|---|---|---|
| `AI_CLASSIFY` | `SNOWFLAKE.CORTEX.AI_CLASSIFY(text, [labels])` | Returns the best-matching label |
| `AI_EXTRACT` | `SNOWFLAKE.CORTEX.AI_EXTRACT(text, [keys])` | Returns OBJECT with key-value pairs |
| `SUMMARIZE` | `SNOWFLAKE.CORTEX.SUMMARIZE(text)` | No model parameter needed |
| `AI_COMPLETE` | `SNOWFLAKE.CORTEX.AI_COMPLETE('llama3.1-8b', prompt)` | Always specify model as first arg |
| `DATE_TRUNC` | `DATE_TRUNC('day', ts)` | Granularity: second, minute, hour, day, week, month, year |
| `DATEDIFF` | `DATEDIFF('hour', start_ts, end_ts)` | Returns integer difference |
| `DATEADD` | `DATEADD('day', -30, CURRENT_TIMESTAMP())` | Negative values go backward |
| `LAG` | `LAG(col) OVER (ORDER BY col2)` | Previous row value in window |
| `LISTAGG` | `LISTAGG(col, ', ') WITHIN GROUP (ORDER BY col2)` | Concatenate strings |
| `LATERAL FLATTEN` | `LATERAL FLATTEN(input => variant_col)` | Unnest arrays/objects |
