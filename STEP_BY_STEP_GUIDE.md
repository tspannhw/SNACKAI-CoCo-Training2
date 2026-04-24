# Cybersecurity Analyst Training -- Step-by-Step Guide

This guide walks you through a full-day, hands-on Snowflake training program.
Follow each step in order. Every SQL block is ready to run as-is.

---

## Before You Start

Set your session context. Run these three commands at the start of every worksheet.

```sql
USE ROLE ACCOUNTADMIN;
USE WAREHOUSE INGEST;
USE SCHEMA ANALYTICS_DEV_DB.STAGING;
```

Verify your connection works:

```sql
SELECT CURRENT_ROLE(), CURRENT_WAREHOUSE(), CURRENT_DATABASE(), CURRENT_SCHEMA();
```

**What to notice:** You should see ACCOUNTADMIN, INGEST, ANALYTICS_DEV_DB, and STAGING.

---

## Step 1: Explore Your Data Lake (15 min)

Understanding the shape of your data is the first thing any analyst does on a new platform.

### 1a. See what tables you have

```sql
SHOW TABLES IN ANALYTICS_DEV_DB.STAGING;
```

**What to notice:** You have 22 tables including SECURITY_INCIDENTS, VULNERABILITIES,
THREAT_INTEL, USER_ACTIVITY, ANOMALIES, NETWORK_TRAFFIC, and several OSINT feeds.

### 1b. Inspect the core incidents table

```sql
DESCRIBE TABLE ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS;
```

**What to notice:** Key columns are INCIDENT_ID, INCIDENT_TIMESTAMP, INCIDENT_TYPE,
SEVERITY (Critical/High/Medium/Low), STATUS (Open/Investigating/Contained/Resolved),
SOURCE_IP, USER_ID, DESCRIPTION, and CLOSED_AT.

### 1c. Your first query -- count incidents by severity

```sql
SELECT
    severity,
    COUNT(*) AS incident_count
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
GROUP BY severity
ORDER BY incident_count DESC;
```

**What to notice:** Severity values are mixed-case: Critical, High, Medium, Low.
This matters when writing WHERE filters -- use exact case or UPPER()/LOWER().

---

## Step 2: Filter and Investigate (15 min)

Real SOC work means quickly zeroing in on the highest-priority items.

### 2a. Find Critical open incidents

```sql
SELECT
    incident_id,
    incident_timestamp,
    incident_type,
    source_ip,
    description
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
WHERE severity = 'CRITICAL'
  AND status = 'OPEN'
ORDER BY incident_timestamp DESC
LIMIT 20;
```

**What to notice:** These are your most urgent, unresolved incidents.
Check INCIDENT_TYPE -- you may see Ransomware, Data Exfiltration, or Privilege Escalation.

### 2b. Date range filtering with DATEADD

Find incidents from the last 30 days:

```sql
SELECT
    incident_id,
    incident_timestamp,
    incident_type,
    severity,
    status
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
WHERE incident_timestamp >= DATEADD('day', -30, CURRENT_TIMESTAMP())
ORDER BY incident_timestamp DESC
LIMIT 50;
```

### 2c. Multi-condition WHERE

Find high-severity incidents from specific attack types:

```sql
SELECT
    incident_id,
    incident_type,
    severity,
    source_ip,
    destination_ip,
    status
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
WHERE severity IN ('CRITICAL', 'HIGH')
  AND incident_type IN ('Ransomware', 'Data Exfiltration', 'Privilege Escalation')
  AND status != 'RESOLVED'
ORDER BY incident_timestamp DESC
LIMIT 25;
```

**What to notice:** Combining IN lists with inequality filters is a common SOC pattern.

---

## Step 3: Join Across Tables (20 min)

Connecting incidents to vulnerabilities is how you move from detection to root cause.

### 3a. Incidents with their linked vulnerabilities

```sql
SELECT
    si.incident_id,
    si.incident_type,
    si.severity AS incident_severity,
    v.cve_id,
    v.vulnerability_name,
    v.cvss_score,
    v.severity AS vuln_severity,
    iv.correlation_confidence
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS si
JOIN ANALYTICS_DEV_DB.STAGING.INCIDENT_VULNERABILITIES iv
    ON si.incident_id = iv.incident_id
JOIN ANALYTICS_DEV_DB.STAGING.VULNERABILITIES v
    ON iv.vuln_id = v.vuln_id
WHERE si.severity = 'CRITICAL'
ORDER BY v.cvss_score DESC
LIMIT 25;
```

**What to notice:** INCIDENT_VULNERABILITIES is the bridge table linking incidents to vulns.
CORRELATION_CONFIDENCE tells you how strongly the two are related.
Vulnerability SEVERITY is UPPERCASE (CRITICAL, HIGH) while incident severity is mixed-case.

### 3b. LEFT JOIN -- incidents with no linked vulnerabilities

These are gaps in your correlation -- incidents that need manual vuln mapping.

```sql
SELECT
    si.incident_id,
    si.incident_type,
    si.severity,
    si.status,
    si.incident_timestamp
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS si
LEFT JOIN ANALYTICS_DEV_DB.STAGING.INCIDENT_VULNERABILITIES iv
    ON si.incident_id = iv.incident_id
WHERE iv.incident_id IS NULL
ORDER BY si.incident_timestamp DESC
LIMIT 20;
```

**What to notice:** These uncorrelated incidents are blind spots. Prioritize linking them.

---

## Step 4: CTEs for Multi-Step Analysis (20 min)

CTEs break complex logic into readable, testable stages. They are preferred over subqueries.

### 4a. Three-CTE threat correlation

Link incidents to anomalies and cross-reference with OSINT threat intelligence:

```sql
WITH critical_incidents AS (
    SELECT
        incident_id,
        incident_type,
        source_ip,
        incident_timestamp,
        description
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    WHERE severity IN ('CRITICAL', 'HIGH')
      AND status != 'RESOLVED'
),
linked_anomalies AS (
    SELECT
        ci.incident_id,
        ci.incident_type,
        ci.source_ip,
        a.anomaly_type,
        a.risk_score,
        a.deviation_pct
    FROM critical_incidents ci
    JOIN ANALYTICS_DEV_DB.STAGING.INCIDENT_ANOMALIES ia
        ON ci.incident_id = ia.incident_id
    JOIN ANALYTICS_DEV_DB.STAGING.ANOMALIES a
        ON ia.anomaly_id = a.anomaly_id
),
threat_matches AS (
    SELECT
        la.incident_id,
        la.incident_type,
        la.anomaly_type,
        la.risk_score,
        ti.threat_type,
        ti.threat_actor,
        ti.confidence_level
    FROM linked_anomalies la
    JOIN ANALYTICS_DEV_DB.STAGING.THREAT_INTEL ti
        ON la.source_ip = ti.ioc_value
)
SELECT *
FROM threat_matches
ORDER BY risk_score DESC
LIMIT 20;
```

**What to notice:** Each CTE narrows the dataset. The final join against THREAT_INTEL
tells you if a known threat actor is behind the anomalous activity.

---

## Step 5: Window Functions (20 min)

Window functions let you rank, compare, and trend without collapsing rows.

### 5a. ROW_NUMBER -- rank users by incident count

```sql
SELECT
    user_id,
    incident_count,
    ROW_NUMBER() OVER (ORDER BY incident_count DESC) AS risk_rank
FROM (
    SELECT
        user_id,
        COUNT(*) AS incident_count
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    WHERE user_id IS NOT NULL
    GROUP BY user_id
)
ORDER BY risk_rank
LIMIT 15;
```

**What to notice:** The riskiest users appear at the top. These are candidates for
deeper behavioral analysis or account review.

### 5b. LAG -- detect severity escalation

Find incidents where severity escalated from the previous incident for the same user:

```sql
WITH user_incidents AS (
    SELECT
        user_id,
        incident_id,
        incident_timestamp,
        severity,
        LAG(severity) OVER (
            PARTITION BY user_id
            ORDER BY incident_timestamp
        ) AS previous_severity
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    WHERE user_id IS NOT NULL
)
SELECT
    user_id,
    incident_id,
    incident_timestamp,
    previous_severity,
    severity AS current_severity
FROM user_incidents
WHERE previous_severity = 'MEDIUM' AND severity IN ('CRITICAL', 'HIGH')
ORDER BY incident_timestamp DESC
LIMIT 15;
```

**What to notice:** A jump from Medium to Critical for the same user signals escalation.

### 5c. Running total of incidents per day

```sql
SELECT
    DATE_TRUNC('day', incident_timestamp) AS incident_date,
    COUNT(*) AS daily_count,
    SUM(COUNT(*)) OVER (ORDER BY DATE_TRUNC('day', incident_timestamp)) AS running_total
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
GROUP BY DATE_TRUNC('day', incident_timestamp)
ORDER BY incident_date
LIMIT 30;
```

**What to notice:** A sudden jump in the running total slope indicates a spike event.

---

## Step 6: Time-Series and MTTR (20 min)

Mean Time to Resolve (MTTR) is the metric leadership cares about most.

### 6a. Weekly incident trends

```sql
SELECT
    DATE_TRUNC('week', incident_timestamp) AS incident_week,
    severity,
    COUNT(*) AS incident_count
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
GROUP BY incident_week, severity
ORDER BY incident_week DESC, incident_count DESC
LIMIT 40;
```

### 6b. Calculate MTTR by severity

```sql
SELECT
    severity,
    COUNT(*) AS resolved_count,
    ROUND(AVG(DATEDIFF('hour', created_at, closed_at)), 1) AS avg_mttr_hours,
    ROUND(MEDIAN(DATEDIFF('hour', created_at, closed_at)), 1) AS median_mttr_hours
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
WHERE status = 'RESOLVED'
  AND closed_at IS NOT NULL
GROUP BY severity
ORDER BY avg_mttr_hours DESC;
```

**What to notice:** Critical incidents should have the lowest MTTR. If they do not,
that is a finding worth escalating.

### 6c. Weekly MTTR trending with LAG

```sql
WITH weekly_mttr AS (
    SELECT
        DATE_TRUNC('week', closed_at) AS resolve_week,
        ROUND(AVG(DATEDIFF('hour', created_at, closed_at)), 1) AS avg_mttr_hours
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    WHERE status = 'RESOLVED'
      AND closed_at IS NOT NULL
    GROUP BY resolve_week
)
SELECT
    resolve_week,
    avg_mttr_hours,
    LAG(avg_mttr_hours) OVER (ORDER BY resolve_week) AS prev_week_mttr,
    ROUND(avg_mttr_hours - LAG(avg_mttr_hours) OVER (ORDER BY resolve_week), 1) AS mttr_change
FROM weekly_mttr
ORDER BY resolve_week DESC
LIMIT 12;
```

**What to notice:** Negative mttr_change means improvement. Track this over time to
show the security program is getting faster.

---

## Step 7: AI-Powered Threat Triage (25 min)

Snowflake Cortex AI functions run LLMs directly inside SQL. No external APIs needed.
Always use LIMIT to control cost.

### 7a. AI_CLASSIFY -- auto-categorize incidents

```sql
SELECT
    incident_id,
    incident_type,
    description,
    SNOWFLAKE.CORTEX.AI_CLASSIFY(
        description,
        ['Malware', 'Phishing', 'Data Leak', 'Brute Force', 'Insider Threat', 'Ransomware']
    ) AS ai_category
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
WHERE description IS NOT NULL
LIMIT 10;
```

**What to notice:** Compare AI_CATEGORY to the manually assigned INCIDENT_TYPE.
Discrepancies may indicate mislabeled incidents.

### 7b. AI_EXTRACT -- pull IOCs from descriptions

```sql
SELECT
    incident_id,
    SNOWFLAKE.CORTEX.AI_EXTRACT(
        description,
        ['ip_address', 'domain', 'file_hash', 'cve_id']
    ) AS extracted_iocs
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
WHERE severity = 'CRITICAL'
  AND description IS NOT NULL
LIMIT 10;
```

**What to notice:** AI_EXTRACT returns a JSON object with each requested field. Fields not
found in the text will be null.

### 7c. SUMMARIZE -- condense investigation notes

```sql
SELECT
    incident_id,
    severity,
    SNOWFLAKE.CORTEX.SUMMARIZE(investigation_notes) AS ai_summary
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
WHERE investigation_notes IS NOT NULL
  AND severity = 'CRITICAL'
LIMIT 5;
```

**What to notice:** The function name is SUMMARIZE (not AI_SUMMARIZE). It returns a
concise paragraph from potentially lengthy notes.

### 7d. AI_COMPLETE -- generate response playbooks

```sql
SELECT
    incident_id,
    incident_type,
    severity,
    SNOWFLAKE.CORTEX.AI_COMPLETE(
        'llama3.1-8b',
        'You are a cybersecurity incident responder. '
        || 'Given this incident type: ' || incident_type
        || ' with severity: ' || severity
        || ' and description: ' || LEFT(description, 500)
        || ' Provide a 5-step response playbook.'
    ) AS ai_playbook
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
WHERE severity = 'CRITICAL'
  AND description IS NOT NULL
LIMIT 3;
```

**What to notice:** AI_COMPLETE uses model 'llama3.1-8b'. String concatenation with `||`
builds the prompt from real incident data. LEFT() truncates descriptions to control token usage.

### 7e. Full pipeline: classify, extract, recommend

```sql
WITH classified AS (
    SELECT
        incident_id,
        incident_type,
        severity,
        description,
        SNOWFLAKE.CORTEX.AI_CLASSIFY(
            description,
            ['Malware', 'Phishing', 'Data Leak', 'Brute Force', 'Insider Threat', 'Ransomware']
        ) AS ai_category
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    WHERE severity = 'CRITICAL'
      AND description IS NOT NULL
    LIMIT 5
),
enriched AS (
    SELECT
        c.*,
        SNOWFLAKE.CORTEX.AI_EXTRACT(
            c.description,
            ['ip_address', 'domain', 'file_hash', 'cve_id']
        ) AS extracted_iocs
    FROM classified c
)
SELECT
    e.incident_id,
    e.incident_type,
    e.ai_category,
    e.extracted_iocs,
    SNOWFLAKE.CORTEX.AI_COMPLETE(
        'llama3.1-8b',
        'Incident category: ' || e.ai_category::STRING
        || '. IOCs found: ' || e.extracted_iocs::STRING
        || '. Recommend 3 immediate containment actions.'
    ) AS ai_recommendation
FROM enriched e;
```

**What to notice:** This chains three AI functions in a single query. The output of
classify feeds into the prompt for the recommendation. This is the power of in-database AI.

---

## Step 8: Build Dashboard Views (20 min)

Views let you pre-package complex queries for dashboards and reporting layers.

### 8a. Create a KPI view -- MTTR by severity

```sql
CREATE OR REPLACE VIEW ANALYTICS_DEV_DB.STAGING.v_kpi_mttr_by_severity AS
SELECT
    severity,
    COUNT(*) AS total_resolved,
    ROUND(AVG(DATEDIFF('hour', created_at, closed_at)), 1) AS avg_mttr_hours,
    ROUND(MEDIAN(DATEDIFF('hour', created_at, closed_at)), 1) AS median_mttr_hours,
    MIN(DATEDIFF('hour', created_at, closed_at)) AS best_mttr_hours,
    MAX(DATEDIFF('hour', created_at, closed_at)) AS worst_mttr_hours
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
WHERE status = 'RESOLVED'
  AND closed_at IS NOT NULL
GROUP BY severity;
```

Query it:

```sql
SELECT * FROM ANALYTICS_DEV_DB.STAGING.v_kpi_mttr_by_severity
ORDER BY avg_mttr_hours DESC;
```

### 8b. Executive dashboard view

```sql
CREATE OR REPLACE VIEW ANALYTICS_DEV_DB.STAGING.v_executive_dashboard AS
WITH incident_summary AS (
    SELECT
        severity,
        status,
        COUNT(*) AS cnt
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    GROUP BY severity, status
),
vuln_summary AS (
    SELECT
        severity,
        COUNT(*) AS total_vulns,
        SUM(CASE WHEN exploit_available THEN 1 ELSE 0 END) AS exploitable_vulns,
        ROUND(AVG(cvss_score), 1) AS avg_cvss
    FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
    GROUP BY severity
)
SELECT
    i.severity AS incident_severity,
    i.status,
    i.cnt AS incident_count,
    v.total_vulns,
    v.exploitable_vulns,
    v.avg_cvss
FROM incident_summary i
LEFT JOIN vuln_summary v
    ON UPPER(i.severity) = v.severity
ORDER BY i.severity, i.status;
```

**What to notice:** The UPPER() in the join handles the case mismatch between incident
severity (mixed-case) and vulnerability severity (UPPERCASE).

### 8c. Industry benchmarking with CYBER_500_SCORES

```sql
SELECT
    industry,
    COUNT(*) AS company_count,
    ROUND(AVG(total_score), 1) AS avg_score,
    ROUND(AVG(endpoint_security), 1) AS avg_endpoint,
    ROUND(AVG(patching_cadence), 1) AS avg_patching,
    ROUND(AVG(network_security), 1) AS avg_network
FROM ANALYTICS_DEV_DB.STAGING.CYBER_500_SCORES
GROUP BY industry
ORDER BY avg_score DESC
LIMIT 15;
```

**What to notice:** Compare your organization's scores against industry averages
to identify where you lead and where you lag.

---

## Step 9: Value Demonstration (20 min)

Showing ROI keeps the security program funded.

### 9a. MTTR improvement over time

```sql
WITH monthly_mttr AS (
    SELECT
        DATE_TRUNC('month', closed_at) AS resolve_month,
        severity,
        ROUND(AVG(DATEDIFF('hour', created_at, closed_at)), 1) AS avg_mttr_hours
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    WHERE status = 'RESOLVED'
      AND closed_at IS NOT NULL
    GROUP BY resolve_month, severity
)
SELECT
    resolve_month,
    severity,
    avg_mttr_hours,
    LAG(avg_mttr_hours) OVER (
        PARTITION BY severity ORDER BY resolve_month
    ) AS prev_month_mttr,
    ROUND(
        (avg_mttr_hours - LAG(avg_mttr_hours) OVER (
            PARTITION BY severity ORDER BY resolve_month
        )) / NULLIF(LAG(avg_mttr_hours) OVER (
            PARTITION BY severity ORDER BY resolve_month
        ), 0) * 100, 1
    ) AS pct_change
FROM monthly_mttr
ORDER BY severity, resolve_month DESC
LIMIT 20;
```

**What to notice:** Negative pct_change means your team is resolving incidents faster.
This is a direct ROI metric for leadership.

### 9b. AI-generated executive summary

```sql
WITH stats AS (
    SELECT
        COUNT(*) AS total_incidents,
        SUM(CASE WHEN severity = 'CRITICAL' THEN 1 ELSE 0 END) AS critical_count,
        SUM(CASE WHEN status = 'RESOLVED' THEN 1 ELSE 0 END) AS resolved_count,
        ROUND(AVG(CASE
            WHEN status = 'RESOLVED' AND closed_at IS NOT NULL
            THEN DATEDIFF('hour', created_at, closed_at)
        END), 1) AS overall_mttr_hours
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
)
SELECT
    SNOWFLAKE.CORTEX.AI_COMPLETE(
        'llama3.1-8b',
        'Write a 3-paragraph executive summary for a CISO. '
        || 'Total incidents: ' || total_incidents::STRING
        || '. Critical incidents: ' || critical_count::STRING
        || '. Resolved incidents: ' || resolved_count::STRING
        || '. Average MTTR: ' || overall_mttr_hours::STRING || ' hours. '
        || 'Include risk posture assessment and recommended next steps.'
    ) AS executive_report
FROM stats;
```

**What to notice:** The AI generates a polished executive report from raw metrics.
This query runs entirely inside Snowflake -- no data leaves the platform.

---

## What's Next

- **Exercises:** Work through the practice exercises to reinforce each concept.
- **Notebooks:** Open the Snowflake Notebooks for guided, interactive analysis.
- **React Dashboard:** Connect the views you created (v_kpi_mttr_by_severity,
  v_executive_dashboard) to the React frontend for live dashboards.
- **Cortex Code CLI:** Use the `cortex` CLI to automate query generation and
  iterate on analysis from your terminal.
- **Query Plans:** Run EXPLAIN on any query above to inspect the execution plan.
  Look for partition pruning, join order, and spill-to-disk indicators.

---

*End of Step-by-Step Guide*
