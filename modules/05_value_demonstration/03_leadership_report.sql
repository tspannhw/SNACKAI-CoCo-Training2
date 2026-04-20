-- =============================================================================
-- MODULE 5: VALUE DEMONSTRATION
-- File 3 of 3: AI-Generated Executive Leadership Report
-- =============================================================================
-- PURPOSE:
--   Use Snowflake Cortex AI_COMPLETE to auto-generate a natural language
--   executive summary from real KPI data. This demonstrates how analysts
--   can produce leadership-ready reports without leaving Snowflake.
--
-- TEACHING NOTES:
--   - AI_COMPLETE calls an LLM hosted by Snowflake — no API keys needed.
--   - Always LIMIT AI function calls to control credit consumption.
--   - Build prompts from actual data using CTEs, not from imagination.
--   - The prompt engineering here is a transferable skill.
-- =============================================================================

USE ROLE ACCOUNTADMIN;
USE WAREHOUSE INGEST;
USE DATABASE ANALYTICS_DEV_DB;
USE SCHEMA STAGING;

-- ─────────────────────────────────────────────────────────────────────────────
-- Parameterized reporting window
-- ─────────────────────────────────────────────────────────────────────────────
SET report_start = DATEADD('day', -30, CURRENT_DATE());
SET report_end   = CURRENT_DATE();


-- ─────────────────────────────────────────────────────────────────────────────
-- STEP 1: Gather KPI Data into a Single CTE Pipeline
-- ─────────────────────────────────────────────────────────────────────────────
-- WHY: The LLM needs real numbers to generate a credible report.
--      We gather all metrics first, then feed them into the prompt.
-- ─────────────────────────────────────────────────────────────────────────────
WITH incident_metrics AS (
    SELECT
        COUNT(*)                                        AS total_incidents,
        COUNT(CASE WHEN severity = 'Critical' THEN 1 END)
                                                        AS critical_incidents,
        COUNT(CASE WHEN status IN ('Resolved', 'Contained') THEN 1 END)  AS resolved_incidents,
        ROUND(AVG(CASE
            WHEN status IN ('Resolved', 'Contained') AND closed_at IS NOT NULL
            THEN DATEDIFF('hour', incident_timestamp, closed_at)
        END), 1)                                        AS avg_mttr_hours,
        COUNT(DISTINCT user_id)                         AS active_analysts
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    WHERE incident_timestamp BETWEEN $report_start AND $report_end
),

vuln_metrics AS (
    SELECT
        COUNT(*)                                        AS total_vulns,
        COUNT(CASE WHEN severity = 'CRITICAL' THEN 1 END)
                                                        AS critical_vulns,
        COUNT(CASE WHEN remediation_status = 'REMEDIATED' THEN 1 END)
                                                        AS remediated_vulns,
        ROUND(AVG(cvss_score), 1)                       AS avg_cvss,
        COUNT(CASE WHEN exploit_available = TRUE THEN 1 END)
                                                        AS exploitable_vulns
    FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
    WHERE discovered_date BETWEEN $report_start AND $report_end
),

anomaly_metrics AS (
    SELECT
        COUNT(*)                                        AS total_anomalies,
        ROUND(AVG(risk_score), 1)                       AS avg_risk_score,
        COUNT(CASE WHEN risk_score >= 80 THEN 1 END)   AS high_risk_anomalies
    FROM ANALYTICS_DEV_DB.STAGING.ANOMALIES
    WHERE detected_at BETWEEN $report_start AND $report_end
),

threat_landscape AS (
    SELECT
        COUNT(DISTINCT threat_actor)                    AS active_threat_actors,
        COUNT(DISTINCT ioc_value)                       AS unique_iocs,
        COUNT(CASE WHEN confidence_level >= 80 THEN 1 END)
                                                        AS high_confidence_iocs
    FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
    WHERE last_seen BETWEEN $report_start AND $report_end
),

network_summary AS (
    SELECT
        COUNT(*)                                        AS total_events,
        COUNT(CASE WHEN action = 'BLOCKED' THEN 1 END) AS blocked_events,
        COUNT(CASE WHEN threat_category IS NOT NULL THEN 1 END)
                                                        AS threat_flagged_events
    FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
    WHERE event_timestamp BETWEEN $report_start AND $report_end
),

-- ─────────────────────────────────────────────────────────────────────────────
-- STEP 2: Assemble the Prompt from Real Data
-- ─────────────────────────────────────────────────────────────────────────────
kpi_summary AS (
    SELECT
        im.total_incidents,
        im.critical_incidents,
        im.resolved_incidents,
        im.avg_mttr_hours,
        im.active_analysts,
        vm.total_vulns,
        vm.critical_vulns,
        vm.remediated_vulns,
        vm.avg_cvss,
        vm.exploitable_vulns,
        am.total_anomalies,
        am.avg_risk_score,
        am.high_risk_anomalies,
        tl.active_threat_actors,
        tl.unique_iocs,
        tl.high_confidence_iocs,
        ns.total_events,
        ns.blocked_events,
        ns.threat_flagged_events
    FROM incident_metrics im,
         vuln_metrics vm,
         anomaly_metrics am,
         threat_landscape tl,
         network_summary ns
)

-- ─────────────────────────────────────────────────────────────────────────────
-- STEP 3: Generate the Executive Report Using AI_COMPLETE
-- ─────────────────────────────────────────────────────────────────────────────
-- NOTE: We use llama3.1-8b for cost efficiency. For higher quality,
--       substitute 'llama3.1-70b' or 'mistral-large2'.
-- LIMIT 1 ensures we only make one LLM call.
-- ─────────────────────────────────────────────────────────────────────────────
SELECT
    SNOWFLAKE.CORTEX.AI_COMPLETE(
        'llama3.1-8b',
        'You are a cybersecurity executive report writer. Generate a professional '
        || 'executive summary report based on these security metrics from the last 30 days. '
        || 'Use exactly these section headers: '
        || '## Executive Summary, ## Key Metrics, ## Threat Landscape, ## Recommendations. '
        || chr(10) || chr(10)
        || 'SECURITY OPERATIONS DATA:' || chr(10)
        || '- Total Security Incidents: ' || total_incidents::STRING || chr(10)
        || '- Critical Incidents: ' || critical_incidents::STRING || chr(10)
        || '- Resolved Incidents: ' || resolved_incidents::STRING || chr(10)
        || '- Mean Time to Resolve: ' || avg_mttr_hours::STRING || ' hours' || chr(10)
        || '- Active Analysts: ' || active_analysts::STRING || chr(10)
        || chr(10)
        || 'VULNERABILITY MANAGEMENT:' || chr(10)
        || '- Total Vulnerabilities Discovered: ' || total_vulns::STRING || chr(10)
        || '- Critical Vulnerabilities: ' || critical_vulns::STRING || chr(10)
        || '- Remediated: ' || remediated_vulns::STRING || chr(10)
        || '- Average CVSS Score: ' || avg_cvss::STRING || chr(10)
        || '- Exploitable Vulnerabilities: ' || exploitable_vulns::STRING || chr(10)
        || chr(10)
        || 'ANOMALY DETECTION:' || chr(10)
        || '- Total Anomalies: ' || total_anomalies::STRING || chr(10)
        || '- Average Risk Score: ' || avg_risk_score::STRING || chr(10)
        || '- High Risk Anomalies (score >= 80): ' || high_risk_anomalies::STRING || chr(10)
        || chr(10)
        || 'THREAT INTELLIGENCE:' || chr(10)
        || '- Active Threat Actors: ' || active_threat_actors::STRING || chr(10)
        || '- Unique IOCs Tracked: ' || unique_iocs::STRING || chr(10)
        || '- High Confidence IOCs: ' || high_confidence_iocs::STRING || chr(10)
        || chr(10)
        || 'NETWORK SECURITY:' || chr(10)
        || '- Total Network Events: ' || total_events::STRING || chr(10)
        || '- Blocked Events: ' || blocked_events::STRING || chr(10)
        || '- Threat-Flagged Events: ' || threat_flagged_events::STRING || chr(10)
        || chr(10)
        || 'Write 3-4 paragraphs per section. Be specific with numbers. '
        || 'Highlight what is going well and what needs attention. '
        || 'End recommendations with actionable next steps.'
    )                                                   AS executive_report,
    -- Include the raw metrics alongside the narrative for reference
    total_incidents,
    critical_incidents,
    resolved_incidents,
    avg_mttr_hours,
    total_vulns,
    remediated_vulns,
    total_anomalies,
    high_risk_anomalies
FROM kpi_summary
LIMIT 1;  -- COST CONTROL: only one LLM call


-- ─────────────────────────────────────────────────────────────────────────────
-- BONUS: Targeted Section Generation
-- ─────────────────────────────────────────────────────────────────────────────
-- WHY: Sometimes you want just one section refreshed, not the full report.
--      This pattern generates ONLY the threat landscape section.
-- ─────────────────────────────────────────────────────────────────────────────
WITH top_threats AS (
    SELECT
        threat_actor,
        threat_type,
        COUNT(*)                                        AS ioc_count,
        MAX(confidence_level)                           AS max_confidence,
        MAX(last_seen)                                  AS most_recent
    FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
    WHERE last_seen BETWEEN $report_start AND $report_end
    GROUP BY threat_actor, threat_type
    ORDER BY ioc_count DESC
    LIMIT 10
),
threat_summary_text AS (
    SELECT LISTAGG(
        '- ' || threat_actor || ' (' || threat_type || '): '
        || ioc_count || ' IOCs, confidence ' || max_confidence
        || ', last seen ' || most_recent::STRING,
        chr(10)
    ) WITHIN GROUP (ORDER BY ioc_count DESC)            AS threat_lines
    FROM top_threats
)
SELECT
    SNOWFLAKE.CORTEX.AI_COMPLETE(
        'llama3.1-8b',
        'You are a cyber threat intelligence analyst. Write a concise threat '
        || 'landscape briefing (3 paragraphs) based on these top threat actors '
        || 'observed in the last 30 days:' || chr(10) || chr(10)
        || threat_lines || chr(10) || chr(10)
        || 'Focus on: which actors pose the greatest risk, emerging patterns, '
        || 'and recommended defensive actions.'
    )                                                   AS threat_briefing
FROM threat_summary_text
LIMIT 1;  -- COST CONTROL: only one LLM call

-- =============================================================================
-- END OF MODULE 5.3: LEADERSHIP REPORT
-- =============================================================================
