-- =============================================================================
-- ANSWER KEY: Exercise 10 — TI Analyst Capstone (Advanced)
-- =============================================================================
-- These are complete, working answers. Try the exercises yourself first!
-- =============================================================================

USE ROLE ACCOUNTADMIN;
USE WAREHOUSE INGEST;
USE DATABASE ANALYTICS_DEV_DB;
USE SCHEMA STAGING;


-- =============================================================================
-- EXERCISE 10: Threat Intelligence Analyst Capstone
-- =============================================================================

-- ── Exercise 10, Task 1: Full IOC Enrichment Pipeline ───────────────────────
-- 4-CTE pipeline: base IOCs → OSINT intel enrichment → IP reputation →
-- completeness scoring.

WITH internal_iocs AS (
    SELECT
        ioc_id,
        ioc_type,
        ioc_value,
        threat_type,
        threat_actor,
        confidence_level,
        first_seen,
        last_seen,
        source_feed,
        description
    FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
),
osint_enrichment AS (
    SELECT
        ii.*,
        oi.confidence                               AS osint_confidence,
        oi.source                                   AS osint_source,
        oi.tags                                     AS osint_tags
    FROM internal_iocs ii
        LEFT JOIN ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_INTEL oi
            ON ii.ioc_value = oi.indicator
),
ip_reputation AS (
    SELECT
        oe.*,
        tip.threat_level                            AS ip_threat_level,
        tip.source                                  AS ip_source
    FROM osint_enrichment oe
        LEFT JOIN ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_IPS tip
            ON oe.ioc_value = tip.ip_address
)
SELECT
    ioc_id,
    ioc_type,
    ioc_value,
    threat_actor,
    confidence_level,
    osint_confidence,
    osint_source,
    ip_threat_level,
    ip_source,
    -- Enrichment completeness score: count non-null enrichment fields
    IFF(osint_confidence IS NOT NULL, 1, 0)
        + IFF(osint_source IS NOT NULL, 1, 0)
        + IFF(osint_tags IS NOT NULL, 1, 0)
        + IFF(ip_threat_level IS NOT NULL, 1, 0)
        + IFF(ip_source IS NOT NULL, 1, 0)          AS enrichment_score
FROM ip_reputation
ORDER BY enrichment_score DESC, confidence_level
LIMIT 30;


-- ── Exercise 10, Task 2: MITRE ATT&CK Coverage Matrix ──────────────────────
-- Classify incidents into all 13 ATT&CK tactics, then pivot into a
-- tactic × severity matrix with gap identification.

WITH classified_incidents AS (
    SELECT
        incident_id,
        description,
        severity,
        SNOWFLAKE.CORTEX.AI_CLASSIFY(
            description,
            ['Reconnaissance', 'Resource Development', 'Initial Access',
             'Execution', 'Persistence', 'Privilege Escalation',
             'Defense Evasion', 'Credential Access', 'Discovery',
             'Lateral Movement', 'Collection', 'Exfiltration',
             'Command and Control']
        ):'label'::VARCHAR                          AS mitre_tactic
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    WHERE description IS NOT NULL
    LIMIT 10  -- COST CONTROL
),
coverage_matrix AS (
    SELECT
        mitre_tactic,
        COUNT(*)                                    AS total_count,
        COUNT_IF(severity = 'CRITICAL')             AS critical_count,
        COUNT_IF(severity = 'HIGH')                 AS high_count,
        COUNT_IF(severity = 'MEDIUM')               AS medium_count,
        COUNT_IF(severity = 'LOW')                  AS low_count
    FROM classified_incidents
    GROUP BY mitre_tactic
)
SELECT
    mitre_tactic,
    total_count,
    critical_count,
    high_count,
    medium_count,
    low_count,
    CASE
        WHEN total_count = 0 THEN 'GAP — no coverage'
        WHEN critical_count + high_count = 0 THEN 'PARTIAL — low-severity only'
        ELSE 'COVERED'
    END                                             AS coverage_status
FROM coverage_matrix
ORDER BY total_count DESC;


-- ── Exercise 10, Task 3: Automated Daily OSINT Briefing ─────────────────────
-- Aggregate stats from all 4 OSINT tables, build a text paragraph,
-- then SUMMARIZE into a concise daily briefing.

WITH threat_intel_stats AS (
    SELECT
        COUNT(*)                                    AS intel_indicator_count,
        COUNT(DISTINCT indicator_type)              AS distinct_indicator_types,
        LISTAGG(DISTINCT threat_type, ', ')
            WITHIN GROUP (ORDER BY threat_type)     AS threat_types_list
    FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_INTEL
),
threat_ip_stats AS (
    SELECT
        COUNT(*)                                    AS malicious_ip_count,
        COUNT_IF(threat_level = 'high')             AS high_threat_ip_count
    FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_IPS
),
vuln_stats AS (
    SELECT
        COUNT(*)                                    AS total_vulns,
        COUNT_IF(known_ransomware = 'True')         AS ransomware_linked_count,
        COUNT_IF(severity = 'CRITICAL')             AS critical_vuln_count,
        LISTAGG(DISTINCT severity, ', ')
            WITHIN GROUP (ORDER BY severity)        AS severity_levels
    FROM ANALYTICS_DEV_DB.STAGING.OSINT_VULNERABILITIES
),
url_stats AS (
    SELECT
        COUNT(*)                                    AS malicious_url_count,
        LISTAGG(DISTINCT threat_type, ', ')
            WITHIN GROUP (ORDER BY threat_type)     AS url_threat_types
    FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_URLS
),
combined_briefing AS (
    SELECT
        'OSINT Daily Briefing — ' || CURRENT_DATE()::VARCHAR || '. '
        || 'Threat Intel Feeds: ' || tis.intel_indicator_count || ' indicators tracked across '
        || tis.distinct_indicator_types || ' types (' || tis.threat_types_list || '). '
        || 'Malicious IPs: ' || ips.malicious_ip_count || ' IPs flagged, '
        || ips.high_threat_ip_count || ' rated high threat. '
        || 'Vulnerabilities: ' || vs.total_vulns || ' CVEs tracked, '
        || vs.ransomware_linked_count || ' ransomware-linked, '
        || vs.critical_vuln_count || ' critical. '
        || 'Malicious URLs: ' || us.malicious_url_count || ' URLs flagged ('
        || us.url_threat_types || ').'                AS briefing_text
    FROM threat_intel_stats tis
        CROSS JOIN threat_ip_stats ips
        CROSS JOIN vuln_stats vs
        CROSS JOIN url_stats us
)
SELECT
    briefing_text,
    SNOWFLAKE.CORTEX.SUMMARIZE(briefing_text)       AS daily_briefing
FROM combined_briefing;


-- ── Exercise 10, Task 4: Threat Actor Deep Profile ──────────────────────────
-- Profile APT29 from internal intel + OSINT, then generate a narrative
-- assessment via AI_COMPLETE.

WITH actor_iocs AS (
    SELECT
        COUNT(*)                                    AS total_iocs,
        LISTAGG(DISTINCT ioc_type, ', ')
            WITHIN GROUP (ORDER BY ioc_type)        AS ioc_types_used,
        LISTAGG(DISTINCT threat_type, ', ')
            WITHIN GROUP (ORDER BY threat_type)     AS threat_types,
        ROUND(AVG(
            CASE confidence_level
                WHEN 'HIGH' THEN 3
                WHEN 'MEDIUM' THEN 2
                WHEN 'LOW' THEN 1
            END
        ), 1)                                       AS avg_confidence_numeric,
        MIN(first_seen)                             AS earliest_seen,
        MAX(last_seen)                              AS latest_seen,
        LISTAGG(DISTINCT source_feed, ', ')
            WITHIN GROUP (ORDER BY source_feed)     AS intel_sources
    FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
    WHERE threat_actor = 'APT29'
),
osint_matches AS (
    SELECT
        COUNT(*)                                    AS osint_match_count
    FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL ti
        INNER JOIN ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_INTEL oi
            ON ti.ioc_value = oi.indicator
    WHERE ti.threat_actor = 'APT29'
),
actor_prompt AS (
    SELECT
        'You are a senior threat intelligence analyst. Write a 2-paragraph profile '
        || 'of the threat actor APT29 based on the following data from our intelligence platform.' || CHR(10)
        || CHR(10)
        || 'Data Summary:' || CHR(10)
        || '- Total IOCs attributed: ' || ai.total_iocs || CHR(10)
        || '- IOC types: ' || ai.ioc_types_used || CHR(10)
        || '- Threat types: ' || ai.threat_types || CHR(10)
        || '- Average confidence (1-3 scale): ' || ai.avg_confidence_numeric || CHR(10)
        || '- Activity window: ' || ai.earliest_seen || ' to ' || ai.latest_seen || CHR(10)
        || '- Intel sources: ' || ai.intel_sources || CHR(10)
        || '- OSINT corroborated IOCs: ' || om.osint_match_count || CHR(10)
        || CHR(10)
        || 'Paragraph 1: Describe capabilities, TTPs, and targeting patterns.' || CHR(10)
        || 'Paragraph 2: Recommend 3 specific defensive actions for our SOC.'
                                                    AS prompt_text
    FROM actor_iocs ai
        CROSS JOIN osint_matches om
)
SELECT
    SNOWFLAKE.CORTEX.AI_COMPLETE(
        'llama3.1-8b',
        prompt_text
    )                                               AS actor_profile
FROM actor_prompt;


-- ── Exercise 10, Task 5: Executive Intelligence Assessment ──────────────────
-- Combine ALL data sources into a board-ready assessment with AI_COMPLETE.
-- 5 stats CTEs → prompt assembly → AI generation.

WITH incident_summary AS (
    SELECT
        COUNT(*)                                    AS total_incidents,
        COUNT_IF(severity IN ('CRITICAL', 'HIGH'))  AS critical_high_count,
        COUNT_IF(status = 'OPEN')                   AS open_count,
        LISTAGG(DISTINCT incident_type, ', ')
            WITHIN GROUP (ORDER BY incident_type)   AS incident_types
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
),
vuln_exposure AS (
    SELECT
        COUNT(*)                                    AS total_cves,
        COUNT_IF(known_ransomware = 'True')         AS ransomware_linked,
        COUNT_IF(severity = 'CRITICAL')             AS critical_cves,
        LISTAGG(DISTINCT vendor, ', ')
            WITHIN GROUP (ORDER BY vendor)          AS affected_vendors
    FROM ANALYTICS_DEV_DB.STAGING.OSINT_VULNERABILITIES
),
osint_coverage AS (
    SELECT
        COUNT(*)                                    AS total_indicators,
        COUNT(DISTINCT source)                      AS distinct_sources,
        LISTAGG(DISTINCT threat_type, ', ')
            WITHIN GROUP (ORDER BY threat_type)     AS threat_types
    FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_INTEL
),
country_risk AS (
    SELECT
        COUNT(*)                                    AS high_risk_country_count,
        LISTAGG(country_name, ', ')
            WITHIN GROUP (ORDER BY composite_risk_score DESC) AS top_risk_countries
    FROM (
        SELECT country_name, composite_risk_score
        FROM ANALYTICS_DEV_DB.STAGING.COUNTRY_RISK_INDEX
        WHERE risk_level = 'HIGH'
        ORDER BY composite_risk_score DESC
        LIMIT 5
    )
),
network_posture AS (
    SELECT
        COUNT(*)                                    AS total_events,
        COUNT_IF(action = 'BLOCK')                  AS blocked_events,
        ROUND(
            COUNT_IF(action = 'BLOCK') * 100.0
            / NULLIF(COUNT(*), 0), 1
        )                                           AS block_rate_pct,
        LISTAGG(DISTINCT threat_category, ', ')
            WITHIN GROUP (ORDER BY threat_category) AS threat_categories
    FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
    WHERE threat_category IS NOT NULL
),
exec_prompt AS (
    SELECT
        'You are the CISO preparing a quarterly board security briefing. '
        || 'Write a concise executive intelligence assessment for a non-technical board audience. '
        || 'Include: (1) an overall risk rating (Critical/High/Medium/Low), '
        || '(2) three key concerns, and (3) three strategic recommendations.' || CHR(10)
        || CHR(10)
        || '=== DATA SUMMARY ===' || CHR(10)
        || CHR(10)
        || 'INCIDENTS: ' || ins.total_incidents || ' total, '
        || ins.critical_high_count || ' Critical/High severity, '
        || ins.open_count || ' still open. '
        || 'Types: ' || ins.incident_types || '.' || CHR(10)
        || CHR(10)
        || 'VULNERABILITIES: ' || ve.total_cves || ' tracked CVEs, '
        || ve.ransomware_linked || ' ransomware-linked, '
        || ve.critical_cves || ' critical. '
        || 'Affected vendors: ' || ve.affected_vendors || '.' || CHR(10)
        || CHR(10)
        || 'THREAT INTELLIGENCE: ' || oc.total_indicators || ' indicators from '
        || oc.distinct_sources || ' sources. '
        || 'Threat types: ' || oc.threat_types || '.' || CHR(10)
        || CHR(10)
        || 'GEOPOLITICAL RISK: ' || cr.high_risk_country_count
        || ' high-risk countries. Top: ' || cr.top_risk_countries || '.' || CHR(10)
        || CHR(10)
        || 'NETWORK POSTURE: ' || np.total_events || ' threat events, '
        || np.blocked_events || ' blocked (' || np.block_rate_pct || '% block rate). '
        || 'Categories: ' || np.threat_categories || '.'
                                                    AS prompt_text
    FROM incident_summary ins
        CROSS JOIN vuln_exposure ve
        CROSS JOIN osint_coverage oc
        CROSS JOIN country_risk cr
        CROSS JOIN network_posture np
)
SELECT
    SNOWFLAKE.CORTEX.AI_COMPLETE(
        'llama3.1-8b',
        prompt_text
    )                                               AS executive_assessment
FROM exec_prompt;


-- =============================================================================
-- END OF EXERCISE 10 ANSWER KEY
-- =============================================================================
