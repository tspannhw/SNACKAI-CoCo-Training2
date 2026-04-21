-- =============================================================================
-- MODULE 3C: OSINT ANALYSIS & FEED MANAGEMENT
-- =============================================================================
-- DURATION: 45 minutes
-- LEVEL: Intermediate–Advanced
-- PREREQUISITES: Module 3A (TI Fundamentals)
-- TABLES USED: OSINT_THREAT_INTEL, OSINT_THREAT_URLS, OSINT_VULNERABILITIES,
--              OSINT_THREAT_IPS, THREAT_INTEL, VULNERABILITIES
-- =============================================================================
-- LEARNING OBJECTIVES:
--   1. Assess OSINT feed quality, freshness, and coverage
--   2. Analyze malicious URLs for phishing campaign indicators
--   3. Prioritize vulnerabilities using OSINT enrichment and ransomware flags
--   4. Correlate multiple OSINT sources in a single pipeline
--   5. Use AI_SENTIMENT and other AI functions for OSINT enrichment
-- =============================================================================

USE ROLE ACCOUNTADMIN;
USE WAREHOUSE INGEST;
USE SCHEMA ANALYTICS_DEV_DB.STAGING;

-- ***************************************************************************
-- SECTION 1: FEED QUALITY ASSESSMENT
-- ***************************************************************************
-- Before trusting any OSINT feed, analysts must evaluate its health:
-- how fresh is the data, how confident are the indicators, and do feeds
-- overlap (wasting ingestion budget)?

-- ---------------------------------------------------------------------------
-- EXERCISE 1: Feed health dashboard
-- ---------------------------------------------------------------------------
-- For each SOURCE in OSINT_THREAT_INTEL, compute key health metrics.
-- A stale feed (high freshness_days) may indicate a broken ingestion pipeline.

SELECT
    source,
    COUNT(*)                                            AS record_count,
    ROUND(AVG(confidence), 1)                           AS avg_confidence,
    MIN(first_seen)                                     AS earliest_indicator,
    MAX(first_seen)                                     AS latest_indicator,
    MIN(last_seen)                                      AS oldest_last_seen,
    MAX(last_seen)                                      AS newest_last_seen,
    DATEDIFF('day', MAX(last_seen), CURRENT_TIMESTAMP()) AS freshness_days
FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_INTEL
GROUP BY source
ORDER BY freshness_days ASC;

-- ---------------------------------------------------------------------------
-- EXERCISE 2: Confidence distribution by indicator type
-- ---------------------------------------------------------------------------
-- Pivot-style conditional aggregation: rows = INDICATOR_TYPE,
-- columns = confidence buckets (50, 75, 90, 100).
-- This reveals whether certain indicator types consistently arrive at
-- low confidence — a signal to weight them differently in detection rules.

SELECT
    indicator_type,
    COUNT(*)                                                AS total,
    SUM(CASE WHEN confidence = 50  THEN 1 ELSE 0 END)      AS conf_50,
    SUM(CASE WHEN confidence = 75  THEN 1 ELSE 0 END)      AS conf_75,
    SUM(CASE WHEN confidence = 90  THEN 1 ELSE 0 END)      AS conf_90,
    SUM(CASE WHEN confidence = 100 THEN 1 ELSE 0 END)      AS conf_100,
    ROUND(AVG(confidence), 1)                               AS avg_conf
FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_INTEL
GROUP BY indicator_type
ORDER BY total DESC;

-- ---------------------------------------------------------------------------
-- EXERCISE 3: Feed overlap detection
-- ---------------------------------------------------------------------------
-- Self-join to find the same INDICATOR reported by multiple sources.
-- Duplicates inflate your IOC count and may trigger redundant alerts.

WITH indicator_sources AS (
    SELECT
        indicator,
        indicator_type,
        COUNT(DISTINCT source) AS source_count,
        LISTAGG(DISTINCT source, ', ') WITHIN GROUP (ORDER BY source) AS sources
    FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_INTEL
    GROUP BY indicator, indicator_type
    HAVING COUNT(DISTINCT source) > 1
)
SELECT
    indicator,
    indicator_type,
    source_count,
    sources
FROM indicator_sources
ORDER BY source_count DESC
LIMIT 20;

-- ***************************************************************************
-- SECTION 2: URL THREAT ANALYSIS (OSINT_THREAT_URLS)
-- ***************************************************************************
-- Phishing URLs are the most common initial-access vector. Analysts must
-- extract patterns from URL feeds to identify campaigns, not just IOCs.

-- ---------------------------------------------------------------------------
-- EXERCISE 4: Domain extraction — most-targeted domains
-- ---------------------------------------------------------------------------
-- Extract the domain component from each URL using SPLIT_PART, then
-- aggregate to find which domains host the most phishing pages.

WITH url_domains AS (
    SELECT
        url,
        threat_type,
        source,
        status,
        -- Extract domain: strip protocol, take the host portion
        SPLIT_PART(SPLIT_PART(url, '://', 2), '/', 1) AS domain,
        load_ts
    FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_URLS
    WHERE status = 'active'
)
SELECT
    domain,
    COUNT(*)        AS url_count,
    MIN(load_ts)    AS first_seen,
    MAX(load_ts)    AS last_seen
FROM url_domains
GROUP BY domain
ORDER BY url_count DESC
LIMIT 15;

-- ---------------------------------------------------------------------------
-- EXERCISE 5: AI_CLASSIFY phishing URLs into campaign categories
-- ---------------------------------------------------------------------------
-- Not all phishing is the same. Classifying URLs helps prioritize:
-- credential harvesting is more urgent than generic phishing.
-- COST CONTROL: LIMIT to 10 rows during training.

SELECT
    url,
    SNOWFLAKE.CORTEX.AI_CLASSIFY(
        url,
        ['Credential Harvesting',
         'Malware Distribution',
         'Brand Impersonation',
         'Business Email Compromise',
         'Tech Support Scam',
         'Generic Phishing']
    ):"label"::STRING AS phishing_category,
    SNOWFLAKE.CORTEX.AI_CLASSIFY(
        url,
        ['Credential Harvesting',
         'Malware Distribution',
         'Brand Impersonation',
         'Business Email Compromise',
         'Tech Support Scam',
         'Generic Phishing']
    ):"score"::FLOAT AS classification_confidence
FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_URLS
LIMIT 10;  -- COST CONTROL: limit rows during training

-- ---------------------------------------------------------------------------
-- EXERCISE 6: AI_EXTRACT campaign indicators from phishing URLs
-- ---------------------------------------------------------------------------
-- Ask the LLM to infer campaign metadata from the URL structure itself.

SELECT
    url,
    SNOWFLAKE.CORTEX.AI_EXTRACT(
        url,
        ['brand_name', 'target_industry', 'url_pattern', 'hosting_provider']
    ) AS campaign_indicators
FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_URLS
LIMIT 10;  -- COST CONTROL: limit rows during training

-- ***************************************************************************
-- SECTION 3: VULNERABILITY INTELLIGENCE (OSINT_VULNERABILITIES)
-- ***************************************************************************
-- OSINT vulnerability feeds (e.g., CISA KEV) flag CVEs that are actively
-- exploited. Ransomware-linked CVEs deserve immediate patching attention.

-- ---------------------------------------------------------------------------
-- EXERCISE 7: Ransomware-linked vulnerabilities ranked by recency
-- ---------------------------------------------------------------------------
-- Filter to KNOWN_RANSOMWARE = 'True', rank by DATE_ADDED, flag overdue.

SELECT
    cve_id,
    vendor,
    product,
    vulnerability_name,
    severity,
    date_added,
    due_date,
    CASE
        WHEN due_date < CURRENT_DATE() THEN 'OVERDUE'
        WHEN due_date < DATEADD('day', 7, CURRENT_DATE()) THEN 'DUE SOON'
        ELSE 'ON TRACK'
    END AS patch_status,
    DATEDIFF('day', due_date, CURRENT_DATE()) AS days_overdue
FROM ANALYTICS_DEV_DB.STAGING.OSINT_VULNERABILITIES
WHERE known_ransomware = 'True'
ORDER BY date_added DESC
LIMIT 25;

-- ---------------------------------------------------------------------------
-- EXERCISE 8: Vendor/product exposure with ransomware percentage
-- ---------------------------------------------------------------------------
-- Which vendors and products carry the most risk in the OSINT feed?

SELECT
    vendor,
    product,
    COUNT(*)                                                        AS cve_count,
    SUM(CASE WHEN known_ransomware = 'True' THEN 1 ELSE 0 END)     AS ransomware_cves,
    ROUND(
        100.0 * SUM(CASE WHEN known_ransomware = 'True' THEN 1 ELSE 0 END)
        / COUNT(*), 1
    )                                                               AS ransomware_pct
FROM ANALYTICS_DEV_DB.STAGING.OSINT_VULNERABILITIES
GROUP BY vendor, product
ORDER BY cve_count DESC
LIMIT 20;

-- ---------------------------------------------------------------------------
-- EXERCISE 9: Patch gap analysis — OSINT CVEs vs. internal vulnerabilities
-- ---------------------------------------------------------------------------
-- JOIN OSINT-flagged CVEs to our internal VULNERABILITIES table.
-- Find which actively-exploited CVEs exist in our environment and whether
-- they have been remediated.

WITH osint_cves AS (
    SELECT
        cve_id,
        vendor,
        product,
        vulnerability_name  AS osint_vuln_name,
        known_ransomware,
        severity            AS osint_severity,
        due_date
    FROM ANALYTICS_DEV_DB.STAGING.OSINT_VULNERABILITIES
),
internal_matches AS (
    SELECT
        o.cve_id,
        o.vendor,
        o.product,
        o.osint_vuln_name,
        o.known_ransomware,
        o.osint_severity,
        o.due_date,
        v.vuln_id,
        v.severity          AS internal_severity,
        v.cvss_score,
        v.remediation_status,
        v.exploit_available,
        v.discovered_date
    FROM osint_cves o
    INNER JOIN ANALYTICS_DEV_DB.STAGING.VULNERABILITIES v
        ON o.cve_id = v.cve_id
)
SELECT
    remediation_status,
    COUNT(*)                                                        AS cve_count,
    SUM(CASE WHEN known_ransomware = 'True' THEN 1 ELSE 0 END)     AS ransomware_linked,
    ROUND(AVG(cvss_score), 1)                                       AS avg_cvss,
    SUM(CASE WHEN due_date < CURRENT_DATE() THEN 1 ELSE 0 END)     AS overdue_count
FROM internal_matches
GROUP BY remediation_status
ORDER BY cve_count DESC;

-- ***************************************************************************
-- SECTION 4: MULTI-SOURCE OSINT CORRELATION
-- ***************************************************************************
-- The real power of OSINT is combining feeds. A single IP appearing in
-- two independent feeds has higher confidence than either feed alone.

-- ---------------------------------------------------------------------------
-- EXERCISE 10: Cross-reference threat intel indicators against threat IPs
-- ---------------------------------------------------------------------------
-- OSINT_THREAT_INTEL stores indicators including ip:port entries.
-- OSINT_THREAT_IPS stores standalone IPs. Find overlap.

WITH intel_ips AS (
    SELECT
        SPLIT_PART(indicator, ':', 1) AS ip_address,
        indicator                     AS original_indicator,
        threat_type,
        confidence,
        source                        AS intel_source
    FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_INTEL
    WHERE indicator_type = 'ip:port'
)
SELECT
    i.ip_address,
    i.original_indicator,
    i.threat_type,
    i.confidence,
    i.intel_source,
    t.source        AS ip_feed_source,
    t.threat_level
FROM intel_ips i
INNER JOIN ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_IPS t
    ON i.ip_address = t.ip_address
ORDER BY i.confidence DESC;

-- ---------------------------------------------------------------------------
-- EXERCISE 11: Full OSINT panorama — 4-CTE unified summary
-- ---------------------------------------------------------------------------
-- Aggregate each OSINT source into a single-row summary, then UNION ALL
-- into one panoramic view of your threat landscape.

WITH threat_ips AS (
    SELECT
        'OSINT_THREAT_IPS'  AS feed_name,
        COUNT(*)            AS record_count,
        COUNT(DISTINCT ip_address) AS unique_indicators,
        NULL                AS avg_confidence
    FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_IPS
),
threat_indicators AS (
    SELECT
        'OSINT_THREAT_INTEL' AS feed_name,
        COUNT(*)             AS record_count,
        COUNT(DISTINCT indicator) AS unique_indicators,
        ROUND(AVG(confidence), 1) AS avg_confidence
    FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_INTEL
),
threat_urls AS (
    SELECT
        'OSINT_THREAT_URLS' AS feed_name,
        COUNT(*)            AS record_count,
        COUNT(DISTINCT url) AS unique_indicators,
        NULL                AS avg_confidence
    FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_URLS
),
threat_vulns AS (
    SELECT
        'OSINT_VULNERABILITIES' AS feed_name,
        COUNT(*)                AS record_count,
        COUNT(DISTINCT cve_id)  AS unique_indicators,
        NULL                    AS avg_confidence
    FROM ANALYTICS_DEV_DB.STAGING.OSINT_VULNERABILITIES
)
SELECT * FROM threat_ips
UNION ALL
SELECT * FROM threat_indicators
UNION ALL
SELECT * FROM threat_urls
UNION ALL
SELECT * FROM threat_vulns
ORDER BY record_count DESC;

-- ---------------------------------------------------------------------------
-- EXERCISE 12: IOC deduplication — OSINT vs. internal threat intel
-- ---------------------------------------------------------------------------
-- Find indicators in the OSINT feed that already exist in our curated
-- THREAT_INTEL table. Flag them as "already known" vs. "new intelligence".

WITH osint_iocs AS (
    SELECT
        indicator       AS ioc_value,
        indicator_type,
        threat_type     AS osint_threat_type,
        confidence      AS osint_confidence,
        source          AS osint_source
    FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_INTEL
),
dedup_check AS (
    SELECT
        o.ioc_value,
        o.indicator_type,
        o.osint_threat_type,
        o.osint_confidence,
        o.osint_source,
        t.ioc_id            AS internal_ioc_id,
        t.confidence_level  AS internal_confidence,
        t.source_feed       AS internal_source,
        CASE
            WHEN t.ioc_id IS NOT NULL THEN 'ALREADY KNOWN'
            ELSE 'NEW INTELLIGENCE'
        END AS dedup_status
    FROM osint_iocs o
    LEFT JOIN ANALYTICS_DEV_DB.STAGING.THREAT_INTEL t
        ON o.ioc_value = t.ioc_value
)
SELECT
    dedup_status,
    COUNT(*)                    AS indicator_count,
    ROUND(AVG(osint_confidence), 1) AS avg_osint_confidence
FROM dedup_check
GROUP BY dedup_status
ORDER BY dedup_status;

-- ***************************************************************************
-- SECTION 5: AI-POWERED OSINT ENRICHMENT
-- ***************************************************************************
-- AI functions add context that raw feeds lack: sentiment, summaries, and
-- structured intelligence reports generated from aggregated OSINT data.

-- ---------------------------------------------------------------------------
-- EXERCISE 13: AI_SENTIMENT on threat intel descriptions
-- ---------------------------------------------------------------------------
-- AI_SENTIMENT returns an OBJECT with categories[0].sentiment = 'negative' |
-- 'positive' | 'neutral'. For threat descriptions, "negative" = alarming.
-- Compare AI sentiment vs. the stated CONFIDENCE_LEVEL.

SELECT
    ioc_id,
    ioc_type,
    threat_type,
    confidence_level,
    LEFT(description, 80) AS description_preview,
    SNOWFLAKE.CORTEX.AI_SENTIMENT(description):categories[0]:sentiment::STRING
                                                AS sentiment_label,
    CASE
        SNOWFLAKE.CORTEX.AI_SENTIMENT(description):categories[0]:sentiment::STRING
        WHEN 'negative' THEN 'HIGH URGENCY'
        WHEN 'neutral'  THEN 'MODERATE URGENCY'
        WHEN 'positive' THEN 'LOW URGENCY'
        ELSE 'UNKNOWN'
    END AS ai_urgency_label
FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
WHERE description IS NOT NULL
LIMIT 10;  -- COST CONTROL: limit rows during training

-- ---------------------------------------------------------------------------
-- EXERCISE 14: SUMMARIZE a daily OSINT briefing
-- ---------------------------------------------------------------------------
-- Aggregate top-10 most recent high-confidence indicators into a block,
-- then ask SUMMARIZE to produce a one-paragraph daily briefing.

WITH top_recent_indicators AS (
    SELECT
        indicator,
        indicator_type,
        threat_type,
        confidence,
        source,
        last_seen
    FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_INTEL
    WHERE confidence >= 75
    ORDER BY last_seen DESC
    LIMIT 10
),
briefing_text AS (
    SELECT
        LISTAGG(
            indicator_type || ' [' || threat_type || ', conf=' || confidence::STRING
            || ']: ' || indicator || ' (source: ' || source || ')',
            ' | '
        ) WITHIN GROUP (ORDER BY last_seen DESC) AS raw_briefing
    FROM top_recent_indicators
)
SELECT
    CURRENT_DATE() AS briefing_date,
    SNOWFLAKE.CORTEX.SUMMARIZE(raw_briefing) AS daily_osint_briefing
FROM briefing_text;

-- ---------------------------------------------------------------------------
-- EXERCISE 15: AI_COMPLETE — structured FINTEL intelligence report
-- ---------------------------------------------------------------------------
-- Combine statistics from multiple OSINT tables into a prompt, then have
-- AI_COMPLETE generate a finished intelligence (FINTEL) report.
-- COST CONTROL: single-row output.

WITH osint_stats AS (
    SELECT
        (SELECT COUNT(*) FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_INTEL)   AS total_indicators,
        (SELECT COUNT(*) FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_URLS)    AS total_urls,
        (SELECT COUNT(*) FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_IPS)     AS total_ips,
        (SELECT COUNT(*) FROM ANALYTICS_DEV_DB.STAGING.OSINT_VULNERABILITIES
         WHERE known_ransomware = 'True')                                     AS ransomware_vulns,
        (SELECT COUNT(*) FROM ANALYTICS_DEV_DB.STAGING.OSINT_VULNERABILITIES
         WHERE due_date < CURRENT_DATE())                                     AS overdue_vulns
),
top_threats AS (
    SELECT LISTAGG(
        indicator_type || ': ' || indicator || ' (' || threat_type || ')',
        '; '
    ) WITHIN GROUP (ORDER BY confidence DESC) AS top_indicator_text
    FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_INTEL
    WHERE confidence >= 90
    LIMIT 10  -- COST CONTROL: cap input size
)
SELECT
    SNOWFLAKE.CORTEX.AI_COMPLETE(
        'llama3.1-8b',
        'You are a senior cyber threat intelligence analyst. Generate a structured '
        || 'FINTEL (Finished Intelligence) report using EXACTLY this format:\n'
        || 'CLASSIFICATION: TLP:AMBER\n'
        || 'DATE: ' || CURRENT_DATE()::STRING || '\n'
        || 'EXECUTIVE SUMMARY: [2-3 sentences]\n'
        || 'KEY FINDINGS: [3-5 bullet points]\n'
        || 'THREAT LANDSCAPE: [paragraph]\n'
        || 'RECOMMENDED ACTIONS: [3-5 prioritized actions]\n'
        || 'CONFIDENCE ASSESSMENT: [High/Medium/Low with justification]\n\n'
        || 'Use these OSINT statistics:\n'
        || '- Total threat indicators ingested: ' || s.total_indicators::STRING || '\n'
        || '- Active phishing URLs tracked: ' || s.total_urls::STRING || '\n'
        || '- Malicious IPs monitored: ' || s.total_ips::STRING || '\n'
        || '- Ransomware-linked CVEs: ' || s.ransomware_vulns::STRING || '\n'
        || '- Overdue patches (past due date): ' || s.overdue_vulns::STRING || '\n'
        || '- Top high-confidence indicators: ' || t.top_indicator_text
    ) AS fintel_report
FROM osint_stats s
CROSS JOIN top_threats t;

-- =============================================================================
-- CHECKPOINT SUMMARY:
-- =============================================================================
-- What you learned in this module:
--
-- 1. FEED QUALITY — Always assess source freshness, confidence distribution,
--    and inter-feed overlap before building detection rules on OSINT data.
--
-- 2. URL ANALYSIS — Extract domains from phishing URLs with SPLIT_PART,
--    then use AI_CLASSIFY and AI_EXTRACT to categorize campaigns and pull
--    structured indicators from unstructured URL strings.
--
-- 3. VULNERABILITY PRIORITIZATION — Ransomware flags and due-date tracking
--    turn a flat CVE list into an actionable patching queue. JOIN OSINT
--    feeds to internal vulnerability data for patch-gap analysis.
--
-- 4. MULTI-SOURCE CORRELATION — Cross-reference IPs across feeds, build
--    panoramic dashboards with UNION ALL, and deduplicate OSINT against
--    your curated intel to separate "new" from "already known."
--
-- 5. AI ENRICHMENT — AI_SENTIMENT scores urgency in threat descriptions,
--    SUMMARIZE generates daily briefings from raw IOCs, and AI_COMPLETE
--    produces structured FINTEL reports from aggregated statistics.
--
-- NEXT: Module 4 — Dashboards & Reporting
-- =============================================================================
