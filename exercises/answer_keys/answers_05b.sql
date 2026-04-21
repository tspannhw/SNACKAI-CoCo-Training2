-- =============================================================================
-- ANSWER KEY: Exercise 5B — Threat Intelligence Deep Dive (Intermediate)
-- =============================================================================
-- These are complete, working answers. Try the exercises yourself first!
-- =============================================================================

USE ROLE ACCOUNTADMIN;
USE WAREHOUSE INGEST;
USE DATABASE ANALYTICS_DEV_DB;
USE SCHEMA STAGING;


-- =============================================================================
-- EXERCISE 5B: Threat Intelligence Deep Dive
-- =============================================================================

-- ── Exercise 5B, Task 1: IOC Inventory & Confidence Assessment ──────────────
-- Break down internal threat intel by IOC_TYPE with confidence-level counts
-- and the percentage that are HIGH confidence.

SELECT
    ti.ioc_type,
    COUNT(*)                                        AS total_iocs,
    COUNT_IF(ti.confidence_level = 'HIGH')          AS high_confidence_count,
    COUNT_IF(ti.confidence_level = 'MEDIUM')        AS medium_confidence_count,
    COUNT_IF(ti.confidence_level = 'LOW')           AS low_confidence_count,
    ROUND(
        COUNT_IF(ti.confidence_level = 'HIGH') * 100.0 / COUNT(*), 1
    )                                               AS high_confidence_pct
FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL ti
GROUP BY ti.ioc_type
ORDER BY high_confidence_count DESC;


-- ── Exercise 5B, Task 2: Cross-Source Intelligence Overlap ──────────────────
-- Find URL indicators present in BOTH OSINT_THREAT_URLS and OSINT_THREAT_INTEL.
-- Overlap across feeds increases confidence in the indicator.

WITH url_feed AS (
    SELECT
        url,
        threat_type     AS url_threat_type,
        source          AS url_source,
        status
    FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_URLS
),
intel_urls AS (
    SELECT
        indicator,
        threat_type     AS intel_threat_type,
        confidence,
        source          AS intel_source
    FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_INTEL
    WHERE indicator_type = 'url'
)
SELECT
    uf.url,
    uf.url_threat_type,
    uf.url_source,
    iu.intel_threat_type,
    iu.confidence,
    iu.intel_source
FROM url_feed uf
    INNER JOIN intel_urls iu
        ON uf.url = iu.indicator;


-- ── Exercise 5B, Task 3: Regional Cyber Risk Ranking ────────────────────────
-- Use NTILE(4) to group countries into risk quartiles by COMPOSITE_RISK_SCORE.
-- Q1=Critical, Q2=High, Q3=Medium, Q4=Low.

WITH ranked_countries AS (
    SELECT
        country_name,
        iso_code,
        region,
        cyber_threat_score,
        political_stability_score,
        composite_risk_score,
        NTILE(4) OVER (ORDER BY composite_risk_score DESC) AS risk_quartile
    FROM ANALYTICS_DEV_DB.STAGING.COUNTRY_RISK_INDEX
)
SELECT
    country_name,
    iso_code,
    region,
    cyber_threat_score,
    composite_risk_score,
    risk_quartile,
    CASE risk_quartile
        WHEN 1 THEN 'Critical'
        WHEN 2 THEN 'High'
        WHEN 3 THEN 'Medium'
        WHEN 4 THEN 'Low'
    END                                             AS risk_label
FROM ranked_countries
ORDER BY composite_risk_score DESC
LIMIT 15;


-- ── Exercise 5B, Task 4: AI-Powered TTP Classification ─────────────────────
-- Use AI_CLASSIFY to map each IOC description to a MITRE ATT&CK tactic.

SELECT
    ti.ioc_id,
    ti.ioc_type,
    ti.threat_actor,
    LEFT(ti.description, 200)                       AS description_preview,
    SNOWFLAKE.CORTEX.AI_CLASSIFY(
        ti.description,
        ['Reconnaissance', 'Initial Access', 'Execution', 'Persistence',
         'Lateral Movement', 'Command and Control', 'Exfiltration', 'Impact']
    )                                               AS predicted_tactic
FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL ti
WHERE ti.description IS NOT NULL
ORDER BY ti.threat_actor, ti.ioc_type
LIMIT 20;  -- COST CONTROL


-- ── Exercise 5B, Task 5: Multi-Source Threat Correlation Pipeline ───────────
-- 3-CTE pipeline: internal IOCs → external enrichment → geo risk context.

WITH internal_iocs AS (
    SELECT
        ioc_id,
        ioc_type,
        ioc_value,
        threat_actor,
        confidence_level,
        description
    FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
),
external_enrichment AS (
    SELECT
        ii.ioc_id,
        ii.ioc_type,
        ii.ioc_value,
        ii.threat_actor,
        ii.confidence_level,
        ii.description,
        oi.confidence                               AS osint_confidence,
        oi.source                                   AS osint_source
    FROM internal_iocs ii
        LEFT JOIN ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_INTEL oi
            ON ii.ioc_value = oi.indicator
),
risk_context AS (
    SELECT
        ee.ioc_id,
        ee.ioc_type,
        ee.ioc_value,
        ee.threat_actor,
        ee.confidence_level,
        ee.osint_confidence,
        ee.osint_source,
        cr.composite_risk_score,
        cr.risk_level
    FROM external_enrichment ee
        LEFT JOIN ANALYTICS_DEV_DB.STAGING.COUNTRY_RISK_INDEX cr
            ON ee.threat_actor = cr.country_name
)
SELECT
    ioc_id,
    ioc_type,
    ioc_value,
    threat_actor,
    confidence_level,
    osint_confidence,
    osint_source,
    composite_risk_score,
    risk_level
FROM risk_context
ORDER BY composite_risk_score DESC NULLS LAST, confidence_level
LIMIT 30;


-- =============================================================================
-- END OF EXERCISE 5B ANSWER KEY
-- =============================================================================
