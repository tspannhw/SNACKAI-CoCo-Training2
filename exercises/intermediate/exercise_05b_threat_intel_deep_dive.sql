-- =============================================================================
-- EXERCISE 5B: Threat Intelligence Deep Dive (Intermediate)
-- =============================================================================
-- OBJECTIVE:
--   Assess IOC quality, cross-reference internal and external intel feeds,
--   evaluate geopolitical risk, classify TTPs with AI, and build a
--   multi-source correlation pipeline for the weekly threat brief.
--
-- TABLES USED:
--   ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
--   ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_INTEL
--   ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_URLS
--   ANALYTICS_DEV_DB.STAGING.COUNTRY_RISK_INDEX
--
-- TIPS:
--   - AI_CLASSIFY maps free text to predefined labels
--   - CTEs keep multi-step pipelines readable — chain them freely
--   - LEFT JOIN preserves all rows from the left table
--
-- TIME: 30 minutes
-- DIFFICULTY: Intermediate
-- =============================================================================

USE ROLE ACCOUNTADMIN;
USE WAREHOUSE INGEST;
USE DATABASE ANALYTICS_DEV_DB;
USE SCHEMA STAGING;


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 1: IOC Inventory & Confidence Assessment
-- Break down internal threat intel by IOC_TYPE. Show total count, counts
-- per confidence level, and the percentage that are HIGH confidence.
-- HINT: GROUP BY ioc_type, ORDER BY high_confidence_count DESC.
-- ─────────────────────────────────────────────────────────────────────────────

SELECT
    ti.ioc_type,
    COUNT(*) AS total_iocs,
    COUNT_IF(ti.confidence_level = 'HIGH')   AS high_confidence_count,
    COUNT_IF(ti.confidence_level = 'MEDIUM') AS medium_confidence_count,
    COUNT_IF(ti.confidence_level = 'LOW')    AS low_confidence_count,
    ROUND(COUNT_IF(ti.confidence_level = 'HIGH') / COUNT(*) * 100, 1) AS high_confidence_pct
FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL ti
-- TODO: Add GROUP BY and ORDER BY
-- GROUP BY ???
-- ORDER BY ??? DESC
;


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 2: Cross-Source Intelligence Overlap
-- Find URL indicators that appear in BOTH OSINT_THREAT_URLS and
-- OSINT_THREAT_INTEL. Overlap across feeds increases confidence.
-- HINT: JOIN on OSINT_THREAT_URLS.URL = OSINT_THREAT_INTEL.INDICATOR
--       WHERE INDICATOR_TYPE = 'url'.
-- ─────────────────────────────────────────────────────────────────────────────

WITH url_feed AS (
    SELECT url, threat_type AS url_threat_type, source AS url_source, status
    FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_URLS
),
intel_urls AS (
    SELECT indicator, threat_type AS intel_threat_type, confidence, source AS intel_source
    FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_INTEL
    WHERE indicator_type = 'url'
)
SELECT
    uf.url, uf.url_threat_type, uf.url_source,
    iu.intel_threat_type, iu.confidence, iu.intel_source
FROM url_feed uf
-- TODO: Complete the JOIN to intel_urls on URL = indicator
-- ??? JOIN intel_urls iu ON ???
;


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 3: Regional Cyber Risk Ranking
-- Use NTILE(4) to group countries into risk quartiles by COMPOSITE_RISK_SCORE.
-- Label: Q1=Critical, Q2=High, Q3=Medium, Q4=Low. Show top 15.
-- HINT: NTILE(4) OVER (ORDER BY composite_risk_score DESC) AS risk_quartile
-- ─────────────────────────────────────────────────────────────────────────────

WITH ranked_countries AS (
    SELECT
        country_name, iso_code, region,
        cyber_threat_score, political_stability_score, composite_risk_score,
        -- TODO: Add NTILE(4) window function to create risk_quartile
        -- ??? AS risk_quartile
    FROM ANALYTICS_DEV_DB.STAGING.COUNTRY_RISK_INDEX
)
SELECT
    country_name, iso_code, region,
    cyber_threat_score, composite_risk_score, risk_quartile,
    CASE risk_quartile
        WHEN 1 THEN 'Critical' WHEN 2 THEN 'High'
        WHEN 3 THEN 'Medium'   WHEN 4 THEN 'Low'
    END AS risk_label
FROM ranked_countries
ORDER BY composite_risk_score DESC
LIMIT 15;


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 4: AI-Powered TTP Classification
-- Use AI_CLASSIFY to map each IOC description to a MITRE ATT&CK tactic.
-- HINT: SNOWFLAKE.CORTEX.AI_CLASSIFY(description,
--         ['Reconnaissance','Initial Access','Execution','Persistence',
--          'Lateral Movement','Command and Control','Exfiltration','Impact'])
-- ─────────────────────────────────────────────────────────────────────────────

SELECT
    ti.ioc_id, ti.ioc_type, ti.threat_actor, ti.description,
    -- TODO: Add the AI_CLASSIFY call
    -- SNOWFLAKE.CORTEX.AI_CLASSIFY(???, ???) AS predicted_tactic
FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL ti
WHERE ti.description IS NOT NULL
ORDER BY ti.threat_actor, ti.ioc_type
LIMIT 25;


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 5: Multi-Source Threat Correlation Pipeline
-- Build a 3-CTE pipeline: internal IOCs → external enrichment → geo risk.
-- HINT: Use LEFT JOIN to preserve all internal IOCs even without matches.
-- ─────────────────────────────────────────────────────────────────────────────

-- TODO: Uncomment and complete the pipeline

-- WITH internal_iocs AS (
--     -- Select from ANALYTICS_DEV_DB.STAGING.THREAT_INTEL:
--     -- ioc_id, ioc_type, ioc_value, threat_actor, confidence_level, description
-- ),
-- external_enrichment AS (
--     -- LEFT JOIN internal_iocs to ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_INTEL
--     -- ON ioc_value = indicator
--     -- Bring in: oi.confidence AS osint_confidence, oi.source AS osint_source
-- ),
-- risk_context AS (
--     -- LEFT JOIN external_enrichment to ANALYTICS_DEV_DB.STAGING.COUNTRY_RISK_INDEX
--     -- ON threat_actor region mapping
--     -- Bring in: cr.composite_risk_score, cr.risk_level
-- )
-- SELECT
--     ioc_id, ioc_type, ioc_value, threat_actor, confidence_level,
--     osint_confidence, osint_source, composite_risk_score, risk_level
-- FROM risk_context
-- ORDER BY composite_risk_score DESC NULLS LAST, confidence_level
-- LIMIT 30;


-- =============================================================================
-- END OF EXERCISE 5B
-- When finished, check your answers against:
--   exercises/answer_keys/answers_04_through_06.sql
-- =============================================================================
