-- ============================================================
-- MODULE 3B: GEOPOLITICAL THREAT INTELLIGENCE
-- ============================================================
-- DURATION: 45 minutes
-- LEVEL: Intermediate-Advanced
-- PREREQUISITES: Module 3A (TI Fundamentals)
-- TABLES USED: COUNTRY_RISK_INDEX, OSINT_THREAT_IPS, OSINT_THREAT_INTEL, THREAT_INTEL
-- ============================================================
-- LEARNING OBJECTIVES:
--   1. Profile country-level cyber risk using composite scoring
--   2. Correlate threat feeds with geopolitical risk indicators
--   3. Build regional threat landscape assessments
--   4. Generate AI-powered geopolitical threat briefings
--   5. Create executive-ready geopolitical risk dashboards
-- ============================================================

USE ROLE ACCOUNTADMIN;
USE WAREHOUSE INGEST;
USE SCHEMA ANALYTICS_DEV_DB.STAGING;

-- ============================================================
-- SECTION 1: COUNTRY RISK PROFILING
-- ============================================================

-- ---------------------------------------------------------------------------
-- EXERCISE 1: Top 20 highest-risk countries with all score dimensions
-- ---------------------------------------------------------------------------

SELECT
    country_name, iso_code, region, subregion,
    cyber_threat_score, political_stability_score,
    news_sentiment_score, earthquake_risk_score, weather_risk_score,
    composite_risk_score, risk_level
FROM ANALYTICS_DEV_DB.STAGING.COUNTRY_RISK_INDEX
ORDER BY composite_risk_score DESC
LIMIT 20;

-- ---------------------------------------------------------------------------
-- EXERCISE 2: Risk quintiles — NTILE(5) window function
-- ---------------------------------------------------------------------------
-- Normalize rankings into analyst-friendly tiers without hardcoded thresholds.

SELECT
    country_name, region, composite_risk_score, risk_level,
    NTILE(5) OVER (ORDER BY composite_risk_score DESC) AS risk_quintile,
    CASE NTILE(5) OVER (ORDER BY composite_risk_score DESC)
        WHEN 1 THEN 'VERY_HIGH'  WHEN 2 THEN 'HIGH'
        WHEN 3 THEN 'MODERATE'   WHEN 4 THEN 'LOW'
        WHEN 5 THEN 'VERY_LOW'
    END AS risk_tier_label
FROM ANALYTICS_DEV_DB.STAGING.COUNTRY_RISK_INDEX
ORDER BY risk_quintile ASC, composite_risk_score DESC;

-- ---------------------------------------------------------------------------
-- EXERCISE 3: Regional aggregation — AVG/MAX risk by region and subregion
-- ---------------------------------------------------------------------------

SELECT
    region, subregion,
    COUNT(*) AS country_count,
    ROUND(AVG(composite_risk_score), 2) AS avg_composite_risk,
    MAX(composite_risk_score) AS max_composite_risk,
    ROUND(AVG(political_stability_score), 2) AS avg_political_stability,
    SUM(CASE WHEN risk_level = 'HIGH' THEN 1 ELSE 0 END) AS high_risk_count
FROM ANALYTICS_DEV_DB.STAGING.COUNTRY_RISK_INDEX
GROUP BY region, subregion
ORDER BY avg_composite_risk DESC;

-- ============================================================
-- SECTION 2: THREAT FEED GEOPOLITICAL CORRELATION
-- ============================================================

-- ---------------------------------------------------------------------------
-- EXERCISE 4: OSINT threat IP distribution by source and threat level
-- ---------------------------------------------------------------------------

SELECT
    source, threat_level,
    COUNT(*) AS ip_count,
    ROUND(COUNT(*) * 100.0 / SUM(COUNT(*)) OVER (), 2) AS pct_of_total
FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_IPS
GROUP BY source, threat_level
ORDER BY ip_count DESC;

-- ---------------------------------------------------------------------------
-- EXERCISE 5: CTE pipeline — OSINT IPs to threat actor attribution
-- ---------------------------------------------------------------------------

WITH known_bad_ips AS (
    SELECT ip_address, source AS feed_source, threat_level
    FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_IPS
),
attributed_ips AS (
    SELECT
        k.ip_address, k.feed_source, k.threat_level,
        t.threat_actor, t.threat_type, t.confidence_level,
        LEFT(t.description, 120) AS description_preview
    FROM known_bad_ips k
    INNER JOIN ANALYTICS_DEV_DB.STAGING.THREAT_INTEL t
        ON k.ip_address = t.ioc_value AND t.ioc_type = 'IP_ADDRESS'
)
SELECT * FROM attributed_ips
ORDER BY confidence_level DESC
LIMIT 20;

-- ---------------------------------------------------------------------------
-- EXERCISE 6: AI_CLASSIFY actor motivation + nation-state mapping
-- ---------------------------------------------------------------------------
-- Classify threat actor descriptions, then map actors to countries.

WITH actor_classification AS (
    SELECT
        ioc_id, threat_actor, description,
        SNOWFLAKE.CORTEX.AI_CLASSIFY(
            description,
            ['Nation-State', 'Cybercrime', 'Hacktivism', 'Unknown']
        ):"label"::STRING AS actor_category,
        SNOWFLAKE.CORTEX.AI_CLASSIFY(
            description,
            ['Nation-State', 'Cybercrime', 'Hacktivism', 'Unknown']
        ):"score"::FLOAT AS classification_confidence
    FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
    WHERE threat_actor IS NOT NULL AND threat_actor != 'Unknown'
    LIMIT 15  -- COST CONTROL
),
geo_context AS (
    SELECT
        ac.threat_actor, ac.actor_category, ac.classification_confidence,
        cr.country_name, cr.region, cr.composite_risk_score, cr.risk_level
    FROM actor_classification ac
    LEFT JOIN ANALYTICS_DEV_DB.STAGING.COUNTRY_RISK_INDEX cr
        ON cr.country_name = CASE ac.threat_actor
            WHEN 'APT28'        THEN 'Russia'
            WHEN 'APT29'        THEN 'Russia'
            WHEN 'Sandworm'     THEN 'Russia'
            WHEN 'Lazarus Group' THEN 'North Korea'
            WHEN 'FIN7'         THEN 'Russia'
            WHEN 'Cobalt Group' THEN 'Russia'
            WHEN 'BlackCat'     THEN 'Russia'
            ELSE NULL END
)
SELECT
    threat_actor, actor_category,
    ROUND(classification_confidence, 3) AS confidence,
    COALESCE(country_name, 'Unattributed') AS attributed_country,
    COALESCE(region, 'N/A') AS attributed_region,
    composite_risk_score, risk_level
FROM geo_context
ORDER BY classification_confidence DESC;

-- ============================================================
-- SECTION 3: REGIONAL THREAT LANDSCAPE
-- ============================================================

-- ---------------------------------------------------------------------------
-- EXERCISE 7: Threat type aggregation with confidence weighting
-- ---------------------------------------------------------------------------

SELECT
    threat_type,
    COUNT(*) AS indicator_count,
    ROUND(AVG(confidence), 2) AS avg_confidence,
    ROUND(SUM(confidence) / 100.0, 2) AS confidence_weighted_volume,
    MIN(first_seen) AS earliest_seen,
    MAX(last_seen) AS latest_seen
FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_INTEL
GROUP BY threat_type
ORDER BY confidence_weighted_volume DESC;

-- ---------------------------------------------------------------------------
-- EXERCISE 8: Time-series — weekly threat volume by type
-- ---------------------------------------------------------------------------

SELECT
    DATE_TRUNC('WEEK', first_seen) AS week_start,
    threat_type,
    COUNT(*) AS indicators_added,
    ROUND(AVG(confidence), 2) AS avg_confidence
FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_INTEL
WHERE first_seen IS NOT NULL
GROUP BY week_start, threat_type
ORDER BY week_start DESC, indicators_added DESC;

-- ---------------------------------------------------------------------------
-- EXERCISE 9: Source reliability ranking (confidence, recency, volume)
-- ---------------------------------------------------------------------------

WITH source_stats AS (
    SELECT
        source,
        COUNT(*) AS total_indicators,
        ROUND(AVG(confidence), 2) AS avg_confidence,
        MAX(last_seen) AS most_recent_observation,
        DATEDIFF('DAY', MAX(last_seen), CURRENT_TIMESTAMP()) AS days_since_update
    FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_INTEL
    GROUP BY source
)
SELECT
    source, total_indicators, avg_confidence,
    most_recent_observation, days_since_update,
    RANK() OVER (ORDER BY avg_confidence DESC) AS confidence_rank,
    RANK() OVER (ORDER BY days_since_update ASC) AS recency_rank,
    RANK() OVER (ORDER BY total_indicators DESC) AS volume_rank
FROM source_stats
ORDER BY avg_confidence DESC;

-- ============================================================
-- SECTION 4: AI-POWERED COUNTRY BRIEFINGS
-- ============================================================

-- ---------------------------------------------------------------------------
-- EXERCISE 10: SUMMARIZE risk assessments for top-10 countries
-- ---------------------------------------------------------------------------
-- NOTE: If AI_RISK_ASSESSMENT is NULL for all rows, this returns 0 rows.
-- As a fallback, we build a text summary from the numeric scores and
-- SUMMARIZE that instead.

WITH country_text AS (
    SELECT
        country_name, composite_risk_score, risk_level,
        'Country: ' || country_name || '. '
        || 'Region: ' || region || '/' || COALESCE(subregion, 'N/A') || '. '
        || 'Composite risk: ' || composite_risk_score::STRING || '. '
        || 'Cyber threat: ' || cyber_threat_score::STRING || '. '
        || 'Political stability: ' || political_stability_score::STRING || '. '
        || 'News sentiment: ' || news_sentiment_score::STRING || '. '
        || 'Risk level: ' || risk_level || '.'
            AS risk_text
    FROM ANALYTICS_DEV_DB.STAGING.COUNTRY_RISK_INDEX
    ORDER BY composite_risk_score DESC
    LIMIT 10
)
SELECT
    country_name, composite_risk_score, risk_level,
    SNOWFLAKE.CORTEX.SUMMARIZE(risk_text) AS risk_summary
FROM country_text;  -- COST CONTROL: already limited to 10

-- ---------------------------------------------------------------------------
-- EXERCISE 11: AI_COMPLETE country threat briefing
-- ---------------------------------------------------------------------------
-- Combine risk scores + threat actor data into a full briefing.

WITH country_profile AS (
    SELECT country_name, region, subregion, composite_risk_score,
           cyber_threat_score, political_stability_score,
           news_sentiment_score, risk_level
    FROM ANALYTICS_DEV_DB.STAGING.COUNTRY_RISK_INDEX
    WHERE risk_level = 'HIGH'
    ORDER BY composite_risk_score DESC
    LIMIT 1
),
regional_actors AS (
    SELECT
        LISTAGG(DISTINCT threat_actor, ', ') WITHIN GROUP (ORDER BY threat_actor) AS active_actors,
        COUNT(DISTINCT ioc_id) AS total_iocs
    FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
    WHERE threat_actor IS NOT NULL AND threat_actor != 'Unknown'
)
SELECT
    cp.country_name, cp.composite_risk_score,
    SNOWFLAKE.CORTEX.AI_COMPLETE(
        'llama3.1-8b',
        'You are a senior geopolitical threat analyst. Write a 5-sentence '
        || 'threat briefing for ' || cp.country_name || '. '
        || 'Scores: Composite=' || cp.composite_risk_score::STRING
        || ', Cyber=' || cp.cyber_threat_score::STRING
        || ', Political Stability=' || cp.political_stability_score::STRING
        || ', Sentiment=' || cp.news_sentiment_score::STRING
        || '. Region: ' || cp.region || '/' || cp.subregion
        || '. Active actors: ' || ra.active_actors
        || ' (' || ra.total_iocs::STRING || ' IOCs). '
        || 'Cover cyber posture, geopolitical drivers, monitoring priorities.'
    ) AS threat_briefing
FROM country_profile cp
CROSS JOIN regional_actors ra;

-- ---------------------------------------------------------------------------
-- EXERCISE 12: Comparative regional threat analysis
-- ---------------------------------------------------------------------------

WITH region_summary AS (
    SELECT
        region,
        COUNT(*) AS country_count,
        ROUND(AVG(composite_risk_score), 2) AS avg_risk,
        MAX(composite_risk_score) AS max_risk,
        SUM(CASE WHEN risk_level = 'HIGH' THEN 1 ELSE 0 END) AS high_risk_count
    FROM ANALYTICS_DEV_DB.STAGING.COUNTRY_RISK_INDEX
    GROUP BY region
    ORDER BY avg_risk DESC
    LIMIT 2
)
SELECT
    SNOWFLAKE.CORTEX.AI_COMPLETE(
        'llama3.1-8b',
        'Compare these two regions. Which poses greater cyber risk and why? '
        || '4-5 sentences. '
        || 'Region 1: ' || MAX(CASE WHEN rn = 1 THEN detail END)
        || ' Region 2: ' || MAX(CASE WHEN rn = 2 THEN detail END)
    ) AS comparative_assessment
FROM (
    SELECT
        ROW_NUMBER() OVER (ORDER BY avg_risk DESC) AS rn,
        region || ': ' || country_count::STRING || ' countries, avg_risk='
        || avg_risk::STRING || ', max_risk=' || max_risk::STRING
        || ', high_risk=' || high_risk_count::STRING AS detail
    FROM region_summary
) sub;

-- ============================================================
-- SECTION 5: EXECUTIVE GEOPOLITICAL DASHBOARD
-- ============================================================

-- ---------------------------------------------------------------------------
-- EXERCISE 13: Single-CTE executive summary query
-- ---------------------------------------------------------------------------

WITH top_risk AS (
    SELECT country_name, composite_risk_score
    FROM ANALYTICS_DEV_DB.STAGING.COUNTRY_RISK_INDEX
    ORDER BY composite_risk_score DESC LIMIT 5
),
ioc_stats AS (
    SELECT COUNT(DISTINCT ioc_id) AS total_iocs,
           COUNT(DISTINCT threat_actor) AS distinct_actors
    FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
),
feed_health AS (
    SELECT MAX(load_ts) AS latest_update,
           DATEDIFF('HOUR', MAX(load_ts), CURRENT_TIMESTAMP()) AS staleness_hours,
           COUNT(DISTINCT source) AS active_feeds
    FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_IPS
),
global_risk AS (
    SELECT ROUND(AVG(composite_risk_score), 2) AS avg_risk,
           SUM(CASE WHEN risk_level = 'HIGH' THEN 1 ELSE 0 END) AS high_risk_total
    FROM ANALYTICS_DEV_DB.STAGING.COUNTRY_RISK_INDEX
)
SELECT
    LISTAGG(tr.country_name, ', ') WITHIN GROUP (ORDER BY tr.composite_risk_score DESC) AS top_5_risk_countries,
    i.total_iocs, i.distinct_actors,
    f.active_feeds, f.staleness_hours,
    g.avg_risk, g.high_risk_total
FROM top_risk tr
CROSS JOIN ioc_stats i CROSS JOIN feed_health f CROSS JOIN global_risk g
GROUP BY i.total_iocs, i.distinct_actors,
         f.active_feeds, f.staleness_hours, g.avg_risk, g.high_risk_total;

-- ---------------------------------------------------------------------------
-- EXERCISE 14: Dashboard view — country risk + OSINT aggregates
-- ---------------------------------------------------------------------------

CREATE OR REPLACE VIEW ANALYTICS_DEV_DB.STAGING.vw_geopolitical_risk_dashboard AS
WITH country_base AS (
    SELECT country_name, iso_code, region, subregion, population,
           cyber_threat_score, political_stability_score, news_sentiment_score,
           composite_risk_score, risk_level, last_updated
    FROM ANALYTICS_DEV_DB.STAGING.COUNTRY_RISK_INDEX
),
feed_agg AS (
    SELECT COUNT(*) AS total_threat_ips, COUNT(DISTINCT source) AS feed_count
    FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_IPS
),
actor_agg AS (
    SELECT COUNT(DISTINCT threat_actor) AS tracked_actors,
           COUNT(DISTINCT ioc_id) AS total_iocs
    FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
    WHERE threat_actor IS NOT NULL AND threat_actor != 'Unknown'
)
SELECT
    cb.*, fa.total_threat_ips, fa.feed_count,
    aa.tracked_actors, aa.total_iocs
FROM country_base cb
CROSS JOIN feed_agg fa CROSS JOIN actor_agg aa;

-- ---------------------------------------------------------------------------
-- EXERCISE 15: AI-generated executive risk summary from dashboard
-- ---------------------------------------------------------------------------

WITH metrics AS (
    SELECT
        COUNT(DISTINCT country_name) AS countries,
        SUM(CASE WHEN risk_level = 'HIGH' THEN 1 ELSE 0 END) AS high_risk,
        ROUND(AVG(composite_risk_score), 2) AS avg_risk,
        MAX(composite_risk_score) AS max_risk,
        MAX(total_threat_ips) AS threat_ips,
        MAX(tracked_actors) AS actors
    FROM ANALYTICS_DEV_DB.STAGING.vw_geopolitical_risk_dashboard
)
SELECT
    SNOWFLAKE.CORTEX.AI_COMPLETE(
        'llama3.1-8b',
        'You are a CISO writing a one-paragraph board briefing on geopolitical '
        || 'cyber risk. Be concise and authoritative. '
        || 'Data: ' || countries::STRING || ' countries monitored, '
        || high_risk::STRING || ' HIGH risk, avg score ' || avg_risk::STRING
        || ' (max ' || max_risk::STRING || '), '
        || threat_ips::STRING || ' threat IPs tracked, '
        || actors::STRING || ' named actors. '
        || 'Provide posture assessment and top 3 recommendations.'
    ) AS executive_risk_summary
FROM metrics;

-- =============================================================================
-- CHECKPOINT: MODULE 3B COMPLETE
-- =============================================================================
-- KEY TAKEAWAYS:
-- 1. Always examine individual risk dimensions, not just composite scores.
-- 2. NTILE window functions create analyst-friendly tiers without hardcoded
--    thresholds.
-- 3. CTE pipelines (OSINT IPs → THREAT_INTEL → actor attribution) transform
--    raw IOCs into strategic intelligence.
-- 4. AI_CLASSIFY automates nation-state vs. cybercrime categorization.
-- 5. DATE_TRUNC time-series reveals trends point-in-time snapshots miss.
-- 6. Source reliability ranking (confidence × recency × volume) ensures
--    analysts prioritize the best feeds.
-- 7. AI_COMPLETE generates briefings, comparisons, and executive summaries.
-- 8. CREATE OR REPLACE VIEW bridges analyst SQL and executive BI dashboards.
-- 9. Always LIMIT AI function calls during training for cost control.
-- =============================================================================
