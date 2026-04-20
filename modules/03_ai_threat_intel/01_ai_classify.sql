-- =============================================================================
-- MODULE 3, LESSON 1: AI_CLASSIFY for Security Triage
-- =============================================================================
-- OBJECTIVE: Learn to use SNOWFLAKE.CORTEX.AI_CLASSIFY to automatically
-- categorize security events, reducing manual triage time and enabling
-- analysts to focus on genuine threats.
--
-- AI_CLASSIFY takes a text input and an array of candidate labels, then
-- returns a JSON object with the best-matching label and a confidence score.
-- Syntax: SNOWFLAKE.CORTEX.AI_CLASSIFY(text, array_of_labels)
--
-- COST NOTE: Every AI function call consumes Cortex credits. During training,
-- always use LIMIT to control costs. Remove LIMIT in production only after
-- validating results and estimating budget impact.
-- =============================================================================

USE ROLE ACCOUNTADMIN;
USE WAREHOUSE INGEST;
USE SCHEMA ANALYTICS_DEV_DB.STAGING;

-- ---------------------------------------------------------------------------
-- EXERCISE 1: Classify incident descriptions into triage categories
-- ---------------------------------------------------------------------------
-- We ask the model to assign each incident one of four triage buckets.
-- The returned JSON has keys "label" and "score" (confidence 0-1).

SELECT
    incident_id,
    severity,
    description,
    SNOWFLAKE.CORTEX.AI_CLASSIFY(
        description,
        ['Critical Security Event', 'Routine Alert', 'False Positive', 'Requires Investigation']
    ) AS ai_triage_result
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
LIMIT 10;  -- COST CONTROL: limit rows during training

-- ---------------------------------------------------------------------------
-- EXERCISE 2: Parse the JSON result to get label and confidence
-- ---------------------------------------------------------------------------
-- AI_CLASSIFY returns JSON. Use the : operator to extract fields.

SELECT
    incident_id,
    severity,
    LEFT(description, 80) AS description_preview,
    SNOWFLAKE.CORTEX.AI_CLASSIFY(
        description,
        ['Critical Security Event', 'Routine Alert', 'False Positive', 'Requires Investigation']
    ):"label"::STRING AS ai_triage_label,
    SNOWFLAKE.CORTEX.AI_CLASSIFY(
        description,
        ['Critical Security Event', 'Routine Alert', 'False Positive', 'Requires Investigation']
    ):"score"::FLOAT AS ai_confidence
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
LIMIT 10;  -- COST CONTROL: limit rows during training

-- ---------------------------------------------------------------------------
-- EXERCISE 3: Classify anomalies by urgency level
-- ---------------------------------------------------------------------------
-- Different table, different labels — same function.

SELECT
    anomaly_id,
    anomaly_type,
    risk_score,
    description,
    SNOWFLAKE.CORTEX.AI_CLASSIFY(
        description,
        ['Immediate Action Required', 'Monitor Closely', 'Low Priority', 'Informational']
    ):"label"::STRING AS urgency_label
FROM ANALYTICS_DEV_DB.STAGING.ANOMALIES
LIMIT 10;  -- COST CONTROL: limit rows during training

-- ---------------------------------------------------------------------------
-- EXERCISE 4: Auto-triage incoming threat intel by threat level
-- ---------------------------------------------------------------------------

SELECT
    ioc_id,
    ioc_type,
    threat_type,
    confidence_level,
    SNOWFLAKE.CORTEX.AI_CLASSIFY(
        description,
        ['Nation-State Threat', 'Cybercrime', 'Hacktivism', 'Insider Threat', 'Unknown']
    ):"label"::STRING AS ai_threat_category
FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
LIMIT 10;  -- COST CONTROL: limit rows during training

-- ---------------------------------------------------------------------------
-- EXERCISE 5: Compare AI classification with human-assigned severity
-- ---------------------------------------------------------------------------
-- This is how you validate AI triage against existing analyst decisions.
-- Look for disagreements — they reveal either AI errors or human errors.

WITH classified_incidents AS (
    SELECT
        incident_id,
        severity AS human_severity,
        incident_type,
        SNOWFLAKE.CORTEX.AI_CLASSIFY(
            description,
            ['Critical Security Event', 'Routine Alert', 'False Positive', 'Requires Investigation']
        ):"label"::STRING AS ai_triage_label
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    LIMIT 15  -- COST CONTROL: limit rows during training
)
SELECT
    incident_id,
    human_severity,
    incident_type,
    ai_triage_label,
    CASE
        WHEN human_severity = 'Critical' AND ai_triage_label != 'Critical Security Event'
            THEN 'REVIEW: AI disagrees with critical rating'
        WHEN human_severity = 'Low' AND ai_triage_label = 'Critical Security Event'
            THEN 'REVIEW: AI escalates low-severity incident'
        ELSE 'Agreement'
    END AS triage_comparison
FROM classified_incidents
ORDER BY triage_comparison DESC;

-- ---------------------------------------------------------------------------
-- EXERCISE 6: Smart triage pipeline — classify, filter, prioritize
-- ---------------------------------------------------------------------------
-- Real-world pattern: use CTEs to build a pipeline that classifies incidents,
-- then filters to only those needing attention, then ranks them.

WITH raw_triage AS (
    -- Step 1: Classify all incidents
    SELECT
        incident_id,
        incident_timestamp,
        severity,
        source_ip,
        description,
        SNOWFLAKE.CORTEX.AI_CLASSIFY(
            description,
            ['Critical Security Event', 'Routine Alert', 'False Positive', 'Requires Investigation']
        ) AS triage_json
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    LIMIT 20  -- COST CONTROL: limit rows during training
),
parsed_triage AS (
    -- Step 2: Parse the JSON and add a priority score
    SELECT
        incident_id,
        incident_timestamp,
        severity,
        source_ip,
        LEFT(description, 100) AS description_preview,
        triage_json:"label"::STRING AS ai_label,
        triage_json:"score"::FLOAT AS ai_confidence,
        CASE triage_json:"label"::STRING
            WHEN 'Critical Security Event'  THEN 1
            WHEN 'Requires Investigation'   THEN 2
            WHEN 'Routine Alert'            THEN 3
            WHEN 'False Positive'           THEN 4
        END AS priority_rank
    FROM raw_triage
),
actionable_items AS (
    -- Step 3: Filter out false positives and low-confidence results
    SELECT *
    FROM parsed_triage
    WHERE ai_label != 'False Positive'
      AND ai_confidence >= 0.5
)
-- Step 4: Present the analyst work queue, highest priority first
SELECT
    priority_rank,
    ai_label,
    ai_confidence,
    incident_id,
    severity,
    source_ip,
    description_preview
FROM actionable_items
ORDER BY priority_rank ASC, ai_confidence DESC;

-- =============================================================================
-- KEY TAKEAWAYS:
-- 1. AI_CLASSIFY returns JSON with "label" and "score" — always parse both.
-- 2. Compare AI results against human labels to build trust and find gaps.
-- 3. Build CTE pipelines: classify → parse → filter → prioritize.
-- 4. Always use LIMIT during development to manage Cortex credit costs.
-- 5. Confidence scores help you decide when to auto-triage vs. escalate.
-- =============================================================================
