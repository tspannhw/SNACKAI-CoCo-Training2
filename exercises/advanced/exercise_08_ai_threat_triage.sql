-- =============================================================================
-- EXERCISE 8: AI-Powered Threat Triage (Advanced)
-- =============================================================================
-- OBJECTIVE:
--   Use Snowflake Cortex AI functions to automate incident triage.
--   You'll classify, extract, and generate recommendations using LLMs
--   directly in SQL — no external APIs or Python needed.
--
-- TABLES USED:
--   ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
--
-- AI FUNCTIONS USED:
--   SNOWFLAKE.CORTEX.AI_CLASSIFY  — categorize text into labels
--   SNOWFLAKE.CORTEX.AI_EXTRACT   — pull structured data from text
--   SNOWFLAKE.CORTEX.AI_COMPLETE  — generate free-form text (llama3.1-8b)
--
-- COST CONTROL:
--   ⚠️  EVERY query using AI functions MUST include a LIMIT clause.
--   AI functions consume Cortex credits per call. During training,
--   LIMIT 10 keeps costs minimal while demonstrating the capability.
--
-- TIPS:
--   - AI functions operate row-by-row on text columns
--   - AI_CLASSIFY returns a label from a provided list
--   - AI_EXTRACT returns a JSON object with requested fields
--   - AI_COMPLETE takes a model name and prompt string
-- =============================================================================

USE ROLE ACCOUNTADMIN;
USE WAREHOUSE INGEST;
USE DATABASE ANALYTICS_DEV_DB;
USE SCHEMA STAGING;


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 1: Use AI_CLASSIFY to auto-categorize incident descriptions.
-- HINT: SNOWFLAKE.CORTEX.AI_CLASSIFY(
--           description,
--           ['Malware', 'Phishing', 'Data Exfiltration', 'Unauthorized Access',
--            'Denial of Service', 'Insider Threat', 'Misconfiguration']
--       )
--       Show: incident_id, description, ai_category (from AI_CLASSIFY),
--             severity (original human-assigned).
--       ⚠️  LIMIT 10 — cost control!
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 2: Use AI_EXTRACT to pull IOCs from incident descriptions.
-- HINT: SNOWFLAKE.CORTEX.AI_EXTRACT(
--           description,
--           ['ip_address', 'domain', 'file_hash', 'email_address', 'cve_id']
--       )
--       The result is a JSON object. Use ::VARIANT or parse with GET().
--       Show: incident_id, description (truncated), extracted IOCs.
--       ⚠️  LIMIT 10 — cost control!
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 3: Use AI_COMPLETE to generate response recommendations.
-- HINT: Build a prompt for each incident:
--       'Given this security incident: ' || description
--       || '. Severity: ' || severity
--       || '. Provide 3 specific response actions in bullet points.'
--       Use model 'llama3.1-8b'.
--       Filter to CRITICAL severity only, then LIMIT 5.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 4: Build a full triage pipeline — classify → extract → recommend.
-- HINT: Chain 3 CTEs:
--   CTE 1 (classified): AI_CLASSIFY on top 10 CRITICAL/HIGH incidents
--   CTE 2 (extracted):  AI_EXTRACT IOCs from the classified set
--   CTE 3 (recommended): AI_COMPLETE response recommendations
--   Final SELECT: combine all AI outputs into one row per incident.
--   ⚠️  Start from a small base set (LIMIT 5) to control costs.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 5: Compare AI triage with human-assigned severity.
-- HINT: Use AI_CLASSIFY to predict severity level from the description:
--       AI_CLASSIFY(description, ['CRITICAL','HIGH','MEDIUM','LOW'])
--       Then compare to the actual severity column.
--       Show: incident_id, actual severity, AI-predicted severity,
--             CASE WHEN they match THEN 'MATCH' ELSE 'MISMATCH' END.
--       Calculate overall accuracy: COUNT(matches) / COUNT(*).
--       ⚠️  LIMIT 10 — cost control!
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- =============================================================================
-- END OF EXERCISE 8
-- When finished, check your answers against:
--   exercises/answer_keys/answers_07_through_09.sql
-- =============================================================================
