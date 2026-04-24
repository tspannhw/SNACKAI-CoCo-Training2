-- =============================================================================
-- MODULE 3, LESSON 4: AI_COMPLETE for Threat Narrative Generation
-- =============================================================================
-- OBJECTIVE: Learn to use SNOWFLAKE.CORTEX.AI_COMPLETE to generate custom
-- threat narratives, response playbooks, executive explanations, and risk
-- assessments from structured security data.
--
-- AI_COMPLETE is the most flexible Cortex AI function. You provide a model
-- name and a prompt string; the LLM generates a free-form text response.
-- Syntax: SNOWFLAKE.CORTEX.AI_COMPLETE(model_name, prompt)
--
-- We use 'llama3.1-8b' which is confirmed available on this account.
--
-- COST NOTE: AI_COMPLETE costs scale with prompt length and output tokens.
-- Always use LIMIT during training. Keep prompts concise but specific.
-- =============================================================================

USE ROLE ACCOUNTADMIN;
USE WAREHOUSE INGEST;
USE SCHEMA ANALYTICS_DEV_DB.STAGING;

-- ---------------------------------------------------------------------------
-- EXERCISE 1: Generate threat narratives from structured incident data
-- ---------------------------------------------------------------------------
-- Turn dry structured fields into a readable narrative an analyst can act on.

SELECT
    incident_id,
    severity,
    SNOWFLAKE.CORTEX.AI_COMPLETE(
        'llama3.1-8b',
        'Write a concise 3-sentence threat narrative for a security incident. '
        || 'Type: ' || incident_type
        || '. Severity: ' || severity
        || '. Source IP: ' || source_ip
        || '. Destination IP: ' || destination_ip
        || '. Description: ' || description
    ) AS threat_narrative
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
LIMIT 5;  -- COST CONTROL: limit rows during training

-- ---------------------------------------------------------------------------
-- EXERCISE 2: Generate recommended response playbooks
-- ---------------------------------------------------------------------------
-- Given an incident type, ask the LLM to produce step-by-step response
-- actions. This accelerates junior analyst response times.

SELECT
    incident_id,
    incident_type,
    severity,
    SNOWFLAKE.CORTEX.AI_COMPLETE(
        'llama3.1-8b',
        'You are a senior SOC analyst. Provide a 5-step incident response '
        || 'playbook for the following security incident. Be specific and actionable. '
        || 'Incident type: ' || incident_type
        || '. Severity: ' || severity
        || '. Description: ' || description
    ) AS response_playbook
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
WHERE severity IN ('CRITICAL', 'HIGH')
LIMIT 3;  -- COST CONTROL: limit rows during training

-- ---------------------------------------------------------------------------
-- EXERCISE 3: Executive-friendly explanations of technical incidents
-- ---------------------------------------------------------------------------
-- Translate technical jargon into language a CISO or board member can
-- understand. This is a daily task for security teams.

SELECT
    incident_id,
    severity,
    SNOWFLAKE.CORTEX.AI_COMPLETE(
        'llama3.1-8b',
        'Explain this security incident to a non-technical executive in 2-3 '
        || 'sentences. Avoid jargon. Focus on business impact and risk. '
        || 'Incident: ' || description
        || CASE
            WHEN investigation_notes IS NOT NULL
            THEN '. Investigation findings: ' || investigation_notes
            ELSE ''
           END
    ) AS executive_explanation
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
WHERE severity = 'CRITICAL'
LIMIT 3;  -- COST CONTROL: limit rows during training

-- ---------------------------------------------------------------------------
-- EXERCISE 4: Build a threat advisory from IOC data
-- ---------------------------------------------------------------------------
-- Generate a formatted intelligence report from raw threat intel records.
-- This is the kind of output you would distribute to partner organizations.

SELECT
    ioc_id,
    ioc_type,
    ioc_value,
    SNOWFLAKE.CORTEX.AI_COMPLETE(
        'llama3.1-8b',
        'Generate a threat advisory bulletin in the following format: '
        || 'THREAT ADVISORY — Subject line, Threat Level, IOC Details, '
        || 'Recommended Actions. Use this data: '
        || 'IOC Type: ' || ioc_type
        || '. IOC Value: ' || ioc_value
        || '. Threat Type: ' || threat_type
        || '. Threat Actor: ' || COALESCE(threat_actor, 'Unknown')
        || '. Confidence: ' || confidence_level::STRING
        || '. Description: ' || description
    ) AS threat_advisory
FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
WHERE confidence_level >= 70
LIMIT 3;  -- COST CONTROL: limit rows during training

-- ---------------------------------------------------------------------------
-- EXERCISE 5: Correlation narratives — linking incidents to anomalies
-- ---------------------------------------------------------------------------
-- Join incidents with anomalies and ask the LLM to explain the connection.
-- This is a powerful pattern for automated correlation analysis.

WITH incident_anomaly_pairs AS (
    SELECT
        i.incident_id,
        i.incident_type,
        i.severity AS incident_severity,
        i.description AS incident_desc,
        a.anomaly_id,
        a.anomaly_type,
        a.risk_score,
        a.description AS anomaly_desc
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS i
    CROSS JOIN ANALYTICS_DEV_DB.STAGING.ANOMALIES a
    WHERE i.severity IN ('CRITICAL', 'HIGH')
      AND a.risk_score >= 70
    LIMIT 5  -- COST CONTROL: limit pairs during training
)
SELECT
    incident_id,
    anomaly_id,
    SNOWFLAKE.CORTEX.AI_COMPLETE(
        'llama3.1-8b',
        'Analyze the potential correlation between this security incident '
        || 'and this anomaly. Explain in 3-4 sentences whether they could be '
        || 'related and what the combined risk implies. '
        || 'INCIDENT [' || incident_severity || ']: ' || incident_desc
        || ' ANOMALY [risk=' || risk_score::STRING || ']: ' || anomaly_desc
    ) AS correlation_narrative
FROM incident_anomaly_pairs;

-- ---------------------------------------------------------------------------
-- EXERCISE 6: Asset risk assessment based on vulnerabilities and incidents
-- ---------------------------------------------------------------------------
-- Combine vulnerability data and incident history to generate a risk
-- assessment for specific assets (identified by destination IP).

WITH asset_vulns AS (
    SELECT
        v.cve_id,
        v.vulnerability_name,
        v.severity,
        v.cvss_score,
        v.attack_vector,
        v.exploit_available
    FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES v
    WHERE v.cvss_score >= 7.0
    LIMIT 10  -- COST CONTROL: limit rows during training
),
asset_context AS (
    SELECT
        LISTAGG(
            cve_id || ' - ' || vulnerability_name
            || ' (CVSS: ' || cvss_score::STRING
            || ', Exploit: ' || exploit_available::STRING || ')',
            '; '
        ) WITHIN GROUP (ORDER BY cvss_score DESC) AS vuln_summary
    FROM asset_vulns
)
SELECT
    SNOWFLAKE.CORTEX.AI_COMPLETE(
        'llama3.1-8b',
        'You are a vulnerability management analyst. Generate a risk '
        || 'assessment report (5-7 sentences) based on these open '
        || 'vulnerabilities. Include overall risk rating, most critical '
        || 'issues, and top 3 recommended remediation priorities. '
        || 'Vulnerabilities: ' || vuln_summary
    ) AS risk_assessment
FROM asset_context
LIMIT 1;  -- COST CONTROL: single assessment during training

-- ---------------------------------------------------------------------------
-- EXERCISE 7: Prompt engineering — structured output with AI_COMPLETE
-- ---------------------------------------------------------------------------
-- Demonstrate how prompt design affects output quality. Use delimiters
-- and explicit format instructions for consistent, parseable results.

SELECT
    incident_id,
    SNOWFLAKE.CORTEX.AI_COMPLETE(
        'llama3.1-8b',
        'Analyze this security incident and respond in EXACTLY this format:\n'
        || 'SEVERITY_ASSESSMENT: [Critical/High/Medium/Low]\n'
        || 'ATTACK_STAGE: [Reconnaissance/Initial Access/Execution/Persistence/'
        || 'Lateral Movement/Exfiltration/Impact]\n'
        || 'RECOMMENDED_ACTION: [one sentence]\n'
        || 'CONFIDENCE: [High/Medium/Low]\n\n'
        || 'Incident data: ' || description
    ) AS structured_analysis
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
LIMIT 5;  -- COST CONTROL: limit rows during training

-- =============================================================================
-- KEY TAKEAWAYS:
-- 1. AI_COMPLETE is the most powerful Cortex function — it generates free-form
--    text from any prompt you design.
-- 2. Always specify the model: 'llama3.1-8b' is available on this account.
-- 3. Prompt engineering matters: be specific about format, length, and role.
-- 4. Use string concatenation (||) to inject row data into prompts.
-- 5. Powerful patterns: playbook generation, executive translation,
--    correlation analysis, risk assessments, and structured output.
-- 6. LIMIT everything during training — AI_COMPLETE is the most expensive
--    Cortex function due to output token generation.
-- 7. In production, wrap these in stored procedures or scheduled tasks
--    to automate intelligence generation.
-- =============================================================================
