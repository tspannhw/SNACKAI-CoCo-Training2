-- =============================================================================
-- MODULE 3, LESSON 2: AI_EXTRACT for IOC Extraction
-- =============================================================================
-- OBJECTIVE: Learn to use SNOWFLAKE.CORTEX.AI_EXTRACT to pull structured
-- Indicators of Compromise (IOCs) from unstructured text fields — incident
-- descriptions, investigation notes, and threat intel reports.
--
-- AI_EXTRACT takes a text input and an array of entity labels to extract.
-- It returns a JSON object mapping each label to the extracted value(s).
-- Syntax: SNOWFLAKE.CORTEX.AI_EXTRACT(text, array_of_labels)
--
-- COST NOTE: AI_EXTRACT calls consume Cortex credits per row. Always use
-- LIMIT during training to avoid unexpected costs.
-- =============================================================================

USE ROLE ACCOUNTADMIN;
USE WAREHOUSE INGEST;
USE SCHEMA ANALYTICS_DEV_DB.STAGING;

-- ---------------------------------------------------------------------------
-- EXERCISE 1: Extract IP addresses and domains from incident descriptions
-- ---------------------------------------------------------------------------
-- Unstructured incident text often contains IOCs buried in prose.
-- AI_EXTRACT pulls them out without regex.

SELECT
    incident_id,
    LEFT(description, 100) AS description_preview,
    SNOWFLAKE.CORTEX.AI_EXTRACT(
        description,
        ['ip_address', 'domain', 'port_number']
    ) AS extracted_iocs
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
LIMIT 10;  -- COST CONTROL: limit rows during training

-- ---------------------------------------------------------------------------
-- EXERCISE 2: Extract CVE IDs from incident and vulnerability descriptions
-- ---------------------------------------------------------------------------
-- CVE references are critical for correlating incidents to known vulns.

SELECT
    incident_id,
    description,
    SNOWFLAKE.CORTEX.AI_EXTRACT(
        description,
        ['cve_id', 'software_name', 'vulnerability_type']
    ):"cve_id"::STRING AS extracted_cve
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
LIMIT 10;  -- COST CONTROL: limit rows during training

-- ---------------------------------------------------------------------------
-- EXERCISE 3: Extract threat actors and malware families from threat intel
-- ---------------------------------------------------------------------------
-- Threat intel descriptions often name APT groups and malware strains.

SELECT
    ioc_id,
    threat_type,
    LEFT(description, 100) AS description_preview,
    SNOWFLAKE.CORTEX.AI_EXTRACT(
        description,
        ['threat_actor', 'malware_family', 'attack_technique', 'target_sector']
    ) AS extracted_entities
FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
LIMIT 10;  -- COST CONTROL: limit rows during training

-- ---------------------------------------------------------------------------
-- EXERCISE 4: Extract affected systems from investigation notes
-- ---------------------------------------------------------------------------
-- Investigation notes contain rich detail about what was compromised.

SELECT
    incident_id,
    severity,
    LEFT(investigation_notes, 100) AS notes_preview,
    SNOWFLAKE.CORTEX.AI_EXTRACT(
        investigation_notes,
        ['affected_system', 'attack_vector', 'compromised_account', 'data_at_risk']
    ) AS extracted_details
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
WHERE investigation_notes IS NOT NULL
LIMIT 10;  -- COST CONTROL: limit rows during training

-- ---------------------------------------------------------------------------
-- EXERCISE 5: Parse extracted JSON into separate columns
-- ---------------------------------------------------------------------------
-- For reporting and joins, flatten the JSON into discrete columns.

SELECT
    incident_id,
    severity,
    SNOWFLAKE.CORTEX.AI_EXTRACT(
        description,
        ['ip_address', 'domain', 'cve_id', 'attack_technique']
    ):"ip_address"::STRING AS extracted_ip,
    SNOWFLAKE.CORTEX.AI_EXTRACT(
        description,
        ['ip_address', 'domain', 'cve_id', 'attack_technique']
    ):"domain"::STRING AS extracted_domain,
    SNOWFLAKE.CORTEX.AI_EXTRACT(
        description,
        ['ip_address', 'domain', 'cve_id', 'attack_technique']
    ):"cve_id"::STRING AS extracted_cve,
    SNOWFLAKE.CORTEX.AI_EXTRACT(
        description,
        ['ip_address', 'domain', 'cve_id', 'attack_technique']
    ):"attack_technique"::STRING AS extracted_technique
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
LIMIT 10;  -- COST CONTROL: limit rows during training

-- ---------------------------------------------------------------------------
-- EXERCISE 6: Extract → Structure → Cross-reference pipeline
-- ---------------------------------------------------------------------------
-- Real-world workflow: extract IOCs from incidents, then check them against
-- your known threat intel database. This is how you connect unstructured
-- reports to structured threat feeds.

WITH extracted_iocs AS (
    -- Step 1: Extract IOCs from incident descriptions
    SELECT
        incident_id,
        incident_timestamp,
        severity,
        SNOWFLAKE.CORTEX.AI_EXTRACT(
            description,
            ['ip_address', 'domain', 'cve_id']
        ) AS ioc_json
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    LIMIT 15  -- COST CONTROL: limit rows during training
),
structured_iocs AS (
    -- Step 2: Parse JSON into usable columns
    SELECT
        incident_id,
        incident_timestamp,
        severity,
        ioc_json:"ip_address"::STRING AS extracted_ip,
        ioc_json:"domain"::STRING AS extracted_domain,
        ioc_json:"cve_id"::STRING AS extracted_cve
    FROM extracted_iocs
),
ip_matches AS (
    -- Step 3: Cross-reference extracted IPs against known threat intel
    SELECT
        s.incident_id,
        s.incident_timestamp,
        s.severity,
        s.extracted_ip,
        t.threat_type,
        t.threat_actor,
        t.confidence_level AS threat_confidence
    FROM structured_iocs s
    LEFT JOIN ANALYTICS_DEV_DB.STAGING.THREAT_INTEL t
        ON s.extracted_ip = t.ioc_value
        AND t.ioc_type = 'ip'
    WHERE s.extracted_ip IS NOT NULL
)
-- Step 4: Show incidents that match known threats (high-value findings)
SELECT
    incident_id,
    incident_timestamp,
    severity,
    extracted_ip,
    COALESCE(threat_type, 'No known threat') AS threat_match,
    COALESCE(threat_actor, 'Unknown') AS threat_actor,
    COALESCE(threat_confidence, 0) AS threat_confidence
FROM ip_matches
ORDER BY threat_confidence DESC;

-- ---------------------------------------------------------------------------
-- EXERCISE 7: Parse unstructured OSINT into structured threat fields
-- ---------------------------------------------------------------------------
-- OSINT data is often messy. AI_EXTRACT imposes structure on free text.

WITH osint_parsed AS (
    SELECT
        ioc_id,
        ioc_value,
        description,
        SNOWFLAKE.CORTEX.AI_EXTRACT(
            description,
            ['threat_category', 'first_seen_date', 'geographic_origin', 'target_industry']
        ) AS parsed_fields
    FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_INTEL
    LIMIT 10  -- COST CONTROL: limit rows during training
)
SELECT
    ioc_id,
    ioc_value,
    parsed_fields:"threat_category"::STRING AS threat_category,
    parsed_fields:"first_seen_date"::STRING AS first_seen,
    parsed_fields:"geographic_origin"::STRING AS geo_origin,
    parsed_fields:"target_industry"::STRING AS target_industry
FROM osint_parsed;

-- =============================================================================
-- KEY TAKEAWAYS:
-- 1. AI_EXTRACT turns unstructured text into structured JSON — no regex needed.
-- 2. Choose label names that clearly describe what you want to find.
-- 3. Parse the returned JSON with :"key"::TYPE for clean reporting columns.
-- 4. Build extract → structure → cross-reference pipelines using CTEs.
-- 5. Cross-referencing extracted IOCs against threat feeds is a high-value
--    workflow that turns passive reports into actionable intelligence.
-- 6. Always use LIMIT during development to manage Cortex credit costs.
-- =============================================================================
