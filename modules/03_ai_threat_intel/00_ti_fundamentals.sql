-- ============================================================
-- MODULE 3A: THREAT INTELLIGENCE FUNDAMENTALS
-- ============================================================
-- DURATION: 45 minutes
-- LEVEL: Intermediate
-- PREREQUISITES: Module 2 (SQL for Security), basic threat intel concepts
-- TABLES USED: THREAT_INTEL, OSINT_THREAT_INTEL, SECURITY_INCIDENTS, NETWORK_TRAFFIC
-- ============================================================
-- LEARNING OBJECTIVES:
--   1. Understand the intelligence lifecycle through SQL analysis
--   2. Classify IOC types and assess confidence scoring
--   3. Map threats to MITRE ATT&CK tactics using Cortex AI
--   4. Apply the Cyber Kill Chain model to incident data
--   5. Build Diamond Model relationships from security data
-- ============================================================

USE ROLE ACCOUNTADMIN;
USE WAREHOUSE INGEST;
USE SCHEMA ANALYTICS_DEV_DB.STAGING;

SET analysis_start = '2026-02-14'::TIMESTAMP;
SET analysis_end   = '2026-03-16'::TIMESTAMP;

-- =============================================================================
-- SECTION 1: THE INTELLIGENCE LIFECYCLE
-- =============================================================================
-- The threat intelligence lifecycle is a repeating loop:
--
--   1. DIRECTION    — What questions do we need answered?
--   2. COLLECTION   — Gather raw data from feeds, sensors, and partners.
--   3. PROCESSING   — Normalize, deduplicate, and enrich raw indicators.
--   4. ANALYSIS     — Turn processed data into actionable intelligence.
--   5. DISSEMINATION — Deliver findings to stakeholders who can act on them.
--
-- In this section we use SQL to assess the health of steps 2-3:
-- How fresh are our feeds? What are we collecting? How stale is our data?
-- =============================================================================

-- 1.1: Feed health check — source distribution, freshness, and confidence
-- Scenario: "How healthy are our OSINT feeds? Are they fresh and high-confidence?"
SELECT
    source,
    threat_type,
    COUNT(*)                                          AS indicator_count,
    MIN(first_seen)                                   AS earliest_indicator,
    MAX(last_seen)                                    AS latest_indicator,
    ROUND(AVG(DATEDIFF('day', first_seen, last_seen)), 1) AS avg_lifespan_days,
    ROUND(AVG(confidence::NUMBER), 1)                 AS avg_confidence
FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_INTEL
GROUP BY source, threat_type
ORDER BY indicator_count DESC;
-- INSTRUCTOR NOTE: A healthy feed shows recent latest_indicator dates and
-- a mix of threat types. Feeds going stale (large gaps) need investigation.

-- 1.2: Collection coverage — what indicator types are we ingesting?
-- Scenario: "Do we have blind spots in our collection? Are we skewed toward one type?"
SELECT
    indicator_type,
    COUNT(*)                                                          AS type_count,
    ROUND(COUNT(*) * 100.0 / SUM(COUNT(*)) OVER (), 1)               AS pct_of_total,
    COUNT(DISTINCT threat_type)                                       AS distinct_threat_types,
    ROUND(AVG(confidence::NUMBER), 1)                                 AS avg_confidence
FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_INTEL
GROUP BY indicator_type
ORDER BY type_count DESC;
-- INSTRUCTOR NOTE: If 90%+ of your indicators are one type (e.g., domains),
-- you have a collection gap. Diversified feeds cover more of the kill chain.

-- 1.3: Processing pipeline — categorize THREAT_INTEL records by freshness
-- Scenario: "How much of our internal intel is actionable vs stale?"
WITH intel_freshness AS (
    SELECT
        ioc_id,
        ioc_type,
        threat_actor,
        confidence_level,
        first_seen,
        last_seen,
        DATEDIFF('day', last_seen, CURRENT_DATE()) AS days_since_last_seen,
        CASE
            WHEN DATEDIFF('day', last_seen, CURRENT_DATE()) <= 30  THEN 'ACTIVE'
            WHEN DATEDIFF('day', last_seen, CURRENT_DATE()) <= 90  THEN 'AGING'
            ELSE 'STALE'
        END AS freshness_category
    FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
)
SELECT
    freshness_category,
    COUNT(*)                               AS ioc_count,
    COUNT(DISTINCT threat_actor)           AS unique_actors,
    ROUND(AVG(days_since_last_seen), 1)    AS avg_days_stale
FROM intel_freshness
GROUP BY freshness_category
ORDER BY
    CASE freshness_category
        WHEN 'ACTIVE' THEN 1
        WHEN 'AGING'  THEN 2
        WHEN 'STALE'  THEN 3
    END;
-- INSTRUCTOR NOTE: Stale IOCs clog detection systems with false positives.
-- A healthy program retires stale indicators and prioritizes fresh ones.

-- =============================================================================
-- SECTION 2: IOC TYPES & CONFIDENCE SCORING
-- =============================================================================
-- Indicators of Compromise (IOCs) are forensic artifacts: IP addresses, domains,
-- file hashes, URLs, and email addresses. Each has different detection value:
--   - IP_ADDRESS: Easy to rotate, short shelf life, high false-positive risk
--   - DOMAIN: Moderate lifespan, useful for C2 detection
--   - FILE_HASH: High fidelity, long shelf life, but easy to mutate
--   - URL: Specific but fragile — paths change frequently
--   - EMAIL: Useful for phishing attribution
--
-- Confidence scoring tells you how much to trust an IOC.
-- =============================================================================

-- 2.1: IOC taxonomy — distribution, confidence, and threat actor coverage
-- Scenario: "What does our internal IOC inventory look like?"
SELECT
    ioc_type,
    COUNT(*)                               AS ioc_count,
    COUNT(DISTINCT threat_actor)           AS unique_threat_actors,
    SUM(CASE WHEN confidence_level = 'HIGH' THEN 1 ELSE 0 END)   AS high_confidence,
    SUM(CASE WHEN confidence_level = 'MEDIUM' THEN 1 ELSE 0 END) AS medium_confidence,
    SUM(CASE WHEN confidence_level = 'LOW' THEN 1 ELSE 0 END)    AS low_confidence
FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
GROUP BY ioc_type
ORDER BY ioc_count DESC;

-- 2.2: Confidence distribution — cross-tab of confidence vs IOC type
-- Scenario: "Where are our confidence gaps? Which IOC types lack high-confidence data?"
SELECT
    confidence_level,
    COUNT(CASE WHEN ioc_type = 'IP_ADDRESS' THEN 1 END) AS ip_address,
    COUNT(CASE WHEN ioc_type = 'DOMAIN'     THEN 1 END) AS domain,
    COUNT(CASE WHEN ioc_type = 'FILE_HASH'  THEN 1 END) AS file_hash,
    COUNT(CASE WHEN ioc_type = 'URL'        THEN 1 END) AS url,
    COUNT(CASE WHEN ioc_type = 'EMAIL'      THEN 1 END) AS email,
    COUNT(*)                                             AS total
FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
GROUP BY confidence_level
ORDER BY
    CASE confidence_level
        WHEN 'HIGH'   THEN 1
        WHEN 'MEDIUM' THEN 2
        WHEN 'LOW'    THEN 3
    END;

-- 2.3: High-confidence actionable IOCs — do any appear in our network traffic?
-- Scenario: "Which high-confidence IOCs are actively hitting our environment?"
WITH high_conf_ips AS (
    SELECT
        ioc_id,
        ioc_value,
        threat_actor,
        threat_type,
        confidence_level
    FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
    WHERE confidence_level = 'HIGH'
      AND ioc_type = 'IP_ADDRESS'
      AND last_seen >= DATEADD('day', -90, CURRENT_DATE())
)
SELECT
    hci.ioc_value          AS threat_ip,
    hci.threat_actor,
    hci.threat_type,
    nt.source_ip,
    nt.destination_ip,
    nt.destination_port,
    nt.action,
    nt.event_timestamp
FROM high_conf_ips hci
LEFT JOIN ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC nt
    ON hci.ioc_value = nt.source_ip
    OR hci.ioc_value = nt.destination_ip
WHERE nt.event_timestamp BETWEEN $analysis_start AND $analysis_end
   OR nt.event_timestamp IS NULL
ORDER BY nt.event_timestamp DESC NULLS LAST
LIMIT 25;
-- INSTRUCTOR NOTE: If this returns no traffic matches, that is actually good news —
-- it means known-bad IPs are not active in our environment. In production, OSINT IPs
-- tend to be external (e.g., 185.x.x.x) while internal traffic uses 10.x.x.x ranges,
-- so zero overlap is common. The query pattern is what matters here.

-- =============================================================================
-- SECTION 3: MITRE ATT&CK MAPPING
-- =============================================================================
-- MITRE ATT&CK is a knowledge base of adversary tactics, techniques, and procedures
-- (TTPs). The framework defines 14 tactics (the "why" of an attack):
--
--   Reconnaissance → Initial Access → Execution → Persistence →
--   Privilege Escalation → Defense Evasion → Credential Access →
--   Discovery → Lateral Movement → Collection → Command and Control →
--   Exfiltration → Impact
--
-- Mapping threats to ATT&CK tactics tells you WHERE in the attack chain
-- your defenses are being tested. Gaps in coverage = blind spots.
--
-- COST NOTE: AI_CLASSIFY calls consume Cortex credits. Use LIMIT during training.
-- =============================================================================

-- 3.1: Map threat intel descriptions to ATT&CK tactics using AI_CLASSIFY
-- Scenario: "Which ATT&CK tactics do our threat intel indicators relate to?"
SELECT
    ioc_id,
    ioc_type,
    threat_actor,
    LEFT(description, 80)                                  AS description_preview,
    SNOWFLAKE.CORTEX.AI_CLASSIFY(
        description,
        ['Reconnaissance', 'Initial Access', 'Execution', 'Persistence',
         'Privilege Escalation', 'Defense Evasion', 'Credential Access',
         'Discovery', 'Lateral Movement', 'Collection',
         'Command and Control', 'Exfiltration', 'Impact']
    ):"label"::STRING                                      AS attack_tactic,
    ROUND(SNOWFLAKE.CORTEX.AI_CLASSIFY(
        description,
        ['Reconnaissance', 'Initial Access', 'Execution', 'Persistence',
         'Privilege Escalation', 'Defense Evasion', 'Credential Access',
         'Discovery', 'Lateral Movement', 'Collection',
         'Command and Control', 'Exfiltration', 'Impact']
    ):"score"::FLOAT, 3)                                   AS tactic_confidence
FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
LIMIT 15;  -- COST CONTROL: limit rows during training

-- 3.2: Aggregate the classified results — tactic heatmap
-- Scenario: "Which ATT&CK tactics appear most in our threat data?"
WITH mapped_intel AS (
    SELECT
        ioc_id,
        threat_actor,
        confidence_level,
        SNOWFLAKE.CORTEX.AI_CLASSIFY(
            description,
            ['Reconnaissance', 'Initial Access', 'Execution', 'Persistence',
             'Privilege Escalation', 'Defense Evasion', 'Credential Access',
             'Discovery', 'Lateral Movement', 'Collection',
             'Command and Control', 'Exfiltration', 'Impact']
        ):"label"::STRING AS attack_tactic,
        SNOWFLAKE.CORTEX.AI_CLASSIFY(
            description,
            ['Reconnaissance', 'Initial Access', 'Execution', 'Persistence',
             'Privilege Escalation', 'Defense Evasion', 'Credential Access',
             'Discovery', 'Lateral Movement', 'Collection',
             'Command and Control', 'Exfiltration', 'Impact']
        ):"score"::FLOAT AS tactic_confidence
    FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
    LIMIT 30  -- COST CONTROL: limit rows during training
)
SELECT
    attack_tactic,
    COUNT(*)                                                        AS ioc_count,
    ROUND(AVG(tactic_confidence), 3)                                AS avg_ai_confidence,
    COUNT(DISTINCT threat_actor)                                    AS distinct_actors,
    SUM(CASE WHEN confidence_level = 'HIGH' THEN 1 ELSE 0 END)     AS high_conf_iocs
FROM mapped_intel
GROUP BY attack_tactic
ORDER BY ioc_count DESC;
-- INSTRUCTOR NOTE: Tactics with high ioc_count but low avg_ai_confidence
-- may need human review — the AI is uncertain about the classification.

-- 3.3: Which ATT&CK tactics are actually manifesting in our incidents?
-- Scenario: "Map real incidents to ATT&CK — where are we getting hit?"
WITH incident_tactics AS (
    SELECT
        incident_id,
        incident_type,
        severity,
        SNOWFLAKE.CORTEX.AI_CLASSIFY(
            description,
            ['Reconnaissance', 'Initial Access', 'Execution', 'Persistence',
             'Privilege Escalation', 'Defense Evasion', 'Credential Access',
             'Discovery', 'Lateral Movement', 'Collection',
             'Command and Control', 'Exfiltration', 'Impact']
        ):"label"::STRING AS attack_tactic
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    WHERE incident_timestamp BETWEEN $analysis_start AND $analysis_end
    LIMIT 20  -- COST CONTROL: limit rows during training
)
SELECT
    attack_tactic,
    COUNT(*)                                                          AS incident_count,
    SUM(CASE WHEN severity = 'CRITICAL' THEN 1 ELSE 0 END)           AS critical_count,
    SUM(CASE WHEN severity = 'HIGH'     THEN 1 ELSE 0 END)           AS high_count,
    SUM(CASE WHEN severity = 'MEDIUM'   THEN 1 ELSE 0 END)           AS medium_count,
    SUM(CASE WHEN severity = 'LOW'      THEN 1 ELSE 0 END)           AS low_count
FROM incident_tactics
GROUP BY attack_tactic
ORDER BY critical_count DESC, incident_count DESC;

-- =============================================================================
-- SECTION 4: CYBER KILL CHAIN ANALYSIS
-- =============================================================================
-- The Lockheed Martin Cyber Kill Chain models attacks as a 7-phase sequence:
--
--   1. Reconnaissance      — Attacker researches the target
--   2. Weaponization       — Attacker builds a deliverable payload
--   3. Delivery            — Payload is transmitted (email, web, USB)
--   4. Exploitation        — Vulnerability is triggered
--   5. Installation        — Malware establishes persistence
--   6. Command and Control — Attacker gains remote access (C2)
--   7. Actions on Objectives — Attacker achieves their goal (exfil, destroy)
--
-- Key insight: if you can break ANY link in the chain, the attack fails.
-- Mapping incidents to kill chain phases shows where your defenses work
-- and where they don't.
-- =============================================================================

-- 4.1: Map incidents to kill chain phases using AI_CLASSIFY
-- Scenario: "Where in the kill chain are our incidents occurring?"
SELECT
    incident_id,
    incident_type,
    severity,
    LEFT(description, 80)                                  AS description_preview,
    SNOWFLAKE.CORTEX.AI_CLASSIFY(
        description,
        ['Reconnaissance', 'Weaponization', 'Delivery', 'Exploitation',
         'Installation', 'Command and Control', 'Actions on Objectives']
    ):"label"::STRING                                      AS kill_chain_phase,
    ROUND(SNOWFLAKE.CORTEX.AI_CLASSIFY(
        description,
        ['Reconnaissance', 'Weaponization', 'Delivery', 'Exploitation',
         'Installation', 'Command and Control', 'Actions on Objectives']
    ):"score"::FLOAT, 3)                                   AS phase_confidence
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
WHERE incident_timestamp BETWEEN $analysis_start AND $analysis_end
LIMIT 20;  -- COST CONTROL: limit rows during training

-- 4.2: Kill chain coverage with severity breakdown
-- Scenario: "Which phases see the most critical incidents? Where do we detect late?"
WITH kill_chain_mapped AS (
    SELECT
        incident_id,
        incident_type,
        severity,
        affected_asset,
        incident_timestamp,
        SNOWFLAKE.CORTEX.AI_CLASSIFY(
            description,
            ['Reconnaissance', 'Weaponization', 'Delivery', 'Exploitation',
             'Installation', 'Command and Control', 'Actions on Objectives']
        ):"label"::STRING AS kill_chain_phase
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    WHERE incident_timestamp BETWEEN $analysis_start AND $analysis_end
    LIMIT 25  -- COST CONTROL: limit rows during training
)
SELECT
    kill_chain_phase,
    COUNT(*)                                                          AS total_incidents,
    SUM(CASE WHEN severity = 'CRITICAL' THEN 1 ELSE 0 END)           AS critical,
    SUM(CASE WHEN severity = 'HIGH'     THEN 1 ELSE 0 END)           AS high,
    SUM(CASE WHEN severity = 'MEDIUM'   THEN 1 ELSE 0 END)           AS medium,
    SUM(CASE WHEN severity = 'LOW'      THEN 1 ELSE 0 END)           AS low,
    COUNT(DISTINCT affected_asset)                                    AS unique_assets_hit
FROM kill_chain_mapped
GROUP BY kill_chain_phase
ORDER BY
    CASE kill_chain_phase
        WHEN 'Reconnaissance'         THEN 1
        WHEN 'Weaponization'          THEN 2
        WHEN 'Delivery'               THEN 3
        WHEN 'Exploitation'           THEN 4
        WHEN 'Installation'           THEN 5
        WHEN 'Command and Control'    THEN 6
        WHEN 'Actions on Objectives'  THEN 7
    END;
-- INSTRUCTOR NOTE: If most detections happen at phase 6-7 (C2 / Actions on Objectives),
-- your early-stage defenses (email gateway, WAF, endpoint) may need hardening.

-- 4.3: Kill chain progression — find assets hit across multiple phases
-- Scenario: "Which assets show activity in multiple kill chain phases? (potential active campaigns)"
WITH kill_chain_by_asset AS (
    SELECT
        incident_id,
        affected_asset,
        incident_timestamp,
        severity,
        SNOWFLAKE.CORTEX.AI_CLASSIFY(
            description,
            ['Reconnaissance', 'Weaponization', 'Delivery', 'Exploitation',
             'Installation', 'Command and Control', 'Actions on Objectives']
        ):"label"::STRING AS kill_chain_phase
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    WHERE incident_timestamp BETWEEN $analysis_start AND $analysis_end
    LIMIT 30  -- COST CONTROL: limit rows during training
),
asset_phase_summary AS (
    SELECT
        affected_asset,
        COUNT(DISTINCT kill_chain_phase)    AS distinct_phases,
        COUNT(*)                            AS total_incidents,
        MIN(incident_timestamp)             AS first_incident,
        MAX(incident_timestamp)             AS last_incident,
        LISTAGG(DISTINCT kill_chain_phase, ' → ') WITHIN GROUP (ORDER BY incident_timestamp)
                                            AS phase_progression
    FROM kill_chain_by_asset
    GROUP BY affected_asset
)
SELECT
    affected_asset,
    distinct_phases,
    total_incidents,
    first_incident,
    last_incident,
    DATEDIFF('hour', first_incident, last_incident) AS campaign_duration_hours,
    phase_progression
FROM asset_phase_summary
WHERE distinct_phases >= 2
ORDER BY distinct_phases DESC, total_incidents DESC;
-- INSTRUCTOR NOTE: Assets appearing in 3+ phases are high-priority for investigation.
-- The phase_progression column shows the attack narrative for that asset.

-- =============================================================================
-- SECTION 5: DIAMOND MODEL RELATIONSHIPS
-- =============================================================================
-- The Diamond Model of Intrusion Analysis connects four core features:
--
--       ADVERSARY (who)
--          |
--   CAPABILITY ------- INFRASTRUCTURE
--    (how)      \         (where)
--                \
--              VICTIM (target)
--
-- By building these relationships in SQL, you can pivot across any vertex:
-- "Given this adversary, what infrastructure do they use?"
-- "Given this infrastructure, what victims were targeted?"
-- =============================================================================

-- 5.1: Adversary profiles — capabilities and infrastructure per threat actor
-- Scenario: "Build a dossier for each known threat actor."
SELECT
    threat_actor,
    COUNT(*)                                               AS total_iocs,
    ARRAY_AGG(DISTINCT ioc_type) WITHIN GROUP (ORDER BY ioc_type)
                                                           AS ioc_types_used,
    ARRAY_AGG(DISTINCT threat_type) WITHIN GROUP (ORDER BY threat_type)
                                                           AS threat_types,
    SUM(CASE WHEN confidence_level = 'HIGH' THEN 1 ELSE 0 END) AS high_conf_iocs,
    MIN(first_seen)                                        AS earliest_activity,
    MAX(last_seen)                                         AS latest_activity,
    DATEDIFF('day', MIN(first_seen), MAX(last_seen))       AS active_days
FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
WHERE threat_actor != 'Unknown'
GROUP BY threat_actor
ORDER BY total_iocs DESC;

-- 5.2: Infrastructure mapping — do any threat actor IPs/domains appear in our traffic?
-- Scenario: "Is known adversary infrastructure communicating with our network?"
WITH threat_infrastructure AS (
    SELECT
        ioc_id,
        ioc_value,
        ioc_type,
        threat_actor,
        threat_type,
        confidence_level
    FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
    WHERE ioc_type IN ('IP_ADDRESS', 'DOMAIN')
)
SELECT
    ti.threat_actor,
    ti.ioc_type,
    ti.ioc_value          AS adversary_infrastructure,
    ti.confidence_level,
    nt.source_ip,
    nt.destination_ip,
    nt.destination_port,
    nt.action,
    nt.event_timestamp
FROM threat_infrastructure ti
LEFT JOIN ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC nt
    ON ti.ioc_value = nt.destination_ip
    OR ti.ioc_value = nt.source_ip
WHERE (nt.event_timestamp BETWEEN $analysis_start AND $analysis_end
       OR nt.event_timestamp IS NULL)
ORDER BY nt.event_timestamp DESC NULLS LAST
LIMIT 25;
-- INSTRUCTOR NOTE: As with Section 2.3, zero traffic matches is expected
-- when OSINT IPs are external and network traffic is internal-only.
-- The analytical pattern — pivot from adversary to infrastructure to traffic —
-- is the skill being taught here.

-- 5.3: Full Diamond Model — adversary → capability → infrastructure → victim
-- Scenario: "Build the complete Diamond Model linking threat actors to affected assets."
WITH adversary AS (
    -- Vertex 1: Who is the adversary and what do they do?
    SELECT
        threat_actor,
        ARRAY_AGG(DISTINCT threat_type) WITHIN GROUP (ORDER BY threat_type)
                                        AS capabilities,
        COUNT(DISTINCT ioc_id)          AS total_iocs
    FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
    WHERE threat_actor != 'Unknown'
    GROUP BY threat_actor
),
infrastructure AS (
    -- Vertex 2: What infrastructure does each actor control?
    SELECT
        threat_actor,
        ioc_type,
        ioc_value,
        confidence_level
    FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
    WHERE ioc_type IN ('IP_ADDRESS', 'DOMAIN', 'URL')
      AND threat_actor != 'Unknown'
),
victim_incidents AS (
    -- Vertex 3: Which assets have been affected by incidents?
    SELECT
        incident_id,
        incident_type,
        severity,
        source_ip,
        affected_asset
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    WHERE incident_timestamp BETWEEN $analysis_start AND $analysis_end
      AND severity IN ('CRITICAL', 'HIGH')
),
diamond AS (
    -- Combine: adversary → infrastructure → victim (via IP overlap)
    SELECT
        a.threat_actor                   AS adversary,
        a.capabilities,
        i.ioc_type                       AS infra_type,
        i.ioc_value                      AS infra_indicator,
        i.confidence_level,
        v.affected_asset                 AS victim_asset,
        v.severity                       AS incident_severity,
        v.incident_type
    FROM adversary a
    INNER JOIN infrastructure i
        ON a.threat_actor = i.threat_actor
    LEFT JOIN victim_incidents v
        ON i.ioc_value = v.source_ip
)
SELECT
    adversary,
    capabilities,
    infra_type,
    infra_indicator,
    confidence_level,
    COALESCE(victim_asset, '(no match in incidents)') AS victim_asset,
    incident_severity,
    incident_type
FROM diamond
ORDER BY adversary, infra_type
LIMIT 30;
-- INSTRUCTOR NOTE: The Diamond Model is most powerful for pivoting:
-- "We found this IP in traffic → who owns it? → what else do they use? → who else was hit?"
-- Even when the LEFT JOIN returns no victim matches, the adversary-infrastructure
-- link is valuable intelligence on its own.

-- =============================================================================
-- CHECKPOINT: MODULE 3A SUMMARY
-- =============================================================================
-- After completing this module, you should be able to:
--
--   ✓ Explain the 5 phases of the intelligence lifecycle
--   ✓ Assess feed health and collection coverage using SQL aggregations
--   ✓ Categorize IOCs by type and evaluate confidence scoring
--   ✓ Use AI_CLASSIFY to map threats to MITRE ATT&CK tactics
--   ✓ Identify which ATT&CK tactics are manifesting in your environment
--   ✓ Map incidents to Cyber Kill Chain phases
--   ✓ Detect multi-phase campaigns using window functions and LISTAGG
--   ✓ Build Diamond Model relationships: adversary → capability → infrastructure → victim
--   ✓ Pivot across Diamond Model vertices for threat hunting
--
-- NEXT: Module 3, Lesson 1 (01_ai_classify.sql) — deep dive into AI_CLASSIFY
-- =============================================================================
