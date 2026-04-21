-- =============================================================================
-- EXERCISE 10: Threat Intelligence Analyst Capstone (Advanced)
-- =============================================================================
-- OBJECTIVE:
--   You are the lead threat intelligence analyst preparing for the quarterly
--   board security review. The CISO needs: (1) a complete IOC enrichment
--   pipeline, (2) a MITRE ATT&CK coverage assessment, (3) an automated
--   OSINT briefing, (4) a detailed threat actor profile, and (5) an
--   executive intelligence assessment that synthesizes all data sources.
--   This capstone tests every TI skill you've learned today.
--
-- TABLES USED:
--   ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
--   ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_INTEL
--   ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_IPS
--   ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_URLS
--   ANALYTICS_DEV_DB.STAGING.OSINT_VULNERABILITIES
--   ANALYTICS_DEV_DB.STAGING.COUNTRY_RISK_INDEX
--   ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
--   ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
--
-- AI FUNCTIONS USED:
--   SNOWFLAKE.CORTEX.AI_CLASSIFY   — map text to categorical labels
--   SNOWFLAKE.CORTEX.SUMMARIZE     — condense text into a briefing
--   SNOWFLAKE.CORTEX.AI_COMPLETE   — generate narrative assessments
--
-- COST CONTROL:
--   ⚠️  EVERY query using AI functions MUST include a LIMIT clause.
--   LIMIT 10 keeps costs minimal while demonstrating the capability.
--
-- TIME: 30 minutes
-- DIFFICULTY: Advanced
--
-- TIPS:
--   - Minimal scaffolding — you build from scratch using hints only.
--   - Test each CTE before adding the next.
--   - Use COALESCE for NULLs from LEFT JOINs, LISTAGG for AI prompts.
-- =============================================================================

USE ROLE ACCOUNTADMIN;
USE WAREHOUSE INGEST;
USE DATABASE ANALYTICS_DEV_DB;
USE SCHEMA STAGING;


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 1: Full IOC Enrichment Pipeline
-- ─────────────────────────────────────────────────────────────────────────────
-- Build a 4-CTE pipeline: enrich every IOC in THREAT_INTEL with OSINT data,
-- then score completeness.
--
-- HINT: Start with THREAT_INTEL as your base, LEFT JOIN each OSINT source,
--       score completeness at the end.
--   CTE 1 — internal_iocs: core fields from ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
--   CTE 2 — osint_enrichment: LEFT JOIN ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_INTEL
--           ON IOC_VALUE = INDICATOR. Bring in CONFIDENCE, SOURCE, TAGS.
--   CTE 3 — ip_reputation: LEFT JOIN ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_IPS
--           ON IOC_VALUE = IP_ADDRESS. Bring in THREAT_LEVEL, SOURCE.
--   Final — enrichment_score = count of non-null enrichment fields using
--           IFF(field IS NOT NULL, 1, 0) + ... ORDER BY enrichment_score DESC.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 2: MITRE ATT&CK Coverage Matrix
-- ─────────────────────────────────────────────────────────────────────────────
-- Map incidents to ATT&CK tactics using AI_CLASSIFY, then build a coverage
-- matrix: tactic × severity with counts and gap identification.
--
-- HINT: Use AI_CLASSIFY with these 13 tactic labels, then conditional agg.
--   CTE 1 — classified_incidents:
--           SNOWFLAKE.CORTEX.AI_CLASSIFY(DESCRIPTION,
--               ['Reconnaissance', 'Resource Development', 'Initial Access',
--                'Execution', 'Persistence', 'Privilege Escalation',
--                'Defense Evasion', 'Credential Access', 'Discovery',
--                'Lateral Movement', 'Collection', 'Exfiltration',
--                'Command and Control']
--           )::'label'::VARCHAR AS mitre_tactic
--           FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
--           ⚠️  LIMIT 10!
--   CTE 2 — coverage_matrix: GROUP BY mitre_tactic, use COUNT_IF per severity
--           (Critical, High, Medium, Low). ORDER BY total_count DESC.
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 3: Automated Daily OSINT Briefing
-- ─────────────────────────────────────────────────────────────────────────────
-- Aggregate OSINT data from all 4 tables into one text block, then SUMMARIZE.
--
-- HINT: One stats CTE per OSINT table, cross join them, concatenate into a
--       briefing paragraph, then SNOWFLAKE.CORTEX.SUMMARIZE the result.
--   CTE 1 — threat_intel_stats: COUNT, DISTINCT types, LISTAGG threat types
--           FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_INTEL
--   CTE 2 — threat_ip_stats: COUNT, COUNT_IF high threat
--           FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_IPS
--   CTE 3 — vuln_stats: COUNT, ransomware-linked, severity levels
--           FROM ANALYTICS_DEV_DB.STAGING.OSINT_VULNERABILITIES
--   CTE 4 — url_stats: COUNT, LISTAGG threat types
--           FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_URLS
--   CTE 5 — combined_briefing: cross join all, build text paragraph
--   Final — SNOWFLAKE.CORTEX.SUMMARIZE(briefing_text) AS daily_briefing
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 4: Threat Actor Deep Profile
-- ─────────────────────────────────────────────────────────────────────────────
-- Profile a single threat actor and generate a narrative using AI_COMPLETE.
--
-- HINT: Aggregate THREAT_INTEL WHERE THREAT_ACTOR = 'APT29', concatenate
--       stats into a prompt for AI_COMPLETE.
--   CTE 1 — actor_iocs: FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
--           WHERE THREAT_ACTOR = 'APT29'. Aggregate: COUNT, LISTAGG IOC_TYPE,
--           LISTAGG THREAT_TYPE, AVG CONFIDENCE_LEVEL, MIN/MAX SEEN dates.
--   CTE 2 — osint_matches: LEFT JOIN ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_INTEL
--           ON IOC_VALUE = INDICATOR WHERE THREAT_ACTOR = 'APT29'. COUNT matches.
--   CTE 3 — actor_prompt: concatenate all stats into a prompt asking for
--           2 paragraphs on capabilities, TTPs, and defensive actions.
--   Final — SNOWFLAKE.CORTEX.AI_COMPLETE('llama3.1-8b', prompt) AS actor_profile
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- ─────────────────────────────────────────────────────────────────────────────
-- TASK 5: Executive Intelligence Assessment
-- ─────────────────────────────────────────────────────────────────────────────
-- Combine ALL data sources into a board-ready assessment using AI_COMPLETE.
--
-- HINT: Build 5 stats CTEs (one per domain), cross join, build prompt.
--   CTE 1 — incident_summary: FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
--           COUNT, COUNT_IF Critical/High, COUNT_IF Open, LISTAGG types.
--   CTE 2 — vuln_exposure: FROM ANALYTICS_DEV_DB.STAGING.OSINT_VULNERABILITIES
--           COUNT, ransomware-linked, critical CVEs, LISTAGG vendors.
--   CTE 3 — osint_coverage: FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_INTEL
--           COUNT indicators, DISTINCT sources, LISTAGG threat types.
--   CTE 4 — country_risk: FROM ANALYTICS_DEV_DB.STAGING.COUNTRY_RISK_INDEX
--           WHERE RISK_LEVEL = 'HIGH'. COUNT, LISTAGG top 5.
--   CTE 5 — network_posture: FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
--           COUNT events, COUNT_IF ACTION='BLOCK', block rate %, threat cats.
--   CTE 6 — exec_prompt: cross join all 5, build prompt for a non-technical
--           board audience: risk rating, key concerns, strategic actions.
--   Final — SNOWFLAKE.CORTEX.AI_COMPLETE('llama3.1-8b', prompt)
--           AS executive_assessment
-- ─────────────────────────────────────────────────────────────────────────────

-- YOUR ANSWER HERE


-- =============================================================================
-- END OF EXERCISE 10
-- =============================================================================
-- CONGRATULATIONS! You've completed the TI Analyst Capstone.
-- You built:
--   ✓ A full IOC enrichment pipeline across internal + OSINT sources
--   ✓ A MITRE ATT&CK coverage matrix using AI classification
--   ✓ An automated OSINT briefing using SUMMARIZE
--   ✓ A threat actor deep profile using AI_COMPLETE
--   ✓ A board-ready executive intelligence assessment
--
-- These are real-world TI analyst workflows — adapted for SQL-native
-- execution inside Snowflake. No external tools, APIs, or Python needed.
-- =============================================================================
