# Cybersecurity Analyst Training Program
## Snowflake + Cortex AI for Security Operations

---

# Agenda

| Time Block | Module | Focus |
|---|---|---|
| Morning 1 | Module 1: Platform Foundations | Snowflake navigation, Cortex Code CLI, data lake tour |
| Morning 2 | Module 2: SQL for Security | Queries, joins, CTEs, window functions, time-series, query plans |
| Lunch | -- | -- |
| Afternoon 1 | Module 3A: TI Fundamentals | Intelligence lifecycle, IOC taxonomy, MITRE ATT&CK, Kill Chain, Diamond Model |
| Afternoon 2 | Module 3B: Geopolitical Threat Intel | Country risk profiling, geo-enrichment, regional threat landscape |
| Afternoon 2 | Exercise 5B: TI Deep Dive | IOC inventory, OSINT overlap, risk ranking, TTP classification |
| Afternoon 3 | Module 3C: OSINT Analysis + AI Functions | Feed quality, URL analysis, vuln intel, AI_CLASSIFY/EXTRACT/SENTIMENT/COMPLETE |
| Afternoon 3 | Exercise 8: AI Threat Triage | AI triage pipeline (existing) |
| Afternoon 4 | Module 4 + 5: Dashboards & Value Demo | KPI views, executive metrics, ROI, hunt queries |
| Afternoon 4 | Exercise 10: TI Analyst Capstone | IOC enrichment, ATT&CK matrix, OSINT briefing, actor profiling, exec assessment |

---

# Module 1: Platform Foundations

## Learning Objectives
- Navigate Snowflake databases, schemas, and tables
- Use Cortex Code CLI for daily security work
- Understand the cybersecurity data lake schema

## Key Concepts
- **SHOW / DESCRIBE / USE** — Navigation commands
- **Information Schema** — Metadata about your tables
- **Warehouse = Compute** — INGEST warehouse for training
- **Key-pair authentication** — No passwords, ever

## Demo Script
1. Show the ANALYTICS_DEV_DB.STAGING schema
2. DESCRIBE TABLE SECURITY_INCIDENTS
3. Run first query: count incidents by severity
4. Show Cortex Code CLI: `snow sql -q "..."`

## Exercise
- `exercises/beginner/exercise_01_explore_incidents.sql`
- Estimated time: 15 minutes

---

# Module 2: SQL for Security Analysts

## Learning Objectives
- Write queries that answer real security questions
- Join data across the security data lake
- Use window functions for ranking and trending
- Calculate operational KPIs (MTTR, MTTD)
- Read query plans to optimize hunt queries

## Tier 1 — Beginner: Basic Queries
- SELECT, WHERE, GROUP BY, HAVING
- Security scenario: "How many CRITICAL incidents are OPEN?"
- Demo: `modules/02_sql_for_security/01_basic_queries.sql`
- Exercise: `exercises/beginner/exercise_02_filter_and_sort.sql`

## Tier 2 — Intermediate: CTEs and Joins
- INNER JOIN, LEFT JOIN across link tables
- CTEs for multi-step analysis (NOT nested subqueries)
- Security scenario: "Which assets have both active incidents AND exploitable vulns?"
- Demo: `modules/02_sql_for_security/02_ctes_and_joins.sql`
- Exercise: `exercises/intermediate/exercise_04_join_incidents_vulns.sql`

## Tier 3 — Advanced: Window Functions
- ROW_NUMBER, LAG, LEAD, NTILE, running totals
- Security scenario: "Rank users by risk score across anomaly types"
- Demo: `modules/02_sql_for_security/03_window_functions.sql`
- Exercise: `exercises/intermediate/exercise_06_time_window_analysis.sql`

## Tier 3 — Advanced: Time-Series and Query Plans
- DATE_TRUNC, DATEDIFF for MTTR calculation
- EXPLAIN plans and query profiles
- Security scenario: "Is our MTTR improving week over week?"
- Demo: `modules/02_sql_for_security/04_time_series_analysis.sql`
- Demo: `modules/02_sql_for_security/05_query_plans.sql`

---

# Module 3A: Threat Intelligence Fundamentals (NEW)

## Learning Objectives
- Understand the intelligence lifecycle (Direction→Collection→Processing→Analysis→Dissemination)
- Classify IOC types and assess confidence scoring
- Map threats to MITRE ATT&CK tactics using Cortex AI
- Apply the Cyber Kill Chain model to incident data
- Build Diamond Model relationships from security data

## Key Frameworks
- **MITRE ATT&CK** — 14 tactics, techniques, procedures
- **Cyber Kill Chain** — Reconnaissance through Actions on Objectives
- **Diamond Model** — Adversary ↔ Capability ↔ Infrastructure ↔ Victim

## Demo Script
1. Feed health check: OSINT_THREAT_INTEL source distribution and freshness
2. IOC taxonomy: GROUP BY IOC_TYPE with confidence analysis
3. AI_CLASSIFY → ATT&CK tactics on THREAT_INTEL descriptions
4. Kill chain phase mapping on SECURITY_INCIDENTS
5. Full Diamond Model CTE pipeline

## Files
- Demo: `modules/03_ai_threat_intel/00_ti_fundamentals.sql`
- Estimated time: 45 minutes

---

# Module 3B: Geopolitical Threat Intelligence (NEW)

## Learning Objectives
- Profile country-level cyber risk using composite scoring
- Correlate threat feeds with geopolitical risk indicators
- Build regional threat landscape assessments
- Generate AI-powered geopolitical threat briefings

## Key Data
- **COUNTRY_RISK_INDEX** — 250 countries, 6 risk dimensions, AI assessments
- **OSINT_THREAT_IPS** — 401 known malicious IPs from 5 external feeds
- **THREAT_INTEL** — 7 named threat actors (APT28, APT29, Lazarus, etc.)

## Demo Script
1. Top 20 riskiest countries ranked by composite score
2. NTILE(5) risk quintiles with window functions
3. Threat actor → nation-state attribution via AI_CLASSIFY
4. AI_COMPLETE country-specific threat briefings
5. CREATE OR REPLACE VIEW for geopolitical risk dashboard

## Exercise
- `exercises/intermediate/exercise_05b_threat_intel_deep_dive.sql`
- Estimated time: 30 minutes

---

# Module 3C: OSINT Analysis + AI Functions

## Learning Objectives
- Assess OSINT feed quality, freshness, and coverage
- Analyze malicious URLs for phishing campaign indicators
- Prioritize vulnerabilities using OSINT enrichment and ransomware flags
- Correlate multiple OSINT sources in a single pipeline
- Use AI_SENTIMENT (new!) and other AI functions for OSINT enrichment

## Key Concept: AI Functions in SQL
All AI functions run directly in SQL — no external APIs, no data movement:
```sql
SELECT SNOWFLAKE.CORTEX.AI_CLASSIFY(
    description,
    ['Critical Security Event', 'Routine Alert', 'False Positive']
) FROM SECURITY_INCIDENTS LIMIT 10;
```

## Demo Script
1. Feed quality dashboard: source health, confidence distribution, overlap detection
2. URL threat analysis: domain extraction, AI_CLASSIFY phishing categories
3. Vulnerability intelligence: ransomware-linked CVEs, patch gap analysis
4. Multi-source OSINT correlation: 4-CTE panorama across all feeds
5. AI_SENTIMENT on threat descriptions + AI_COMPLETE FINTEL reports

## Exercises
- `exercises/advanced/exercise_08_ai_threat_triage.sql` (25 minutes)
- `exercises/advanced/exercise_10_ti_analyst_capstone.sql` (30 minutes)

## Cost Awareness
- AI functions consume credits per call
- Always use LIMIT during development and training
- Production: batch processing, scheduled tasks

---

# Module 4: Dashboards & Reports

## Learning Objectives
- Build SQL views that power dashboards
- Create operational KPI dashboards
- Generate executive-level security metrics
- Benchmark against industry (Cyber 500)

## KPI Views
| View | Metric | Audience |
|---|---|---|
| VW_KPI_MTTR | Mean Time to Resolve | SOC Manager |
| VW_KPI_INCIDENT_VELOCITY | Daily incident count + trend | SOC Analyst |
| VW_KPI_OPEN_CRITICAL | Open critical incidents/vulns | CISO |
| VW_KPI_VULN_SLA | Vulnerability SLA compliance % | Vuln Mgmt Lead |
| VW_EXEC_INDUSTRY_BENCHMARK | Posture vs Cyber 500 | Executive Team |

## Demo: React Dashboard
- Live threat overview with severity breakdown
- Incident timeline (time-series chart)
- Vulnerability risk matrix (heatmap)
- Industry benchmark (radar chart)

## Exercise
- Build your own KPI view in notebook: `notebooks/04_dashboard_building.ipynb`

---

# Module 5: Value Demonstration

## Learning Objectives
- Measure analyst productivity using platform data
- Calculate ROI metrics for leadership
- Generate AI-powered executive reports
- Build the business case for continued investment

## Key Metrics for Leadership

| Metric | Definition | Target Direction |
|---|---|---|
| MTTR | Hours from incident open to close | Decreasing |
| Vuln SLA Compliance | % remediated before due date | Increasing |
| Threat Coverage | % OSINT IOCs detected internally | Increasing |
| Cost per Investigation | Credits used / incidents resolved | Decreasing |
| Anomaly Detection Rate | High-risk anomalies flagged per day | Stable or increasing |

## Demo: AI-Generated Executive Report
- CTE gathers KPIs → AI_COMPLETE generates narrative
- Demo: `modules/05_value_demonstration/03_leadership_report.sql`

## Exercise
- `exercises/advanced/exercise_09_proactive_hunt_query.sql`
- Estimated time: 30 minutes

---

# Data Sources Reference

## ANALYTICS_DEV_DB.STAGING (Training Schema)

| Table | Rows | Description |
|---|---|---|
| SECURITY_INCIDENTS | 499 | Core incident records |
| VULNERABILITIES | 1,056 | CVE data with CVSS scores |
| ANOMALIES | 790 | Behavioral anomaly detections |
| NETWORK_TRAFFIC | 2,000 | Firewall/IDS flow logs |
| USER_ACTIVITY | 1,500 | Authentication and access events |
| ASSETS | 518 | IT asset inventory |
| THREAT_INTEL | 515 | Internal threat indicators |
| OSINT_THREAT_INTEL | 1,754 | External threat feed |
| OSINT_THREAT_IPS | 401 | Known malicious IPs |
| CYBER_500_SCORES | 500 | Industry security ratings |
| COUNTRY_RISK_INDEX | 250 | Geopolitical cyber risk |

## Table Relationships
- SECURITY_INCIDENTS → INCIDENT_VULNERABILITIES → VULNERABILITIES
- SECURITY_INCIDENTS → INCIDENT_ANOMALIES → ANOMALIES
- VULNERABILITIES → ASSETS (via ASSET_ID)
- USER_ACTIVITY → SECURITY_INCIDENTS (via USER_ID)

---

# Instructor Notes

## Setup Before Training
```bash
# 1. Install dependencies
./manage.sh install

# 2. Copy production data to training schema
./manage.sh setup

# 3. Verify data loaded
./manage.sh test

# 4. Start dashboard (optional)
./manage.sh start
```

## File Inventory
```bash
./manage.sh list      # Show all modules and content
./manage.sh document  # Generate content summary
```

## Answer Keys
- `exercises/answer_keys/answers_01_through_03.sql` (Beginner)
- `exercises/answer_keys/answers_04_through_06.sql` (Intermediate)
- `exercises/answer_keys/answers_05b.sql` (TI Deep Dive)
- `exercises/answer_keys/answers_07_through_09.sql` (Advanced)
- `exercises/answer_keys/answers_10.sql` (TI Analyst Capstone)

## Authentication
- All connections use key-pair or browser SSO
- No passwords in any training material
- Connection config via `snow` CLI: `--connection tspann1`
