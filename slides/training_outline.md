# Cybersecurity Analyst Training Program
## Snowflake + Cortex AI for Security Operations

---

# Agenda

| Time Block | Module | Focus |
|---|---|---|
| Morning 1 | Module 1: Platform Foundations | Snowflake navigation, Cortex Code CLI, data lake tour |
| Morning 2 | Module 2: SQL for Security | Queries, joins, CTEs, window functions, time-series, query plans |
| Lunch | -- | -- |
| Afternoon 1 | Module 3: AI Threat Intelligence | AI_CLASSIFY, AI_EXTRACT, SUMMARIZE, AI_COMPLETE |
| Afternoon 2 | Module 4: Dashboards & Reports | KPI views, executive metrics, React dashboard |
| Afternoon 3 | Module 5: Value Demonstration | ROI metrics, productivity tracking, AI-generated leadership reports |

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

# Module 3: AI-Powered Threat Intelligence

## Learning Objectives
- Auto-triage incidents using AI_CLASSIFY
- Extract IOCs from unstructured text using AI_EXTRACT
- Generate executive briefings using SUMMARIZE
- Create threat narratives using AI_COMPLETE

## Key Concept: AI Functions in SQL
All AI functions run directly in SQL — no external APIs, no data movement:
```sql
SELECT SNOWFLAKE.CORTEX.AI_CLASSIFY(
    description,
    ['Critical Security Event', 'Routine Alert', 'False Positive']
) FROM SECURITY_INCIDENTS LIMIT 10;
```

## Demo: Auto-Triage Pipeline
1. Classify incidents → extract IOCs → generate recommendations
2. Compare AI triage vs human-assigned severity
3. Demo: `modules/03_ai_threat_intel/01_ai_classify.sql` through `04_ai_complete.sql`

## Exercise
- `exercises/advanced/exercise_08_ai_threat_triage.sql`
- Estimated time: 25 minutes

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
- `exercises/answer_keys/answers_07_through_09.sql` (Advanced)

## Authentication
- All connections use key-pair or browser SSO
- No passwords in any training material
- Connection config via `snow` CLI: `--connection tspann1`
