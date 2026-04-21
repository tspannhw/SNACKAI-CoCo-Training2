# Cybersecurity Analyst Training Program
## Full Project Documentation

**Date:** 2026-04-21  
**Database:** ANALYTICS_DEV_DB.STAGING  
**Warehouse:** INGEST | **Role:** ACCOUNTADMIN  
**Total Project Size:** 62 files | 16,800+ lines of training content

---

## Table of Contents

1. [Overview](#overview)
2. [Quick Start](#quick-start)
3. [Project Structure](#project-structure)
4. [Data Architecture](#data-architecture)
5. [Training Modules](#training-modules)
6. [Exercises & Answer Keys](#exercises--answer-keys)
7. [Snowflake Notebooks](#snowflake-notebooks)
8. [React Dashboard](#react-dashboard)
9. [Instructor Guide](#instructor-guide)
10. [Management Script](#management-script)
11. [Security & Credentials](#security--credentials)

---

## Overview

A full-day training program for 6-15 security analysts of mixed SQL skill levels. The program teaches analysts to use Snowflake for cybersecurity data lake analysis, covering:

- **Platform navigation** and Cortex Code CLI
- **SQL analysis** from beginner through advanced (CTEs, window functions, time-series)
- **AI-powered threat intelligence** using Cortex AI functions
- **Dashboards and reporting** with operational KPIs and executive metrics
- **Value demonstration** with ROI metrics for leadership

### Training Priorities Addressed

| Priority | How It's Addressed | Key Files |
|---|---|---|
| Faster incident response | MTTR analysis, triage automation, alert correlation | Module 2 (time-series), Module 3 (AI classify) |
| Proactive threat hunting | Hunt queries, OSINT correlation, anomaly pipelines | Exercises 7-9, Module 3 |
| Automated reporting | AI-generated briefings, executive dashboards | Module 3 (AI summarize/complete), Module 4 |
| Cost justification metrics | ROI framework, productivity tracking, before/after | Module 5, VW_EXECUTIVE_DASHBOARD |

---

## Quick Start

```bash
# Clone the repo and enter the project
cd adpanalytsttraining

# Install dependencies (checks snow CLI, python, npm)
./manage.sh install

# Copy production security data to training schema
./manage.sh setup

# Verify all data loaded correctly
./manage.sh test

# List all training content
./manage.sh list

# Start the React dashboard (optional)
./manage.sh start
```

---

## Project Structure

```
adpanalytsttraining/
├── .gitignore                          # Excludes credentials, node_modules, .env
├── AGENTS.md                           # Project rules and conventions
├── manage.sh                           # Master management script (352 lines)
│
├── setup/                              # Data setup (run first)
│   ├── 00_copy_training_data.sql       # Copy 16 tables to STAGING (255 lines)
│   └── 01_create_training_views.sql    # Create 8 analytical views (526 lines)
│
├── modules/
│   ├── 01_platform_foundations/        # Module 1 (1,276 lines total)
│   │   ├── 01_snowflake_navigation.sql #   SHOW, DESCRIBE, USE, info_schema (296 lines)
│   │   ├── 02_cortex_code_cli.sql      #   CLI walkthrough, key-pair auth (341 lines)
│   │   └── 03_schema_exploration.sql   #   ER model, data quality, relationships (639 lines)
│   │
│   ├── 02_sql_for_security/            # Module 2 (1,749 lines total)
│   │   ├── 01_basic_queries.sql        #   Beginner: SELECT, WHERE, GROUP BY (287 lines)
│   │   ├── 02_ctes_and_joins.sql       #   Intermediate: CTEs, multi-table joins (348 lines)
│   │   ├── 03_window_functions.sql     #   Advanced: ROW_NUMBER, LAG, NTILE (351 lines)
│   │   ├── 04_time_series_analysis.sql #   Advanced: MTTR, SLA, trending (376 lines)
│   │   └── 05_query_plans.sql          #   Performance: EXPLAIN, pruning (387 lines)
│   │
│   ├── 03_ai_threat_intel/             # Module 3 (819 lines total)
│   │   ├── 01_ai_classify.sql          #   Auto-triage with AI_CLASSIFY (190 lines)
│   │   ├── 02_ai_extract.sql           #   IOC extraction with AI_EXTRACT (206 lines)
│   │   ├── 03_ai_summarize.sql         #   Threat briefings with SUMMARIZE (199 lines)
│   │   └── 04_ai_complete.sql          #   Narratives with AI_COMPLETE (224 lines)
│   │
│   ├── 04_dashboards_and_reports/      # Module 4 (SQL + React)
│   │   ├── 01_kpi_views.sql            #   5 operational KPI views (261 lines)
│   │   ├── 02_executive_views.sql      #   4 executive views (280 lines)
│   │   └── dashboard/                  #   React threat intel dashboard
│   │       ├── package.json
│   │       ├── tsconfig.json
│   │       ├── public/index.html
│   │       └── src/
│   │           ├── App.tsx
│   │           ├── components/
│   │           │   ├── ThreatOverview.tsx
│   │           │   ├── IncidentTimeline.tsx
│   │           │   ├── VulnRiskMatrix.tsx
│   │           │   └── IndustryBenchmark.tsx
│   │           └── hooks/
│   │               └── useSnowflakeData.ts
│   │
│   └── 05_value_demonstration/         # Module 5 (706 lines total)
│       ├── 01_analyst_productivity.sql #   Platform usage metrics (208 lines)
│       ├── 02_roi_metrics.sql          #   ROI framework for leadership (269 lines)
│       └── 03_leadership_report.sql    #   AI-generated executive report (229 lines)
│
├── exercises/                          # 9 exercises + 3 answer keys
│   ├── beginner/                       #   Exercises 1-3: explore, filter, aggregate
│   ├── intermediate/                   #   Exercises 4-6: joins, CTEs, time windows
│   ├── advanced/                       #   Exercises 7-9: anomaly pipeline, AI triage, hunt
│   └── answer_keys/                    #   Complete solutions (1,252 lines total)
│
├── notebooks/                          # 5 Snowflake Notebooks
│   ├── 01_platform_tour.ipynb          #   SQL + Python visualization
│   ├── 02_sql_security_analysis.ipynb  #   Multi-table joins, MTTR, query plans
│   ├── 03_ai_threat_intel.ipynb        #   AI function demos with Python
│   ├── 04_dashboard_building.ipynb     #   Charts: pie, line, radar, heatmap
│   └── 05_value_metrics.ipynb          #   ROI metrics, SLA trends, AI exec report
│
└── slides/
    └── training_outline.md             # Instructor slide deck (228 lines)
```

### Additional Files

| File | Lines | Description |
|---|---|---|
| `STEP_BY_STEP_GUIDE.md` | 678 | Hands-on linear walkthrough — 9 steps from first query to AI executive report |
| `EXAMPLES.md` | 819 | SQL cookbook with 20 real-world security query patterns for post-training reference |
| `README.md` | 157 | Project overview, quick start, module descriptions |
| `PROJECT_DOCUMENTATION.md` | 418+ | Full project reference (this file) |
| `TEST_RESULTS.md` | 137 | Data load, view, and AI function verification results |
| `VALIDATION_REPORT.md` | 129 | Per-file SQL validation results and issues found |

### Google Slides Presentations

Six slide decks created in Google Slides for instructor-led delivery:

| Deck | Slides | Content |
|---|---|---|
| Full Day Program | ~15 | Agenda, learning outcomes, module summaries, data architecture |
| SQL for Security Analysts | ~12 | Tiered SQL instruction from basics through query plans |
| AI-Powered Threat Intelligence | ~10 | AI_CLASSIFY, AI_EXTRACT, SUMMARIZE, AI_COMPLETE with pipelines |
| **Threat Intelligence for Analysts** | ~15 | **TI lifecycle, MITRE ATT&CK, Kill Chain, Diamond Model, geopolitical risk, OSINT, capstone (NEW)** |
| Dashboards and Value Demo | ~10 | KPI views, executive metrics, ROI framework, tool renewal case |
| Quick Reference Card | ~8 | SQL cheat sheet, AI syntax, table relationships, CLI commands |

---

## Data Architecture

### Training Schema: ANALYTICS_DEV_DB.STAGING

All training exercises run against safe copies in the STAGING schema. Production data is untouched.

#### Tables (16)

| Table | Rows | Source | Description |
|---|---|---|---|
| SECURITY_INCIDENTS | 499 | SECURITY_LAKEHOUSE | Core incident records (Feb-Mar 2026) |
| VULNERABILITIES | 1,056 | SECURITY_LAKEHOUSE | CVE data with CVSS scores |
| ANOMALIES | 790 | SECURITY_LAKEHOUSE | Behavioral anomaly detections (12 types) |
| NETWORK_TRAFFIC | 2,000 | SECURITY_LAKEHOUSE | Firewall/IDS flow logs |
| USER_ACTIVITY | 1,500 | SECURITY_LAKEHOUSE | Authentication and access events |
| ASSETS | 518 | SECURITY_LAKEHOUSE | IT asset inventory |
| THREAT_INTEL | 515 | SECURITY_LAKEHOUSE | Internal threat IOCs |
| INCIDENT_VULNERABILITIES | 500 | SECURITY_LAKEHOUSE | Incident ↔ vulnerability link table |
| INCIDENT_ANOMALIES | 600 | SECURITY_LAKEHOUSE | Incident ↔ anomaly link table |
| OSINT_THREAT_INTEL | 1,754 | OSINT_DB | External threat feed indicators |
| OSINT_THREAT_IPS | 401 | OSINT_DB | Known malicious IP addresses |
| OSINT_THREAT_URLS | 100 | OSINT_DB | Known malicious URLs |
| OSINT_VULNERABILITIES | 1,573 | OSINT_DB | External vulnerability database |
| CYBER_500_SCORES | 500 | SecurityScorecard | Industry security ratings (10 dimensions) |
| COUNTRY_RISK_INDEX | 250 | OSINT_DB | Geopolitical cyber risk scores |
| *(pre-existing)* | -- | -- | CACHED_LOCATIONS, GL_TRANSACTIONS, SEARCH_HISTORY |

#### Views (8)

| View | Returns | Use Case |
|---|---|---|
| VW_SECURITY_METRICS | 286 rows | Daily incident counts by severity/status with cumulative totals |
| VW_INCIDENT_DETAILS | 499 rows | Incidents enriched with related vuln/anomaly counts and CVEs |
| VW_THREAT_INTEL_SUMMARY | 515 rows | Threat intel by type/actor/source with % of total |
| VW_USER_RISK_SCORES | 1,500 rows | Composite 0-100 risk score per user with risk tier |
| VW_VULN_RISK_MATRIX | 161 rows | Vulnerability breakdown by severity/status/exploit/vector |
| VW_NETWORK_TRAFFIC_SUMMARY | 1,988 rows | Hourly traffic by protocol, action, geography |
| VW_ASSET_RISK_PROFILE | 518 rows | Assets with vuln/incident counts, composite risk |
| VW_EXECUTIVE_DASHBOARD | 1 row | Single-row KPI summary across all security domains |

#### Entity Relationships

```
SECURITY_INCIDENTS ──┬── INCIDENT_VULNERABILITIES ── VULNERABILITIES ── ASSETS
                     └── INCIDENT_ANOMALIES ──────── ANOMALIES

USER_ACTIVITY ─── (user_id) ─── SECURITY_INCIDENTS

THREAT_INTEL                    ┌── OSINT_THREAT_IPS
  (internal IOCs)  ←→ compare → ├── OSINT_THREAT_INTEL
                                └── OSINT_THREAT_URLS

CYBER_500_SCORES ── (industry benchmarking)
COUNTRY_RISK_INDEX ── (geopolitical context)
```

---

## Training Modules

### Module 1: Platform Foundations (3 files, 1,276 lines)

**Target:** All skill levels  
**Objective:** Navigate Snowflake and understand the security data lake

| File | Content |
|---|---|
| `01_snowflake_navigation.sql` | SHOW/DESCRIBE/USE commands, information_schema, row counts, data freshness |
| `02_cortex_code_cli.sql` | CLI walkthrough, key-pair auth setup, snow sql commands, workflow tips |
| `03_schema_exploration.sql` | ASCII ER diagram, table relationships, data quality checks, sample data |

### Module 2: SQL for Security Analysts (5 files, 1,749 lines)

**Target:** Tiered — beginner through advanced  
**Objective:** Write queries that answer real security questions

| File | Tier | Key Concepts |
|---|---|---|
| `01_basic_queries.sql` | Beginner | SELECT, WHERE, IN, BETWEEN, LIKE, GROUP BY, HAVING |
| `02_ctes_and_joins.sql` | Intermediate | INNER/LEFT JOIN, link tables, multi-table joins, CTEs |
| `03_window_functions.sql` | Advanced | ROW_NUMBER, LAG/LEAD, NTILE, running totals, RANK |
| `04_time_series_analysis.sql` | Advanced | DATE_TRUNC, DATEDIFF, MTTR/MTTD, SLA compliance, trending |
| `05_query_plans.sql` | Performance | EXPLAIN, partition pruning, clustering keys, QUERY_HISTORY |

### Module 3: AI-Powered Threat Intelligence (7 files, ~2,300 lines)

**Target:** All levels — expanded to 3.5 hours of dedicated TI content  
**Objective:** TI tradecraft + Cortex AI for automated triage, extraction, and reporting

| File | AI Function / Topic | Use Cases |
|---|---|---|
| `00_ti_fundamentals.sql` | TI Fundamentals (NEW) | Intelligence lifecycle, IOC taxonomy, MITRE ATT&CK mapping, Kill Chain, Diamond Model |
| `01_ai_classify.sql` | AI_CLASSIFY | Auto-triage incidents, classify anomalies, smart triage pipeline |
| `02_ai_extract.sql` | AI_EXTRACT | Pull IPs/domains/CVEs from text, extract→cross-reference pipeline |
| `03_ai_summarize.sql` | SNOWFLAKE.CORTEX.SUMMARIZE | Daily briefings, shift handoffs, weekly threat landscape |
| `04_ai_complete.sql` | AI_COMPLETE | Response playbooks, exec explanations, threat advisories |
| `05_geopolitical_risk.sql` | Geopolitical TI (NEW) | Country risk profiling, geo-enrichment, regional landscape, AI briefings |
| `06_osint_analysis.sql` | OSINT Analysis (NEW) | Feed quality, URL analysis, vuln intel, AI_SENTIMENT, multi-source correlation |

### Module 4: Dashboards & Reports (2 SQL + React app)

**Target:** Intermediate+  
**Objective:** Build operational and executive security dashboards

SQL views created:
- **Operational:** VW_KPI_MTTR, VW_KPI_INCIDENT_VELOCITY, VW_KPI_OPEN_CRITICAL, VW_KPI_VULN_SLA, VW_KPI_ANOMALY_TREND
- **Executive:** VW_EXEC_SECURITY_POSTURE, VW_EXEC_INDUSTRY_BENCHMARK, VW_EXEC_TREND_SUMMARY, VW_EXEC_RISK_HEATMAP

React dashboard components: ThreatOverview (pie/bar), IncidentTimeline (stacked area), VulnRiskMatrix (heatmap), IndustryBenchmark (radar chart)

### Module 5: Value Demonstration (3 files, 706 lines)

**Target:** Team leads, analysts preparing for leadership presentations  
**Objective:** Quantify platform ROI and generate leadership reports

| File | Content |
|---|---|
| `01_analyst_productivity.sql` | Query volume, execution time, credits, incidents resolved per analyst |
| `02_roi_metrics.sql` | MTTR trending, SLA compliance, IOC coverage, cost per investigation, risk reduction score |
| `03_leadership_report.sql` | CTE gathers 19 KPIs → AI_COMPLETE generates natural language executive summary |

---

## Exercises & Answer Keys

### 11 Exercises Across 3 Tiers

Each exercise has 5 tasks with `-- YOUR ANSWER HERE` placeholders.

| # | File | Tier | Topics |
|---|---|---|---|
| 1 | `exercise_01_explore_incidents.sql` | Beginner | SELECT, COUNT, DISTINCT, WHERE, GROUP BY |
| 2 | `exercise_02_filter_and_sort.sql` | Beginner | Multi-condition WHERE, LIKE, boolean filters |
| 3 | `exercise_03_basic_aggregations.sql` | Beginner | AVG, SUM, COUNT, GROUP BY, HAVING |
| 4 | `exercise_04_join_incidents_vulns.sql` | Intermediate | INNER/LEFT JOIN, 4-table join chain |
| 5 | `exercise_05_cte_threat_correlation.sql` | Intermediate | Chained CTEs, OSINT cross-reference |
| 5B | `exercise_05b_threat_intel_deep_dive.sql` | Intermediate (NEW) | IOC inventory, OSINT overlap, geo risk, ATT&CK classification |
| 6 | `exercise_06_time_window_analysis.sql` | Intermediate | DATE_TRUNC, DATEDIFF, moving averages |
| 7 | `exercise_07_anomaly_detection_pipeline.sql` | Advanced | Statistical baselines, z-scores, alert queue |
| 8 | `exercise_08_ai_threat_triage.sql` | Advanced | AI_CLASSIFY, AI_EXTRACT, AI_COMPLETE pipeline |
| 9 | `exercise_09_proactive_hunt_query.sql` | Advanced | Beaconing, lateral movement, exfiltration |
| 10 | `exercise_10_ti_analyst_capstone.sql` | Advanced (NEW) | IOC enrichment, ATT&CK matrix, OSINT briefing, actor profiling, exec assessment |

### 5 Answer Keys (instructor-only)

| File | Coverage | Lines |
|---|---|---|
| `answers_01_through_03.sql` | 15 beginner answers | 196 |
| `answers_04_through_06.sql` | 15 intermediate answers | 404 |
| `answers_05b.sql` | 5 TI deep dive answers (NEW) | ~180 |
| `answers_07_through_09.sql` | 15 advanced answers | 652 |
| `answers_10.sql` | 5 TI capstone answers (NEW) | ~344 |

---

## Snowflake Notebooks

6 interactive notebooks mixing SQL, Python (matplotlib/plotly), and markdown:

| Notebook | Content |
|---|---|
| `01_platform_tour.ipynb` | Environment setup, first queries, severity bar chart, table relationships |
| `02_sql_security_analysis.ipynb` | CTEs, window functions, MTTR calculation, incident velocity chart, EXPLAIN |
| `03_ai_threat_intel.ipynb` | AI_CLASSIFY, AI_EXTRACT, SUMMARIZE, AI_COMPLETE, full triage pipeline |
| `03b_ti_analyst_workshop.ipynb` | IOC inventory, ATT&CK mapping, geopolitical risk, OSINT deep dive, AI_SENTIMENT, executive briefings (NEW) |
| `04_dashboard_building.ipynb` | Pie charts, line charts, radar chart (industry benchmark), heatmap |
| `05_value_metrics.ipynb` | SLA compliance trend, MTTR by severity, AI-generated executive report |

---

## React Dashboard

Located in `modules/04_dashboards_and_reports/dashboard/`

**Tech stack:** React 18, TypeScript, Recharts

### Components

| Component | Visualization | Data |
|---|---|---|
| ThreatOverview | Big numbers + pie chart + bar chart | Incident severity/status breakdown |
| IncidentTimeline | Stacked area chart (7d/30d/90d selector) | Daily incident counts by severity |
| VulnRiskMatrix | Color-intensity heatmap | Severity vs remediation status grid |
| IndustryBenchmark | Radar chart | Our scores vs Cyber 500 averages |

### Running the Dashboard

```bash
./manage.sh install    # Install npm dependencies
./manage.sh start      # Start dev server on http://localhost:3000
./manage.sh stop       # Stop the dev server
```

The dashboard uses mock data by default. Comments in `useSnowflakeData.ts` show how to connect to live Snowflake data via SQL API using environment variables (no hardcoded credentials).

---

## Instructor Guide

### Pre-Training Setup

```bash
./manage.sh install    # Verify dependencies
./manage.sh setup      # Load training data (runs in ~30 seconds)
./manage.sh test       # Confirm all data loaded
./manage.sh list       # Review content inventory
```

### Suggested Agenda

| Time | Module | Format | Key Demo |
|---|---|---|---|
| 9:00-10:00 | Module 1: Platform Foundations | Instructor-led + notebook | Navigate schema, first queries |
| 10:00-10:15 | Exercise 1 | Self-paced | Explore incidents |
| 10:15-11:30 | Module 2: SQL for Security | Instructor-led tiered | CTEs, joins, window functions |
| 11:30-12:00 | Exercises 2-3 (beginner) or 4-6 (intermediate) | Self-paced | Based on analyst level |
| 12:00-1:00 | Lunch | -- | -- |
| 1:00-1:45 | **Module 3A: TI Fundamentals** | Instructor-led (NEW) | Intelligence lifecycle, MITRE ATT&CK, Kill Chain, Diamond Model |
| 1:45-2:30 | **Module 3B: Geopolitical Threat Intel** | Instructor-led (NEW) | Country risk, geo-enrichment, regional landscape |
| 2:30-3:00 | **Exercise 5B: TI Deep Dive** | Self-paced (NEW) | IOC inventory, OSINT overlap, risk ranking |
| 3:00-3:45 | **Module 3C: OSINT Analysis + AI Functions** | Instructor-led (NEW) | Feed quality, URL analysis, AI_SENTIMENT, FINTEL reports |
| 3:45-4:15 | Exercise 8: AI Threat Triage | Self-paced | Build AI triage pipeline |
| 4:15-4:45 | Module 4+5: Dashboards & Value Demo | Instructor-led | KPI views, ROI metrics, AI executive report |
| 4:45-5:15 | **Exercise 10: TI Analyst Capstone** | Self-paced (NEW) | IOC enrichment, ATT&CK matrix, actor profiling |
| 5:15-5:30 | Wrap-up | Discussion | Q&A, next steps |

**TI-dedicated time: ~3.5 hours** (Modules 3A+3B+3C + Exercises 5B+8+10)

### Tips for Mixed Skill Levels

- **Beginners:** Focus on Modules 1-2 (basic queries) and exercises 1-3
- **Intermediate:** Can skip Module 1, focus on Modules 2-3 and exercises 4-6
- **Advanced:** Jump to Modules 3-5 and exercises 7-9
- **All levels:** Module 3 (AI) and Module 5 (Value) are accessible to all

### Slide Deck

`slides/training_outline.md` — structured markdown with module-by-module content, demo scripts, and instructor notes. Can be rendered with any markdown presentation tool (Marp, reveal.js, Deckset).

---

## Management Script

`manage.sh` supports these commands:

| Command | Description |
|---|---|
| `install` | Install npm dependencies, verify python3 and snow CLI |
| `setup` | Run SQL setup scripts to copy training data to STAGING |
| `start` | Start React dashboard dev server |
| `stop` | Stop React dashboard dev server |
| `list` | List all modules, exercises, and notebooks |
| `validate` | Validate SQL files compile against Snowflake |
| `test` | Run row count checks on all training tables |
| `backup` | Create timestamped backup of all training materials |
| `document` | Generate content inventory with line counts |
| `start-all` | Run setup then start dashboard |
| `stop-all` | Stop dashboard and clean temp files |

---

## Security & Credentials

### Authentication

- All connections use **key-pair** or **browser SSO** authentication
- **No passwords** appear anywhere in the codebase
- The `snow` CLI handles auth via connection profiles

### Credential Safety

- `.gitignore` excludes: `.env`, `*.pem`, `*.key`, `*.p12`, `credentials.json`, `.snow/`, `connections.toml`
- React dashboard uses `process.env.REACT_APP_SNOWFLAKE_*` environment variables — never hardcoded
- No GRANT or REVOKE statements — RBAC is managed by the platform team

### Connection Configuration

```bash
# Using snow CLI connection profile
export SNOW_CONNECTION=tspann1
export SNOW_WAREHOUSE=INGEST
export SNOW_ROLE=ACCOUNTADMIN

# Or specify per command
./manage.sh setup  # Uses defaults from manage.sh
```
