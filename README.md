# Cybersecurity Analyst Training Program

A full-day, hands-on training program for 6-15 security analysts to learn Snowflake for cybersecurity data lake analysis. Covers SQL from beginner to advanced, Cortex AI functions for automated threat intelligence, dashboards, and ROI metrics for leadership.

## Prerequisites

- [Snowflake CLI](https://docs.snowflake.com/en/developer-guide/snowflake-cli/index) (`snow`) installed and configured
- Python 3.11+
- Node.js 18+ (optional, for React dashboard)
- A Snowflake connection profile with key-pair or browser SSO auth (no passwords)

## Quick Start

```bash
# Install dependencies
./manage.sh install

# Copy production security data to safe training schema
./manage.sh setup

# Verify all data loaded correctly
./manage.sh test

# List all training content
./manage.sh list

# Start the React dashboard (optional)
./manage.sh start
```

## What's Included

| Content | Count | Description |
|---|---|---|
| Training modules | 5 modules, 17 SQL files | Platform foundations through value demonstration |
| Exercises | 9 exercises + 3 answer keys | Beginner, intermediate, and advanced tiers |
| Snowflake Notebooks | 5 `.ipynb` files | SQL + Python visualization, interactive |
| React Dashboard | 4 components | Threat overview, timeline, vuln matrix, benchmarks |
| Instructor Deck | 1 markdown slide deck | Full-day agenda with demo scripts |
| Setup Scripts | 2 SQL files | Copies 16 tables + creates 8 analytical views |

## Training Modules

### Module 1: Platform Foundations
Navigate Snowflake, use Cortex Code CLI, explore the security data lake schema.

### Module 2: SQL for Security Analysts
Tiered content from basic SELECT/WHERE through CTEs, window functions (ROW_NUMBER, LAG, NTILE), time-series analysis (MTTR/MTTD), and query plan optimization (EXPLAIN, partition pruning).

### Module 3: AI-Powered Threat Intelligence
Use Cortex AI functions directly in SQL:
- **AI_CLASSIFY** — auto-triage incidents into severity categories
- **AI_EXTRACT** — pull IPs, domains, CVEs from unstructured text
- **SUMMARIZE** — generate executive briefings and shift handoff reports
- **AI_COMPLETE** — create response playbooks and threat advisories

### Module 4: Dashboards & Reports
Build operational KPI views (MTTR, incident velocity, open criticals) and executive views (security posture, industry benchmarks). Includes a React + TypeScript + Recharts dashboard.

### Module 5: Value Demonstration
Quantify platform ROI for leadership: analyst productivity tracking, cost-per-investigation metrics, and AI-generated executive reports.

## Data Architecture

All training runs against safe copies in `ANALYTICS_DEV_DB.STAGING`. Production data is never touched.

**16 tables** (12,556 total rows) sourced from:
- `SECURITY_LAKEHOUSE` — incidents, vulnerabilities, anomalies, network traffic, users, assets
- `OSINT_DB` — external threat feeds, malicious IPs/URLs, vulnerability database
- `SECURITYSCORECARD` — industry security ratings (Cyber 500)

**8 analytical views** including a single-row executive dashboard with KPIs across all security domains.

```
SECURITY_INCIDENTS --+-- INCIDENT_VULNERABILITIES -- VULNERABILITIES -- ASSETS
                     +-- INCIDENT_ANOMALIES -------- ANOMALIES

USER_ACTIVITY --- (user_id) --- SECURITY_INCIDENTS

THREAT_INTEL (internal) <-> OSINT_THREAT_INTEL / IPS / URLS (external)
CYBER_500_SCORES (industry benchmarks)
COUNTRY_RISK_INDEX (geopolitical context)
```

## Exercises

| Tier | Exercises | Topics |
|---|---|---|
| Beginner (1-3) | Explore incidents, filter/sort, aggregations | SELECT, WHERE, GROUP BY, HAVING |
| Intermediate (4-6) | Join chains, CTE correlation, time windows | INNER/LEFT JOIN, CTEs, DATE_TRUNC |
| Advanced (7-9) | Anomaly pipeline, AI triage, proactive hunt | STDDEV, AI functions, beaconing detection |

Each exercise has 5 tasks with `-- YOUR ANSWER HERE` placeholders. Answer keys are in `exercises/answer_keys/`.

## Management Script

```bash
./manage.sh install      # Check dependencies (snow CLI, python3, npm)
./manage.sh setup        # Run setup SQL to load training data
./manage.sh test         # Verify all training tables have correct row counts
./manage.sh list         # List all modules, exercises, notebooks
./manage.sh validate     # Validate SQL files against Snowflake
./manage.sh start        # Start React dashboard dev server
./manage.sh stop         # Stop React dashboard
./manage.sh backup       # Create timestamped backup
./manage.sh document     # Generate content inventory with line counts
```

## Instructor Guide

### Suggested Agenda

| Time | Module | Format |
|---|---|---|
| 9:00-10:00 | Module 1: Platform Foundations | Instructor-led + notebook |
| 10:00-10:15 | Exercise 1 | Self-paced |
| 10:15-11:30 | Module 2: SQL for Security | Tiered instruction |
| 11:30-12:00 | Exercises 2-6 | Self-paced (by skill level) |
| 12:00-1:00 | Lunch | -- |
| 1:00-2:00 | Module 3: AI Threat Intel | Live demo + notebook |
| 2:00-2:30 | Exercise 8: AI Triage | Self-paced |
| 2:30-3:30 | Module 4: Dashboards | Instructor-led |
| 3:30-4:15 | Module 5: Value Demonstration | Discussion + demo |
| 4:15-4:45 | Exercise 9: Proactive Hunt | Advanced self-paced |
| 4:45-5:00 | Wrap-up | Q&A |

### Tips for Mixed Skill Levels

- **Beginners:** Focus on Modules 1-2 and exercises 1-3
- **Intermediate:** Skip Module 1, focus on Modules 2-3 and exercises 4-6
- **Advanced:** Jump to Modules 3-5 and exercises 7-9
- **All levels:** Module 3 (AI) and Module 5 (Value) are accessible to everyone

See `slides/training_outline.md` for the full instructor deck.

## Security

- All connections use **key-pair** or **browser SSO** authentication -- no passwords
- `.gitignore` excludes `.env`, `*.pem`, `*.key`, `credentials.json`, `.snow/`, `connections.toml`
- No GRANT/REVOKE statements -- RBAC is managed by the platform team
- React dashboard reads credentials from environment variables, never hardcoded

## Connection Configuration

```bash
# The manage.sh script uses these defaults:
SNOW_CONNECTION=tspann1
SNOW_WAREHOUSE=INGEST
SNOW_ROLE=ACCOUNTADMIN
```

## Additional Documentation

- `PROJECT_DOCUMENTATION.md` — full project reference (417 lines)
- `TEST_RESULTS.md` — data load and view verification results
- `VALIDATION_REPORT.md` — per-file SQL validation results
