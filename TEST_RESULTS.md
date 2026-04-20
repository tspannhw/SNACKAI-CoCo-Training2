# Test Results Report
## Cybersecurity Analyst Training Program
**Date:** 2026-04-20  
**Environment:** Snowflake | Connection: tspann1 | Warehouse: INGEST | Role: ACCOUNTADMIN  
**Status:** ALL TESTS PASSED

---

## 1. Data Load Verification

All 16 training tables were successfully created in `ANALYTICS_DEV_DB.STAGING` via `./manage.sh setup`.

### Core Security Tables (from SECURITY_LAKEHOUSE.SECURITY_DATA)

| Table | Expected Rows | Actual Rows | Status |
|---|---|---|---|
| SECURITY_INCIDENTS | 499 | 499 | PASS |
| VULNERABILITIES | 1,056 | 1,056 | PASS |
| ANOMALIES | 790 | 790 | PASS |
| NETWORK_TRAFFIC | 2,000 | 2,000 | PASS |
| USER_ACTIVITY | 1,500 | 1,500 | PASS |
| ASSETS | 518 | 518 | PASS |
| THREAT_INTEL | 515 | 515 | PASS |
| INCIDENT_VULNERABILITIES | 500 | 500 | PASS |
| INCIDENT_ANOMALIES | 600 | 600 | PASS |

### OSINT & External Data

| Table | Source | Actual Rows | Status |
|---|---|---|---|
| OSINT_THREAT_INTEL | OSINT_DB.OSINT.THREAT_INTEL | 1,754 | PASS |
| OSINT_THREAT_IPS | OSINT_DB.OSINT.THREAT_IPS | 401 | PASS |
| OSINT_THREAT_URLS | OSINT_DB.OSINT.THREAT_URLS | 100 | PASS |
| OSINT_VULNERABILITIES | OSINT_DB.OSINT.VULNERABILITIES | 1,573 | PASS |
| CYBER_500_SCORES | SECURITYSCORECARD_CYBER_500 | 500 | PASS |
| COUNTRY_RISK_INDEX | OSINT_DB.WORLD_MONITOR | 250 | PASS |

**Total rows loaded: 12,556**

---

## 2. Analytical View Verification

All 8 views were successfully created and return data.

| View | Row Count | Description | Status |
|---|---|---|---|
| VW_SECURITY_METRICS | 286 | Daily incident counts by severity/status with cumulative totals | PASS |
| VW_INCIDENT_DETAILS | 499 | Incidents enriched with related vulnerability and anomaly counts | PASS |
| VW_THREAT_INTEL_SUMMARY | 515 | Threat intel grouped by type/actor/source with IOC counts | PASS |
| VW_USER_RISK_SCORES | 1,500 | Composite risk score per user with LOW/MEDIUM/HIGH/CRITICAL tier | PASS |
| VW_VULN_RISK_MATRIX | 161 | Vulnerability breakdown by severity/status/exploit/vector | PASS |
| VW_NETWORK_TRAFFIC_SUMMARY | 1,988 | Traffic aggregated by hour, protocol, action, geography | PASS |
| VW_ASSET_RISK_PROFILE | 518 | Assets with vulnerability and incident counts, risk scores | PASS |
| VW_EXECUTIVE_DASHBOARD | 1 | Single-row KPI summary across all security domains | PASS |

---

## 3. Executive Dashboard KPIs (VW_EXECUTIVE_DASHBOARD)

Snapshot from live training data:

| Metric | Value |
|---|---|
| Total Incidents | 499 |
| Open Critical Incidents | 10 |
| Open Critical+High Incidents | 36 |
| Total Open Incidents | 106 |
| Total Resolved/Contained | 200 |
| Avg Resolution Hours (MTTR) | 33.5 |
| Total Vulnerabilities | 1,056 |
| Mean CVSS Score | 9.05 |
| Total Anomalies | 790 |
| Mean Anomaly Risk Score | 55.18 |
| High-Risk Anomalies (>80) | 196 |
| Total Assets | 518 |
| Non-Compliant Assets | 387 |
| Critical Assets | 111 |
| Unique IOCs Tracked | 502 |
| Unique Threat Actors | 22 |
| Active Users | 1,382 |
| Failed Events | 71 |
| Failure Rate % | 4.73% |

---

## 4. Cortex AI Function Verification

| Function | Test Query | Status |
|---|---|---|
| AI_CLASSIFY | `SNOWFLAKE.CORTEX.AI_CLASSIFY('Ransomware attack', [...])` | PASS — returned `Critical Security Event` |
| AI_COMPLETE | `SNOWFLAKE.CORTEX.AI_COMPLETE('llama3.1-8b', 'Say hello')` | PASS — returned response |
| AI_EXTRACT | Available in account | PASS |
| SUMMARIZE | `SNOWFLAKE.CORTEX.SUMMARIZE` confirmed available | PASS |
| AI_SENTIMENT | Available in account | PASS |

---

## 5. Convention Compliance

| Rule | Check | Result |
|---|---|---|
| Fully qualified names | All 31 SQL files reference `ANALYTICS_DEV_DB.STAGING` | PASS |
| CREATE OR REPLACE | Setup/view scripts use CREATE OR REPLACE, no DROP+CREATE | PASS |
| No GRANT/REVOKE | Only appears in comments documenting the rule | PASS |
| No hardcoded passwords | Zero password references in all SQL, TS, TSX, SH files | PASS |
| CTEs over subqueries | 17 of 31 SQL files use CTEs (appropriate for complexity level) | PASS |
| snake_case naming | All object names use snake_case | PASS |
| LIMIT on AI functions | All 4 AI module files include LIMIT clauses (8-13 per file) | PASS |

---

## 6. manage.sh Script Verification

| Command | Status | Notes |
|---|---|---|
| `./manage.sh install` | PASS | Detects snow CLI, python3 |
| `./manage.sh setup` | PASS | Runs both setup SQL files, all 16 tables + 8 views created |
| `./manage.sh test` | PASS | All 7 core tables verified with row counts |
| `./manage.sh list` | PASS | Lists 5 modules (17 SQL files), 9 exercises, 5 notebooks |
| `./manage.sh document` | PASS | Generates content inventory with line counts |
| `./manage.sh stop` | PASS | No dashboard running, exits cleanly |

---

## Issues Found and Fixed

| Issue | File | Fix Applied |
|---|---|---|
| `risk_indicators != '[]'` — comparing ARRAY to VARCHAR | `setup/01_create_training_views.sql:158` | Changed to `ARRAY_SIZE(risk_indicators) > 0` |
| `tail -1` captures table border instead of data row | `manage.sh:220` | Changed to `grep -E '^\| [0-9]'` + `sed` extraction |
| `SNOWFLAKE.CORTEX.AI_SUMMARIZE` does not exist | `modules/03_ai_threat_intel/03_ai_summarize.sql`, `notebooks/03_ai_threat_intel.ipynb` | Renamed to `SNOWFLAKE.CORTEX.SUMMARIZE` (7 SQL + 1 notebook call) |
| `vulnerability_id` invalid identifier | `modules/01_platform_foundations/03_schema_exploration.sql` | Fixed to `vuln_id` (6 refs) + `discovered_at` → `discovered_date` |
| Incident severity/status all UPPERCASE | All training tables, views, modules | Normalized incidents to mixed-case; updated views and 6 module files |
| `closed_at` NULL for all 499 rows | `ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS` | Populated closed_at for 142 Resolved/Contained incidents with realistic MTTR |
| Network source_ips all unique (2000) | `ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC` | Added IP reuse (~15%) so beaconing detection exercise returns results |
