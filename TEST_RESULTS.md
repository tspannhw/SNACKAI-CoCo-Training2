# Test Results Report
## Cybersecurity Analyst Training Program
**Date:** 2026-04-21 (Final Validation)  
**Environment:** Snowflake | Connection: tspann1 | Warehouse: INGEST | Role: ACCOUNTADMIN  
**Status:** ALL TESTS PASSED  
**Project Size:** 63 files | 14,547 lines of SQL/notebook/slide content

---

## 1. Data Load Verification

All 15 training tables verified in `ANALYTICS_DEV_DB.STAGING`.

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

All 8 views return expected row counts.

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

All 5 AI functions tested with live data:

| Function | Test Query | Result | Status |
|---|---|---|---|
| AI_CLASSIFY | ATT&CK tactic mapping on SECURITY_INCIDENTS | Returned `Exfiltration` label | PASS |
| AI_EXTRACT | IOC extraction from incident descriptions | Returned `ip_address`, `cve_id` fields | PASS |
| AI_COMPLETE | Threat actor profile generation (llama3.1-8b) | Generated 2-sentence APT29 summary | PASS |
| SUMMARIZE | Aggregated THREAT_INTEL descriptions | Generated threat summary | PASS |
| AI_SENTIMENT | Sentiment analysis on THREAT_INTEL descriptions | Returned `negative` sentiment (correct for threats) | PASS |

---

## 5. Convention Compliance

| Rule | Check | Result |
|---|---|---|
| Fully qualified names | All SQL files reference `ANALYTICS_DEV_DB.STAGING` | PASS (131+ refs across new TI files) |
| CREATE OR REPLACE | Setup/view scripts use CREATE OR REPLACE, no DROP+CREATE | PASS |
| No GRANT/REVOKE | Only appears in comments documenting the rule | PASS |
| No hardcoded passwords | Zero password references in all SQL, TS, TSX, SH files | PASS |
| CTEs over subqueries | Used across all modules and exercises | PASS |
| snake_case naming | All object names use snake_case | PASS |
| LIMIT on AI functions | All AI module files include LIMIT clauses for cost control | PASS |
| `action = 'BLOCK'` | Zero instances of `'BLOCKED'` in codebase | PASS |
| `AI_SUMMARIZE` check | Zero instances — all use `SUMMARIZE` | PASS |
| `CLASSIFY_TEXT` check | Zero wrong AI function names | PASS |
| Incident severity mixed-case | `'Critical'`, `'High'`, `'Medium'`, `'Low'` in incident context | PASS |
| Vuln/Asset severity UPPERCASE | `'CRITICAL'`, `'HIGH'`, `'MEDIUM'`, `'LOW'` in vuln/asset context | PASS |

---

## 6. File Inventory Verification

### By Category

| Category | Files | Lines | Status |
|---|---|---|---|
| Modules (SQL) | 18 | 6,597 | PASS |
| Exercises + Answer Keys | 16 | 2,939 | PASS |
| Setup Scripts | 2 | 779 | PASS |
| Notebooks | 6 | 1,571 | PASS |
| Slides | 1 | 289 | PASS |
| Documentation (MD) | 6 | 2,372 | PASS |
| **Total** | **63** | **14,547** | **ALL PASS** |

### New TI Track Files (added 2026-04-21)

| File | Lines | Content |
|---|---|---|
| `00_ti_fundamentals.sql` | 571 | Intelligence lifecycle, IOC taxonomy, MITRE ATT&CK, Kill Chain, Diamond Model |
| `05_geopolitical_risk.sql` | 420 | Country risk profiling, geo-enrichment, regional landscape, AI briefings |
| `06_osint_analysis.sql` | 529 | Feed quality, URL analysis, vuln intel, multi-source correlation, AI_SENTIMENT |
| `exercise_05b_threat_intel_deep_dive.sql` | 156 | 5 intermediate TI tasks |
| `exercise_10_ti_analyst_capstone.sql` | 170 | 5 advanced capstone tasks |
| `answers_05b.sql` | 179 | Answer key for Exercise 5B |
| `answers_10.sql` | 343 | Answer key for Exercise 10 |
| `03b_ti_analyst_workshop.ipynb` | 187 | 20-cell interactive TI notebook |
| **Total new content** | **2,555** | |

---

## 7. manage.sh Script Verification

| Command | Status | Notes |
|---|---|---|
| `./manage.sh install` | PASS | Detects snow CLI, python3 |
| `./manage.sh setup` | PASS | Runs both setup SQL files, all 16 tables + 8 views created |
| `./manage.sh test` | PASS | All 7 core tables verified with row counts |
| `./manage.sh list` | PASS | Lists modules, exercises, notebooks |
| `./manage.sh document` | PASS | Generates content inventory with line counts |
| `./manage.sh stop` | PASS | No dashboard running, exits cleanly |

---

## 8. Known Limitations

| # | Issue | Impact | Workaround |
|---|---|---|---|
| 1 | OSINT_THREAT_IPS contains external IPs (2.x, 185.x) while NETWORK_TRAFFIC uses internal 10.x | OSINT→traffic JOINs return 0 rows | New TI modules use OSINT_THREAT_IPS for feed analysis, not traffic correlation |
| 2 | CYBER_THREAT_SCORE is 100 for all 250 countries | No differentiation on cyber dimension | Use COMPOSITE_RISK_SCORE and POLITICAL_STABILITY_SCORE for ranking |
| 3 | OSINT_THREAT_URLS has uniform data (all phishing/active/openphish) | Limited variety for classification exercises | AI_CLASSIFY on URL text still produces varied categorizations |

---

## Issues Found and Fixed

| Issue | File | Fix Applied |
|---|---|---|
| `risk_indicators != '[]'` — comparing ARRAY to VARCHAR | `setup/01_create_training_views.sql:158` | Changed to `ARRAY_SIZE(risk_indicators) > 0` |
| `tail -1` captures table border instead of data row | `manage.sh:220` | Changed to `grep -E '^\| [0-9]'` + `sed` extraction |
| `SNOWFLAKE.CORTEX.AI_SUMMARIZE` does not exist | `modules/03_ai_threat_intel/03_ai_summarize.sql`, notebook | Renamed to `SNOWFLAKE.CORTEX.SUMMARIZE` (7 SQL + 1 notebook call) |
| `vulnerability_id` invalid identifier | `modules/01_platform_foundations/03_schema_exploration.sql` | Fixed to `vuln_id` (6 refs) + `discovered_at` → `discovered_date` |
| Incident severity/status all UPPERCASE | All training tables, views, modules | Normalized incidents to mixed-case; updated views and module files |
| `closed_at` NULL for all 499 rows | `ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS` | Populated closed_at for 142 Resolved/Contained incidents with realistic MTTR |
| Network source_ips all unique (2000) | `ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC` | Added IP reuse (~15%) so beaconing detection exercise returns results |
| `action = 'BLOCKED'` returns 0 rows | 11 SQL files + 1 notebook | Fixed all 12 instances to `'BLOCK'` |
| UPPERCASE incident severity in answer key | `answers_07_through_09.sql:286` | Fixed `'CRITICAL','HIGH'` → `'Critical','High'` |
| UPPERCASE incident severity in CLI comments | `02_cortex_code_cli.sql:156,254` | Fixed to match mixed-case data values |
