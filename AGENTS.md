# Cortex AI and SQL Training 

This project is to build a full day training program for security analytsts to learn how to use Snowflake to analyze their cybersecurity data lake that lives in Snowflake.
they need to know Cortex Code, Cortex Code CLI, AI Functions, All SQL functions and features, how to make dashboards and reports and how to build fast queries easily.   Also they need to know how to check query plans.

## Snowflake Connection
- **ROLE:** ACCOUNTADMIN
- **WAREHOUSE:** INGEST
## Tech Stack
- **Dashboard:** React
- **LANGUAGE:** SQL + Python 3.11
## KEY Rules
### Always
- Use fully qualified names: ANALYTICS_DEV_DB.STAGING.TABLE_NAME

- Use CREATE OR REPLACE instead of DROP + CREATE
### Never
- GRANT OR REVOKE roles — RBAC IS managed BY the platform team
- Add Python dependencies without asking first
- Skip diff review ON SQL changes
### Prefer
- CTEs over nested subqueries
- snake_case FOR ALL OBJECT names
- Parameterized filters over hardcoded DATE ranges

## Reference Notes


Build a manage shell script that install, setup, start, stop, list, validate, test, backup, document, start all, stop all

Build a full safe github repo with gitignore

Make sure all credentials are used safeless.  Do not use passwords, use key-pair or browser or snow connection.



