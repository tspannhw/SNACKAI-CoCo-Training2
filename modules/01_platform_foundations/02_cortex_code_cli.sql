-- =============================================================================
-- MODULE 1.2: CORTEX CODE CLI FOR SECURITY ANALYSTS
-- =============================================================================
--
-- OBJECTIVE:
--   Learn to use the Cortex Code CLI (coco) to interact with Snowflake from
--   your terminal — run queries, get AI-powered assistance, and streamline
--   your security analyst workflow.
--
-- NOTE ON FORMAT:
--   CLI commands cannot be executed inside a SQL worksheet. They are shown
--   in comment blocks (prefixed with --) so you can copy-paste them into
--   your terminal. SQL examples that you CAN run in Snowflake are shown
--   without comment prefixes.
--
-- PREREQUISITES:
--   - Snowflake CLI (snow) installed
--   - Cortex Code CLI installed
--   - Key-pair authentication configured (NO passwords)
--
-- DURATION: ~30 minutes (instructor-led)
-- =============================================================================


-- =============================================================================
-- SECTION 1: INSTALLATION AND SETUP
-- =============================================================================
-- Cortex Code is Snowflake's AI-powered coding assistant. It runs in your
-- terminal and understands SQL, Python, and your Snowflake account context.
--
-- IMPORTANT: We use key-pair authentication, NEVER passwords.
-- Key-pair auth is more secure and required by this organization's policy.
-- =============================================================================

-- STEP 1: Install the Snowflake CLI (if not already installed)
-- Run these in your terminal, NOT in Snowflake:
--
--   # macOS (Homebrew)
--   brew install snowflake-cli
--
--   # pip (any platform)
--   pip install snowflake-cli

-- STEP 2: Configure a named connection with key-pair auth
-- The connection config lives in ~/.snowflake/config.toml
-- Here is what it should look like (with YOUR values):
--
--   [connections.training]
--   account = "your_account_locator"
--   user = "your_username"
--   role = "ACCOUNTADMIN"
--   warehouse = "INGEST"
--   database = "ANALYTICS_DEV_DB"
--   schema = "STAGING"
--   authenticator = "SNOWFLAKE_JWT"
--   private_key_path = "~/.snowflake/rsa_key.p8"
--
-- NOTE: authenticator = "SNOWFLAKE_JWT" tells Snowflake to use your
-- RSA key pair instead of a password. This is the ONLY supported method.

-- STEP 3: Verify your connection works
-- Run this in your terminal:
--
--   snow connection test -c training
--
-- Expected output:
--   Connection test succeeded. Role: ACCOUNTADMIN, Warehouse: INGEST

-- ALTERNATIVE: Browser-based SSO authentication
-- If your organization uses SSO, you can also connect via browser:
--
--   [connections.training_sso]
--   account = "your_account_locator"
--   user = "your_email@company.com"
--   role = "ACCOUNTADMIN"
--   warehouse = "INGEST"
--   database = "ANALYTICS_DEV_DB"
--   schema = "STAGING"
--   authenticator = "externalbrowser"
--
-- This opens your browser for MFA/SSO login. No password stored anywhere.


-- =============================================================================
-- SECTION 2: KEY-PAIR AUTHENTICATION DEEP DIVE
-- =============================================================================
-- Security analysts must understand the auth mechanism they use.
-- Key-pair auth uses RSA asymmetric cryptography:
--   - Private key stays on YOUR machine (never shared)
--   - Public key is registered with your Snowflake user
--   - Snowflake verifies you own the private key without seeing it
-- =============================================================================

-- Generate an RSA key pair (run in terminal):
--
--   # Generate a 2048-bit private key (encrypted with a passphrase)
--   openssl genrsa 2048 | openssl pkcs8 -topk8 -v2 aes-256-cbc \
--     -inform PEM -out ~/.snowflake/rsa_key.p8
--
--   # Extract the public key
--   openssl rsa -in ~/.snowflake/rsa_key.p8 -pubout \
--     -out ~/.snowflake/rsa_key.pub
--
--   # Set restrictive permissions (private key should be owner-read only)
--   chmod 600 ~/.snowflake/rsa_key.p8

-- Register the public key with your Snowflake user.
-- Run this SQL in Snowflake (replace the key content with yours):
-- ALTER USER your_username SET RSA_PUBLIC_KEY = 'MIIBIjANBgkqh...your_key...';

-- Verify the key is set:
DESCRIBE USER CURRENT_USER();


-- =============================================================================
-- SECTION 3: RUNNING QUERIES FROM THE CLI
-- =============================================================================
-- The `snow sql` command lets you run SQL directly from your terminal.
-- This is powerful for scripting, automation, and quick lookups.
-- =============================================================================

-- Run a single query from the command line:
--
--   snow sql -q "SELECT COUNT(*) AS incident_count FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS" -c training
--
-- The -q flag takes a SQL string. The -c flag specifies which connection to use.

-- Run a multi-line query (use quotes carefully):
--
--   snow sql -q "
--     SELECT severity, COUNT(*) AS cnt
--     FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
--     GROUP BY severity
--     ORDER BY cnt DESC
--   " -c training

-- Run a SQL file — perfect for executing training modules:
--
--   snow sql -f modules/01_platform_foundations/01_snowflake_navigation.sql -c training
--
-- This executes every statement in the file sequentially.

-- Output as JSON (useful for piping into other tools like jq):
--
--   snow sql -q "
--     SELECT incident_id, severity, status
--     FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
--     LIMIT 5
--   " -c training --format json

-- Output as CSV (useful for spreadsheets and downstream processing):
--
--   snow sql -q "
--     SELECT incident_id, severity, status, created_at
--     FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
--     WHERE severity = 'CRITICAL'
--   " -c training --format csv > critical_incidents.csv


-- =============================================================================
-- SECTION 4: USING CORTEX CODE FOR AI-ASSISTED ANALYSIS
-- =============================================================================
-- Cortex Code (coco) is the AI-powered CLI that understands your Snowflake
-- schema and can help write queries, explain results, and investigate
-- security events.
-- =============================================================================

-- Start Cortex Code in interactive mode:
--
--   cortex
--
-- Once inside, you can ask natural language questions like:
--
--   > Show me all critical severity incidents from the last 7 days
--   > What are the top 10 most common vulnerability types?
--   > Write a query to find users with anomalous login patterns
--   > Explain what the INCIDENT_VULNERABILITIES bridge table does
--
-- Cortex Code will:
--   1. Understand your schema (tables, columns, relationships)
--   2. Generate SQL queries
--   3. Execute them against your Snowflake account
--   4. Explain the results in plain English

-- You can also reference tables directly with the # shortcut:
--
--   > How many rows are in #SECURITY_INCIDENTS?
--   > Show me the schema of #NETWORK_TRAFFIC
--   > Find the top source IPs in #NETWORK_TRAFFIC by volume

-- Run a specific SQL file within Cortex Code:
--
--   > Run the file modules/01_platform_foundations/03_schema_exploration.sql

-- Ask Cortex Code to explain a complex query:
--
--   > Explain this query:
--   > SELECT a.asset_name, COUNT(v.vulnerability_id) AS vuln_count
--   > FROM ANALYTICS_DEV_DB.STAGING.ASSETS a
--   > JOIN ANALYTICS_DEV_DB.STAGING.VULNERABILITIES v ON a.asset_id = v.asset_id
--   > GROUP BY a.asset_name ORDER BY vuln_count DESC LIMIT 10


-- =============================================================================
-- SECTION 5: EXPLORING THE SCHEMA FROM CLI
-- =============================================================================
-- You can use snow sql with SHOW and DESCRIBE commands to explore your
-- schema without opening the Snowflake web UI.
-- =============================================================================

-- List all tables in our security data lake:
--
--   snow sql -q "SHOW TABLES IN ANALYTICS_DEV_DB.STAGING" -c training

-- Describe a specific table:
--
--   snow sql -q "DESCRIBE TABLE ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS" -c training

-- Quick row count check across key tables:
--
--   snow sql -q "
--     SELECT 'SECURITY_INCIDENTS' AS tbl, COUNT(*) AS rows FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
--     UNION ALL
--     SELECT 'VULNERABILITIES', COUNT(*) FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
--     UNION ALL
--     SELECT 'ANOMALIES', COUNT(*) FROM ANALYTICS_DEV_DB.STAGING.ANOMALIES
--     UNION ALL
--     SELECT 'NETWORK_TRAFFIC', COUNT(*) FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
--     ORDER BY rows DESC
--   " -c training

-- Search for columns by name (find all ID columns):
--
--   snow sql -q "
--     SELECT table_name, column_name, data_type
--     FROM ANALYTICS_DEV_DB.INFORMATION_SCHEMA.COLUMNS
--     WHERE table_schema = 'STAGING'
--       AND column_name LIKE '%_ID'
--     ORDER BY table_name, column_name
--   " -c training


-- =============================================================================
-- SECTION 6: SECURITY ANALYST WORKFLOW TIPS
-- =============================================================================
-- These patterns will save you time during investigations.
-- =============================================================================

-- TIP 1: Create shell aliases for frequent queries
-- Add these to your ~/.bashrc or ~/.zshrc:
--
--   alias sf="snow sql -c training -q"
--   alias sf-incidents='snow sql -c training -q "SELECT severity, COUNT(*) cnt FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS GROUP BY severity ORDER BY cnt DESC"'
--   alias sf-critical='snow sql -c training -q "SELECT * FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS WHERE severity = '\''CRITICAL'\'' ORDER BY created_at DESC LIMIT 20"'
--
-- Usage:
--   sf "SELECT COUNT(*) FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC"
--   sf-incidents
--   sf-critical

-- TIP 2: Pipe query results into other tools
--
--   # Count incidents by type, format as JSON, filter with jq
--   snow sql -q "
--     SELECT incident_type, COUNT(*) AS cnt
--     FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
--     GROUP BY incident_type
--   " -c training --format json | jq '.[] | select(.CNT > 10)'
--
--   # Export critical vulns to CSV for a report
--   snow sql -q "
--     SELECT vulnerability_id, severity, description, asset_id
--     FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
--     WHERE severity = 'CRITICAL'
--   " -c training --format csv > critical_vulns_report.csv

-- TIP 3: Use Cortex Code for triage
-- When an alert fires and you need to investigate quickly:
--
--   cortex
--   > I have a critical incident on asset_id = 'ASSET-001'. Show me:
--   > 1. The incident details
--   > 2. All vulnerabilities on that asset
--   > 3. Recent network traffic to/from that asset
--   > 4. User activity on that asset in the last 24 hours
--
-- Cortex Code will generate and run all 4 queries for you.

-- TIP 4: Version control your investigation queries
-- Save important investigation queries as .sql files:
--
--   mkdir -p investigations/2025-01-15_malware_incident
--   # Write your queries there, then run them:
--   snow sql -f investigations/2025-01-15_malware_incident/01_initial_triage.sql -c training


-- =============================================================================
-- SECTION 7: HANDS-ON EXERCISES
-- =============================================================================
-- Complete these exercises using the CLI. Each builds on the previous.
-- =============================================================================

-- EXERCISE 1: Connection Test
-- Open your terminal and verify your connection:
--   snow connection test -c training
-- Record the output. What role and warehouse are you using?

-- EXERCISE 2: Quick Recon
-- From the CLI, find out:
--   a) How many tables are in ANALYTICS_DEV_DB.STAGING?
--   b) Which table has the most rows?
--   c) What columns does THREAT_INTEL have?

-- EXERCISE 3: Cortex Code Exploration
-- Start Cortex Code and ask it:
--   a) "What tables are available in my security data lake?"
--   b) "Show me the 5 most recent critical incidents"
--   c) "How are incidents related to vulnerabilities?"

-- EXERCISE 4: Export a Report
-- Export all HIGH and CRITICAL severity incidents to a CSV file
-- using snow sql with --format csv and output redirection (>).


-- =============================================================================
-- RECAP
-- =============================================================================
-- In this module you learned:
--   1. How to install and configure the Snowflake CLI with key-pair auth
--   2. Running queries from the command line with snow sql
--   3. Using Cortex Code for AI-assisted security analysis
--   4. Exploring your schema without the web UI
--   5. Workflow tips: aliases, piping, version control
--
-- KEY SECURITY PRINCIPLE:
--   NEVER store passwords in config files or scripts.
--   Always use key-pair (SNOWFLAKE_JWT) or browser-based (externalbrowser) auth.
--
-- NEXT: Module 1.3 — Schema Exploration of the Security Data Lake
-- =============================================================================
