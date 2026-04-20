-- =============================================================================
-- MODULE 2, LESSON 5: QUERY PLANS AND PERFORMANCE OPTIMIZATION
-- =============================================================================
-- Skill Level: PERFORMANCE
-- Estimated Time: 45-60 minutes
-- Prerequisites: Lessons 01-04
--
-- In this lesson you will learn:
--   1. Using EXPLAIN to analyze query plans
--   2. Reading query profiles in Snowsight
--   3. Full table scans vs partition pruning
--   4. Micro-partition pruning with timestamps
--   5. Clustering key concepts
--   6. Query optimization tips
--   7. RESULT_SCAN for query metadata
--   8. QUERY_HISTORY for self-analysis
--
-- WHY PERFORMANCE MATTERS FOR SECURITY:
--   Threat hunting and incident response require fast queries on massive
--   datasets. A poorly tuned query on billions of network logs can take
--   minutes instead of seconds — time you don't have during an active breach.
-- =============================================================================

USE ROLE ACCOUNTADMIN;
USE WAREHOUSE INGEST;
USE SCHEMA ANALYTICS_DEV_DB.STAGING;

SET analysis_start = '2024-06-01'::TIMESTAMP;
SET analysis_end   = '2024-06-30'::TIMESTAMP;

-- =============================================================================
-- SECTION 1: EXPLAIN — UNDERSTANDING QUERY PLANS
-- =============================================================================
-- EXPLAIN shows HOW Snowflake will execute a query without actually running it.
-- It reveals the execution plan: which operations run, in what order, and
-- what optimizations Snowflake applies.

-- Example 1a: Basic EXPLAIN
-- Run this to see the plan for a simple filtered query.
EXPLAIN
SELECT
    incident_id,
    incident_type,
    severity,
    incident_timestamp
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
WHERE severity = 'CRITICAL'
  AND incident_timestamp BETWEEN $analysis_start AND $analysis_end;
-- WHAT TO LOOK FOR in the output:
--   - "TableScan" nodes: shows which table is being read
--   - "partitionsTotal" vs "partitionsAssigned": pruning effectiveness
--   - If partitionsAssigned << partitionsTotal, pruning is working well

-- Example 1b: EXPLAIN on a join query
-- Joins are where performance issues most commonly appear.
EXPLAIN
SELECT
    si.incident_id,
    si.severity,
    v.cve_id,
    v.cvss_score
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS si
INNER JOIN ANALYTICS_DEV_DB.STAGING.INCIDENT_VULNERABILITIES iv
    ON si.incident_id = iv.incident_id
INNER JOIN ANALYTICS_DEV_DB.STAGING.VULNERABILITIES v
    ON iv.vuln_id = v.vuln_id
WHERE si.severity = 'CRITICAL';
-- WHAT TO LOOK FOR:
--   - Join type: HashJoin is common and efficient for large tables
--   - Join order: Snowflake's optimizer picks the order, but check if
--     the smaller table is on the build side (right side of hash join)

-- =============================================================================
-- SECTION 2: READING QUERY PROFILES IN SNOWSIGHT
-- =============================================================================
-- Snowsight's Query Profile is the richest tool for understanding performance.
-- You cannot run it from SQL alone — but you can guide your investigation.
--
-- HOW TO ACCESS:
--   1. Run any query in Snowsight
--   2. Click the query ID in the results panel
--   3. Click "Query Profile" tab
--
-- WHAT TO LOOK FOR IN THE PROFILE:
--   - Node execution times: which step took the longest?
--   - Percentage of total time per node
--   - Spilling to local/remote storage (bad sign — means not enough memory)
--   - Pruning statistics on TableScan nodes
--   - Data distribution in join nodes (skew = uneven distribution = slow)
--
-- KEY METRICS TO CHECK:
--   Bytes scanned       — Less is better. Pruning reduces this.
--   Partitions scanned  — Compare to total partitions. Lower ratio = better.
--   Spillage            — If "Bytes spilled to local" or "remote" > 0,
--                         consider a larger warehouse or query restructuring.
--   Rows produced       — If a node produces millions of rows that the
--                         next node filters down to hundreds, push the filter earlier.

-- =============================================================================
-- SECTION 3: FULL TABLE SCANS VS PARTITION PRUNING
-- =============================================================================
-- Snowflake stores data in micro-partitions (50-500 MB compressed).
-- Each partition has metadata: min/max values per column.
-- When you filter on a column, Snowflake can SKIP partitions that
-- cannot contain matching rows. This is called PARTITION PRUNING.

-- Example 3a: GOOD pruning — filtering on timestamp (natural clustering)
-- Timestamps are usually well-clustered because data arrives in order.
-- This query should prune most partitions.
SELECT COUNT(*) AS matching_events
FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
WHERE event_timestamp BETWEEN $analysis_start AND $analysis_end;
-- After running, check the query profile:
-- "Partitions scanned" should be MUCH less than "Partitions total"

-- Example 3b: POOR pruning — filtering on a non-clustered column
-- source_ip values are scattered across all partitions, so every
-- partition must be scanned.
SELECT COUNT(*) AS matching_events
FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
WHERE source_ip = '192.168.1.100';
-- After running, check the query profile:
-- "Partitions scanned" will likely equal "Partitions total" = FULL SCAN

-- Example 3c: COMBINING filters for better pruning
-- Start with the timestamp filter (good pruning), then add the IP filter.
-- The timestamp prunes first, then the IP filter runs on fewer partitions.
SELECT COUNT(*) AS matching_events
FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
WHERE event_timestamp BETWEEN $analysis_start AND $analysis_end
  AND source_ip = '192.168.1.100';
-- TIP: Always include a timestamp filter on large tables — it's your
-- most effective pruning predicate for security data.

-- =============================================================================
-- SECTION 4: MICRO-PARTITION PRUNING DEEP DIVE
-- =============================================================================
-- Use SYSTEM$CLUSTERING_INFORMATION to see how well data is clustered.

-- Example 4a: Check clustering quality for the network traffic table
-- This function returns clustering depth and overlap statistics.
SELECT SYSTEM$CLUSTERING_INFORMATION(
    'ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC',
    '(event_timestamp)'
);
-- OUTPUT INTERPRETATION:
--   "average_depth": Lower is better. 1.0 = perfectly clustered.
--   "average_overlaps": Lower is better. 0 = no partition overlap on this key.
--   If average_depth is high (>5), consider adding a clustering key.

-- Example 4b: Compare clustering on different columns
SELECT SYSTEM$CLUSTERING_INFORMATION(
    'ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC',
    '(source_ip)'
);
-- Compare the output to Example 4a. source_ip will likely have
-- much higher depth and overlap than event_timestamp.

-- =============================================================================
-- SECTION 5: CLUSTERING KEY CONCEPTS
-- =============================================================================
-- A clustering key tells Snowflake to reorganize data for better pruning.
-- Only add clustering keys to LARGE tables (billions of rows) where
-- specific filters are used frequently.
--
-- SYNTAX (DO NOT RUN unless you own the table and understand the cost):
--   ALTER TABLE ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
--       CLUSTER BY (event_timestamp, source_ip);
--
-- WHEN TO CLUSTER:
--   - Table has billions of rows
--   - Queries consistently filter on the same columns
--   - SYSTEM$CLUSTERING_INFORMATION shows high depth (>5)
--   - Query profile shows poor partition pruning
--
-- WHEN NOT TO CLUSTER:
--   - Small tables (< 1 GB) — Snowflake handles these fine
--   - Tables with constantly changing query patterns
--   - Tables that are rarely queried
--
-- COST: Automatic Clustering is a serverless feature that runs in
-- the background. It consumes credits. Only cluster what you need.

-- =============================================================================
-- SECTION 6: QUERY OPTIMIZATION TIPS
-- =============================================================================

-- TIP 1: PREDICATE PUSHDOWN — push filters as early as possible
-- BAD: Filter after the join (scans everything, then filters)
EXPLAIN
SELECT si.incident_id, v.cve_id, v.cvss_score
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS si
INNER JOIN ANALYTICS_DEV_DB.STAGING.INCIDENT_VULNERABILITIES iv
    ON si.incident_id = iv.incident_id
INNER JOIN ANALYTICS_DEV_DB.STAGING.VULNERABILITIES v
    ON iv.vuln_id = v.vuln_id
WHERE si.incident_timestamp BETWEEN $analysis_start AND $analysis_end
  AND v.cvss_score >= 9.0;
-- Snowflake's optimizer usually pushes predicates down automatically,
-- but writing them close to the table they filter makes intent clear.

-- TIP 2: Use CTEs to pre-filter before joining
-- This is both a readability AND performance pattern.
EXPLAIN
WITH critical_incidents AS (
    SELECT incident_id
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    WHERE severity = 'CRITICAL'
      AND incident_timestamp BETWEEN $analysis_start AND $analysis_end
),
high_cvss_vulns AS (
    SELECT vuln_id, cve_id, cvss_score
    FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES
    WHERE cvss_score >= 9.0
)
SELECT
    ci.incident_id,
    hv.cve_id,
    hv.cvss_score
FROM critical_incidents ci
INNER JOIN ANALYTICS_DEV_DB.STAGING.INCIDENT_VULNERABILITIES iv
    ON ci.incident_id = iv.incident_id
INNER JOIN high_cvss_vulns hv
    ON iv.vuln_id = hv.vuln_id;

-- TIP 3: Avoid SELECT * — only request columns you need
-- Every extra column increases bytes scanned and memory usage.

-- TIP 4: Use LIMIT during exploration
-- When threat hunting, start with LIMIT 100 to validate your logic
-- before running on the full dataset.

-- TIP 5: Avoid functions on filtered columns when possible
-- BAD:  WHERE DATE_TRUNC('day', event_timestamp) = '2024-06-15'
-- GOOD: WHERE event_timestamp >= '2024-06-15' AND event_timestamp < '2024-06-16'
-- Functions on columns prevent pruning because Snowflake can't use
-- the partition min/max metadata.

-- =============================================================================
-- SECTION 7: RESULT_SCAN — ANALYZING QUERY METADATA
-- =============================================================================
-- RESULT_SCAN retrieves the result of a previously executed query
-- using its query ID. Useful for post-processing EXPLAIN output or
-- any query result programmatically.

-- Example 7a: Capture and analyze an EXPLAIN result
-- Step 1: Run EXPLAIN (stores result with a query ID)
EXPLAIN
SELECT *
FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
WHERE event_timestamp BETWEEN $analysis_start AND $analysis_end
  AND protocol = 'TCP';

-- Step 2: Query the EXPLAIN output using LAST_QUERY_ID()
SELECT *
FROM TABLE(RESULT_SCAN(LAST_QUERY_ID()));

-- =============================================================================
-- SECTION 8: QUERY_HISTORY — SELF-ANALYSIS
-- =============================================================================
-- QUERY_HISTORY lets you analyze your own query patterns.
-- Use it to find your slowest queries and optimize them.

-- Example 8a: Your 10 slowest queries in the last 7 days
SELECT
    query_id,
    query_text,
    execution_status,
    total_elapsed_time / 1000                    AS elapsed_seconds,
    bytes_scanned / (1024*1024)                  AS mb_scanned,
    rows_produced,
    partitions_scanned,
    partitions_total,
    ROUND(
        partitions_scanned * 100.0
        / NULLIF(partitions_total, 0), 2
    )                                            AS pct_partitions_scanned,
    compilation_time / 1000                      AS compile_seconds,
    execution_time / 1000                        AS exec_seconds
FROM TABLE(INFORMATION_SCHEMA.QUERY_HISTORY(
    DATEADD('day', -7, CURRENT_TIMESTAMP()),
    CURRENT_TIMESTAMP(),
    10000
))
WHERE execution_status = 'SUCCESS'
  AND query_type = 'SELECT'
ORDER BY total_elapsed_time DESC
LIMIT 10;

-- Example 8b: Find queries with poor partition pruning
-- These are your optimization targets.
SELECT
    query_id,
    SUBSTR(query_text, 1, 100)                   AS query_preview,
    total_elapsed_time / 1000                    AS elapsed_seconds,
    partitions_scanned,
    partitions_total,
    ROUND(
        partitions_scanned * 100.0
        / NULLIF(partitions_total, 0), 2
    )                                            AS pct_partitions_scanned,
    bytes_scanned / (1024*1024*1024)             AS gb_scanned
FROM TABLE(INFORMATION_SCHEMA.QUERY_HISTORY(
    DATEADD('day', -7, CURRENT_TIMESTAMP()),
    CURRENT_TIMESTAMP(),
    10000
))
WHERE execution_status = 'SUCCESS'
  AND partitions_total > 100
  AND partitions_scanned * 1.0 / NULLIF(partitions_total, 0) > 0.8
ORDER BY bytes_scanned DESC
LIMIT 20;
-- Queries scanning >80% of partitions on large tables are prime candidates
-- for adding timestamp filters or clustering keys.

-- Example 8c: Queries that spilled to disk — memory pressure indicators
SELECT
    query_id,
    SUBSTR(query_text, 1, 100)                   AS query_preview,
    total_elapsed_time / 1000                    AS elapsed_seconds,
    bytes_spilled_to_local_storage / (1024*1024) AS mb_spilled_local,
    bytes_spilled_to_remote_storage / (1024*1024) AS mb_spilled_remote,
    warehouse_size
FROM TABLE(INFORMATION_SCHEMA.QUERY_HISTORY(
    DATEADD('day', -7, CURRENT_TIMESTAMP()),
    CURRENT_TIMESTAMP(),
    10000
))
WHERE (bytes_spilled_to_local_storage > 0 OR bytes_spilled_to_remote_storage > 0)
  AND execution_status = 'SUCCESS'
ORDER BY (bytes_spilled_to_local_storage + bytes_spilled_to_remote_storage) DESC
LIMIT 10;
-- If queries spill to REMOTE storage, that's a strong signal to:
--   1. Use a larger warehouse (more memory)
--   2. Restructure the query to reduce intermediate result sizes
--   3. Add filters to reduce the data volume earlier

-- =============================================================================
-- OPTIMIZATION CHECKLIST FOR SECURITY QUERIES
-- =============================================================================
-- Use this checklist when a threat hunt query is slow:
--
--  [ ] 1. Does the query have a timestamp filter?
--         → Always include one on large tables.
--
--  [ ] 2. Check partition pruning: run the query, then check the profile.
--         → partitions_scanned / partitions_total should be < 50%.
--
--  [ ] 3. Are you using SELECT *?
--         → Replace with only the columns you need.
--
--  [ ] 4. Are there functions on filter columns?
--         → Rewrite as range predicates.
--
--  [ ] 5. Is the query spilling?
--         → Scale up the warehouse or reduce intermediate data.
--
--  [ ] 6. Is the join producing a cartesian product?
--         → Check join predicates. Missing ON clause = accidental CROSS JOIN.
--
--  [ ] 7. For recurring queries, is the table well-clustered?
--         → Check SYSTEM$CLUSTERING_INFORMATION.
--
--  [ ] 8. Can you pre-filter with CTEs before joining?
--         → Reduce row counts early in the pipeline.
-- =============================================================================

-- =============================================================================
-- EXERCISES
-- =============================================================================
-- 1. Run EXPLAIN on a query that joins NETWORK_TRAFFIC to THREAT_INTEL
--    (matching source_ip to ioc_value). What does the plan look like?
--
-- 2. Query your QUERY_HISTORY to find queries from today that scanned
--    the most bytes. Which table was the most expensive to scan?
--
-- 3. Check SYSTEM$CLUSTERING_INFORMATION for SECURITY_INCIDENTS on
--    (incident_timestamp) vs (severity). Which is better clustered?
--
-- 4. Write two versions of the same query — one with a function on the
--    timestamp column and one with a range predicate. Compare the
--    partition pruning in their query profiles.
--
-- 5. Find any queries from this training session that spilled to disk.
--    What would you do to fix them?
-- =============================================================================
