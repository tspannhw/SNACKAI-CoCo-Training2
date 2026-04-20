-- =============================================================================
-- ANSWER KEY: Exercises 7-9 (Advanced)
-- =============================================================================
-- These are complete, working answers. Try the exercises yourself first!
-- =============================================================================

USE ROLE ACCOUNTADMIN;
USE WAREHOUSE INGEST;
USE DATABASE ANALYTICS_DEV_DB;
USE SCHEMA STAGING;

SET lookback_days = 30;
SET analysis_start = DATEADD('day', -$lookback_days, CURRENT_DATE());
SET deviation_threshold = 2.0;


-- =============================================================================
-- EXERCISE 7: Build an Anomaly Detection Pipeline
-- =============================================================================

-- ── Exercise 7, Task 1: Baseline metrics per source_ip ──────────────────────
SELECT
    source_ip,
    COUNT(*)                        AS sample_count,
    ROUND(AVG(bytes_sent), 2)       AS avg_bytes_sent,
    ROUND(STDDEV(bytes_sent), 2)    AS stddev_bytes_sent,
    ROUND(AVG(bytes_received), 2)   AS avg_bytes_received,
    ROUND(STDDEV(bytes_received), 2) AS stddev_bytes_received
FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
WHERE event_timestamp >= $analysis_start
GROUP BY source_ip
HAVING COUNT(*) >= 10
ORDER BY avg_bytes_sent DESC;


-- ── Exercise 7, Task 2: Flag observations > 2 stddev ────────────────────────
WITH baselines AS (
    SELECT
        source_ip,
        AVG(bytes_sent)             AS avg_bytes,
        STDDEV(bytes_sent)          AS stddev_bytes,
        COUNT(*)                    AS sample_count
    FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
    WHERE event_timestamp >= $analysis_start
    GROUP BY source_ip
    HAVING COUNT(*) >= 10
),
deviations AS (
    SELECT
        nt.log_id,
        nt.event_timestamp,
        nt.source_ip,
        nt.destination_ip,
        nt.bytes_sent,
        b.avg_bytes,
        b.stddev_bytes,
        ROUND(
            (nt.bytes_sent - b.avg_bytes) / NULLIF(b.stddev_bytes, 0), 2
        )                           AS z_score
    FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC nt
        INNER JOIN baselines b ON nt.source_ip = b.source_ip
    WHERE nt.event_timestamp >= $analysis_start
)
SELECT *
FROM deviations
WHERE ABS(z_score) > $deviation_threshold
ORDER BY ABS(z_score) DESC
LIMIT 50;


-- ── Exercise 7, Task 3: Correlate flagged anomalies with incidents ──────────
WITH baselines AS (
    SELECT
        source_ip,
        AVG(bytes_sent)             AS avg_bytes,
        STDDEV(bytes_sent)          AS stddev_bytes
    FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
    WHERE event_timestamp >= $analysis_start
    GROUP BY source_ip
    HAVING COUNT(*) >= 10
),
flagged_ips AS (
    SELECT DISTINCT
        nt.source_ip,
        MAX(ROUND(
            (nt.bytes_sent - b.avg_bytes) / NULLIF(b.stddev_bytes, 0), 2
        ))                          AS max_z_score
    FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC nt
        INNER JOIN baselines b ON nt.source_ip = b.source_ip
    WHERE ABS((nt.bytes_sent - b.avg_bytes) / NULLIF(b.stddev_bytes, 0)) > $deviation_threshold
    GROUP BY nt.source_ip
)
SELECT
    fi.source_ip,
    fi.max_z_score,
    si.incident_id,
    si.severity                     AS incident_severity,
    a.anomaly_id,
    a.risk_score                    AS anomaly_risk_score
FROM flagged_ips fi
    LEFT JOIN ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS si
        ON fi.source_ip = si.source_ip
    LEFT JOIN ANALYTICS_DEV_DB.STAGING.ANOMALIES a
        ON fi.source_ip = a.entity_id
           AND a.entity_type = 'IP'
ORDER BY fi.max_z_score DESC
LIMIT 30;


-- ── Exercise 7, Task 4: Composite risk scoring model ────────────────────────
WITH baselines AS (
    SELECT
        source_ip,
        AVG(bytes_sent)             AS avg_bytes,
        STDDEV(bytes_sent)          AS stddev_bytes,
        COUNT(*)                    AS event_count
    FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
    WHERE event_timestamp >= $analysis_start
    GROUP BY source_ip
    HAVING COUNT(*) >= 10
),
deviation_scores AS (
    SELECT
        source_ip,
        event_count,
        -- Deviation score: z-score magnitude * 10, capped at 40
        LEAST(
            ROUND(
                MAX(ABS((nt.bytes_sent - b.avg_bytes) / NULLIF(b.stddev_bytes, 0))) * 10, 1
            ), 40
        )                           AS deviation_score
    FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC nt
        INNER JOIN baselines b ON nt.source_ip = b.source_ip
    GROUP BY source_ip, event_count
),
threat_intel_flag AS (
    SELECT DISTINCT
        ioc_value                   AS source_ip,
        30                          AS threat_score
    FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL
    WHERE ioc_type = 'IP'
)
SELECT
    ds.source_ip,
    ds.deviation_score,
    -- Frequency score: log-scaled event count * 10, capped at 30
    LEAST(ROUND(LOG(10, ds.event_count) * 10, 1), 30)
                                    AS frequency_score,
    COALESCE(ti.threat_score, 0)    AS threat_score,
    -- Composite = deviation + frequency + threat
    ds.deviation_score
        + LEAST(ROUND(LOG(10, ds.event_count) * 10, 1), 30)
        + COALESCE(ti.threat_score, 0)
                                    AS composite_score
FROM deviation_scores ds
    LEFT JOIN threat_intel_flag ti ON ds.source_ip = ti.source_ip
ORDER BY composite_score DESC
LIMIT 25;


-- ── Exercise 7, Task 5: Alert priority queue ────────────────────────────────
WITH baselines AS (
    SELECT
        source_ip,
        AVG(bytes_sent)             AS avg_bytes,
        STDDEV(bytes_sent)          AS stddev_bytes,
        COUNT(*)                    AS event_count
    FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
    WHERE event_timestamp >= $analysis_start
    GROUP BY source_ip
    HAVING COUNT(*) >= 10
),
deviation_scores AS (
    SELECT
        b.source_ip,
        b.event_count,
        LEAST(
            ROUND(MAX(ABS((nt.bytes_sent - b.avg_bytes) / NULLIF(b.stddev_bytes, 0))) * 10, 1),
            40
        )                           AS deviation_score
    FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC nt
        INNER JOIN baselines b ON nt.source_ip = b.source_ip
    GROUP BY b.source_ip, b.event_count
),
threat_intel_flag AS (
    SELECT DISTINCT ioc_value AS source_ip, 30 AS threat_score
    FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL WHERE ioc_type = 'IP'
),
scored AS (
    SELECT
        ds.source_ip,
        ds.event_count,
        ds.deviation_score,
        LEAST(ROUND(LOG(10, ds.event_count) * 10, 1), 30) AS frequency_score,
        COALESCE(ti.threat_score, 0) AS threat_score,
        ds.deviation_score
            + LEAST(ROUND(LOG(10, ds.event_count) * 10, 1), 30)
            + COALESCE(ti.threat_score, 0) AS composite_score
    FROM deviation_scores ds
        LEFT JOIN threat_intel_flag ti ON ds.source_ip = ti.source_ip
)
SELECT
    ROW_NUMBER() OVER (ORDER BY composite_score DESC) AS priority_rank,
    source_ip,
    composite_score,
    CASE
        WHEN composite_score >= 70 THEN 'CRITICAL'
        WHEN composite_score >= 50 THEN 'HIGH'
        WHEN composite_score >= 30 THEN 'MEDIUM'
        ELSE 'LOW'
    END                             AS alert_level,
    CASE
        WHEN composite_score >= 70 THEN 'Immediate investigation — isolate host, capture forensics'
        WHEN composite_score >= 50 THEN 'Priority investigation — review traffic and correlate with intel'
        WHEN composite_score >= 30 THEN 'Monitor closely — add to watchlist for next 48 hours'
        ELSE 'Log for baseline — no immediate action required'
    END                             AS recommended_action,
    deviation_score,
    frequency_score,
    threat_score
FROM scored
ORDER BY priority_rank
LIMIT 25;


-- =============================================================================
-- EXERCISE 8: AI-Powered Threat Triage
-- =============================================================================

-- ── Exercise 8, Task 1: AI_CLASSIFY incident descriptions ───────────────────
SELECT
    incident_id,
    LEFT(description, 200)          AS description_preview,
    SNOWFLAKE.CORTEX.AI_CLASSIFY(
        description,
        ['Malware', 'Phishing', 'Data Exfiltration', 'Unauthorized Access',
         'Denial of Service', 'Insider Threat', 'Misconfiguration']
    )                               AS ai_category,
    severity                        AS human_severity
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
WHERE description IS NOT NULL
LIMIT 10;  -- COST CONTROL


-- ── Exercise 8, Task 2: AI_EXTRACT IOCs from descriptions ───────────────────
SELECT
    incident_id,
    LEFT(description, 150)          AS description_preview,
    SNOWFLAKE.CORTEX.AI_EXTRACT(
        description,
        ['ip_address', 'domain', 'file_hash', 'email_address', 'cve_id']
    )                               AS extracted_iocs
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
WHERE description IS NOT NULL
LIMIT 10;  -- COST CONTROL


-- ── Exercise 8, Task 3: AI_COMPLETE response recommendations ────────────────
SELECT
    incident_id,
    severity,
    LEFT(description, 100)          AS description_preview,
    SNOWFLAKE.CORTEX.AI_COMPLETE(
        'llama3.1-8b',
        'You are a senior security analyst. Given this security incident, '
        || 'provide exactly 3 specific response actions as bullet points.' || chr(10)
        || 'Incident: ' || description || chr(10)
        || 'Severity: ' || severity || chr(10)
        || 'Response actions:'
    )                               AS ai_recommendations
FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
WHERE severity = 'Critical'
  AND description IS NOT NULL
LIMIT 5;  -- COST CONTROL


-- ── Exercise 8, Task 4: Full triage pipeline ────────────────────────────────
WITH base_incidents AS (
    -- Start with a small set to control costs
    SELECT
        incident_id,
        description,
        severity,
        status
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    WHERE severity IN ('CRITICAL', 'HIGH')
      AND description IS NOT NULL
    LIMIT 5
),
classified AS (
    SELECT
        incident_id,
        description,
        severity,
        status,
        SNOWFLAKE.CORTEX.AI_CLASSIFY(
            description,
            ['Malware', 'Phishing', 'Data Exfiltration', 'Unauthorized Access',
             'Denial of Service', 'Insider Threat', 'Misconfiguration']
        )                           AS ai_category
    FROM base_incidents
),
extracted AS (
    SELECT
        c.*,
        SNOWFLAKE.CORTEX.AI_EXTRACT(
            description,
            ['ip_address', 'domain', 'file_hash', 'cve_id']
        )                           AS extracted_iocs
    FROM classified c
),
recommended AS (
    SELECT
        e.*,
        SNOWFLAKE.CORTEX.AI_COMPLETE(
            'llama3.1-8b',
            'Incident category: ' || e.ai_category::STRING || chr(10)
            || 'Severity: ' || e.severity || chr(10)
            || 'Extracted IOCs: ' || e.extracted_iocs::STRING || chr(10)
            || 'Provide 3 prioritized response actions as bullet points.'
        )                           AS ai_response_plan
    FROM extracted e
)
SELECT
    incident_id,
    severity,
    ai_category,
    extracted_iocs,
    ai_response_plan
FROM recommended;


-- ── Exercise 8, Task 5: Compare AI vs human severity ────────────────────────
WITH severity_comparison AS (
    SELECT
        incident_id,
        severity                    AS human_severity,
        SNOWFLAKE.CORTEX.AI_CLASSIFY(
            description,
            ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']
        )                           AS ai_predicted_severity
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    WHERE description IS NOT NULL
    LIMIT 10  -- COST CONTROL
)
SELECT
    incident_id,
    human_severity,
    ai_predicted_severity,
    CASE
        WHEN human_severity = ai_predicted_severity::STRING THEN 'MATCH'
        ELSE 'MISMATCH'
    END                             AS agreement,
    -- Overall accuracy
    COUNT(CASE WHEN human_severity = ai_predicted_severity::STRING THEN 1 END)
        OVER () * 100.0
        / COUNT(*) OVER ()          AS overall_accuracy_pct
FROM severity_comparison
ORDER BY incident_id;


-- =============================================================================
-- EXERCISE 9: Proactive Threat Hunting
-- =============================================================================

SET lookback_days = 14;
SET analysis_start = DATEADD('day', -$lookback_days, CURRENT_DATE());

-- ── Exercise 9, Task 1: Hunt for beaconing patterns ─────────────────────────
WITH connection_intervals AS (
    SELECT
        source_ip,
        destination_ip,
        event_timestamp,
        LAG(event_timestamp) OVER (
            PARTITION BY source_ip, destination_ip
            ORDER BY event_timestamp
        )                           AS prev_timestamp,
        DATEDIFF('second', 
            LAG(event_timestamp) OVER (
                PARTITION BY source_ip, destination_ip
                ORDER BY event_timestamp
            ),
            event_timestamp
        )                           AS interval_sec
    FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
    WHERE event_timestamp >= $analysis_start
),
beacon_candidates AS (
    SELECT
        source_ip,
        destination_ip,
        COUNT(*)                    AS connection_count,
        ROUND(AVG(interval_sec), 1) AS avg_interval_sec,
        ROUND(STDDEV(interval_sec), 1) AS stddev_interval_sec
    FROM connection_intervals
    WHERE interval_sec IS NOT NULL
    GROUP BY source_ip, destination_ip
    HAVING COUNT(*) > 5
)
SELECT
    source_ip,
    destination_ip,
    connection_count,
    avg_interval_sec,
    stddev_interval_sec,
    -- Low stddev relative to mean = regular interval = beaconing
    CASE
        WHEN stddev_interval_sec < 60 THEN 'HIGH — regular interval detected'
        WHEN stddev_interval_sec < 300 THEN 'MEDIUM — semi-regular interval'
        ELSE 'LOW — irregular pattern'
    END                             AS beacon_confidence
FROM beacon_candidates
WHERE stddev_interval_sec < 60
ORDER BY connection_count DESC
LIMIT 20;


-- ── Exercise 9, Task 2: Hunt for lateral movement ───────────────────────────
WITH lateral_indicators AS (
    SELECT
        source_ip,
        COUNT(DISTINCT incident_type)   AS distinct_incident_types,
        COUNT(DISTINCT destination_ip)  AS distinct_destinations,
        COUNT(*)                        AS total_incidents,
        MIN(incident_timestamp)         AS earliest_incident,
        MAX(incident_timestamp)         AS latest_incident
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    WHERE incident_timestamp >= $analysis_start
      AND source_ip IS NOT NULL
    GROUP BY source_ip
)
SELECT
    source_ip,
    distinct_incident_types,
    distinct_destinations,
    total_incidents,
    earliest_incident,
    latest_incident,
    DATEDIFF('hour', earliest_incident, latest_incident) AS activity_span_hours
FROM lateral_indicators
WHERE distinct_incident_types >= 3
   OR distinct_destinations >= 5
ORDER BY distinct_incident_types DESC, distinct_destinations DESC;


-- ── Exercise 9, Task 3: Correlate OSINT threat IPs with traffic ─────────────
WITH known_bad_ips AS (
    SELECT DISTINCT ip_address AS bad_ip
    FROM ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_IPS
),
matches AS (
    SELECT
        nt.log_id,
        nt.event_timestamp,
        nt.source_ip,
        nt.destination_ip,
        CASE
            WHEN nt.source_ip = kbi.bad_ip THEN 'SOURCE'
            ELSE 'DESTINATION'
        END                         AS match_direction,
        kbi.bad_ip                  AS matched_ioc,
        nt.bytes_sent,
        nt.action,
        nt.threat_category
    FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC nt
        INNER JOIN known_bad_ips kbi
            ON nt.source_ip = kbi.bad_ip
            OR nt.destination_ip = kbi.bad_ip
    WHERE nt.event_timestamp >= $analysis_start
)
SELECT
    matched_ioc,
    match_direction,
    COUNT(*)                        AS total_matches,
    MIN(event_timestamp)            AS first_seen,
    MAX(event_timestamp)            AS last_seen,
    SUM(bytes_sent)                 AS total_bytes_sent,
    COUNT(DISTINCT CASE WHEN match_direction = 'SOURCE' THEN destination_ip
                        ELSE source_ip END) AS unique_counterparts
FROM matches
GROUP BY matched_ioc, match_direction
ORDER BY total_matches DESC
LIMIT 20;


-- ── Exercise 9, Task 4: Identify potential data exfiltration ────────────────
WITH baselines AS (
    SELECT
        source_ip,
        AVG(bytes_sent)             AS avg_bytes_sent,
        STDDEV(bytes_sent)          AS stddev_bytes_sent,
        COUNT(*)                    AS baseline_samples
    FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
    WHERE event_timestamp >= $analysis_start
      AND event_timestamp < DATEADD('day', -1, CURRENT_DATE())
    GROUP BY source_ip
    HAVING COUNT(*) >= 10
),
current_session AS (
    SELECT
        source_ip,
        SUM(bytes_sent)             AS current_bytes_sent,
        COUNT(*)                    AS current_event_count
    FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
    WHERE event_timestamp >= DATEADD('day', -1, CURRENT_DATE())
    GROUP BY source_ip
),
exfil_candidates AS (
    SELECT
        cs.source_ip,
        cs.current_bytes_sent,
        ROUND(b.avg_bytes_sent, 0)  AS baseline_avg,
        ROUND(b.stddev_bytes_sent, 0) AS baseline_stddev,
        ROUND(
            (cs.current_bytes_sent - b.avg_bytes_sent) / NULLIF(b.stddev_bytes_sent, 0), 2
        )                           AS z_score
    FROM current_session cs
        INNER JOIN baselines b ON cs.source_ip = b.source_ip
    WHERE cs.current_bytes_sent > b.avg_bytes_sent + (3 * b.stddev_bytes_sent)
),
destination_details AS (
    SELECT
        ec.source_ip,
        ec.current_bytes_sent,
        ec.baseline_avg,
        ec.z_score,
        LISTAGG(DISTINCT nt.destination_ip, ', ')
            WITHIN GROUP (ORDER BY nt.destination_ip) AS destination_ips
    FROM exfil_candidates ec
        INNER JOIN ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC nt
            ON ec.source_ip = nt.source_ip
            AND nt.event_timestamp >= DATEADD('day', -1, CURRENT_DATE())
    GROUP BY ec.source_ip, ec.current_bytes_sent, ec.baseline_avg, ec.z_score
)
SELECT *
FROM destination_details
ORDER BY z_score DESC
LIMIT 20;


-- ── Exercise 9, Task 5: Comprehensive hunt — all signals combined ───────────
WITH beacon_score AS (
    -- Beaconing indicator (0-25 points)
    SELECT
        ci.source_ip,
        LEAST(
            ROUND(25 * (1 - COALESCE(STDDEV(ci.interval_sec), 9999) / 60.0), 1),
            25
        )                           AS beacon_pts
    FROM (
        SELECT
            source_ip,
            DATEDIFF('second',
                LAG(event_timestamp) OVER (
                    PARTITION BY source_ip, destination_ip
                    ORDER BY event_timestamp
                ),
                event_timestamp
            )                       AS interval_sec
        FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
        WHERE event_timestamp >= $analysis_start
    ) ci
    WHERE ci.interval_sec IS NOT NULL
    GROUP BY ci.source_ip
    HAVING COUNT(*) > 5
),
lateral_score AS (
    -- Lateral movement indicator (0-25 points)
    SELECT
        source_ip,
        LEAST(
            (COUNT(DISTINCT incident_type) * 5)
            + (COUNT(DISTINCT destination_ip) * 2),
            25
        )                           AS lateral_pts
    FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS
    WHERE incident_timestamp >= $analysis_start
      AND source_ip IS NOT NULL
    GROUP BY source_ip
),
osint_score AS (
    -- OSINT match indicator (0-25 points)
    SELECT
        nt.source_ip,
        25                          AS osint_pts
    FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC nt
        INNER JOIN ANALYTICS_DEV_DB.STAGING.OSINT_THREAT_IPS oi
            ON nt.source_ip = oi.ioc_value
    WHERE nt.event_timestamp >= $analysis_start
    GROUP BY nt.source_ip
),
exfil_score AS (
    -- Exfiltration indicator (0-25 points)
    SELECT
        source_ip,
        LEAST(
            ROUND(
                (SUM(bytes_sent) - AVG(AVG(bytes_sent)) OVER ())
                / NULLIF(STDDEV(bytes_sent), 0) * 5, 1
            ),
            25
        )                           AS exfil_pts
    FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC
    WHERE event_timestamp >= $analysis_start
    GROUP BY source_ip
    HAVING COUNT(*) >= 10
),
combined AS (
    SELECT
        COALESCE(bs.source_ip, ls.source_ip, os.source_ip, es.source_ip)
                                    AS source_ip,
        GREATEST(COALESCE(bs.beacon_pts, 0), 0)    AS beacon_pts,
        GREATEST(COALESCE(ls.lateral_pts, 0), 0)   AS lateral_pts,
        GREATEST(COALESCE(os.osint_pts, 0), 0)     AS osint_pts,
        GREATEST(COALESCE(es.exfil_pts, 0), 0)     AS exfil_pts,
        GREATEST(COALESCE(bs.beacon_pts, 0), 0)
            + GREATEST(COALESCE(ls.lateral_pts, 0), 0)
            + GREATEST(COALESCE(os.osint_pts, 0), 0)
            + GREATEST(COALESCE(es.exfil_pts, 0), 0)
                                    AS composite_hunt_score
    FROM beacon_score bs
        FULL OUTER JOIN lateral_score ls ON bs.source_ip = ls.source_ip
        FULL OUTER JOIN osint_score os
            ON COALESCE(bs.source_ip, ls.source_ip) = os.source_ip
        FULL OUTER JOIN exfil_score es
            ON COALESCE(bs.source_ip, ls.source_ip, os.source_ip) = es.source_ip
)
SELECT
    ROW_NUMBER() OVER (ORDER BY composite_hunt_score DESC) AS hunt_rank,
    source_ip,
    composite_hunt_score,
    CASE
        WHEN composite_hunt_score > 75 THEN 'CRITICAL'
        WHEN composite_hunt_score > 50 THEN 'HIGH'
        WHEN composite_hunt_score > 25 THEN 'MEDIUM'
        ELSE 'LOW'
    END                             AS hunt_priority,
    beacon_pts,
    lateral_pts,
    osint_pts,
    exfil_pts
FROM combined
WHERE composite_hunt_score > 0
ORDER BY hunt_rank
LIMIT 25;


-- =============================================================================
-- END OF ADVANCED ANSWER KEY
-- =============================================================================
