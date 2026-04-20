// =============================================================================
// Module 4: Dashboards and Reports
// Custom hook: useSnowflakeData
// Provides mock data matching Snowflake view schemas for training purposes.
// Includes comments showing how to connect to real Snowflake SQL API.
// =============================================================================

import { useState, useEffect, useCallback } from 'react';

// ---------------------------------------------------------------------------
// PRODUCTION CONNECTION (commented out for training)
// To connect to a real Snowflake instance, use the Snowflake SQL API:
//
//   const SNOWFLAKE_CONFIG = {
//     account: process.env.REACT_APP_SNOWFLAKE_ACCOUNT,
//     // Auth via OAuth or key-pair — NEVER hardcode passwords
//     token: process.env.REACT_APP_SNOWFLAKE_TOKEN,
//     warehouse: process.env.REACT_APP_SNOWFLAKE_WAREHOUSE || 'INGEST',
//     database: process.env.REACT_APP_SNOWFLAKE_DATABASE || 'ANALYTICS_DEV_DB',
//     schema: process.env.REACT_APP_SNOWFLAKE_SCHEMA || 'STAGING',
//   };
//
//   async function querySnowflake(sql: string): Promise<any[]> {
//     const url = `https://${SNOWFLAKE_CONFIG.account}.snowflakecomputing.com/api/v2/statements`;
//     const response = await fetch(url, {
//       method: 'POST',
//       headers: {
//         'Content-Type': 'application/json',
//         'Authorization': `Bearer ${SNOWFLAKE_CONFIG.token}`,
//       },
//       body: JSON.stringify({
//         statement: sql,
//         warehouse: SNOWFLAKE_CONFIG.warehouse,
//         database: SNOWFLAKE_CONFIG.database,
//         schema: SNOWFLAKE_CONFIG.schema,
//       }),
//     });
//     const result = await response.json();
//     return result.data;
//   }
// ---------------------------------------------------------------------------

// Type definitions matching Snowflake view schemas

export interface IncidentSeverityBreakdown {
  severity: string;
  count: number;
  color: string;
}

export interface IncidentStatusBreakdown {
  status: string;
  count: number;
}

export interface DailyIncidentTrend {
  date: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
  total: number;
}

export interface VulnMatrixCell {
  severity: string;
  remediation_status: string;
  count: number;
}

export interface BenchmarkDimension {
  dimension: string;
  our_score: number;
  industry_avg: number;
}

export interface ThreatOverviewData {
  total_incidents: number;
  severity_breakdown: IncidentSeverityBreakdown[];
  status_breakdown: IncidentStatusBreakdown[];
}

// ---------------------------------------------------------------------------
// Mock data generators — realistic values matching the Snowflake view schemas
// ---------------------------------------------------------------------------

function generateThreatOverviewData(): ThreatOverviewData {
  return {
    total_incidents: 1247,
    severity_breakdown: [
      { severity: 'CRITICAL', count: 89, color: '#ef4444' },
      { severity: 'HIGH', count: 312, color: '#f97316' },
      { severity: 'MEDIUM', count: 534, color: '#eab308' },
      { severity: 'LOW', count: 312, color: '#22c55e' },
    ],
    status_breakdown: [
      { status: 'OPEN', count: 187 },
      { status: 'INVESTIGATING', count: 234 },
      { status: 'CONTAINMENT', count: 98 },
      { status: 'RESOLVED', count: 412 },
      { status: 'CLOSED', count: 316 },
    ],
  };
}

function generateDailyIncidentTrend(): DailyIncidentTrend[] {
  const data: DailyIncidentTrend[] = [];
  const baseDate = new Date('2025-01-01');
  for (let i = 0; i < 90; i++) {
    const date = new Date(baseDate);
    date.setDate(date.getDate() + i);
    const dayOfWeek = date.getDay();
    const weekendFactor = dayOfWeek === 0 || dayOfWeek === 6 ? 0.6 : 1;
    const trendFactor = 1 + Math.sin(i / 15) * 0.3;
    const critical = Math.max(0, Math.round((2 + Math.random() * 3) * weekendFactor * trendFactor));
    const high = Math.max(0, Math.round((5 + Math.random() * 7) * weekendFactor * trendFactor));
    const medium = Math.max(0, Math.round((8 + Math.random() * 10) * weekendFactor * trendFactor));
    const low = Math.max(0, Math.round((4 + Math.random() * 6) * weekendFactor * trendFactor));
    data.push({
      date: date.toISOString().split('T')[0],
      critical,
      high,
      medium,
      low,
      total: critical + high + medium + low,
    });
  }
  return data;
}

function generateVulnMatrix(): VulnMatrixCell[] {
  const severities = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
  const statuses = ['OPEN', 'IN_PROGRESS', 'REMEDIATED', 'MITIGATED', 'ACCEPTED'];
  const cells: VulnMatrixCell[] = [];
  const baseValues: Record<string, Record<string, number>> = {
    CRITICAL: { OPEN: 12, IN_PROGRESS: 18, REMEDIATED: 45, MITIGATED: 8, ACCEPTED: 2 },
    HIGH: { OPEN: 34, IN_PROGRESS: 42, REMEDIATED: 89, MITIGATED: 22, ACCEPTED: 11 },
    MEDIUM: { OPEN: 67, IN_PROGRESS: 55, REMEDIATED: 134, MITIGATED: 45, ACCEPTED: 34 },
    LOW: { OPEN: 45, IN_PROGRESS: 28, REMEDIATED: 98, MITIGATED: 33, ACCEPTED: 56 },
  };
  for (const severity of severities) {
    for (const status of statuses) {
      cells.push({
        severity,
        remediation_status: status,
        count: baseValues[severity][status],
      });
    }
  }
  return cells;
}

function generateBenchmarkData(): BenchmarkDimension[] {
  return [
    { dimension: 'Application Security', our_score: 78, industry_avg: 65 },
    { dimension: 'Endpoint Security', our_score: 82, industry_avg: 71 },
    { dimension: 'Network Security', our_score: 71, industry_avg: 68 },
    { dimension: 'IP Reputation', our_score: 88, industry_avg: 74 },
    { dimension: 'Patching Cadence', our_score: 64, industry_avg: 62 },
  ];
}

// ---------------------------------------------------------------------------
// Hook implementation
// ---------------------------------------------------------------------------

interface UseSnowflakeDataResult<T> {
  data: T | null;
  loading: boolean;
  error: string | null;
  refetch: () => void;
}

function useSnowflakeData<T>(fetcher: () => T, delay = 600): UseSnowflakeDataResult<T> {
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const fetch = useCallback(() => {
    setLoading(true);
    setError(null);
    // Simulate network delay for realistic training experience
    const timer = setTimeout(() => {
      try {
        setData(fetcher());
        setLoading(false);
      } catch (e) {
        setError(e instanceof Error ? e.message : 'Unknown error');
        setLoading(false);
      }
    }, delay);
    return () => clearTimeout(timer);
  }, [fetcher, delay]);

  useEffect(() => {
    const cleanup = fetch();
    return cleanup;
  }, [fetch]);

  return { data, loading, error, refetch: fetch };
}

// Exported hooks for each dashboard component
export function useThreatOverview() {
  return useSnowflakeData(generateThreatOverviewData);
}

export function useIncidentTimeline() {
  return useSnowflakeData(generateDailyIncidentTrend);
}

export function useVulnMatrix() {
  return useSnowflakeData(generateVulnMatrix);
}

export function useBenchmarkData() {
  return useSnowflakeData(generateBenchmarkData);
}
