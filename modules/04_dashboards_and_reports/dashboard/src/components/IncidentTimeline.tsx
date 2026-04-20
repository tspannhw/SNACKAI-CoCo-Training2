// =============================================================================
// Module 4: Dashboards and Reports
// Component: IncidentTimeline
// Line chart of incidents over time, stacked by severity, with date range.
// =============================================================================

import React, { useState, useMemo } from 'react';
import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  Legend,
} from 'recharts';
import { useIncidentTimeline, DailyIncidentTrend } from '../hooks/useSnowflakeData';

const SEVERITY_COLORS: Record<string, string> = {
  critical: '#ef4444',
  high: '#f97316',
  medium: '#eab308',
  low: '#22c55e',
};

type DateRange = '7d' | '30d' | '90d';

const IncidentTimeline: React.FC = () => {
  const { data, loading, error } = useIncidentTimeline();
  const [dateRange, setDateRange] = useState<DateRange>('30d');

  const filteredData = useMemo(() => {
    if (!data) return [];
    const daysMap: Record<DateRange, number> = { '7d': 7, '30d': 30, '90d': 90 };
    const days = daysMap[dateRange];
    return data.slice(-days);
  }, [data, dateRange]);

  if (loading) {
    return <div style={styles.loading}>Loading incident timeline...</div>;
  }
  if (error || !data) {
    return <div style={styles.error}>Error: {error}</div>;
  }

  return (
    <div style={styles.container}>
      <div style={styles.header}>
        <h2 style={styles.title}>Incident Timeline</h2>
        <div style={styles.rangeButtons}>
          {(['7d', '30d', '90d'] as DateRange[]).map((range) => (
            <button
              key={range}
              onClick={() => setDateRange(range)}
              style={{
                ...styles.rangeButton,
                ...(dateRange === range ? styles.rangeButtonActive : {}),
              }}
            >
              {range}
            </button>
          ))}
        </div>
      </div>

      <ResponsiveContainer width="100%" height={280}>
        <AreaChart data={filteredData}>
          <defs>
            {Object.entries(SEVERITY_COLORS).map(([key, color]) => (
              <linearGradient key={key} id={`gradient_${key}`} x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor={color} stopOpacity={0.3} />
                <stop offset="95%" stopColor={color} stopOpacity={0} />
              </linearGradient>
            ))}
          </defs>
          <XAxis
            dataKey="date"
            tick={{ fill: '#64748b', fontSize: 10 }}
            axisLine={{ stroke: '#334155' }}
            tickFormatter={(value: string) => {
              const d = new Date(value);
              return `${d.getMonth() + 1}/${d.getDate()}`;
            }}
          />
          <YAxis
            tick={{ fill: '#64748b', fontSize: 11 }}
            axisLine={{ stroke: '#334155' }}
          />
          <Tooltip
            contentStyle={{
              backgroundColor: '#1e293b',
              border: '1px solid #334155',
              borderRadius: 8,
            }}
            labelStyle={{ color: '#e2e8f0' }}
            itemStyle={{ color: '#e2e8f0' }}
          />
          <Legend
            wrapperStyle={{ color: '#94a3b8', fontSize: 12 }}
          />
          <Area
            type="monotone"
            dataKey="critical"
            stackId="1"
            stroke={SEVERITY_COLORS.critical}
            fill={`url(#gradient_critical)`}
            name="Critical"
          />
          <Area
            type="monotone"
            dataKey="high"
            stackId="1"
            stroke={SEVERITY_COLORS.high}
            fill={`url(#gradient_high)`}
            name="High"
          />
          <Area
            type="monotone"
            dataKey="medium"
            stackId="1"
            stroke={SEVERITY_COLORS.medium}
            fill={`url(#gradient_medium)`}
            name="Medium"
          />
          <Area
            type="monotone"
            dataKey="low"
            stackId="1"
            stroke={SEVERITY_COLORS.low}
            fill={`url(#gradient_low)`}
            name="Low"
          />
        </AreaChart>
      </ResponsiveContainer>

      <div style={styles.summary}>
        <SummaryCard
          label="Total (period)"
          value={filteredData.reduce((sum: number, d: DailyIncidentTrend) => sum + d.total, 0)}
        />
        <SummaryCard
          label="Avg/day"
          value={Math.round(
            filteredData.reduce((sum: number, d: DailyIncidentTrend) => sum + d.total, 0) / filteredData.length
          )}
        />
        <SummaryCard
          label="Peak day"
          value={Math.max(...filteredData.map((d: DailyIncidentTrend) => d.total))}
        />
      </div>
    </div>
  );
};

const SummaryCard: React.FC<{ label: string; value: number }> = ({ label, value }) => (
  <div style={styles.summaryCard}>
    <span style={styles.summaryValue}>{value.toLocaleString()}</span>
    <span style={styles.summaryLabel}>{label}</span>
  </div>
);

const styles: Record<string, React.CSSProperties> = {
  container: {
    backgroundColor: '#111827',
    borderRadius: 12,
    padding: 24,
    border: '1px solid #1e293b',
  },
  header: {
    display: 'flex',
    justifyContent: 'space-between',
    alignItems: 'center',
    marginBottom: 16,
  },
  title: {
    color: '#e2e8f0',
    fontSize: 18,
    fontWeight: 600,
    margin: 0,
  },
  rangeButtons: {
    display: 'flex',
    gap: 4,
  },
  rangeButton: {
    background: '#1e293b',
    border: '1px solid #334155',
    borderRadius: 6,
    color: '#94a3b8',
    padding: '4px 12px',
    fontSize: 12,
    cursor: 'pointer',
  },
  rangeButtonActive: {
    background: '#6366f1',
    borderColor: '#6366f1',
    color: '#ffffff',
  },
  summary: {
    display: 'flex',
    gap: 16,
    marginTop: 16,
  },
  summaryCard: {
    flex: 1,
    backgroundColor: '#0f172a',
    borderRadius: 8,
    padding: '12px 16px',
    textAlign: 'center' as const,
  },
  summaryValue: {
    display: 'block',
    fontSize: 22,
    fontWeight: 700,
    color: '#f8fafc',
  },
  summaryLabel: {
    display: 'block',
    fontSize: 11,
    color: '#64748b',
    marginTop: 2,
  },
  loading: {
    color: '#64748b',
    padding: 24,
    textAlign: 'center' as const,
  },
  error: {
    color: '#ef4444',
    padding: 24,
    textAlign: 'center' as const,
  },
};

export default IncidentTimeline;
