// =============================================================================
// Module 4: Dashboards and Reports
// Component: ThreatOverview
// Shows total incidents, severity pie chart, and status bar chart.
// =============================================================================

import React from 'react';
import {
  PieChart,
  Pie,
  Cell,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  Legend,
} from 'recharts';
import { useThreatOverview } from '../hooks/useSnowflakeData';

const SEVERITY_COLORS: Record<string, string> = {
  CRITICAL: '#ef4444',
  HIGH: '#f97316',
  MEDIUM: '#eab308',
  LOW: '#22c55e',
};

const STATUS_COLOR = '#6366f1';

const ThreatOverview: React.FC = () => {
  const { data, loading, error } = useThreatOverview();

  if (loading) {
    return <div style={styles.loading}>Loading threat overview...</div>;
  }
  if (error || !data) {
    return <div style={styles.error}>Error: {error}</div>;
  }

  return (
    <div style={styles.container}>
      <h2 style={styles.title}>Threat Overview</h2>

      {/* Big number: total incidents */}
      <div style={styles.bigNumber}>
        <span style={styles.bigNumberValue}>{data.total_incidents.toLocaleString()}</span>
        <span style={styles.bigNumberLabel}>Total Incidents</span>
      </div>

      <div style={styles.chartsRow}>
        {/* Severity Pie Chart */}
        <div style={styles.chartContainer}>
          <h3 style={styles.chartTitle}>By Severity</h3>
          <ResponsiveContainer width="100%" height={220}>
            <PieChart>
              <Pie
                data={data.severity_breakdown}
                dataKey="count"
                nameKey="severity"
                cx="50%"
                cy="50%"
                outerRadius={80}
                label={({ severity, count }) => `${severity}: ${count}`}
                labelLine={true}
              >
                {data.severity_breakdown.map((entry) => (
                  <Cell
                    key={entry.severity}
                    fill={SEVERITY_COLORS[entry.severity] || '#8884d8'}
                  />
                ))}
              </Pie>
              <Tooltip
                contentStyle={{ backgroundColor: '#1e293b', border: '1px solid #334155' }}
                labelStyle={{ color: '#e2e8f0' }}
                itemStyle={{ color: '#e2e8f0' }}
              />
            </PieChart>
          </ResponsiveContainer>
        </div>

        {/* Status Bar Chart */}
        <div style={styles.chartContainer}>
          <h3 style={styles.chartTitle}>By Status</h3>
          <ResponsiveContainer width="100%" height={220}>
            <BarChart data={data.status_breakdown}>
              <XAxis
                dataKey="status"
                tick={{ fill: '#94a3b8', fontSize: 11 }}
                axisLine={{ stroke: '#334155' }}
              />
              <YAxis
                tick={{ fill: '#94a3b8', fontSize: 11 }}
                axisLine={{ stroke: '#334155' }}
              />
              <Tooltip
                contentStyle={{ backgroundColor: '#1e293b', border: '1px solid #334155' }}
                labelStyle={{ color: '#e2e8f0' }}
                itemStyle={{ color: '#e2e8f0' }}
              />
              <Bar dataKey="count" fill={STATUS_COLOR} radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Severity legend */}
      <div style={styles.legend}>
        {Object.entries(SEVERITY_COLORS).map(([severity, color]) => (
          <div key={severity} style={styles.legendItem}>
            <span style={{ ...styles.legendDot, backgroundColor: color }} />
            {severity}
          </div>
        ))}
      </div>
    </div>
  );
};

const styles: Record<string, React.CSSProperties> = {
  container: {
    backgroundColor: '#111827',
    borderRadius: 12,
    padding: 24,
    border: '1px solid #1e293b',
  },
  title: {
    color: '#e2e8f0',
    fontSize: 18,
    fontWeight: 600,
    margin: '0 0 16px 0',
  },
  bigNumber: {
    textAlign: 'center',
    marginBottom: 20,
  },
  bigNumberValue: {
    display: 'block',
    fontSize: 48,
    fontWeight: 700,
    color: '#f8fafc',
    lineHeight: 1.2,
  },
  bigNumberLabel: {
    display: 'block',
    fontSize: 14,
    color: '#64748b',
    marginTop: 4,
  },
  chartsRow: {
    display: 'flex',
    gap: 16,
  },
  chartContainer: {
    flex: 1,
  },
  chartTitle: {
    color: '#94a3b8',
    fontSize: 13,
    fontWeight: 500,
    margin: '0 0 8px 0',
    textAlign: 'center' as const,
  },
  legend: {
    display: 'flex',
    justifyContent: 'center',
    gap: 16,
    marginTop: 12,
  },
  legendItem: {
    display: 'flex',
    alignItems: 'center',
    gap: 6,
    color: '#94a3b8',
    fontSize: 12,
  },
  legendDot: {
    display: 'inline-block',
    width: 10,
    height: 10,
    borderRadius: '50%',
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

export default ThreatOverview;
