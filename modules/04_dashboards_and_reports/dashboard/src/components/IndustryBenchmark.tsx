// =============================================================================
// Module 4: Dashboards and Reports
// Component: IndustryBenchmark
// Radar chart comparing our scores vs Cyber 500 industry averages.
// =============================================================================

import React from 'react';
import {
  RadarChart,
  PolarGrid,
  PolarAngleAxis,
  PolarRadiusAxis,
  Radar,
  Legend,
  Tooltip,
  ResponsiveContainer,
} from 'recharts';
import { useBenchmarkData, BenchmarkDimension } from '../hooks/useSnowflakeData';

const IndustryBenchmark: React.FC = () => {
  const { data, loading, error } = useBenchmarkData();

  if (loading) {
    return <div style={styles.loading}>Loading benchmark data...</div>;
  }
  if (error || !data) {
    return <div style={styles.error}>Error: {error}</div>;
  }

  return (
    <div style={styles.container}>
      <h2 style={styles.title}>Industry Benchmark</h2>
      <p style={styles.subtitle}>Our Scores vs Cyber 500 Industry Average</p>

      <ResponsiveContainer width="100%" height={320}>
        <RadarChart data={data} cx="50%" cy="50%" outerRadius="70%">
          <PolarGrid stroke="#1e293b" />
          <PolarAngleAxis
            dataKey="dimension"
            tick={{ fill: '#94a3b8', fontSize: 11 }}
          />
          <PolarRadiusAxis
            angle={90}
            domain={[0, 100]}
            tick={{ fill: '#475569', fontSize: 10 }}
            axisLine={false}
          />
          <Radar
            name="Our Score"
            dataKey="our_score"
            stroke="#6366f1"
            fill="#6366f1"
            fillOpacity={0.25}
            strokeWidth={2}
          />
          <Radar
            name="Industry Avg"
            dataKey="industry_avg"
            stroke="#f97316"
            fill="#f97316"
            fillOpacity={0.1}
            strokeWidth={2}
            strokeDasharray="5 5"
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
          <Legend wrapperStyle={{ color: '#94a3b8', fontSize: 12 }} />
        </RadarChart>
      </ResponsiveContainer>

      {/* Score comparison table */}
      <div style={styles.scoreTable}>
        {data.map((dim: BenchmarkDimension) => {
          const diff = dim.our_score - dim.industry_avg;
          const isAbove = diff > 0;
          return (
            <div key={dim.dimension} style={styles.scoreRow}>
              <span style={styles.scoreDimension}>{dim.dimension}</span>
              <div style={styles.scoreValues}>
                <span style={styles.ourScore}>{dim.our_score}</span>
                <span style={styles.vsLabel}>vs</span>
                <span style={styles.avgScore}>{dim.industry_avg}</span>
                <span
                  style={{
                    ...styles.diffBadge,
                    backgroundColor: isAbove ? 'rgba(34, 197, 94, 0.15)' : 'rgba(239, 68, 68, 0.15)',
                    color: isAbove ? '#22c55e' : '#ef4444',
                  }}
                >
                  {isAbove ? '+' : ''}{diff}
                </span>
              </div>
            </div>
          );
        })}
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
    margin: '0 0 4px 0',
  },
  subtitle: {
    color: '#64748b',
    fontSize: 13,
    margin: '0 0 16px 0',
  },
  scoreTable: {
    marginTop: 16,
    display: 'flex',
    flexDirection: 'column' as const,
    gap: 8,
  },
  scoreRow: {
    display: 'flex',
    justifyContent: 'space-between',
    alignItems: 'center',
    padding: '8px 12px',
    backgroundColor: '#0f172a',
    borderRadius: 8,
  },
  scoreDimension: {
    color: '#94a3b8',
    fontSize: 13,
  },
  scoreValues: {
    display: 'flex',
    alignItems: 'center',
    gap: 8,
  },
  ourScore: {
    color: '#6366f1',
    fontWeight: 700,
    fontSize: 14,
  },
  vsLabel: {
    color: '#475569',
    fontSize: 11,
  },
  avgScore: {
    color: '#f97316',
    fontWeight: 600,
    fontSize: 14,
  },
  diffBadge: {
    padding: '2px 8px',
    borderRadius: 12,
    fontSize: 12,
    fontWeight: 600,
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

export default IndustryBenchmark;
