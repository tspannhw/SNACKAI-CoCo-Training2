// =============================================================================
// Module 4: Dashboards and Reports
// Component: VulnRiskMatrix
// Heatmap-style grid: severity (rows) vs remediation_status (columns)
// =============================================================================

import React from 'react';
import { useVulnMatrix, VulnMatrixCell } from '../hooks/useSnowflakeData';

const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
const STATUSES = ['OPEN', 'IN_PROGRESS', 'REMEDIATED', 'MITIGATED', 'ACCEPTED'];

const SEVERITY_ROW_COLORS: Record<string, string> = {
  CRITICAL: '#ef4444',
  HIGH: '#f97316',
  MEDIUM: '#eab308',
  LOW: '#22c55e',
};

function getCellColor(count: number, maxCount: number): string {
  if (count === 0) return '#0f172a';
  const intensity = Math.min(count / maxCount, 1);
  // Gradient from dark blue to bright blue-purple
  const r = Math.round(30 + intensity * 70);
  const g = Math.round(30 + intensity * 20);
  const b = Math.round(60 + intensity * 140);
  return `rgb(${r}, ${g}, ${b})`;
}

const VulnRiskMatrix: React.FC = () => {
  const { data, loading, error } = useVulnMatrix();

  if (loading) {
    return <div style={styles.loading}>Loading vulnerability matrix...</div>;
  }
  if (error || !data) {
    return <div style={styles.error}>Error: {error}</div>;
  }

  const cellMap = new Map<string, number>();
  let maxCount = 0;
  for (const cell of data) {
    const key = `${cell.severity}|${cell.remediation_status}`;
    cellMap.set(key, cell.count);
    if (cell.count > maxCount) maxCount = cell.count;
  }

  const totalByStatus: Record<string, number> = {};
  for (const status of STATUSES) {
    totalByStatus[status] = SEVERITIES.reduce(
      (sum, sev) => sum + (cellMap.get(`${sev}|${status}`) || 0),
      0
    );
  }

  return (
    <div style={styles.container}>
      <h2 style={styles.title}>Vulnerability Risk Matrix</h2>
      <p style={styles.subtitle}>Severity vs Remediation Status</p>

      <div style={styles.tableWrapper}>
        <table style={styles.table}>
          <thead>
            <tr>
              <th style={styles.headerCell}>Severity</th>
              {STATUSES.map((status) => (
                <th key={status} style={styles.headerCell}>
                  {status.replace('_', ' ')}
                </th>
              ))}
              <th style={styles.headerCell}>Total</th>
            </tr>
          </thead>
          <tbody>
            {SEVERITIES.map((severity) => {
              const rowTotal = STATUSES.reduce(
                (sum, status) => sum + (cellMap.get(`${severity}|${status}`) || 0),
                0
              );
              return (
                <tr key={severity}>
                  <td style={styles.severityCell}>
                    <span
                      style={{
                        ...styles.severityDot,
                        backgroundColor: SEVERITY_ROW_COLORS[severity],
                      }}
                    />
                    {severity}
                  </td>
                  {STATUSES.map((status) => {
                    const count = cellMap.get(`${severity}|${status}`) || 0;
                    return (
                      <td
                        key={status}
                        style={{
                          ...styles.dataCell,
                          backgroundColor: getCellColor(count, maxCount),
                          color: count > maxCount * 0.5 ? '#f8fafc' : '#94a3b8',
                        }}
                      >
                        {count}
                      </td>
                    );
                  })}
                  <td style={styles.totalCell}>{rowTotal}</td>
                </tr>
              );
            })}
            <tr>
              <td style={styles.totalRowLabel}>Total</td>
              {STATUSES.map((status) => (
                <td key={status} style={styles.totalCell}>
                  {totalByStatus[status]}
                </td>
              ))}
              <td style={styles.grandTotalCell}>
                {Object.values(totalByStatus).reduce((a, b) => a + b, 0)}
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <div style={styles.legend}>
        <span style={styles.legendLabel}>Low count</span>
        <div style={styles.legendGradient} />
        <span style={styles.legendLabel}>High count</span>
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
  tableWrapper: {
    overflowX: 'auto' as const,
  },
  table: {
    width: '100%',
    borderCollapse: 'collapse' as const,
    fontSize: 13,
  },
  headerCell: {
    color: '#94a3b8',
    fontSize: 11,
    fontWeight: 600,
    textTransform: 'uppercase' as const,
    padding: '8px 12px',
    textAlign: 'center' as const,
    borderBottom: '1px solid #1e293b',
  },
  severityCell: {
    color: '#e2e8f0',
    padding: '10px 12px',
    fontWeight: 500,
    display: 'flex',
    alignItems: 'center',
    gap: 8,
    borderBottom: '1px solid #1e293b',
  },
  severityDot: {
    display: 'inline-block',
    width: 8,
    height: 8,
    borderRadius: '50%',
  },
  dataCell: {
    textAlign: 'center' as const,
    padding: '10px 12px',
    fontWeight: 600,
    borderBottom: '1px solid #1e293b',
    borderRadius: 4,
    transition: 'background-color 0.2s',
  },
  totalCell: {
    textAlign: 'center' as const,
    padding: '10px 12px',
    color: '#e2e8f0',
    fontWeight: 700,
    borderBottom: '1px solid #1e293b',
  },
  totalRowLabel: {
    color: '#94a3b8',
    padding: '10px 12px',
    fontWeight: 600,
    textTransform: 'uppercase' as const,
  },
  grandTotalCell: {
    textAlign: 'center' as const,
    padding: '10px 12px',
    color: '#f8fafc',
    fontWeight: 700,
    fontSize: 15,
  },
  legend: {
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'center',
    gap: 8,
    marginTop: 16,
  },
  legendLabel: {
    color: '#64748b',
    fontSize: 11,
  },
  legendGradient: {
    width: 120,
    height: 8,
    borderRadius: 4,
    background: 'linear-gradient(to right, #0f172a, #1e3a8a, #6366f1)',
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

export default VulnRiskMatrix;
