// =============================================================================
// Module 4: Dashboards and Reports
// App.tsx — Main application layout
// Dark-themed cybersecurity Threat Intelligence Dashboard
// =============================================================================

import React from 'react';
import ThreatOverview from './components/ThreatOverview';
import IncidentTimeline from './components/IncidentTimeline';
import VulnRiskMatrix from './components/VulnRiskMatrix';
import IndustryBenchmark from './components/IndustryBenchmark';

const App: React.FC = () => {
  return (
    <div style={styles.app}>
      {/* Header */}
      <header style={styles.header}>
        <div style={styles.headerContent}>
          <div style={styles.titleGroup}>
            <div style={styles.logoIcon}>&#9632;</div>
            <div>
              <h1 style={styles.appTitle}>Threat Intelligence Dashboard</h1>
              <p style={styles.appSubtitle}>
                ANALYTICS_DEV_DB.STAGING &mdash; Security Operations Center
              </p>
            </div>
          </div>
          <div style={styles.headerMeta}>
            <span style={styles.liveDot} />
            <span style={styles.liveLabel}>Live</span>
            <span style={styles.lastUpdated}>
              Last updated: {new Date().toLocaleTimeString()}
            </span>
          </div>
        </div>
      </header>

      {/* Dashboard grid */}
      <main style={styles.main}>
        {/* Row 1: Threat Overview + Incident Timeline */}
        <div style={styles.row}>
          <div style={styles.colHalf}>
            <ThreatOverview />
          </div>
          <div style={styles.colHalf}>
            <IncidentTimeline />
          </div>
        </div>

        {/* Row 2: Vuln Risk Matrix + Industry Benchmark */}
        <div style={styles.row}>
          <div style={styles.colHalf}>
            <VulnRiskMatrix />
          </div>
          <div style={styles.colHalf}>
            <IndustryBenchmark />
          </div>
        </div>
      </main>

      {/* Footer */}
      <footer style={styles.footer}>
        <span>Module 4: Dashboards &amp; Reports — Security Analyst Training</span>
        <span style={styles.footerRight}>
          Data source: Snowflake &bull; Views: VW_KPI_* &bull; VW_EXEC_*
        </span>
      </footer>
    </div>
  );
};

const styles: Record<string, React.CSSProperties> = {
  app: {
    minHeight: '100vh',
    backgroundColor: '#0a0e17',
    color: '#e2e8f0',
    fontFamily: "-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, monospace",
  },
  header: {
    backgroundColor: '#111827',
    borderBottom: '1px solid #1e293b',
    padding: '16px 32px',
    position: 'sticky' as const,
    top: 0,
    zIndex: 100,
  },
  headerContent: {
    display: 'flex',
    justifyContent: 'space-between',
    alignItems: 'center',
    maxWidth: 1400,
    margin: '0 auto',
  },
  titleGroup: {
    display: 'flex',
    alignItems: 'center',
    gap: 12,
  },
  logoIcon: {
    fontSize: 28,
    color: '#6366f1',
  },
  appTitle: {
    margin: 0,
    fontSize: 22,
    fontWeight: 700,
    color: '#f8fafc',
    letterSpacing: '-0.02em',
  },
  appSubtitle: {
    margin: 0,
    fontSize: 12,
    color: '#64748b',
  },
  headerMeta: {
    display: 'flex',
    alignItems: 'center',
    gap: 8,
  },
  liveDot: {
    display: 'inline-block',
    width: 8,
    height: 8,
    borderRadius: '50%',
    backgroundColor: '#22c55e',
    boxShadow: '0 0 6px #22c55e',
  },
  liveLabel: {
    color: '#22c55e',
    fontSize: 12,
    fontWeight: 600,
  },
  lastUpdated: {
    color: '#64748b',
    fontSize: 12,
    marginLeft: 12,
  },
  main: {
    maxWidth: 1400,
    margin: '0 auto',
    padding: '24px 32px',
    display: 'flex',
    flexDirection: 'column' as const,
    gap: 24,
  },
  row: {
    display: 'flex',
    gap: 24,
  },
  colHalf: {
    flex: 1,
    minWidth: 0,
  },
  footer: {
    maxWidth: 1400,
    margin: '0 auto',
    padding: '16px 32px',
    display: 'flex',
    justifyContent: 'space-between',
    borderTop: '1px solid #1e293b',
    color: '#475569',
    fontSize: 12,
  },
  footerRight: {
    color: '#334155',
  },
};

export default App;
