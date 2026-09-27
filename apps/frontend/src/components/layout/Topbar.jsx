import { Menu, Upload, Wifi } from 'lucide-react'

const titles = {
  overview: ['Security Overview', 'Cryptographic posture at a glance'],
  sessions: ['Email Sessions', 'Inspect captured communication sessions'],
  tls: ['TLS Intelligence', 'Transport encryption posture'],
  certificates: ['Certificates', 'Certificate health and cryptographic identity'],
  findings: ['Security Findings', 'Prioritized cryptographic weaknesses'],
  anomalies: ['Anomalies', 'Behavioral and protocol irregularities'],
  reports: ['Reports', 'Export and review assessment results'],
}

function Topbar({
  activePage,
  analysis,
  onUpload,
  onToggleSidebar,
}) {
  const [title, subtitle] = titles[activePage] ?? titles.overview

  return (
    <header className="topbar">
      <div className="topbar-heading">
        <button
          type="button"
          className="mobile-menu-button"
          onClick={onToggleSidebar}
          aria-label="Toggle navigation"
        >
          <Menu size={20} />
        </button>

        <div>
          <h1>{title}</h1>
          <p>{subtitle}</p>
        </div>
      </div>

      <div className="topbar-actions">
        <div className="api-state">
          <Wifi size={14} />
          <span>{analysis ? 'Analysis loaded' : 'No analysis loaded'}</span>
        </div>

        {analysis && (
          <div className="analysis-id">
            <span>Analysis</span>
            <strong>{analysis.analysis_id}</strong>
          </div>
        )}

        <button type="button" className="primary-button" onClick={onUpload}>
          <Upload size={16} />
          Analyze PCAP
        </button>
      </div>
    </header>
  )
}

export default Topbar