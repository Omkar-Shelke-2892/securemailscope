import {
  Activity,
  FileSearch,
  FileText,
  Fingerprint,
  LayoutDashboard,
  LockKeyhole,
  Network,
  ShieldCheck,
  TriangleAlert,
} from 'lucide-react'

const navigation = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'sessions', label: 'Sessions', icon: Network },
  { id: 'tls', label: 'TLS', icon: LockKeyhole },
  { id: 'certificates', label: 'Certificates', icon: Fingerprint },
  { id: 'findings', label: 'Findings', icon: FileSearch },
  { id: 'anomalies', label: 'Anomalies', icon: Activity },
  { id: 'reports', label: 'Reports', icon: FileText },
]

function Sidebar({ activePage, onNavigate }) {
  return (
    <aside className="sidebar">
      <div className="brand">
        <div className="brand-mark">
          <ShieldCheck size={22} strokeWidth={2} />
        </div>

        <div className="brand-copy">
          <strong>SecureMailScope</strong>
          <span>Security Intelligence</span>
        </div>
      </div>

      <div className="sidebar-section-label">Workspace</div>

      <nav className="sidebar-nav" aria-label="Primary navigation">
        {navigation.map(({ id, label, icon: Icon }) => (
          <button
            key={id}
            type="button"
            className={`nav-item ${activePage === id ? 'active' : ''}`}
            onClick={() => onNavigate(id)}
          >
            <Icon size={18} strokeWidth={1.8} />
            <span>{label}</span>
          </button>
        ))}
      </nav>

      <div className="sidebar-footer">
        <div className="prototype-notice">
          <TriangleAlert size={17} />
          <div>
            <strong>Demo analysis</strong>
            <span>Mock engine active</span>
          </div>
        </div>

        <div className="engine-status">
          <span className="status-dot" />
          <div>
            <strong>Analysis engine</strong>
            <span>API connected</span>
          </div>
        </div>
      </div>
    </aside>
  )
}

export default Sidebar