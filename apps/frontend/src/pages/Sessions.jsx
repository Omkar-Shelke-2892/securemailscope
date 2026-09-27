import { useMemo, useState } from 'react'
import {
  CheckCircle2,
  ChevronRight,
  LockKeyhole,
  Network,
  Search,
  ShieldAlert,
  X,
} from 'lucide-react'

const EMPTY_SESSIONS = []

function Sessions({ analysis }) {
  const [query, setQuery] = useState('')
  const [protocol, setProtocol] = useState('ALL')
  const [risk, setRisk] = useState('ALL')
  const [selectedSession, setSelectedSession] = useState(null)

  const sessions = analysis?.sessions ?? EMPTY_SESSIONS

  const filteredSessions = useMemo(() => {
    const normalizedQuery = query.trim().toLowerCase()

    return sessions.filter((session) => {
      const matchesProtocol =
        protocol === 'ALL' || session.protocol === protocol

      const matchesRisk =
        risk === 'ALL' || session.risk_level === risk

      const matchesQuery =
        !normalizedQuery ||
        String(session.session_id).includes(normalizedQuery) ||
        session.src_ip.toLowerCase().includes(normalizedQuery) ||
        session.dst_ip.toLowerCase().includes(normalizedQuery) ||
        session.protocol.toLowerCase().includes(normalizedQuery) ||
        session.tls?.version?.toLowerCase().includes(normalizedQuery) ||
        session.tls?.cipher_suite?.toLowerCase().includes(normalizedQuery)

      return matchesProtocol && matchesRisk && matchesQuery
    })
  }, [sessions, query, protocol, risk])

  if (!analysis) {
    return <NoAnalysis />
  }

  return (
    <div className="sessions-page">
      <section className="session-summary-grid">
        <SummaryCard
          label="Total Sessions"
          value={analysis.summary?.sessions ?? '—'}
          helper="Detected capture sessions"
          icon={Network}
        />

        <SummaryCard
          label="SMTP"
          value={analysis.summary?.smtp ?? '—'}
          helper="Mail transfer sessions"
        />

        <SummaryCard
          label="IMAP"
          value={analysis.summary?.imap ?? '—'}
          helper="Mailbox access sessions"
        />

        <SummaryCard
          label="POP3"
          value={analysis.summary?.pop3 ?? '—'}
          helper="Mail retrieval sessions"
        />
      </section>

      <section className="panel sessions-panel">
        <div className="sessions-toolbar">
          <div>
            <span className="eyebrow">Traffic inventory</span>
            <h2>Captured Sessions</h2>
            <p>
              Inspect protocol, STARTTLS, negotiated TLS and session risk.
            </p>
          </div>

          <span className="session-result-count">
            {filteredSessions.length} of {sessions.length} loaded sessions
          </span>
        </div>

        <div className="session-filters">
          <label className="session-search">
            <Search size={15} />

            <input
              type="search"
              value={query}
              placeholder="Search IP, session, TLS or cipher…"
              onChange={(event) => setQuery(event.target.value)}
            />
          </label>

          <select
            className="session-select"
            value={protocol}
            onChange={(event) => setProtocol(event.target.value)}
            aria-label="Filter by protocol"
          >
            <option value="ALL">All protocols</option>
            {[...new Set(sessions.map((session) => session.protocol))].sort().map((value) => (
              <option key={value} value={value}>{value}</option>
            ))}
          </select>

          <select
            className="session-select"
            value={risk}
            onChange={(event) => setRisk(event.target.value)}
            aria-label="Filter by risk"
          >
            <option value="ALL">All risk levels</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
          </select>
        </div>

        <div className="session-table-scroll">
          <table className="session-table">
            <thead>
              <tr>
                <th>Session</th>
                <th>Source</th>
                <th>Destination</th>
                <th>Protocol</th>
                <th>STARTTLS</th>
                <th>TLS</th>
                <th>Risk</th>
                <th>Anomaly</th>
                <th aria-label="Actions" />
              </tr>
            </thead>

            <tbody>
              {filteredSessions.map((session) => (
                <tr
                  key={session.session_id}
                  onClick={() => setSelectedSession(session)}
                >
                  <td>
                    <span className="session-number">
                      #{session.session_id}
                    </span>
                  </td>

                  <td>
                    <Endpoint
                      ip={session.src_ip}
                      port={session.src_port}
                    />
                  </td>

                  <td>
                    <Endpoint
                      ip={session.dst_ip}
                      port={session.dst_port}
                    />
                  </td>

                  <td>
                    <span className="protocol-badge">
                      {session.protocol}
                    </span>
                  </td>

                  <td>
                    {session.starttls ? (
                      <span className="starttls-state enabled">
                        <CheckCircle2 size={13} />
                        Yes
                      </span>
                    ) : (
                      <span className="starttls-state disabled">
                        <ShieldAlert size={13} />
                        No
                      </span>
                    )}
                  </td>

                  <td>
                    {session.tls ? (
                      <div className="tls-cell">
                        <LockKeyhole size={13} />
                        <span>{session.tls.version}</span>
                      </div>
                    ) : (
                      <span className="not-available">Not observed</span>
                    )}
                  </td>

                  <td>
                    <RiskBadge level={session.risk_level} />
                  </td>

                  <td>
                    <AnomalyScore score={session.anomaly_score} />
                  </td>

                  <td>
                    <button type="button" className="secondary-button" aria-label={`Inspect session ${session.session_id}`} onClick={() => setSelectedSession(session)}>
                      <ChevronRight className="row-chevron" size={16} />
                    </button>
                  </td>
                </tr>
              ))}

              {filteredSessions.length === 0 && (
                <tr>
                  <td colSpan="9">
                    <div className="table-empty-state">
                      <Search size={20} />
                      <strong>{sessions.length ? 'No matching sessions' : 'No sessions returned'}</strong>
                      <span>
                        {sessions.length ? 'Adjust your search or filter selection.' : 'No relevant sessions were observed in this capture.'}
                      </span>
                    </div>
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        {sessions.length < analysis.summary?.sessions && (
          <div className="partial-data-notice">
            <ShieldAlert size={14} />

            <span>
              The current API response contains {sessions.length} detailed
              session records while the analysis summary reports{' '}
              {analysis.summary?.sessions} total sessions.
            </span>
          </div>
        )}
      </section>

      {selectedSession && (
        <SessionDrawer
          session={selectedSession}
          findings={analysis.findings}
          onClose={() => setSelectedSession(null)}
        />
      )}
    </div>
  )
}

function SummaryCard({ label, value, helper, icon: Icon }) {
  return (
    <article className="session-summary-card">
      <div>
        <span>{label}</span>
        <strong>{value}</strong>
        <small>{helper}</small>
      </div>

      {Icon && (
        <div className="session-summary-icon">
          <Icon size={18} />
        </div>
      )}
    </article>
  )
}

function Endpoint({ ip, port }) {
  return (
    <div className="endpoint">
      <strong>{ip}</strong>
      <span>:{port}</span>
    </div>
  )
}

function RiskBadge({ level }) {
  return (
    <span className={`severity-badge severity-${level.toLowerCase()}`}>
      {level}
    </span>
  )
}

function AnomalyScore({ score }) {
  if (!Number.isFinite(score)) return <span className="not-available">Not available</span>
  const percentage = Math.round(score * 100)

  return (
    <div className="anomaly-score">
      <div className="anomaly-track">
        <div
          className="anomaly-fill"
          style={{ width: `${Math.min(percentage, 100)}%` }}
        />
      </div>

      <span>{(score ?? 0).toFixed(2)}</span>
    </div>
  )
}

function SessionDrawer({ session, findings = [], onClose }) {
  const relatedFindings = findings.filter(
    (finding) => finding.affected_session === session.session_id,
  )

  return (
    <>
      <button
        type="button"
        className="drawer-backdrop"
        onClick={onClose}
        aria-label="Close session details"
      />

      <aside className="session-drawer">
        <div className="drawer-header">
          <div>
            <span className="eyebrow">Session evidence</span>
            <h2>Session #{session.session_id}</h2>
            <p>
              {session.src_ip}:{session.src_port} → {session.dst_ip}:
              {session.dst_port}
            </p>
          </div>

          <button
            type="button"
            className="drawer-close"
            onClick={onClose}
            aria-label="Close"
          >
            <X size={18} />
          </button>
        </div>

        <div className="drawer-content">
          <DrawerSection title="Connection">
            <DetailRow label="Protocol" value={session.protocol} />
            <DetailRow
              label="STARTTLS"
              value={session.starttls ? 'Negotiated' : 'Not detected'}
            />
            <DetailRow
              label="Risk level"
              value={session.risk_level}
            />
            <DetailRow
              label="Anomaly score"
              value={Number.isFinite(session.anomaly_score) ? session.anomaly_score.toFixed(2) : 'Not available'}
            />
          </DrawerSection>

          <DrawerSection title="TLS negotiation">
            {session.tls ? (
              <>
                <DetailRow
                  label="Version"
                  value={session.tls.version}
                />
                <DetailRow
                  label="Cipher suite"
                  value={session.tls.cipher_suite}
                  mono
                />
                <DetailRow
                  label="Key exchange"
                  value={session.tls.key_exchange}
                />
                <DetailRow
                  label="Forward secrecy"
                  value={
                    typeof session.tls.forward_secrecy !== 'boolean' ? 'Not available' : session.tls.forward_secrecy
                      ? 'Supported'
                      : 'Not supported'
                  }
                />
              </>
            ) : (
              <DrawerEmpty text="No TLS metadata available." />
            )}
          </DrawerSection>

          <DrawerSection title="Certificate">
            {session.certificate ? (
              <>
                {session.certificate.parse_error && <DrawerEmpty text="Certificate observed but could not be fully parsed." />}
                <DetailRow
                  label="Subject"
                  value={session.certificate.subject}
                />
                <DetailRow
                  label="Issuer"
                  value={session.certificate.issuer}
                />
                <DetailRow
                  label="Valid from"
                  value={session.certificate.valid_from}
                />
                <DetailRow
                  label="Valid to"
                  value={session.certificate.valid_to}
                />
                <DetailRow
                  label="Public key"
                  value={[session.certificate.key_algorithm, session.certificate.key_size].filter((value) => value != null).join(' ') || 'Not available'}
                />
                <DetailRow
                  label="Signature"
                  value={session.certificate.signature_algorithm}
                />
              </>
            ) : (
              <DrawerEmpty text="No certificate metadata available." />
            )}
          </DrawerSection>

          <DrawerSection title={`Findings (${relatedFindings.length})`}>
            {relatedFindings.length ? (
              <div className="drawer-findings">
                {relatedFindings.map((finding) => (
                  <article
                    className="drawer-finding"
                    key={finding.id}
                  >
                    <div>
                      <RiskBadge level={finding.severity} />
                      <span>{finding.id}</span>
                    </div>

                    <strong>{finding.title}</strong>
                    <p>{finding.description}</p>

                    <div className="recommendation">
                      <span>Recommendation</span>
                      <p>{finding.recommendation}</p>
                    </div>
                  </article>
                ))}
              </div>
            ) : (
              <DrawerEmpty text="No findings linked to this session." />
            )}
          </DrawerSection>
        </div>
      </aside>
    </>
  )
}

function DrawerSection({ title, children }) {
  return (
    <section className="drawer-section">
      <h3>{title}</h3>
      <div>{children}</div>
    </section>
  )
}

function DetailRow({ label, value, mono = false }) {
  return (
    <div className="detail-row">
      <span>{label}</span>
      <strong className={mono ? 'mono-value' : ''}>
        {value ?? '—'}
      </strong>
    </div>
  )
}

function DrawerEmpty({ text }) {
  return <p className="drawer-empty">{text}</p>
}

function NoAnalysis() {
  return (
    <div className="empty-state">
      <div className="empty-state-icon">
        <Network size={27} />
      </div>

      <h2>No session data available</h2>
      <p>Analyze a PCAP capture before inspecting email sessions.</p>
    </div>
  )
}

export default Sessions