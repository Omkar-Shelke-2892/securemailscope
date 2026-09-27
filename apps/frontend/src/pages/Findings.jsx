import { useMemo, useState } from 'react'
import {
  AlertOctagon,
  AlertTriangle,
  CheckCircle2,
  ChevronRight,
  FileSearch,
  Lightbulb,
  LockKeyhole,
  Search,
  ShieldAlert,
  X,
} from 'lucide-react'

const EMPTY_FINDINGS = []
const EMPTY_SESSIONS = []

const SEVERITY_ORDER = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
}

function Findings({ analysis }) {
  const [query, setQuery] = useState('')
  const [severity, setSeverity] = useState('ALL')
  const [selectedFinding, setSelectedFinding] = useState(null)

  if (!analysis) {
    return <NoAnalysis />
  }

  const findings = analysis.findings ?? EMPTY_FINDINGS
  const sessions = analysis.sessions ?? EMPTY_SESSIONS

  return (
    <FindingsContent
      analysis={analysis}
      findings={findings}
      sessions={sessions}
      query={query}
      severity={severity}
      selectedFinding={selectedFinding}
      setQuery={setQuery}
      setSeverity={setSeverity}
      setSelectedFinding={setSelectedFinding}
    />
  )
}

function FindingsContent({
  analysis,
  findings,
  sessions,
  query,
  severity,
  selectedFinding,
  setQuery,
  setSeverity,
  setSelectedFinding,
}) {
  const filteredFindings = useMemo(() => {
    const normalizedQuery = query.trim().toLowerCase()

    return [...findings]
      .filter((finding) => {
        const matchesSeverity =
          severity === 'ALL' || finding.severity === severity

        const searchable = [
          finding.id,
          finding.title,
          finding.description,
          finding.recommendation,
          String(finding.affected_session ?? ''),
        ]
          .join(' ')
          .toLowerCase()

        return (
          matchesSeverity &&
          (!normalizedQuery || searchable.includes(normalizedQuery))
        )
      })
      .sort(
        (a, b) =>
          (SEVERITY_ORDER[a.severity] ?? 99) -
          (SEVERITY_ORDER[b.severity] ?? 99),
      )
  }, [findings, query, severity])

  const counts = findings.reduce(
    (accumulator, finding) => {
      const key = finding.severity?.toLowerCase()

      if (key in accumulator) {
        accumulator[key] += 1
      }

      return accumulator
    },
    {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
    },
  )

  const affectedSessionIds = new Set(
    findings
      .map((finding) => finding.affected_session)
      .filter((value) => value !== null && value !== undefined),
  )

  return (
    <div className="findings-page">
      <section className="finding-metric-grid">
        <FindingMetric
          label="Detected Findings"
          value={findings.length}
          helper="Rule-engine observations"
          icon={FileSearch}
        />

        <FindingMetric
          label="Critical"
          value={counts.critical}
          helper="Immediate review"
          icon={AlertOctagon}
          tone="critical"
        />

        <FindingMetric
          label="High"
          value={counts.high}
          helper="High-priority remediation"
          icon={ShieldAlert}
          tone="high"
        />

        <FindingMetric
          label="Affected Sessions"
          value={affectedSessionIds.size}
          helper="Linked by finding evidence"
          icon={LockKeyhole}
        />
      </section>

      <section className="panel findings-panel">
        <div className="findings-heading">
          <div>
            <span className="eyebrow">Security assessment</span>
            <h2>Detected Findings</h2>
            <p>
              Rule-driven security observations with session evidence
              and remediation guidance.
            </p>
          </div>

          <span className="session-result-count">
            {filteredFindings.length} of {findings.length} findings
          </span>
        </div>

        <div className="finding-filters">
          <label className="session-search">
            <Search size={15} />

            <input
              type="search"
              value={query}
              placeholder="Search finding, rule or session…"
              onChange={(event) => setQuery(event.target.value)}
            />
          </label>

          <select
            className="session-select"
            value={severity}
            onChange={(event) => setSeverity(event.target.value)}
            aria-label="Filter findings by severity"
          >
            <option value="ALL">All severities</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
          </select>
        </div>

        <div className="finding-list">
          {filteredFindings.map((finding) => {
            const session = sessions.find(
              (item) =>
                item.session_id === finding.affected_session,
            )

            return (
              <button
                type="button"
                className="finding-row"
                key={finding.id}
                onClick={() => setSelectedFinding(finding)}
              >
                <div
                  className={`finding-severity-indicator severity-${finding.severity.toLowerCase()}`}
                />

                <div className="finding-main">
                  <div className="finding-row-heading">
                    <SeverityBadge severity={finding.severity} />

                    <span className="finding-rule-id">
                      {finding.id}
                    </span>
                  </div>

                  <strong>{finding.title}</strong>
                  <p>{finding.description}</p>
                </div>

                <div className="finding-session-link">
                  <span>Affected session</span>

                  <strong>
                    {finding.affected_session !== null &&
                    finding.affected_session !== undefined
                      ? `#${finding.affected_session}`
                      : '—'}
                  </strong>

                  {session && (
                    <small>
                      {session.protocol} · {session.dst_ip}:
                      {session.dst_port}
                    </small>
                  )}
                </div>

                <ChevronRight
                  size={17}
                  className="finding-chevron"
                />
              </button>
            )
          })}

          {filteredFindings.length === 0 && (
            <div className="finding-empty">
              <CheckCircle2 size={22} />
              <strong>{findings.length ? 'No matching findings' : 'No findings returned'}</strong>
              <span>
                {findings.length ? 'Adjust your search or severity filter.' : 'The engine returned no findings for this capture.'}
              </span>
            </div>
          )}
        </div>
      </section>

      <section className="panel remediation-summary">
        <div className="panel-heading">
          <div>
            <span className="eyebrow">Remediation</span>
            <h2>Recommended Actions</h2>
          </div>
        </div>

        {findings.length > 0 ? (
          <div className="recommendation-list">
            {findings.map((finding) => (
              <article
                className="recommendation-row"
                key={`recommendation-${finding.id}`}
              >
                <div className="recommendation-icon">
                  <Lightbulb size={16} />
                </div>

                <div>
                  <strong>{finding.title}</strong>
                  <p>{finding.recommendation}</p>
                </div>

                <SeverityBadge severity={finding.severity} />
              </article>
            ))}
          </div>
        ) : (
          <div className="finding-empty compact">
            <CheckCircle2 size={20} />
            <strong>No remediation actions returned</strong>
          </div>
        )}
      </section>

      {selectedFinding && (
        <InvestigationDrawer
          finding={selectedFinding}
          session={sessions.find(
            (item) =>
              item.session_id ===
              selectedFinding.affected_session,
          )}
          anomaly={analysis.anomalies?.find(
            (item) =>
              item.session_id ===
              selectedFinding.affected_session,
          )}
          onClose={() => setSelectedFinding(null)}
        />
      )}
    </div>
  )
}

function InvestigationDrawer({
  finding,
  session,
  anomaly,
  onClose,
}) {
  return (
    <>
      <button
        type="button"
        className="drawer-backdrop"
        onClick={onClose}
        aria-label="Close investigation"
      />

      <aside className="session-drawer investigation-drawer">
        <div className="drawer-header">
          <div>
            <span className="eyebrow">Investigation</span>
            <h2>{finding.id}</h2>
            <p>
              {finding.affected_session !== null &&
              finding.affected_session !== undefined
                ? `Session #${finding.affected_session}`
                : 'No session association'}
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
          <section className="investigation-summary">
            <SeverityBadge severity={finding.severity} />
            <h3>{finding.title}</h3>
            <p>{finding.description}</p>
          </section>

          <DrawerSection title="Rule evidence">
            <EvidenceRow label="Rule ID" value={finding.id} />

            <EvidenceRow
              label="Severity"
              value={finding.severity}
            />

            <EvidenceRow
              label="Affected session"
              value={
                finding.affected_session !== null &&
                finding.affected_session !== undefined
                  ? `#${finding.affected_session}`
                  : 'Not linked'
              }
            />
          </DrawerSection>

          <DrawerSection title="Session evidence">
            {session ? (
              <>
                <EvidenceRow
                  label="Protocol"
                  value={session.protocol}
                />

                <EvidenceRow
                  label="Source"
                  value={`${session.src_ip}:${session.src_port}`}
                  mono
                />

                <EvidenceRow
                  label="Destination"
                  value={`${session.dst_ip}:${session.dst_port}`}
                  mono
                />

                <EvidenceRow
                  label="STARTTLS"
                  value={
                    session.starttls
                      ? 'Negotiated'
                      : 'Not detected'
                  }
                />

                <EvidenceRow
                  label="Session risk"
                  value={session.risk_level}
                />
              </>
            ) : (
              <EvidenceUnavailable text="Detailed session evidence is not included in the current response." />
            )}
          </DrawerSection>

          <DrawerSection title="Cryptographic evidence">
            {session?.tls ? (
              <>
                <EvidenceRow
                  label="TLS version"
                  value={session.tls.version}
                />

                <EvidenceRow
                  label="Cipher suite"
                  value={session.tls.cipher_suite}
                  mono
                />

                <EvidenceRow
                  label="Key exchange"
                  value={session.tls.key_exchange}
                />

                <EvidenceRow
                  label="Forward secrecy"
                  value={
                    typeof session.tls.forward_secrecy !== 'boolean' ? 'Not available' : session.tls.forward_secrecy
                      ? 'Supported'
                      : 'Not supported'
                  }
                />
              </>
            ) : (
              <EvidenceUnavailable text="No detailed TLS evidence is available." />
            )}
          </DrawerSection>

          {session?.certificate && (
            <DrawerSection title="Certificate evidence">
              {session.certificate.parse_error && <EvidenceUnavailable text="Certificate observed but could not be fully parsed." />}
              <EvidenceRow
                label="Subject"
                value={session.certificate.subject}
              />

              <EvidenceRow
                label="Issuer"
                value={session.certificate.issuer}
              />

              <EvidenceRow
                label="Valid from"
                value={session.certificate.valid_from}
              />

              <EvidenceRow
                label="Valid to"
                value={session.certificate.valid_to}
              />
            </DrawerSection>
          )}

          {anomaly && (
            <DrawerSection title="Anomaly correlation">
              <EvidenceRow
                label="Anomaly score"
                value={anomaly.score.toFixed(2)}
              />

              <div className="anomaly-reason">
                <span>Reason</span>
                <p>{anomaly.reason}</p>
              </div>
            </DrawerSection>
          )}

          <section className="investigation-remediation">
            <div className="investigation-remediation-heading">
              <Lightbulb size={16} />

              <div>
                <span>Recommended remediation</span>
                <strong>Suggested corrective action</strong>
              </div>
            </div>

            <p>{finding.recommendation}</p>
          </section>
        </div>
      </aside>
    </>
  )
}

function FindingMetric({
  label,
  value,
  helper,
  icon: Icon,
  tone = 'default',
}) {
  return (
    <article className={`finding-metric tone-${tone}`}>
      <div className="finding-metric-heading">
        <span>{label}</span>
        <Icon size={17} />
      </div>

      <strong>{value}</strong>
      <small>{helper}</small>
    </article>
  )
}

function SeverityBadge({ severity }) {
  return (
    <span
      className={`severity-badge severity-${severity.toLowerCase()}`}
    >
      {severity}
    </span>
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

function EvidenceRow({ label, value, mono = false }) {
  return (
    <div className="detail-row">
      <span>{label}</span>

      <strong className={mono ? 'mono-value' : ''}>
        {value ?? '—'}
      </strong>
    </div>
  )
}

function EvidenceUnavailable({ text }) {
  return (
    <div className="evidence-unavailable">
      <AlertTriangle size={14} />
      <span>{text}</span>
    </div>
  )
}

function NoAnalysis() {
  return (
    <div className="empty-state">
      <div className="empty-state-icon">
        <FileSearch size={27} />
      </div>

      <h2>No findings available</h2>
      <p>
        Analyze a PCAP capture before reviewing security findings.
      </p>
    </div>
  )
}

export default Findings