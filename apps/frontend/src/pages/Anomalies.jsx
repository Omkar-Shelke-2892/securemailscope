import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Fingerprint,
  LockKeyhole,
  Radar,
  ShieldAlert,
} from 'lucide-react'

const EMPTY_ANOMALIES = []
const EMPTY_SESSIONS = []
const EMPTY_FINDINGS = []

function Anomalies({ analysis }) {
  if (!analysis) {
    return <NoAnalysis />
  }

  const anomalies = analysis.anomalies ?? EMPTY_ANOMALIES
  const sessions = analysis.sessions ?? EMPTY_SESSIONS
  const findings = analysis.findings ?? EMPTY_FINDINGS

  const available = Boolean(analysis.anomaly_method && analysis.anomaly_method !== 'none')

  const scores = anomalies
    .map((anomaly) => Number(anomaly.score))
    .filter(Number.isFinite)

  const highestScore =
    scores.length > 0 ? Math.max(...scores) : null

  const averageScore =
    scores.length > 0
      ? scores.reduce((total, score) => total + score, 0) /
        scores.length
      : null

  const affectedSessionIds = new Set(
    anomalies
      .map((anomaly) => anomaly.session_id)
      .filter(
        (sessionId) =>
          sessionId !== null && sessionId !== undefined,
      ),
  )

  return (
    <div className="anomalies-page">
      <section className="anomaly-metric-grid">
        <AnomalyMetric
          label="Anomalies"
          value={anomalies.length}
          helper="Returned by analysis engine"
          icon={Radar}
          tone={!available ? 'default' : anomalies.length > 0 ? 'warning' : 'success'}
        />

        <AnomalyMetric
          label="Affected Sessions"
          value={affectedSessionIds.size}
          helper="Sessions linked to anomalies"
          icon={Activity}
        />

        <AnomalyMetric
          label="Highest Score"
          value={
            highestScore === null
              ? '—'
              : highestScore.toFixed(2)
          }
          helper="Highest returned anomaly score"
          icon={ShieldAlert}
          tone={highestScore !== null ? 'warning' : 'default'}
        />

        <AnomalyMetric
          label="Average Score"
          value={
            averageScore === null
              ? '—'
              : averageScore.toFixed(2)
          }
          helper="Across returned anomalies"
          icon={Fingerprint}
        />
      </section>

      <section className="anomaly-main-grid">
        <article className="panel anomaly-overview-panel">
          <div className="panel-heading">
            <div>
              <span className="eyebrow">
                Behavioral assessment
              </span>
              <h2>Anomaly Overview</h2>
            </div>

            <span className="panel-total">
              {anomalies.length} observations
            </span>
          </div>

          {anomalies.length > 0 ? (
            <div className="anomaly-score-list">
              {anomalies.map((anomaly, index) => {
                const score = Number(anomaly.score)
                const validScore = Number.isFinite(score)

                return (
                  <article
                    className="anomaly-score-row"
                    key={`${anomaly.session_id}-${index}`}
                  >
                    <div className="anomaly-score-heading">
                      <div>
                        <span className="anomaly-pulse">
                          <Activity size={14} />
                        </span>

                        <div>
                          <strong>
                            Session #{anomaly.session_id}
                          </strong>

                          <span>
                            Anomaly observation
                          </span>
                        </div>
                      </div>

                      <strong className="anomaly-score-number">
                        {validScore ? score.toFixed(2) : '—'}
                      </strong>
                    </div>

                    {validScore && (
                      <div className="anomaly-score-track">
                        <div
                          className="anomaly-score-fill"
                          style={{
                            width: `${Math.max(
                              0,
                              Math.min(score * 100, 100),
                            )}%`,
                          }}
                        />
                      </div>
                    )}

                    <p>{anomaly.reason}</p>
                  </article>
                )
              })}
            </div>
          ) : (
            <CleanAnomalyState available={available} />
          )}
        </article>

        <article className="panel anomaly-context-panel">
          <div className="panel-heading">
            <div>
              <span className="eyebrow">
                Analysis context
              </span>
              <h2>Detection Context</h2>
            </div>
          </div>

          <div className="anomaly-context-message">
            <div
              className={`anomaly-context-icon ${
                !available ? '' : anomalies.length > 0 ? 'warning' : 'healthy'
              }`}
            >
              {anomalies.length > 0 ? (
                <AlertTriangle size={22} />
              ) : (
                <CheckCircle2 size={22} />
              )}
            </div>

            <div>
              <strong>
                {!available ? 'Anomaly analysis unavailable' : anomalies.length > 0
                  ? 'Anomalous behavior reported'
                  : 'No anomalies reported'}
              </strong>

              <p>
                {!available ? 'No detection method was reported by the backend.' : anomalies.length > 0
                  ? `${anomalies.length} anomaly observation${
                      anomalies.length === 1 ? '' : 's'
                    } ${
                      anomalies.length === 1 ? 'was' : 'were'
                    } returned by the current analysis.`
                  : 'The current analysis response contains no anomaly observations.'}
              </p>
            </div>
          </div>

          <div className="anomaly-context-stats">
            <ContextStat label="Detection method" value={analysis.anomaly_method ?? 'Not available'} />
            <ContextStat
              label="Returned anomalies"
              value={anomalies.length}
            />

            <ContextStat
              label="Affected sessions"
              value={affectedSessionIds.size}
            />

            <ContextStat
              label="Detailed sessions"
              value={sessions.length}
            />

            <ContextStat
              label="Security findings"
              value={findings.length}
            />
          </div>

          <div className="anomaly-context-note">
            <AlertTriangle size={14} />

            <p>
              Scores and reasons shown here are taken from the
              analysis response. This interface does not infer
              additional anomaly thresholds or classifications.
            </p>
          </div>
        </article>
      </section>

      <section className="panel anomaly-evidence-panel">
        <div className="anomaly-evidence-heading">
          <div>
            <span className="eyebrow">
              Correlated evidence
            </span>

            <h2>Anomaly Investigation</h2>

            <p>
              Correlation between anomaly observations, sessions,
              transport security and rule findings.
            </p>
          </div>

          <span className="session-result-count">
            {anomalies.length} records
          </span>
        </div>

        {anomalies.length > 0 ? (
          <div className="anomaly-investigation-list">
            {anomalies.map((anomaly, index) => {
              const session = sessions.find(
                (item) =>
                  item.session_id === anomaly.session_id,
              )

              const relatedFindings = findings.filter(
                (finding) =>
                  finding.affected_session ===
                  anomaly.session_id,
              )

              return (
                <AnomalyInvestigation
                  key={`${anomaly.session_id}-${index}`}
                  anomaly={anomaly}
                  session={session}
                  findings={relatedFindings}
                />
              )
            })}
          </div>
        ) : (
          <CleanAnomalyState available={available} />
        )}
      </section>
    </div>
  )
}

function AnomalyInvestigation({
  anomaly,
  session,
  findings,
}) {
  const score = Number(anomaly.score)
  const validScore = Number.isFinite(score)

  return (
    <article className="anomaly-investigation">
      <header className="anomaly-investigation-header">
        <div className="anomaly-session-identity">
          <div className="anomaly-session-icon">
            <Radar size={18} />
          </div>

          <div>
            <span>Observed anomaly</span>
            <strong>
              Session #{anomaly.session_id}
            </strong>
          </div>
        </div>

        <div className="anomaly-score-badge">
          <span>Score</span>
          <strong>
            {validScore ? score.toFixed(2) : '—'}
          </strong>
        </div>
      </header>

      <div className="anomaly-reason-card">
        <span>Analysis reason</span>
        <p>{anomaly.reason}</p>
      </div>

      <div className="anomaly-correlation-grid">
        <CorrelationSection
          icon={Activity}
          title="Session"
        >
          {session ? (
            <>
              <CorrelationRow
                label="Protocol"
                value={session.protocol}
              />

              <CorrelationRow
                label="Source"
                value={`${session.src_ip}:${session.src_port}`}
                mono
              />

              <CorrelationRow
                label="Destination"
                value={`${session.dst_ip}:${session.dst_port}`}
                mono
              />

              <CorrelationRow
                label="STARTTLS"
                value={
                  session.starttls
                    ? 'Negotiated'
                    : 'Not detected'
                }
              />

              <CorrelationRow
                label="Risk"
                value={session.risk_level}
              />
            </>
          ) : (
            <EvidenceUnavailable>
              Detailed session evidence is not included in the
              current response.
            </EvidenceUnavailable>
          )}
        </CorrelationSection>

        <CorrelationSection
          icon={LockKeyhole}
          title="TLS Evidence"
        >
          {session?.tls ? (
            <>
              <CorrelationRow
                label="Version"
                value={session.tls.version}
              />

              <CorrelationRow
                label="Cipher"
                value={session.tls.cipher_suite}
                mono
              />

              <CorrelationRow
                label="Key exchange"
                value={session.tls.key_exchange}
              />

              <CorrelationRow
                label="Forward secrecy"
                value={
                  typeof session.tls.forward_secrecy !== 'boolean' ? 'Not available' : session.tls.forward_secrecy
                    ? 'Supported'
                    : 'Not supported'
                }
              />
            </>
          ) : (
            <EvidenceUnavailable>
              No detailed TLS evidence is available.
            </EvidenceUnavailable>
          )}
        </CorrelationSection>

        <CorrelationSection
          icon={ShieldAlert}
          title="Related Findings"
        >
          {findings.length > 0 ? (
            <div className="anomaly-related-findings">
              {findings.map((finding) => (
                <div
                  className="anomaly-related-finding"
                  key={finding.id}
                >
                  <div>
                    <span
                      className={`severity-badge severity-${finding.severity.toLowerCase()}`}
                    >
                      {finding.severity}
                    </span>

                    <strong>{finding.id}</strong>
                  </div>

                  <p>{finding.title}</p>
                </div>
              ))}
            </div>
          ) : (
            <EvidenceUnavailable>
              No rule findings are linked to this session.
            </EvidenceUnavailable>
          )}
        </CorrelationSection>
      </div>

      {session && (
        <footer className="anomaly-correlation-footer">
          <span>
            Anomaly observation
          </span>

          <ArrowRight size={14} />

          <span>
            Session #{session.session_id}
          </span>

          {session.tls && (
            <>
              <ArrowRight size={14} />
              <span>{session.tls.version}</span>
            </>
          )}

          {findings.length > 0 && (
            <>
              <ArrowRight size={14} />
              <span>
                {findings.length} finding
                {findings.length === 1 ? '' : 's'}
              </span>
            </>
          )}
        </footer>
      )}
    </article>
  )
}

function AnomalyMetric({
  label,
  value,
  helper,
  icon: Icon,
  tone = 'default',
}) {
  return (
    <article className={`anomaly-metric tone-${tone}`}>
      <div className="anomaly-metric-heading">
        <span>{label}</span>
        <Icon size={17} />
      </div>

      <strong>{value}</strong>
      <small>{helper}</small>
    </article>
  )
}

function ContextStat({ label, value }) {
  return (
    <div className="anomaly-context-stat">
      <span>{label}</span>
      <strong>{value}</strong>
    </div>
  )
}

function CorrelationSection({
  icon: Icon,
  title,
  children,
}) {
  return (
    <section className="anomaly-correlation-section">
      <div className="anomaly-correlation-title">
        <Icon size={14} />
        <h3>{title}</h3>
      </div>

      <div className="anomaly-correlation-content">
        {children}
      </div>
    </section>
  )
}

function CorrelationRow({
  label,
  value,
  mono = false,
}) {
  return (
    <div className="anomaly-correlation-row">
      <span>{label}</span>

      <strong className={mono ? 'mono-value' : ''}>
        {value ?? '—'}
      </strong>
    </div>
  )
}

function EvidenceUnavailable({ children }) {
  return (
    <div className="anomaly-evidence-unavailable">
      <AlertTriangle size={13} />
      <span>{children}</span>
    </div>
  )
}

function CleanAnomalyState({ available }) {
  return (
    <div className="anomaly-clean-state">
      <CheckCircle2 size={22} />

      <div>
        <strong>{available ? 'No anomalies returned' : 'Anomaly analysis unavailable'}</strong>
        <span>
          {available ? 'The current analysis response contains no anomalies.' : 'The backend did not report an anomaly detection method.'}
        </span>
      </div>
    </div>
  )
}

function NoAnalysis() {
  return (
    <div className="empty-state">
      <div className="empty-state-icon">
        <Radar size={27} />
      </div>

      <h2>No anomaly analysis available</h2>

      <p>
        Analyze a PCAP capture before reviewing anomaly evidence.
      </p>
    </div>
  )
}

export default Anomalies