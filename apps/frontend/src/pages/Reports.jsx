import {
  Activity,
  AlertTriangle,
  Braces,
  CheckCircle2,
  Download,
  FileCode2,
  FileText,
  LockKeyhole,
  Radar,
  ShieldCheck,
} from 'lucide-react'

const EMPTY_FINDINGS = []
const EMPTY_ANOMALIES = []

function Reports({ analysis }) {
  if (!analysis) {
    return <NoAnalysis />
  }

  const summary = analysis.summary ?? {}
  const tls = analysis.tls ?? {}
  const certificates = analysis.certificates ?? {}
  const risk = analysis.risk ?? {}
  const findings = analysis.findings ?? EMPTY_FINDINGS
  const anomalies = analysis.anomalies ?? EMPTY_ANOMALIES

  const certificateIssues =
    numberValue(certificates.expired) +
    numberValue(certificates.invalid)

  const elevatedRisk =
    numberValue(risk.critical) +
    numberValue(risk.high)

  function downloadJson() {
    const report = {
      generated_at: new Date().toISOString(),
      report_type: 'SecureMailScope analysis export',
      source: 'current analysis response',
      analysis,
    }

    const blob = new Blob(
      [JSON.stringify(report, null, 2)],
      {
        type: 'application/json',
      },
    )

    const url = URL.createObjectURL(blob)
    const anchor = document.createElement('a')

    anchor.href = url
    anchor.download = `securemailscope-${
      analysis.analysis_id ?? 'analysis'
    }.json`

    document.body.appendChild(anchor)
    anchor.click()
    anchor.remove()

    URL.revokeObjectURL(url)
  }

  return (
    <div className="reports-page">
      <section className="report-export-grid">
        <ExportCard
          icon={Braces}
          title="JSON Export"
          description="Export the exact current analysis response with report metadata."
          status="Available"
          statusTone="success"
          actionLabel="Download JSON"
          onAction={downloadJson}
        />

        <ExportCard
          icon={FileCode2}
          title="HTML Report"
          description="Portable HTML security assessment for browser-based review."
          status="Backend pending"
          statusTone="pending"
          disabled
        />

        <ExportCard
          icon={FileText}
          title="PDF Report"
          description="Presentation-ready security assessment for offline sharing."
          status="Backend pending"
          statusTone="pending"
          disabled
        />
      </section>

      <section className="report-status-banner">
        <div className="report-status-icon">
          <AlertTriangle size={17} />
        </div>

        <div>
          <strong>Report API integration pending</strong>

          <p>
            JSON export is generated locally from the current
            analysis response. HTML and PDF controls remain disabled
            until the report API is available.
          </p>
        </div>
      </section>

      <section className="panel report-preview">
        <div className="report-preview-header">
          <div>
            <span className="eyebrow">
              Assessment report
            </span>

            <h2>Security Posture Summary</h2>

            <p>
              Review of the evidence currently returned for this
              analysis.
            </p>
          </div>

          <div className="report-analysis-reference">
            <span>Analysis</span>
            <strong>
              {analysis.analysis_id ?? '—'}
            </strong>
          </div>
        </div>

        <div className="report-score-section">
          <div className="report-score-block">
            <span>Security Score</span>

            <strong>
              {summary.security_score ?? '—'}
            </strong>

            <small>
              Current analysis score
            </small>
          </div>

          <div className="report-summary-grid">
            <ReportStat
              icon={Activity}
              label="Captured Sessions"
              value={summary.sessions ?? 0}
            />

            <ReportStat
              icon={LockKeyhole}
              label="TLS 1.3"
              value={tls.tls13 ?? 0}
            />

            <ReportStat
              icon={ShieldCheck}
              label="Certificate Issues"
              value={certificateIssues}
            />

            <ReportStat
              icon={AlertTriangle}
              label="Elevated Risk"
              value={elevatedRisk}
            />

            <ReportStat
              icon={FileText}
              label="Findings"
              value={findings.length}
            />

            <ReportStat
              icon={Radar}
              label="Anomalies"
              value={anomalies.length}
            />
          </div>
        </div>

        <div className="report-section">
          <ReportSectionHeading
            eyebrow="Traffic profile"
            title="Email Protocol Activity"
          />

          <div className="report-data-grid">
            <ReportData
              label="SMTP"
              value={summary.smtp ?? 0}
            />

            <ReportData
              label="IMAP"
              value={summary.imap ?? 0}
            />

            <ReportData
              label="POP3"
              value={summary.pop3 ?? 0}
            />

            <ReportData
              label="Total Sessions"
              value={summary.sessions ?? 0}
            />
          </div>
        </div>

        <div className="report-section">
          <ReportSectionHeading
            eyebrow="Cryptographic posture"
            title="TLS Distribution"
          />

          <div className="report-data-grid">
            <ReportData
              label="TLS 1.3"
              value={tls.tls13 ?? 0}
              tone="success"
            />

            <ReportData
              label="TLS 1.2"
              value={tls.tls12 ?? 0}
            />

            <ReportData
              label="TLS 1.1"
              value={tls.tls11 ?? 0}
              tone="warning"
            />

            <ReportData
              label="TLS 1.0"
              value={tls.tls10 ?? 0}
              tone="danger"
            />
          </div>
        </div>

        <div className="report-section">
          <ReportSectionHeading
            eyebrow="Certificate posture"
            title="Certificate Health"
          />

          <div className="report-data-grid report-data-grid-three">
            <ReportData
              label="Valid"
              value={certificates.valid ?? 0}
              tone="success"
            />

            <ReportData
              label="Expired"
              value={certificates.expired ?? 0}
              tone="warning"
            />

            <ReportData
              label="Invalid"
              value={certificates.invalid ?? 0}
              tone="danger"
            />
          </div>
        </div>

        <div className="report-section">
          <ReportSectionHeading
            eyebrow="Risk assessment"
            title="Risk Distribution"
          />

          <div className="report-data-grid">
            <ReportData
              label="Critical"
              value={risk.critical ?? 0}
              tone="danger"
            />

            <ReportData
              label="High"
              value={risk.high ?? 0}
              tone="warning"
            />

            <ReportData
              label="Medium"
              value={risk.medium ?? 0}
            />

            <ReportData
              label="Low"
              value={risk.low ?? 0}
              tone="success"
            />
          </div>
        </div>

        <div className="report-section">
          <ReportSectionHeading
            eyebrow="Rule assessment"
            title="Security Findings"
            count={`${findings.length} findings`}
          />

          {findings.length > 0 ? (
            <div className="report-findings-list">
              {findings.map((finding) => (
                <article
                  className="report-finding"
                  key={finding.id}
                >
                  <div className="report-finding-top">
                    <div>
                      <span
                        className={`severity-badge severity-${String(
                          finding.severity,
                        ).toLowerCase()}`}
                      >
                        {finding.severity}
                      </span>

                      <span className="report-rule-id">
                        {finding.id}
                      </span>
                    </div>

                    <span className="report-session-reference">
                      Session #
                      {finding.affected_session ?? '—'}
                    </span>
                  </div>

                  <h3>{finding.title}</h3>
                  <p>{finding.description}</p>

                  <div className="report-remediation">
                    <CheckCircle2 size={13} />

                    <div>
                      <span>Recommended action</span>
                      <strong>
                        {finding.recommendation}
                      </strong>
                    </div>
                  </div>
                </article>
              ))}
            </div>
          ) : (
            <ReportEmptyState
              message="No security findings were returned by the current analysis."
            />
          )}
        </div>

        <div className="report-section">
          <ReportSectionHeading
            eyebrow="Behavioral assessment"
            title="Anomaly Observations"
            count={`${anomalies.length} observations`}
          />

          {anomalies.length > 0 ? (
            <div className="report-anomaly-list">
              {anomalies.map((anomaly, index) => (
                <article
                  className="report-anomaly"
                  key={`${anomaly.session_id}-${index}`}
                >
                  <div>
                    <Radar size={15} />

                    <div>
                      <span>
                        Session #{anomaly.session_id}
                      </span>

                      <strong>
                        {anomaly.reason}
                      </strong>
                    </div>
                  </div>

                  <div className="report-anomaly-score">
                    <span>Score</span>
                    <strong>
                      {formatScore(anomaly.score)}
                    </strong>
                  </div>
                </article>
              ))}
            </div>
          ) : (
            <ReportEmptyState
              message="No anomaly observations were returned by the current analysis."
            />
          )}
        </div>

        <footer className="report-preview-footer">
          <ShieldCheck size={15} />

          <p>
            This preview is derived from the current SecureMailScope
            analysis response. It does not add findings, anomaly
            classifications or cryptographic conclusions that are
            absent from that response.
          </p>
        </footer>
      </section>
    </div>
  )
}

function ExportCard({
  icon: Icon,
  title,
  description,
  status,
  statusTone,
  actionLabel,
  onAction,
  disabled = false,
}) {
  return (
    <article
      className={`report-export-card ${
        disabled ? 'is-disabled' : ''
      }`}
    >
      <div className="report-export-top">
        <div className="report-export-icon">
          <Icon size={19} />
        </div>

        <span
          className={`report-export-status status-${statusTone}`}
        >
          {status}
        </span>
      </div>

      <h2>{title}</h2>
      <p>{description}</p>

      <button
        type="button"
        className={
          disabled
            ? 'report-disabled-button'
            : 'report-download-button'
        }
        disabled={disabled}
        onClick={onAction}
      >
        {disabled ? (
          <>
            <LockKeyhole size={14} />
            Unavailable
          </>
        ) : (
          <>
            <Download size={14} />
            {actionLabel}
          </>
        )}
      </button>
    </article>
  )
}

function ReportStat({
  icon: Icon,
  label,
  value,
}) {
  return (
    <div className="report-stat">
      <Icon size={14} />

      <div>
        <span>{label}</span>
        <strong>{value}</strong>
      </div>
    </div>
  )
}

function ReportSectionHeading({
  eyebrow,
  title,
  count,
}) {
  return (
    <div className="report-section-heading">
      <div>
        <span className="eyebrow">
          {eyebrow}
        </span>

        <h2>{title}</h2>
      </div>

      {count && (
        <span className="report-section-count">
          {count}
        </span>
      )}
    </div>
  )
}

function ReportData({
  label,
  value,
  tone = 'default',
}) {
  return (
    <div className={`report-data tone-${tone}`}>
      <span>{label}</span>
      <strong>{value}</strong>
    </div>
  )
}

function ReportEmptyState({ message }) {
  return (
    <div className="report-empty-state">
      <CheckCircle2 size={17} />
      <span>{message}</span>
    </div>
  )
}

function NoAnalysis() {
  return (
    <div className="empty-state">
      <div className="empty-state-icon">
        <FileText size={27} />
      </div>

      <h2>No report available</h2>

      <p>
        Analyze a PCAP capture before reviewing or exporting a
        security assessment.
      </p>
    </div>
  )
}

function numberValue(value) {
  const number = Number(value)
  return Number.isFinite(number) ? number : 0
}

function formatScore(value) {
  const number = Number(value)

  return Number.isFinite(number)
    ? number.toFixed(2)
    : '—'
}

export default Reports