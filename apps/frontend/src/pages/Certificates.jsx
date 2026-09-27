import {
  AlertTriangle,
  CalendarClock,
  CheckCircle2,
  Fingerprint,
  KeyRound,
  ShieldCheck,
  ShieldX,
} from 'lucide-react'
import {
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
} from 'recharts'

function Certificates({ analysis }) {
  if (!analysis) {
    return (
      <div className="empty-state">
        <div className="empty-state-icon">
          <Fingerprint size={27} />
        </div>

        <h2>No certificate analysis available</h2>
        <p>
          Analyze a PCAP capture before inspecting certificate evidence.
        </p>
      </div>
    )
  }

  const { certificates, sessions = [] } = analysis

  const certificateSessions = sessions.filter(
    (session) => session.certificate,
  )

  const totalCertificates =
    certificates.valid +
    certificates.expired +
    certificates.invalid

  const issueCount =
    certificates.expired + certificates.invalid

  const validPercentage =
    totalCertificates > 0
      ? (certificates.valid / totalCertificates) * 100
      : 0

  const chartData = [
    {
      name: 'Valid',
      value: certificates.valid,
      tone: 'valid',
    },
    {
      name: 'Expired',
      value: certificates.expired,
      tone: 'expired',
    },
    {
      name: 'Invalid',
      value: certificates.invalid,
      tone: 'invalid',
    },
  ]

  return (
    <div className="certificates-page">
      <section className="certificate-metric-grid">
        <CertificateMetric
          label="Certificates"
          value={totalCertificates}
          helper="Aggregate certificate observations"
          icon={Fingerprint}
        />

        <CertificateMetric
          label="Valid"
          value={certificates.valid}
          helper={`${validPercentage.toFixed(1)}% reported valid`}
          icon={ShieldCheck}
          tone="success"
        />

        <CertificateMetric
          label="Expired"
          value={certificates.expired}
          helper="Requires renewal review"
          icon={CalendarClock}
          tone={certificates.expired > 0 ? 'warning' : 'success'}
        />

        <CertificateMetric
          label="Invalid"
          value={certificates.invalid}
          helper="Backend invalid observations"
          icon={ShieldX}
          tone={certificates.invalid > 0 ? 'danger' : 'success'}
        />
      </section>

      <section className="certificate-main-grid">
        <article className="panel certificate-health-panel">
          <div className="panel-heading">
            <div>
              <span className="eyebrow">Trust posture</span>
              <h2>Certificate Health</h2>
            </div>

            <span className="panel-total">
              {totalCertificates} observations
            </span>
          </div>

          <div className="certificate-health-layout">
            <div className="certificate-chart">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={chartData}
                    dataKey="value"
                    nameKey="name"
                    innerRadius={62}
                    outerRadius={84}
                    paddingAngle={3}
                    stroke="none"
                  >
                    {chartData.map((entry) => (
                      <Cell
                        key={entry.name}
                        className={`certificate-${entry.tone}`}
                      />
                    ))}
                  </Pie>

                  <Tooltip content={<CertificateTooltip />} />
                </PieChart>
              </ResponsiveContainer>

              <div className="certificate-chart-center">
                <strong>{issueCount}</strong>
                <span>Issues</span>
              </div>
            </div>

            <div className="certificate-health-legend">
              {chartData.map((item) => (
                <div
                  className="certificate-legend-row"
                  key={item.name}
                >
                  <div>
                    <span
                      className={`certificate-dot ${item.tone}`}
                    />
                    <span>{item.name}</span>
                  </div>

                  <strong>{item.value}</strong>
                </div>
              ))}
            </div>
          </div>
        </article>

        <article className="panel certificate-posture-panel">
          <div className="panel-heading">
            <div>
              <span className="eyebrow">Assessment</span>
              <h2>Certificate Posture</h2>
            </div>
          </div>

          <div className="certificate-posture-score">
            <div
              className={`certificate-posture-icon ${
                totalCertificates === 0 ? '' : issueCount > 0 ? 'warning' : 'healthy'
              }`}
            >
              {issueCount > 0 ? (
                <AlertTriangle size={23} />
              ) : (
                <CheckCircle2 size={23} />
              )}
            </div>

            <div>
              <strong>
                {totalCertificates === 0 ? 'Not assessed' : issueCount > 0
                  ? 'Certificate issues detected'
                  : 'No expiry or parse issues reported'}
              </strong>

              <p>
                {totalCertificates === 0 ? 'No certificates were observed in this capture.' : issueCount > 0
                  ? `${issueCount} aggregate observations are expired or invalid.`
                  : 'No expired or invalid certificates were reported.'}
              </p>
            </div>
          </div>

          <div className="certificate-stat-list">
            <CertificateStat
              label="Valid observations"
              value={certificates.valid}
            />

            <CertificateStat
              label="Expired observations"
              value={certificates.expired}
            />

            <CertificateStat
              label="Invalid observations"
              value={certificates.invalid}
            />

            <CertificateStat
              label="Detailed evidence"
              value={certificateSessions.length}
            />
          </div>
        </article>
      </section>

      <section className="panel certificate-evidence-panel">
        <div className="sessions-toolbar">
          <div>
            <span className="eyebrow">Certificate evidence</span>
            <h2>Observed Certificates</h2>
            <p>
              Certificate metadata available in detailed session
              evidence.
            </p>
          </div>

          <span className="session-result-count">
            {certificateSessions.length} detailed records
          </span>
        </div>

        <div className="session-table-scroll">
          <table className="session-table certificate-table">
            <thead>
              <tr>
                <th>Session</th>
                <th>Subject</th>
                <th>Issuer</th>
                <th>Validity</th>
                <th>Public Key</th>
                <th>Signature</th>
                <th>Risk</th>
              </tr>
            </thead>

            <tbody>
              {certificateSessions.map((session) => {
                const certificate = session.certificate

                return (
                  <tr key={session.session_id}>
                    <td>
                      <span className="session-number">
                        #{session.session_id}
                      </span>
                    </td>

                    <td>
                      <div className="certificate-subject">
                        <Fingerprint size={13} />
                        <strong>{certificate.subject ?? 'Not available'}</strong>
                        {certificate.parse_error && <span className="not-available">Observed; could not fully parse</span>}
                      </div>
                    </td>

                    <td>{certificate.issuer ?? '—'}</td>

                    <td>
                      <div className="certificate-validity">
                        <span>{certificate.valid_from ?? '—'}</span>
                        <small>to</small>
                        <span>{certificate.valid_to ?? '—'}</span>
                        {certificate.is_expired != null && <small>{certificate.is_expired ? 'Expired' : 'Not expired'}</small>}
                        {certificate.days_until_expiry != null && <small>{certificate.days_until_expiry} days until expiry</small>}
                        {certificate.is_self_signed != null && <small>{certificate.is_self_signed ? 'Self-signed' : 'Not self-signed'}</small>}
                      </div>
                    </td>

                    <td>
                      <div className="certificate-key">
                        <KeyRound size={12} />
                        <span>
                          {certificate.key_algorithm ?? '—'}{' '}
                          {certificate.key_size ?? '—'}
                        </span>
                      </div>
                    </td>

                    <td>
                      <span className="certificate-signature">
                        {certificate.signature_algorithm ?? '—'}
                      </span>
                    </td>

                    <td>
                      <span
                        className={`severity-badge severity-${session.risk_level.toLowerCase()}`}
                      >
                        {session.risk_level}
                      </span>
                    </td>
                  </tr>
                )
              })}

              {certificateSessions.length === 0 && (
                <tr>
                  <td colSpan="7">
                    <div className="table-empty-state">
                      <Fingerprint size={20} />
                      <strong>No detailed certificates</strong>
                      <span>
                        Aggregate certificate statistics may still be
                        available.
                      </span>
                    </div>
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        {certificateSessions.length < totalCertificates && (
          <div className="partial-data-notice">
            <AlertTriangle size={14} />

            <span>
              Aggregate analysis reports {totalCertificates} certificate
              observations, while {certificateSessions.length} detailed
              certificate records are included in the current API
              response.
            </span>
          </div>
        )}
      </section>
    </div>
  )
}

function CertificateMetric({
  label,
  value,
  helper,
  icon: Icon,
  tone = 'default',
}) {
  return (
    <article className={`certificate-metric tone-${tone}`}>
      <div className="certificate-metric-heading">
        <span>{label}</span>
        <Icon size={17} />
      </div>

      <strong>{value}</strong>
      <small>{helper}</small>
    </article>
  )
}

function CertificateStat({ label, value }) {
  return (
    <div className="certificate-stat">
      <span>{label}</span>
      <strong>{value}</strong>
    </div>
  )
}

function CertificateTooltip({ active, payload }) {
  if (!active || !payload?.length) return null

  return (
    <div className="chart-tooltip">
      <span>{payload[0].name}</span>
      <strong>{payload[0].value}</strong>
    </div>
  )
}

export default Certificates