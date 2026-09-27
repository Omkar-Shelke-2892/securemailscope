import {
  AlertTriangle,
  CheckCircle2,
  KeyRound,
  LockKeyhole,
  ShieldCheck,
  ShieldX,
} from 'lucide-react'
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'

function Tls({ analysis }) {
  if (!analysis) {
    return (
      <div className="empty-state">
        <div className="empty-state-icon">
          <LockKeyhole size={27} />
        </div>

        <h2>No TLS analysis available</h2>
        <p>Analyze a PCAP capture before inspecting TLS posture.</p>
      </div>
    )
  }

  const { tls, sessions = [] } = analysis

  const tlsSessions = sessions.filter((session) => session.tls)

  const totalTls =
    tls.tls13 +
    tls.tls12 +
    tls.tls11 +
    tls.tls10

  const modernTls = tls.tls13 + tls.tls12
  const legacyTls = tls.tls11 + tls.tls10

  const modernPercentage =
    totalTls > 0 ? (modernTls / totalTls) * 100 : 0

  const legacyPercentage =
    totalTls > 0 ? (legacyTls / totalTls) * 100 : 0

  const assessedForwardSecrecy = tlsSessions.filter(
    (session) => typeof session.tls.forward_secrecy === 'boolean',
  )
  const forwardSecrecyCount = assessedForwardSecrecy.filter(
    (session) => session.tls?.forward_secrecy,
  ).length

  const weakDetailedSessions = tlsSessions.filter((session) => {
    const version = session.tls?.version ?? ''
    const cipher = session.tls?.cipher_suite?.toUpperCase() ?? ''

    return (
      version === 'TLS 1.0' ||
      version === 'TLS 1.1' ||
      cipher.includes('RC4')
    )
  })

  const chartData = [
    { name: 'TLS 1.3', value: tls.tls13 },
    { name: 'TLS 1.2', value: tls.tls12 },
    { name: 'TLS 1.1', value: tls.tls11 },
    { name: 'TLS 1.0', value: tls.tls10 },
  ]

  return (
    <div className="tls-page">
      <section className="tls-metric-grid">
        <TlsMetric
          label="TLS Sessions"
          value={totalTls}
          helper="Aggregate negotiated TLS count"
          icon={LockKeyhole}
        />

        <TlsMetric
          label="Modern TLS"
          value={modernTls}
          helper={`${modernPercentage.toFixed(1)}% using TLS 1.2 or 1.3`}
          icon={ShieldCheck}
          tone="success"
        />

        <TlsMetric
          label="Legacy TLS"
          value={legacyTls}
          helper={`${legacyPercentage.toFixed(1)}% using TLS 1.0 or 1.1`}
          icon={ShieldX}
          tone={legacyTls > 0 ? 'danger' : 'success'}
        />

        <TlsMetric
          label="Forward Secrecy"
          value={assessedForwardSecrecy.length ? `${forwardSecrecyCount}/${assessedForwardSecrecy.length}` : 'Not assessed'}
          helper="Within TLS records reporting this field"
          icon={KeyRound}
        />
      </section>

      <section className="tls-main-grid">
        <article className="panel tls-chart-panel">
          <div className="panel-heading">
            <div>
              <span className="eyebrow">Negotiated versions</span>
              <h2>TLS Version Distribution</h2>
            </div>

            <span className="panel-total">
              {totalTls} negotiations
            </span>
          </div>

          <div className="tls-large-chart">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartData}>
                <CartesianGrid
                  strokeDasharray="3 3"
                  vertical={false}
                  className="chart-grid-line"
                />

                <XAxis
                  dataKey="name"
                  axisLine={false}
                  tickLine={false}
                  className="chart-axis"
                />

                <YAxis
                  axisLine={false}
                  tickLine={false}
                  className="chart-axis"
                />

                <Tooltip
                  cursor={{ fill: 'rgba(255,255,255,0.025)' }}
                  content={<TlsTooltip />}
                />

                <Bar
                  dataKey="value"
                  radius={[5, 5, 0, 0]}
                  className="tls-bar"
                />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </article>

        <article className="panel tls-posture-panel">
          <div className="panel-heading">
            <div>
              <span className="eyebrow">Protocol posture</span>
              <h2>Encryption Health</h2>
            </div>
          </div>

          <div className="tls-posture-list">
            <PostureRow
              label="TLS 1.3"
              value={tls.tls13}
              total={totalTls}
              state="strong"
            />

            <PostureRow
              label="TLS 1.2"
              value={tls.tls12}
              total={totalTls}
              state="strong"
            />

            <PostureRow
              label="TLS 1.1"
              value={tls.tls11}
              total={totalTls}
              state="legacy"
            />

            <PostureRow
              label="TLS 1.0"
              value={tls.tls10}
              total={totalTls}
              state="legacy"
            />
          </div>

          {legacyTls > 0 ? (
            <div className="tls-warning">
              <AlertTriangle size={16} />

              <div>
                <strong>Legacy TLS detected</strong>
                <span>
                  {legacyTls} aggregate negotiations use TLS 1.0 or
                  TLS 1.1.
                </span>
              </div>
            </div>
          ) : (
            <div className="tls-clean">
              <CheckCircle2 size={16} />
              <span>{tlsSessions.length ? 'No legacy TLS reported.' : 'No TLS evidence observed.'}</span>
            </div>
          )}
        </article>
      </section>

      <section className="panel tls-evidence-panel">
        <div className="sessions-toolbar">
          <div>
            <span className="eyebrow">Cryptographic evidence</span>
            <h2>Detailed TLS Sessions</h2>
            <p>
              Negotiated parameters available in the current analysis
              response.
            </p>
          </div>

          <span className="session-result-count">
            {tlsSessions.length} detailed records
          </span>
        </div>

        <div className="session-table-scroll">
          <table className="session-table tls-table">
            <thead>
              <tr>
                <th>Session</th>
                <th>Protocol</th>
                <th>TLS Version</th>
                <th>Cipher Suite</th>
                <th>Key Exchange</th>
                <th>Forward Secrecy</th>
                <th>Risk</th>
              </tr>
            </thead>

            <tbody>
              {tlsSessions.map((session) => (
                <tr key={session.session_id}>
                  <td>
                    <span className="session-number">
                      #{session.session_id}
                    </span>
                  </td>

                  <td>
                    <span className="protocol-badge">
                      {session.protocol}
                    </span>
                  </td>

                  <td>
                    <TlsVersionBadge version={session.tls.version} />
                  </td>

                  <td>
                    <span className="cipher-value">
                      {session.tls.cipher_suite}
                    </span>
                  </td>

                  <td>{session.tls.key_exchange}</td>

                  <td>
                    {typeof session.tls.forward_secrecy !== 'boolean' ? (
                      <span className="not-available">Not available</span>
                    ) : session.tls.forward_secrecy ? (
                      <span className="fs-state enabled">
                        <CheckCircle2 size={13} />
                        Yes
                      </span>
                    ) : (
                      <span className="fs-state disabled">
                        <ShieldX size={13} />
                        No
                      </span>
                    )}
                  </td>

                  <td>
                    <span
                      className={`severity-badge severity-${session.risk_level.toLowerCase()}`}
                    >
                      {session.risk_level}
                    </span>
                  </td>
                </tr>
              ))}

              {tlsSessions.length === 0 && (
                <tr>
                  <td colSpan="7">
                    <div className="table-empty-state">
                      <LockKeyhole size={20} />
                      <strong>No detailed TLS sessions</strong>
                      <span>
                        Aggregate TLS statistics may still be available.
                      </span>
                    </div>
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        {tlsSessions.length < totalTls && (
          <div className="partial-data-notice">
            <AlertTriangle size={14} />
            <span>
              Aggregate analysis reports {totalTls} TLS negotiations,
              while {tlsSessions.length} detailed TLS records are
              included in the current API response.
            </span>
          </div>
        )}
      </section>

      <section className="panel weak-tls-panel">
        <div className="panel-heading">
          <div>
            <span className="eyebrow">Evidence review</span>
            <h2>Legacy / Weak Configuration</h2>
          </div>

          <span className="panel-total">
            {weakDetailedSessions.length} detailed matches
          </span>
        </div>

        <div className="weak-tls-list">
          {weakDetailedSessions.length > 0 ? (
            weakDetailedSessions.map((session) => (
              <article
                className="weak-tls-item"
                key={session.session_id}
              >
                <div className="weak-tls-icon">
                  <AlertTriangle size={17} />
                </div>

                <div>
                  <strong>
                    Session #{session.session_id} ·{' '}
                    {session.tls.version}
                  </strong>

                  <span>
                    {session.protocol} · {session.tls.cipher_suite}
                  </span>
                </div>

                <span
                  className={`severity-badge severity-${session.risk_level.toLowerCase()}`}
                >
                  {session.risk_level}
                </span>
              </article>
            ))
          ) : (
            <div className="clean-state">
              <CheckCircle2 size={18} />
              {tlsSessions.length ? 'No matches for TLS 1.0, TLS 1.1 or RC4 in detailed evidence.' : 'No TLS evidence available for assessment.'}
            </div>
          )}
        </div>
      </section>
    </div>
  )
}

function TlsMetric({
  label,
  value,
  helper,
  icon: Icon,
  tone = 'default',
}) {
  return (
    <article className={`tls-metric tone-${tone}`}>
      <div className="tls-metric-heading">
        <span>{label}</span>
        <Icon size={17} />
      </div>

      <strong>{value}</strong>
      <small>{helper}</small>
    </article>
  )
}

function PostureRow({ label, value, total, state }) {
  const percentage = total > 0 ? (value / total) * 100 : 0

  return (
    <div className="tls-posture-row">
      <div className="tls-posture-heading">
        <div>
          <span
            className={`tls-posture-dot ${state}`}
          />
          <strong>{label}</strong>
        </div>

        <span>
          {value} · {percentage.toFixed(1)}%
        </span>
      </div>

      <div className="tls-posture-track">
        <div
          className={`tls-posture-fill ${state}`}
          style={{
            width: `${Math.min(percentage, 100)}%`,
          }}
        />
      </div>
    </div>
  )
}

function TlsVersionBadge({ version }) {
  const legacy = version === 'TLS 1.0' || version === 'TLS 1.1'

  return (
    <span
      className={`tls-version-badge ${
        legacy ? 'legacy' : ['TLS 1.2', 'TLS 1.3'].includes(version) ? 'modern' : ''
      }`}
    >
      {version || 'Not available'}
    </span>
  )
}

function TlsTooltip({ active, payload, label }) {
  if (!active || !payload?.length) return null

  return (
    <div className="chart-tooltip">
      <span>{label}</span>
      <strong>{payload[0].value}</strong>
    </div>
  )
}

export default Tls