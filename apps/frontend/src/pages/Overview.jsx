import {
  AlertTriangle,
  CheckCircle2,
  Network,
  ShieldAlert,
} from 'lucide-react'
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'

import MetricCard from '../components/dashboard/MetricCard'
import SecurityScore from '../components/dashboard/SecurityScore'

function Overview({ analysis }) {
  if (!analysis) {
    return (
      <div className="empty-state">
        <div className="empty-state-icon">
          <ShieldAlert size={28} />
        </div>

        <h2>No analysis loaded</h2>

        <p>
          Upload a PCAP or PCAPNG capture to assess email transport
          security.
        </p>
      </div>
    )
  }

  const summary = analysis.summary ?? {}
  const { tls, certificates, risk, findings = [], anomalies = [] } = analysis

  const totalRisks =
    risk.critical + risk.high + risk.medium + risk.low

  const elevatedRisks = risk.critical + risk.high

  const protocolData = [
    { name: 'SMTP', value: summary.smtp ?? 0 },
    { name: 'IMAP', value: summary.imap ?? 0 },
    { name: 'POP3', value: summary.pop3 ?? 0 },
  ]

  const tlsData = [
    { name: 'TLS 1.3', value: tls.tls13 },
    { name: 'TLS 1.2', value: tls.tls12 },
    { name: 'TLS 1.1', value: tls.tls11 },
    { name: 'TLS 1.0', value: tls.tls10 },
  ]

  const riskData = [
    { name: 'Critical', value: risk.critical, tone: 'critical' },
    { name: 'High', value: risk.high, tone: 'high' },
    { name: 'Medium', value: risk.medium, tone: 'medium' },
    { name: 'Low', value: risk.low, tone: 'low' },
  ]

  const certificateIssues =
    certificates.expired + certificates.invalid

  return (
    <div className="overview-page">
      {analysis.status === 'success' && (
        <div className="analysis-banner">
          <div>
            <CheckCircle2 size={17} />

            <span>
              Analysis complete
              <strong>{analysis.analysis_id}</strong>
            </span>
          </div>

          <span>{anomalies.length} anomalies returned</span>
        </div>
      )}

      {!analysis.summary && (
        <p className="partial-data-notice" role="status">Summary data was not returned. The security score and protocol totals are unavailable.</p>
      )}

      <section className="metric-grid">
        <MetricCard
          label="Captured Sessions"
          value={summary.sessions ?? '—'}
          helper={`${summary.smtp ?? '—'} SMTP · ${summary.imap ?? '—'} IMAP · ${summary.pop3 ?? '—'} POP3`}
          icon={Network}
        />

        <MetricCard
          label="Security Findings"
          value={findings.length}
          helper={`${elevatedRisks} high-priority risk sessions`}
          icon={AlertTriangle}
          tone="warning"
        />

        <MetricCard
          label="Certificate Issues"
          value={certificateIssues}
          helper={`${certificates.expired} expired · ${certificates.invalid} invalid`}
          icon={ShieldAlert}
          tone={certificateIssues > 0 ? 'danger' : 'success'}
        />

        <MetricCard
          label="Elevated Risk Sessions"
          value={elevatedRisks}
          helper={`${risk.critical} critical · ${risk.high} high`}
          icon={ShieldAlert}
          tone={elevatedRisks > 0 ? 'danger' : 'success'}
        />
      </section>

      <section className="overview-primary-grid">
        <SecurityScore score={summary.security_score} />

        <article className="panel risk-panel">
          <div className="panel-heading">
            <div>
              <span className="eyebrow">Exposure</span>
              <h2>Risk Distribution</h2>
            </div>

            <span className="panel-total">
              {totalRisks} sessions
            </span>
          </div>

          <div className="risk-layout">
            <div className="risk-chart">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={riskData}
                    dataKey="value"
                    nameKey="name"
                    innerRadius={56}
                    outerRadius={78}
                    paddingAngle={3}
                    stroke="none"
                  >
                    {riskData.map((entry) => (
                      <Cell
                        key={entry.name}
                        className={`risk-${entry.tone}`}
                      />
                    ))}
                  </Pie>

                  <Tooltip content={<ChartTooltip />} />
                </PieChart>
              </ResponsiveContainer>

              <div className="donut-center">
                <strong>{elevatedRisks}</strong>
                <span>Elevated</span>
              </div>
            </div>

            <div className="risk-legend">
              {riskData.map((item) => (
                <div className="legend-row" key={item.name}>
                  <div>
                    <span
                      className={`legend-dot risk-bg-${item.tone}`}
                    />
                    <span>{item.name}</span>
                  </div>

                  <strong>{item.value}</strong>
                </div>
              ))}
            </div>
          </div>
        </article>
      </section>

      <section className="chart-grid">
        <article className="panel chart-panel">
          <div className="panel-heading">
            <div>
              <span className="eyebrow">Encryption</span>
              <h2>TLS Version Distribution</h2>
            </div>
          </div>

          <div className="bar-chart-container">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={tlsData}>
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
                  content={<ChartTooltip />}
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

        <article className="panel chart-panel">
          <div className="panel-heading">
            <div>
              <span className="eyebrow">Traffic</span>
              <h2>Email Protocols</h2>
            </div>
          </div>

          <div className="protocol-list">
            {protocolData.map((protocol) => {
              const percentage =
                summary.sessions > 0
                  ? (protocol.value / summary.sessions) * 100
                  : 0

              return (
                <div className="protocol-row" key={protocol.name}>
                  <div className="protocol-meta">
                    <strong>{protocol.name}</strong>
                    <span>{protocol.value} sessions</span>
                  </div>

                  <div className="protocol-track">
                    <div
                      className="protocol-fill"
                      style={{
                        width: `${Math.min(percentage, 100)}%`,
                      }}
                    />
                  </div>

                  <strong className="protocol-percentage">
                    {percentage.toFixed(1)}%
                  </strong>
                </div>
              )
            })}
          </div>
        </article>
      </section>

      <section className="panel findings-preview">
        <div className="panel-heading">
          <div>
            <span className="eyebrow">Priority queue</span>
            <h2>Security Findings</h2>
          </div>

          <span className="panel-total">
            {findings.length} detected
          </span>
        </div>

        <div className="overview-finding-list">
          {findings.length === 0 ? (
            <div className="clean-state">
              <CheckCircle2 size={18} />
              No security findings detected.
            </div>
          ) : (
            findings.slice(0, 4).map((finding) => (
              <div className="overview-finding-row" key={finding.id}>
                <span
                  className={`severity-badge severity-${finding.severity.toLowerCase()}`}
                >
                  {finding.severity}
                </span>

                <div className="overview-finding-main">
                  <strong>{finding.title}</strong>
                  <span>
                    Session #{finding.affected_session} · {finding.id}
                  </span>
                </div>

                <p>{finding.description}</p>
              </div>
            ))
          )}
        </div>
      </section>
    </div>
  )
}

function ChartTooltip({ active, payload, label }) {
  if (!active || !payload?.length) {
    return null
  }

  const item = payload[0]

  return (
    <div className="chart-tooltip">
      <span>{label || item.name}</span>
      <strong>{item.value}</strong>
    </div>
  )
}

export default Overview