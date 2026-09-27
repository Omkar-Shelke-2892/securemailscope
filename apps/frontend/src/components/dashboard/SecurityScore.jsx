import { ShieldCheck } from 'lucide-react'

function getScoreLabel(score) {
  if (score >= 90) return 'Strong'
  if (score >= 75) return 'Good'
  if (score >= 50) return 'Needs attention'
  return 'High exposure'
}

function SecurityScore({ score }) {
  const assessed = Number.isFinite(score)
  const normalizedScore = assessed ? Math.max(0, Math.min(100, score)) : 0

  return (
    <article className="panel security-score-panel">
      <div className="panel-heading">
        <div>
          <span className="eyebrow">Security posture</span>
          <h2>Security Score</h2>
        </div>

        <ShieldCheck size={20} />
      </div>

      <div className="score-content">
        <div
          className="score-ring"
          style={{ '--score': `${normalizedScore * 3.6}deg` }}
        >
          <div className="score-ring-inner">
            <strong>{assessed ? normalizedScore : '—'}</strong>
            {assessed && <span>/ 100</span>}
          </div>
        </div>

        <div className="score-summary">
          <strong>{assessed ? getScoreLabel(normalizedScore) : 'Not assessed'}</strong>
          <p>
            {assessed ? 'Composite assessment based on transport security, certificates and detected findings.' : 'No security score was returned for this capture.'}
          </p>
        </div>
      </div>
    </article>
  )
}

export default SecurityScore