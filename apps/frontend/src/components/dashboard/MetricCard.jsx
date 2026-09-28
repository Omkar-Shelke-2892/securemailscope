function MetricCard({
  label,
  value,
  helper,
  icon: Icon,
  tone = 'default',
}) {
  return (
    <article className={`metric-card tone-${tone}`}>
      <div className="metric-card-header">
        {Icon && (
          <div className="metric-icon" aria-hidden="true">
            <Icon size={18} strokeWidth={1.8} />
          </div>
        )}

        <span>{label}</span>
      </div>

      <strong className="metric-value">{value}</strong>
      <span className="metric-helper">{helper}</span>
    </article>
  )
}

export default MetricCard