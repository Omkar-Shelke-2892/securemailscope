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
        <span>{label}</span>

        {Icon && (
          <div className="metric-icon">
            <Icon size={18} strokeWidth={1.8} />
          </div>
        )}
      </div>

      <strong className="metric-value">{value}</strong>
      <span className="metric-helper">{helper}</span>
    </article>
  )
}

export default MetricCard