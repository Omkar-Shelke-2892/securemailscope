import { useEffect, useState } from 'react'
import { Check, Circle, Clock3, FileText, LoaderCircle, ShieldCheck } from 'lucide-react'

const STAGES = [
  'Uploading',
  'Packet extraction',
  'Protocol identification',
  'TCP session reconstruction',
  'STARTTLS analysis',
  'TLS handshake analysis',
  'Certificate analysis',
  'Cryptographic assessment',
  'Anomaly detection',
  'Complete',
]

export default function AnalysisProgress({ filename, fileSize, complete }) {
  const [startedAt] = useState(() => performance.now())
  const [elapsedSeconds, setElapsedSeconds] = useState(0)

  useEffect(() => {
    if (complete) return
    const timer = setInterval(() => {
      setElapsedSeconds(Math.floor((performance.now() - startedAt) / 1000))
    }, 1000)
    return () => clearInterval(timer)
  }, [complete, startedAt])

  // Presentation only: no stage status or upload telemetry is available from the API.
  const progress = complete ? 100 : Math.min(94, Math.round(94 * (1 - Math.exp(-elapsedSeconds / 24))))
  const activeStage = complete ? STAGES.length - 1 : Math.min(8, Math.floor(progress / 10))
  const elapsed = `${Math.floor(elapsedSeconds / 60)}:${String(elapsedSeconds % 60).padStart(2, '0')}`

  return (
    <div className={`analysis-progress${complete ? ' is-complete' : ''}`}>
      <span className="eyebrow">Capture assessment</span>
      <h2 id="upload-title">{complete ? 'Analysis complete' : 'Analysis in progress'}</h2>

      <div className="analysis-capture">
        <FileText size={19} aria-hidden="true" />
        <strong>{filename}</strong>
        <span>{fileSize}</span>
      </div>

      <div className="analysis-status" role="status" aria-live="polite" aria-atomic="true">
        {complete ? <ShieldCheck size={18} aria-hidden="true" /> : <LoaderCircle className="analysis-spinner" size={18} aria-hidden="true" />}
        <span>{complete ? 'Analysis response received' : `Visual processing stage: ${STAGES[activeStage]}`}</span>
      </div>

      <div className="analysis-progress-label">
        <span>{complete ? 'Ready to view Overview' : 'Estimated visual progress'}</span>
        <strong>{progress}%</strong>
      </div>
      <div
        className="analysis-progress-track"
        role="progressbar"
        aria-label="Estimated visual analysis progress"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={progress}
        aria-valuetext={complete ? '100 percent. Analysis response received.' : `${progress} percent visual estimate. Backend stage status unavailable.`}
      >
        <div className="analysis-progress-fill" style={{ width: `${progress}%` }} />
      </div>

      <p className="analysis-progress-note">
        {complete
          ? 'Request completed successfully. Opening Overview…'
          : 'Visual activity only. The engine does not report live stages; no stage is confirmed complete until the analysis response arrives.'}
      </p>

      <ol className="analysis-stages" aria-label="Analysis pipeline — visual activity only while pending">
        {STAGES.map((stage, index) => {
          const active = !complete && index === activeStage
          const visited = !complete && index < activeStage
          const Icon = complete ? Check : active ? LoaderCircle : Circle
          const state = complete ? 'Complete' : active ? 'Active visual' : visited ? 'Visual passed' : 'Pending'
          return (
            <li key={stage} className={complete ? 'stage-complete' : active ? 'stage-active' : visited ? 'stage-visited' : 'stage-pending'}>
              <Icon size={14} className={active ? 'analysis-spinner' : undefined} aria-hidden="true" />
              <span className="analysis-stage-name">{stage}</span>
              <span className="analysis-stage-state">{state}</span>
            </li>
          )
        })}
      </ol>

      <div className="analysis-progress-footer">
        <span><Clock3 size={13} aria-hidden="true" /> Elapsed {elapsed}</span>
        <span>{complete ? 'Complete' : progress >= 90 ? 'Waiting for analysis engine' : 'Analysis request in progress'}</span>
      </div>
    </div>
  )
}
