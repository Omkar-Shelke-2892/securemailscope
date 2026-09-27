import { useEffect, useRef, useState } from 'react'
import { ShieldAlert, UploadCloud, X } from 'lucide-react'

import AnalysisProgress from './components/analysis/AnalysisProgress'

import Sidebar from './components/layout/Sidebar'
import Topbar from './components/layout/Topbar'

import Overview from './pages/Overview'
import Sessions from './pages/Sessions'
import Tls from './pages/Tls'
import Certificates from './pages/Certificates'
import Findings from './pages/Findings'
import Anomalies from './pages/Anomalies'
import Reports from './pages/Reports'

import { analyzePcap } from './services/api'

import './App.css'

function App() {
  const [activePage, setActivePage] = useState('overview')
  const [analysis, setAnalysis] = useState(null)

  const [uploadOpen, setUploadOpen] = useState(true)
  const [sidebarOpen, setSidebarOpen] = useState(false)

  const [selectedFile, setSelectedFile] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  const [complete, setComplete] = useState(false)
  const requestPending = useRef(false)
  const mounted = useRef(false)
  const completionTimer = useRef(null)

  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
      clearTimeout(completionTimer.current)
    }
  }, [])

  async function handleAnalyze() {
    if (!selectedFile || requestPending.current) return

    requestPending.current = true
    setComplete(false)

    setLoading(true)
    setError('')

    try {
      const result = await analyzePcap(selectedFile)

      if (!mounted.current) return
      setComplete(true)
      completionTimer.current = setTimeout(() => {
        setAnalysis(result)
        setUploadOpen(false)
        setActivePage('overview')
        setLoading(false)
        setComplete(false)
        requestPending.current = false
      }, 550)
    } catch (err) {
      if (!mounted.current) return
      requestPending.current = false
      setLoading(false)
      setError(
        err instanceof Error
          ? err.message
          : 'Unable to analyze the selected capture.',
      )
    }
  }

  function handleNavigate(page) {
    setActivePage(page)
    setSidebarOpen(false)
  }

  function handleFileChange(file) {
    if (requestPending.current) return
    setSelectedFile(file)
    setError('')
  }

  function handleCloseUpload() {
    if (analysis && !requestPending.current) {
      setUploadOpen(false)
    }
  }

  return (
    <div className="app-shell">
      <div
        inert={uploadOpen}
        className={`sidebar-container ${
          sidebarOpen ? 'mobile-open' : ''
        }`}
      >
        <Sidebar
          activePage={activePage}
          onNavigate={handleNavigate}
        />
      </div>

      {sidebarOpen && (
        <button
          type="button"
          className="mobile-overlay"
          aria-label="Close navigation"
          onClick={() => setSidebarOpen(false)}
        />
      )}

      <div className="workspace" inert={uploadOpen}>
        <Topbar
          activePage={activePage}
          analysis={analysis}
          onUpload={() => setUploadOpen(true)}
          onToggleSidebar={() =>
            setSidebarOpen((current) => !current)
          }
        />

        <main className="workspace-content" key={analysis?.analysis_id ?? 'empty'}>
          {analysis?.warnings?.length > 0 && (
            <section className="analysis-warnings" role="status" aria-label="Analysis warnings">
              <strong><ShieldAlert size={16} aria-hidden="true" /> Analysis warnings</strong>
              <ul>{analysis.warnings.map((warning, index) => <li key={index}>{warning}</li>)}</ul>
            </section>
          )}
          {activePage === 'overview' && (
            <Overview analysis={analysis} />
          )}

          {activePage === 'sessions' && (
            <Sessions analysis={analysis} />
          )}

          {activePage === 'tls' && (
            <Tls analysis={analysis} />
          )}

          {activePage === 'certificates' && (
            <Certificates analysis={analysis} />
          )}

          {activePage === 'findings' && (
            <Findings analysis={analysis} />
          )}

          {activePage === 'anomalies' && (
            <Anomalies analysis={analysis} />
          )}

          {activePage === 'reports' && (
            <Reports analysis={analysis} />
          )}
        </main>
      </div>

      {uploadOpen && (
        <UploadDialog
          file={selectedFile}
          loading={loading}
          complete={complete}
          error={error}
          canClose={Boolean(analysis)}
          onClose={handleCloseUpload}
          onFileChange={handleFileChange}
          onAnalyze={handleAnalyze}
        />
      )}
    </div>
  )
}

function UploadDialog({
  file,
  loading,
  complete,
  error,
  canClose,
  onClose,
  onFileChange,
  onAnalyze,
}) {
  const dialogRef = useRef(null)

  useEffect(() => {
    const previousFocus = document.activeElement
    dialogRef.current?.focus()
    return () => previousFocus?.focus()
  }, [])

  useEffect(() => {
    dialogRef.current?.focus()
  }, [loading])

  function handleKeyDown(event) {
    if (event.key === 'Escape') {
      event.preventDefault()
      onClose()
    }
    if (event.key !== 'Tab') return
    const targets = [...dialogRef.current.querySelectorAll(
      'button:not(:disabled), input:not(:disabled)',
    )]
    const first = targets[0]
    const last = targets[targets.length - 1]
    if (!first) {
      event.preventDefault()
    } else if (event.shiftKey && (document.activeElement === first || document.activeElement === dialogRef.current)) {
      event.preventDefault()
      last.focus()
    } else if (!event.shiftKey && (document.activeElement === last || document.activeElement === dialogRef.current)) {
      event.preventDefault()
      first.focus()
    }
  }

  return (
    <div className="modal-backdrop">
      <section
        className={`upload-dialog${loading ? ' upload-dialog-processing' : ''}`}
        ref={dialogRef}
        tabIndex={-1}
        onKeyDown={handleKeyDown}
        role="dialog"
        aria-modal="true"
        aria-labelledby="upload-title"
      >
        {canClose && !loading && (
          <button
            type="button"
            className="dialog-close"
            onClick={onClose}
            aria-label="Close analysis dialog"
          >
            <X size={18} />
          </button>
        )}

        {loading ? (
          <AnalysisProgress
            filename={file.name}
            fileSize={formatFileSize(file.size)}
            complete={complete}
          />
        ) : (
          <>
            <div className="upload-icon">
              <UploadCloud size={28} />
            </div>

            <span className="eyebrow">
              New assessment
            </span>

            <h2 id="upload-title">
              Analyze packet capture
            </h2>

            <p className="upload-description">
              Upload an authorized email traffic capture to assess
              transport encryption, certificates and cryptographic risk.
            </p>

            <label className="file-drop-zone">
              <input
                type="file"
                accept=".pcap,.pcapng"
                disabled={loading}
                onChange={(event) =>
                  onFileChange(
                    event.target.files?.[0] ?? null,
                  )
                }
              />

              <UploadCloud size={23} />

              {file ? (
                <>
                  <strong>{file.name}</strong>

                  <span>
                    {formatFileSize(file.size)} · Ready to analyze
                  </span>
                </>
              ) : (
                <>
                  <strong>Choose a PCAP capture</strong>

                  <span>
                    .pcap and .pcapng supported
                  </span>
                </>
              )}
            </label>

            {error && (
              <div
                className="upload-error"
                role="alert"
              >
                <ShieldAlert size={16} />

                <span>{error}</span>
              </div>
            )}

            <div className="dialog-actions">
              {canClose && (
                <button
                  type="button"
                  className="secondary-button"
                  onClick={onClose}
                  disabled={loading}
                >
                  Cancel
                </button>
              )}

              <button
                type="button"
                className="primary-button analyze-button"
                disabled={!file || loading}
                onClick={onAnalyze}
              >
                <ShieldAlert size={16} />
                {error ? 'Retry Analysis' : 'Start Analysis'}
              </button>
            </div>

          </>
        )}

        <p className="demo-disclaimer">
          Analysis uses the uploaded capture. Missing evidence is not a security assessment.
        </p>
      </section>
    </div>
  )
}

function formatFileSize(bytes) {
  if (!Number.isFinite(bytes) || bytes <= 0) {
    return '0 KB'
  }

  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`
  }

  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
}

export default App
