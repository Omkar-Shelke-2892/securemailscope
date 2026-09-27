const API_BASE_URL = (
  import.meta.env?.VITE_API_BASE_URL || 'http://localhost:8000'
).replace(/\/$/, '')

async function request(path, options) {
  try {
    return await fetch(`${API_BASE_URL}${path}`, options)
  } catch (error) {
    if (error.name === 'AbortError') throw error
    throw new Error('Unable to reach the analysis service. Check your connection and try again.')
  }
}

async function responseError(response) {
  let message = response.status === 404
    ? 'Analysis not found. The server may have restarted; analyze the capture again.'
    : `Request failed (${response.status}). Please try again.`
  try {
    const body = await response.json()
    // Server errors may include internal exception details; never render traces.
    if (response.status < 500 && typeof body?.detail === 'string') {
      message = body.detail
    }
  } catch {
    // Keep the safe fallback for non-JSON errors.
  }
  return new Error(message)
}

async function parseAnalysis(response) {
  if (!response.ok) throw await responseError(response)
  let result
  try {
    result = await response.json()
  } catch {
    throw new Error('The analysis service returned an unreadable response. Please try again.')
  }
  if (result?.status === 'error') {
    const error = new Error('The engine could not process this capture. Check that it is a readable PCAP or PCAPNG and retry.')
    // Preserve evidence for callers without displaying raw engine exceptions.
    error.warnings = result.warnings ?? []
    throw error
  }
  if (result?.status !== 'success' || !result.analysis_id) {
    throw new Error('The service did not return a successful analysis. Please try again.')
  }
  return result
}

export async function analyzePcap(file) {
  if (!/\.(pcap|pcapng)$/i.test(file.name)) {
    throw new Error('File must be a .pcap or .pcapng file')
  }
  const formData = new FormData()
  formData.append('file', file)
  return parseAnalysis(await request('/api/analyze', {
    method: 'POST',
    body: formData,
  }))
}

export async function getAnalysis(analysisId) {
  return parseAnalysis(await request(`/api/analysis/${encodeURIComponent(analysisId)}`))
}

const REPORT_TYPES = {
  json: 'application/json',
  html: 'text/html',
  pdf: 'application/pdf',
}

export async function getReport(analysisId, format, signal) {
  if (!Object.hasOwn(REPORT_TYPES, format)) {
    throw new Error('Unsupported report format. Choose JSON, HTML or PDF.')
  }
  const response = await request(
    `/api/report/${encodeURIComponent(analysisId)}?format=${format}`,
    { signal },
  )
  if (!response.ok) throw await responseError(response)
  const mime = response.headers.get('Content-Type')?.split(';')[0].trim().toLowerCase()
  if (mime !== REPORT_TYPES[format]) {
    throw new Error('The service returned an unexpected report format. Please try again.')
  }
  const disposition = response.headers.get('Content-Disposition') ?? ''
  const encodedName = disposition.match(/filename\*=UTF-8''([^;]+)/i)?.[1]
  const plainName = disposition.match(/filename="([^"]+)"|filename=([^;]+)/i)
  let filename = plainName?.[1] ?? plainName?.[2]?.trim()
  if (encodedName) {
    try { filename = decodeURIComponent(encodedName) } catch { /* Use the plain filename. */ }
  }
  filename = (filename || `securemailscope_${analysisId}.${format}`).split(/[\\/]/).pop()
  const blob = await response.blob()
  if (format === 'json') {
    let report
    try { report = JSON.parse(await blob.text()) } catch {
      throw new Error('The JSON report could not be read. Please try again.')
    }
    if (report?.status === 'error') throw new Error('The report could not be generated. Please try again.')
  }
  return { blob, filename }
}

export { API_BASE_URL }
