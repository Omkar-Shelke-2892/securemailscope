const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000'

async function parseResponse(response) {
  if (response.ok) {
    return response.json()
  }

  let message = `Request failed with status ${response.status}`

  try {
    const body = await response.json()

    if (typeof body?.detail === 'string') {
      message = body.detail
    }
  } catch {
    // Keep the generic HTTP error.
  }

  throw new Error(message)
}

export async function analyzePcap(file) {
  const formData = new FormData()
  formData.append('file', file)

  const response = await fetch(`${API_BASE_URL}/api/analyze`, {
    method: 'POST',
    body: formData,
  })

  return parseResponse(response)
}

export async function getAnalysis(analysisId) {
  const response = await fetch(
    `${API_BASE_URL}/api/analysis/${encodeURIComponent(analysisId)}`,
  )

  return parseResponse(response)
}

export { API_BASE_URL }