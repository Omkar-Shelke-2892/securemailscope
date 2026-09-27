import assert from 'node:assert/strict'
import { test } from 'node:test'
import { analyzePcap, getAnalysis, getReport } from '../src/services/api.js'

// Contract-only fixtures. These are never used by the application or analysis engine.
const capture = new File(['invalid test input'], 'contract.pcap')
const success = { analysis_id: 'contract-only', status: 'success', summary: { security_score: null }, sessions: [], findings: [], anomalies: [], warnings: ['No relevant traffic'], anomaly_method: 'heuristic' }

function mockFetch(t, response) {
  const calls = []
  t.mock.method(globalThis, 'fetch', async (...args) => {
    calls.push(args)
    if (response instanceof Error) throw response
    return response
  })
  return calls
}

test('upload sends FormData without a manual multipart header and preserves nulls/warnings', async (t) => {
  const calls = mockFetch(t, Response.json(success))
  assert.deepEqual(await analyzePcap(capture), success)
  assert.equal(calls[0][1].body.get('file').name, capture.name)
  assert.equal(calls[0][1].headers, undefined)
})

test('HTTP 200 engine error rejects and preserves warnings without displaying exception traces', async (t) => {
  mockFetch(t, Response.json({ status: 'error', warnings: ['internal traceback details'] }))
  await assert.rejects(analyzePcap(capture), (error) => {
    assert.deepEqual(error.warnings, ['internal traceback details'])
    assert.doesNotMatch(error.message, /traceback/)
    return true
  })
})

test('invalid file extension is rejected before fetch', async (t) => {
  const calls = mockFetch(t, Response.json(success))
  await assert.rejects(analyzePcap(new File([], 'invalid.txt')), /pcap/)
  assert.equal(calls.length, 0)
})

test('retrieval encodes ID and keeps a measured zero score', async (t) => {
  const result = { ...success, summary: { security_score: 0 } }
  const calls = mockFetch(t, Response.json(result))
  assert.deepEqual(await getAnalysis('id/with space'), result)
  assert.match(calls[0][0], /id%2Fwith%20space/)
})

test('HTTP, malformed JSON and network failures yield readable errors', async (t) => {
  mockFetch(t, new Response('Internal traceback', { status: 500 }))
  await assert.rejects(getAnalysis('id'), /Request failed \(500\)/)
  t.mock.restoreAll()
  mockFetch(t, new Response('<html>not JSON</html>'))
  await assert.rejects(getAnalysis('id'), /unreadable response/)
  t.mock.restoreAll()
  mockFetch(t, new TypeError('Failed to fetch'))
  await assert.rejects(getAnalysis('id'), /Unable to reach/)
})

test('PDF bytes and backend filename are preserved', async (t) => {
  const bytes = '%PDF-1.7\ncontract test only'
  mockFetch(t, new Response(bytes, { headers: { 'Content-Type': 'application/pdf', 'Content-Disposition': 'attachment; filename="backend-report.pdf"' } }))
  const report = await getReport('id', 'pdf')
  assert.equal(report.filename, 'backend-report.pdf')
  assert.equal(await report.blob.text(), bytes)
})

test('HTML uses actual MIME and filename fallback', async (t) => {
  mockFetch(t, new Response('<html>contract test</html>', { headers: { 'Content-Type': 'text/html; charset=utf-8' } }))
  const report = await getReport('id', 'html')
  assert.equal(report.filename, 'securemailscope_id.html')
  assert.match(await report.blob.text(), /contract test/)
})

test('JSON report bytes come unchanged from backend', async (t) => {
  mockFetch(t, Response.json(success))
  assert.deepEqual(JSON.parse(await (await getReport('id', 'json')).blob.text()), success)
})

test('reports reject missing IDs, unsupported formats and incorrect MIME', async (t) => {
  mockFetch(t, Response.json({ detail: 'Analysis not found' }, { status: 404 }))
  await assert.rejects(getReport('missing', 'pdf'), /Analysis not found/)
  await assert.rejects(getReport('id', 'csv'), /Unsupported report format/)
  t.mock.restoreAll()
  mockFetch(t, Response.json(success))
  await assert.rejects(getReport('id', 'pdf'), /unexpected report format/)
})
