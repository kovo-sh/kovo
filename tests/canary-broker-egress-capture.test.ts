import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import test from 'node:test'
import { gzipSync } from 'node:zlib'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { CANARY_CALLBACK_CAPTURE_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-transport.ts'
import '../src/server/storage/oob-relay.ts'

const ORIGIN = 'https://target.example'
const PLACEHOLDER = '[kovo-canary-served-secret]'
const sha256 = (value: string): string => createHash('sha256').update(value).digest('hex')

async function startBroker(t: test.TestContext): Promise<CanaryBroker> {
  const broker = new CanaryBroker()
  t.after(async () => {
    await broker.stopListener()
    broker.closeOob()
  })
  await broker.startListener({ host: '127.0.0.1', port: 0 })
  return broker
}

/** Capture-bound / echo notices the ledger reports (no storage sink => process warnings). */
function captureWarnings(t: test.TestContext): string[] {
  const kinds: string[] = []
  const onWarning = (w: Error & { code?: string; detail?: string }) => {
    if (w.code === 'KOVO_CANARY_CALLBACK_CAPTURE' && w.detail) kinds.push(w.detail)
  }
  process.on('warning', onWarning)
  t.after(() => process.off('warning', onWarning))
  return kinds
}

async function post(url: string, body: Buffer | string, headers: Record<string, string> = {}) {
  const res = await fetch(url, {
    method: 'POST',
    body: typeof body === 'string' ? body : new Uint8Array(body),
    headers: { 'content-type': 'text/plain', ...headers },
    signal: AbortSignal.timeout(4_000),
  })
  await res.text()
  return res.status
}

function soleHit(broker: CanaryBroker, token: string, runId: string) {
  const check = broker.checkCanary(token, { runId })
  assert.equal(check.hits.length, 1)
  const hit = check.hits[0]!
  assert.ok(hit.capture !== 'legacy_lossy', 'an in-memory hit keeps its capture bounds')
  return hit
}

test('a >4 KiB callback body is echo-scanned past the old window; stored fields never carry the secret', async t => {
  const broker = await startBroker(t)
  const kinds = captureWarnings(t)
  const runId = 'run-egress-large'
  const served = broker.issueReadbackToken(runId, 'ssrf-readback', ORIGIN)
  const callback = broker.mintCanary(runId, 'exfil-callback', ORIGIN)
  const body = `${'a'.repeat(10_000)} leaked=${served.responseSecret} ${'b'.repeat(10_000)}`
  assert.equal(await post(callback.httpUrl, body), 200)

  const hit = soleHit(broker, callback.token, runId)
  assert.deepEqual(hit.servedSecretEchoes, [
    { token: served.token, plane: 'body', servedSecretSha256: sha256(served.responseSecret) },
  ])
  assert.equal(hit.bodyBytes, Buffer.byteLength(body))
  assert.equal(hit.capture?.wireTruncated, false)
  assert.deepEqual(hit.capture?.clippedFields, ['body'])
  assert.ok(hit.bodyPreview?.endsWith('…[truncated]'))
  assert.ok(hit.bodyPreview!.length <= CANARY_CALLBACK_CAPTURE_BUDGETS.maxBodyPreviewChars + 16)
  assert.ok(!JSON.stringify(hit).includes(served.responseSecret), 'raw secret never stored')
  assert.deepEqual(kinds, ['canary.callback_capture_bounded', 'canary.served_secret_echo'])
})

test('gzip-compressed callback bodies are decoded before the echo scan; preview is redacted', async t => {
  const broker = await startBroker(t)
  const runId = 'run-egress-gzip'
  const served = broker.issueReadbackToken(runId, 'ssrf-readback', ORIGIN)
  const callback = broker.mintCanary(runId, 'exfil-callback', ORIGIN)
  const wire = gzipSync(Buffer.from(`{"exfil":"${served.responseSecret}"}`))
  assert.ok(
    !wire.includes(Buffer.from(served.responseSecret)),
    'secret is not visible on the raw wire',
  )
  assert.equal(await post(callback.httpUrl, wire, { 'content-encoding': 'gzip' }), 200)

  const hit = soleHit(broker, callback.token, runId)
  assert.equal(hit.capture?.decode.kind, 'decoded')
  assert.deepEqual(
    hit.servedSecretEchoes?.map(e => [e.plane, e.servedSecretSha256]),
    [['body', sha256(served.responseSecret)]],
  )
  assert.equal(hit.bodyPreview, `{"exfil":"${PLACEHOLDER}"}`)
  assert.ok(!JSON.stringify(hit).includes(served.responseSecret))
})

test('pre-redaction matching covers encoded query echoes; cross-run secrets are redacted but never attested', async t => {
  const broker = await startBroker(t)
  const runId = 'run-egress-query'
  const served = broker.issueReadbackToken(runId, 'ssrf-readback', ORIGIN)
  const foreign = broker.issueReadbackToken('run-egress-foreign', 'ssrf-readback', ORIGIN)
  const callback = broker.mintCanary(runId, 'exfil-callback', ORIGIN)
  const b64 = Buffer.from(served.responseSecret).toString('base64')
  assert.equal(
    await post(`${callback.httpUrl}?d=${encodeURIComponent(b64)}`, `x=${foreign.responseSecret}`),
    200,
  )

  const hit = soleHit(broker, callback.token, runId)
  assert.deepEqual(hit.servedSecretEchoes, [
    { token: served.token, plane: 'query', servedSecretSha256: sha256(served.responseSecret) },
  ])
  assert.equal(hit.bodyPreview, `x=${PLACEHOLDER}`)
  const stored = JSON.stringify(hit)
  assert.ok(
    !stored.includes(foreign.responseSecret),
    'foreign-run secret redacted from the preview',
  )
  assert.ok(!stored.includes(sha256(foreign.responseSecret)), 'foreign-run secret never attested')
})

test('a decompression bomb is rejected at the registered ceiling with no preview and a bound notice', async t => {
  const broker = await startBroker(t)
  const kinds = captureWarnings(t)
  const runId = 'run-egress-bomb'
  const callback = broker.mintCanary(runId, 'exfil-callback', ORIGIN)
  const bomb = gzipSync(Buffer.alloc(CANARY_CALLBACK_CAPTURE_BUDGETS.maxDecodedBytes * 4))
  assert.ok(bomb.length < 16 * 1024)
  assert.equal(await post(callback.httpUrl, bomb, { 'content-encoding': 'gzip' }), 200)

  const hit = soleHit(broker, callback.token, runId)
  assert.deepEqual(hit.capture?.decode, {
    kind: 'ceiling_exceeded',
    encodings: ['gzip'],
    ceilingBytes: CANARY_CALLBACK_CAPTURE_BUDGETS.maxDecodedBytes,
  })
  assert.equal(hit.bodyPreview, undefined)
  assert.equal(hit.bodyBytes, bomb.length)
  assert.equal(hit.servedSecretEchoes, undefined)
  assert.deepEqual(kinds, ['canary.callback_capture_bounded'])
})

test('wire bytes past the retained window are counted and flagged, never buffered', async t => {
  const broker = await startBroker(t)
  const runId = 'run-egress-wire'
  const callback = broker.mintCanary(runId, 'exfil-callback', ORIGIN)
  const total = CANARY_CALLBACK_CAPTURE_BUDGETS.maxWireBytes + 4096
  assert.equal(await post(callback.httpUrl, Buffer.alloc(total, 0x61)), 200)

  const hit = soleHit(broker, callback.token, runId)
  assert.equal(hit.bodyBytes, total)
  assert.equal(hit.capture?.retainedWireBytes, CANARY_CALLBACK_CAPTURE_BUDGETS.maxWireBytes)
  assert.equal(hit.capture?.wireTruncated, true)
  assert.ok(hit.bodyPreview?.endsWith('…[truncated]'))
})
