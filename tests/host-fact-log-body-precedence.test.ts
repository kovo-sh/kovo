import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { test } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { TranscriptStore } from '../src/server/verify-claims.ts'

const ORIGIN = 'http://app.local'
const sha256 = (s: string) => createHash('sha256').update(s).digest('hex')

function recordExchange(
  store: TranscriptStore,
  method: string,
  pathAndQuery: string,
  requestBody?: string,
  response: { status: number; body: string } = { status: 200, body: '{}' },
  wireBody: string | undefined = requestBody,
) {
  return store.record({
    op: 'http',
    startedAt: store.size + 1,
    durationMs: 5,
    request: {
      origin: ORIGIN,
      method,
      pathAndQuery,
      headers: { 'content-type': 'application/json' },
      bodyBytes: Buffer.byteLength(wireBody ?? ''),
      bodySha256: sha256(wireBody ?? ''),
      personaHandle: 'alice',
      actorRoleLabel: null,
      nonce: 'n-body-precedence',
    },
    response: {
      status: response.status,
      headers: { 'content-type': 'application/json' },
      bodyBytes: Buffer.byteLength(response.body),
      bodySha256: sha256(response.body),
      mediaType: 'application/json',
    },
    body: response.body,
    ...(requestBody !== undefined ? { rawRequestBody: requestBody } : {}),
  })
}

test('host fact log: per-exchange store body wins over a conflicting capture entry for the same exchange', () => {
  const store = new TranscriptStore()
  const ex = recordExchange(store, 'PATCH', '/api/items/9', '{"name":"store"}')
  const log = HostFactLog.fromTranscriptStore(store, {
    rawRequestBodies: new Map([[ex.exchangeId, '{"name":"captured"}']]),
  })
  assert.equal(log.getExchange(ex.exchangeId)?.rawRequestBody, '{"name":"store"}')
})
