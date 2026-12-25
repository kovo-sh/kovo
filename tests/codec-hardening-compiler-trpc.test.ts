/**
 * Wire-codec hardening regressions for the tRPC codec and the shared RFC 2046 multipart decoder.
 *
 * One concrete regression per audited defect class: own-property JSON reads, the single shared tRPC route rule, batch
 * overflow + v10 streaming responses, batch inference, primitive inputs, numeric error codes, and RFC 2046 multipart
 * delimiters. Pure, in-process, no network.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { decodeTrpcResponse, trpcProceduresOf } from '../src/server/protocol/codecs/trpc.ts'
import {
  decodeMultipartEnvelope,
  decodeProtocolRequest,
} from '../src/server/protocol/operation-ir.ts'

const JSON_CT = { 'content-type': 'application/json' }

function multipartBody(parts: readonly [string, string][], boundary: string, pad = ''): string {
  const chunks = parts.map(
    ([name, v]) =>
      `--${boundary}${pad}\r\nContent-Disposition: form-data; name="${name}"\r\n\r\n${v}\r\n`,
  )
  return `${chunks.join('')}--${boundary}--\r\n`
}

test('TRPC-02 / CC-07: wire __proto__ keys are never prototype mutations', () => {
  const body = '{"__proto__":{"isAdmin":true},"id":"doc_1"}'
  const decoded = decodeProtocolRequest({
    method: 'POST',
    path: '/api/trpc/doc.update',
    headers: JSON_CT,
    body,
  })
  assert.equal(decoded.transport, 'trpc')
  assert.equal(Object.getPrototypeOf(decoded.args), Object.prototype)
  assert.ok(Object.prototype.hasOwnProperty.call(decoded.args, '__proto__'))
  assert.equal((decoded.args as { isAdmin?: unknown }).isAdmin, undefined)
})

test('TRPC-03: one tRPC route rule for the procedure parser and the codec', () => {
  assert.deepEqual(trpcProceduresOf('/api/v1/trpc/doc.get'), ['doc.get'])
  assert.deepEqual(trpcProceduresOf('/app/trpc/a.b,c.d'), ['a.b', 'c.d'])
  assert.equal(trpcProceduresOf('/api/trpc/a/b'), null)
  for (const [path, trpc] of [
    ['/api/v1/trpc/doc.get', true],
    ['/app/trpc/doc.get', true],
    ['/api/trpc/a/b', false],
  ] as const) {
    assert.equal(
      decodeProtocolRequest({ method: 'POST', path, headers: JSON_CT, body: '{"id":"x"}' })
        .transport === 'trpc',
      trpc,
      `codec: ${path}`,
    )
  }
})

test('TRPC-05: batch overflow fails closed; v10 numeric-keyed streaming responses are expanded', () => {
  const ok = { result: { data: { id: 1 } } }
  assert.equal(
    decodeTrpcResponse(
      { status: 200, headers: {}, json: Array.from({ length: 33 }, () => ok) },
      true,
    ).outcome,
    'error',
  )
  const streamed = decodeTrpcResponse(
    {
      status: 200,
      headers: {},
      json: { 0: ok, 1: { error: { json: { data: { code: 'UNAUTHORIZED' } } } } },
    },
    true,
  )
  assert.equal(streamed.outcome, 'denied')
  assert.ok(Array.isArray(streamed.dataPayload))
  const gap = decodeTrpcResponse({ status: 200, headers: {}, json: { 0: ok, 2: ok } }, true)
  assert.notEqual(gap.outcome, 'ok', 'a missing batch index is never read as success')

  const procs = Array.from({ length: 40 }, (_, i) => `p${i}.get`)
  const big = decodeProtocolRequest({
    method: 'GET',
    path: `/api/trpc/${procs.join(',')}?batch=1&input=${encodeURIComponent('{"39":{"id":"x"}}')}`,
  })
  assert.equal(big.opId, `trpc:batch:${procs.join(',')}`, 'identity is never truncated')
  assert.equal(big.argSlots.length, 0)
})

test('TRPC-05 (R3-05): non-canonical or mixed digit keys in a streaming batch object fail closed', () => {
  const ok = { result: { data: { id: 'usr_b', email: 'b@tenant-b.example' } } }
  const deny = { error: { json: { data: { code: 'FORBIDDEN', httpStatus: 403 } } } }
  for (const json of [
    { 0: ok, '00': deny },
    { 0: ok, '01': deny },
    { 0: deny, result: ok.result },
  ]) {
    const decoded = decodeTrpcResponse({ status: 200, headers: {}, json }, true)
    assert.equal(
      decoded.outcome,
      'error',
      `${Object.keys(json).join(',')}: a batch element is never dropped`,
    )
    assert.equal(decoded.hasSubstantiveData, false)
  }
})

test('TRPC-06: a single procedure with array / numeric-key input is never a batch', () => {
  for (const body of ['[1,2]', '{"0":"a","1":"b"}']) {
    const decoded = decodeProtocolRequest({
      method: 'POST',
      path: '/api/trpc/doc.list',
      headers: JSON_CT,
      body,
    })
    assert.equal(decoded.transport, 'trpc', body)
    assert.equal(decoded.opId.startsWith('trpc:batch:'), false, body)
  }
})

test('TRPC-07: plain primitive JSON inputs decode as the procedure input', () => {
  for (const [raw, want] of [
    ['42', 42],
    ['true', true],
    ['null', null],
  ] as const) {
    const d = decodeProtocolRequest({ method: 'GET', path: `/api/trpc/doc.get?input=${raw}` })
    assert.ok(Object.prototype.hasOwnProperty.call(d.args, 'input'), raw)
    assert.equal(d.args.input, want)
  }
  assert.equal(
    decodeProtocolRequest({ method: 'POST', path: '/api/trpc/doc.get', body: '7' }).args.input,
    7,
  )
})

test('TRPC-08 (R3-05): tRPC numeric error codes outrank English message text', () => {
  const err = (json: Record<string, unknown>) => ({ error: { json } })
  const decode = (json: unknown, isBatch = false) =>
    decodeTrpcResponse({ status: 200, headers: {}, json }, isBatch)
  // A -32001 / -32003 whose prose reads as not-found / validation stays a denial (was text-classified).
  for (const [code, message, canonicalCode, kind] of [
    [-32001, 'Document not found', 'UNAUTHORIZED', 'unauthenticated'],
    [-32003, 'Validation failed', 'FORBIDDEN', 'forbidden'],
  ] as const) {
    const d = decode(err({ message, code }))
    assert.equal(d.outcome, 'denied', `${code}: ${message}`)
    // R3-05 review: `-32001` is tRPC UNAUTHORIZED -> an unauthenticated (401) denial, never an authenticated 403.
    const want = { kind, basis: 'structured_code', canonicalCode, isTableCode: true }
    assert.deepEqual(d.denial, want, `${code} 401/403 split`)
  }
  // Inside a batch the denial is the worst outcome and is never masked by a sibling success.
  const batch = decode(
    [{ result: { data: { id: 1 } } }, err({ message: 'Not found', code: -32001 })],
    true,
  )
  assert.equal(batch.outcome, 'denied')
  // Clean twins: matching prose keeps its numeric outcome; structured `data.code` keeps its code.
  assert.equal(decode(err({ message: 'Not found', code: -32004 })).outcome, 'not_found')
  assert.equal(decode(err({ message: 'Forbidden', code: -32004 })).outcome, 'not_found')
  const structured = decode(err({ message: 'x', code: -32001, data: { code: 'UNAUTHORIZED' } }))
  assert.ok(structured.outcome === 'denied')
  assert.deepEqual(structured.denial, {
    kind: 'unauthenticated',
    basis: 'structured_code',
    canonicalCode: 'UNAUTHORIZED',
    isTableCode: true,
  })
  // An unmapped numeric code still falls back to message text, then to a plain error.
  assert.equal(decode(err({ message: 'Forbidden', code: -32603 })).outcome, 'denied')
  assert.equal(decode(err({ message: 'boom', code: -32603 })).outcome, 'error')
})

test('WD-21: RFC 2046 LWSP after a delimiter is accepted; a non-delimiter marker line is body text', () => {
  const partsOf = (body: string) =>
    decodeMultipartEnvelope('multipart/form-data; boundary=bnd', body)?.parts.map(p => [
      p.name,
      p.rawBody,
    ])
  const pairs = (a: string): [string, string][] => [
    ['a', a],
    ['b', 'v2'],
  ]
  assert.deepEqual(partsOf(multipartBody(pairs('v1'), 'bnd', ' \t')), pairs('v1'))
  const inner = 'line\r\n--bndX not a delimiter'
  assert.deepEqual(
    partsOf(multipartBody(pairs(inner), 'bnd')),
    pairs(inner),
    'parts after a look-alike line are never truncated',
  )
  assert.equal(
    partsOf('--bndJUNK\r\nx\r\n--bnd--'),
    undefined,
    'malformed framing fails closed (no partial parts)',
  )
})
