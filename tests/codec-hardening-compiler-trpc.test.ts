/**
 * Wire-codec hardening regressions for the shared slot codec core and the tRPC codec.
 *
 * One concrete regression per audited defect class: tRPC SuperJSON `meta` hygiene, own-property JSON writes,
 * the single shared tRPC route rule, batch overflow + v10 streaming responses, batch inference, primitive inputs,
 * Flight `$` escaping + outlined refs, RFC 2046 multipart delimiters, repeated-key slot paths, lossless unsafe
 * integers, truncated deep subtrees, path fidelity, `+`-as-space queries, ID-key boundaries, linear-time segment
 * checks, leaf / byte budgets, and case-insensitive header slots. Pure, in-process, no network.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { decodeTrpcResponse, trpcProceduresOf } from '../src/server/protocol/codecs/trpc.ts'
import { extractEnvelopeEntityIds } from '../src/server/protocol/entity-slot.ts'
import {
  decodeProtocolRequest,
  isUnauthenticatedDenialReason,
} from '../src/server/protocol/operation-ir.ts'
import { setJsonAtPath } from '../src/server/protocol/slot-codec-framings.ts'
import {
  decodeWireEnvelope,
  encodeWireEnvelope,
  patchWireSlot,
  type WireEnvelopeInput,
} from '../src/server/protocol/slot-codec.ts'

const JSON_CT = { 'content-type': 'application/json' }

function patchJsonBody(
  req: WireEnvelopeInput,
  slotPath: string,
  value: string | number,
): Record<string, unknown> {
  const out = encodeWireEnvelope(patchWireSlot(decodeWireEnvelope(req), slotPath, value))
  return JSON.parse(out.body ?? 'null') as Record<string, unknown>
}

function multipartBody(parts: readonly [string, string][], boundary: string, pad = ''): string {
  const chunks = parts.map(
    ([name, v]) =>
      `--${boundary}${pad}\r\nContent-Disposition: form-data; name="${name}"\r\n\r\n${v}\r\n`,
  )
  return `${chunks.join('')}--${boundary}--\r\n`
}

test('TRPC-01: patching a SuperJSON leaf prunes its conflicting meta.values / referentialEqualities entries', () => {
  const env = {
    json: {
      id: 'doc_1',
      due: '2024-01-01T00:00:00.000Z',
      count: '5',
      arr: [null],
      nested: { when: 'x' },
      a: { k: 'v' },
      b: { k: 'v' },
    },
    meta: {
      values: {
        due: ['Date'],
        count: ['bigint'],
        'arr.0': ['undefined'],
        nested: { when: ['Date'] },
      },
      referentialEqualities: { a: ['b'] },
      v: 1,
    },
  }
  const req: WireEnvelopeInput = {
    method: 'POST',
    path: '/api/trpc/doc.update',
    headers: JSON_CT,
    body: JSON.stringify(env),
  }
  assert.equal(decodeWireEnvelope(req).format, 'trpc-superjson')

  const due = patchJsonBody(req, 'body.json.due', 'not-a-date') as {
    json: Record<string, unknown>
    meta: Record<string, unknown>
  }
  assert.equal(due.json.due, 'not-a-date')
  assert.deepEqual(due.meta.values, {
    count: ['bigint'],
    'arr.0': ['undefined'],
    nested: { when: ['Date'] },
  })
  assert.deepEqual(due.meta.referentialEqualities, { a: ['b'] }, 'untouched ref groups survive')
  assert.equal(due.meta.v, 1)

  const arr = patchJsonBody(req, 'body.json.arr.0', 'filled') as {
    meta: { values: Record<string, unknown> }
  }
  assert.equal('arr.0' in arr.meta.values, false)
  const nested = patchJsonBody(req, 'body.json.nested.when', 'y') as {
    meta: { values: Record<string, unknown> }
  }
  assert.equal(
    'nested' in nested.meta.values,
    false,
    'nested tree annotation pruned (and emptied parent dropped)',
  )

  // `b` is restored from `a` on deserialize: patching inside `b` must drop that identity group.
  const ref = patchJsonBody(req, 'body.json.b.k', 'victim') as {
    json: { b: { k: string } }
    meta: Record<string, unknown>
  }
  assert.equal(ref.json.b.k, 'victim')
  assert.equal('referentialEqualities' in ref.meta, false)

  // Unrelated leaves keep meta byte-for-byte.
  const plain = patchJsonBody(req, 'body.json.id', 'doc_2') as { meta: unknown }
  assert.deepEqual(plain.meta, env.meta)
})

test('TRPC-02 / CC-07: sibling __proto__ keys survive patches and are never prototype mutations', () => {
  const body = '{"__proto__":{"isAdmin":true},"id":"doc_1"}'
  const out = encodeWireEnvelope(
    patchWireSlot(
      decodeWireEnvelope({ method: 'POST', path: '/api/docs', headers: JSON_CT, body }),
      'body.id',
      'doc_2',
    ),
  )
  assert.equal(out.body, '{"__proto__":{"isAdmin":true},"id":"doc_2"}')
  const direct = setJsonAtPath(JSON.parse(body), ['id'], 'x') as Record<string, unknown>
  assert.equal(Object.getPrototypeOf(direct), Object.prototype)
  assert.ok(Object.prototype.hasOwnProperty.call(direct, '__proto__'))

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

test('TRPC-03: one shared tRPC route rule for the codec and the slot codec', () => {
  assert.deepEqual(trpcProceduresOf('/api/v1/trpc/doc.get'), ['doc.get'])
  assert.deepEqual(trpcProceduresOf('/app/trpc/a.b,c.d'), ['a.b', 'c.d'])
  assert.equal(trpcProceduresOf('/api/trpc/a/b'), null)
  for (const [path, trpc] of [
    ['/api/v1/trpc/doc.get', true],
    ['/app/trpc/doc.get', true],
    ['/api/trpc/a/b', false],
  ] as const) {
    const tree = decodeWireEnvelope({ method: 'POST', path, headers: JSON_CT, body: '{"id":"x"}' })
    assert.equal(tree.format.startsWith('trpc-'), trpc, `slot codec: ${path}`)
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
    const tree = decodeWireEnvelope({
      method: 'POST',
      path: '/api/trpc/doc.list',
      headers: JSON_CT,
      body,
    })
    assert.equal(tree.format, 'trpc-json', body)
  }
  assert.equal(
    decodeWireEnvelope({
      method: 'POST',
      path: '/api/trpc/doc.list?batch=1',
      headers: JSON_CT,
      body: '{"0":{}}',
    }).format,
    'trpc-batch',
  )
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
  for (const [code, message, name, unauth] of [
    [-32001, 'Document not found', 'UNAUTHORIZED', true],
    [-32003, 'Validation failed', 'FORBIDDEN', false],
  ] as const) {
    const d = decode(err({ message, code }))
    assert.equal(d.outcome, 'denied', `${code}: ${message}`)
    assert.equal(d.denialReason, `trpc_${name}`)
    // R3-05 review: `-32001` is tRPC UNAUTHORIZED -> an unauthenticated (401) denial, never an authenticated 403.
    assert.equal(isUnauthenticatedDenialReason(d.denialReason), unauth, `${code} 401/403 split`)
  }
  // Inside a batch the denial is the worst outcome and is never masked by a sibling success.
  const batch = decode(
    [{ result: { data: { id: 1 } } }, err({ message: 'Not found', code: -32001 })],
    true,
  )
  assert.equal(batch.outcome, 'denied')
  // Clean twins: matching prose keeps its numeric outcome; structured `data.code` keeps its reason.
  assert.equal(decode(err({ message: 'Not found', code: -32004 })).outcome, 'not_found')
  assert.equal(decode(err({ message: 'Forbidden', code: -32004 })).outcome, 'not_found')
  const structured = decode(err({ message: 'x', code: -32001, data: { code: 'UNAUTHORIZED' } }))
  assert.equal(structured.denialReason, 'UNAUTHORIZED')
  // An unmapped numeric code still falls back to message text, then to a plain error.
  assert.equal(decode(err({ message: 'Forbidden', code: -32603 })).outcome, 'denied')
  assert.equal(decode(err({ message: 'boom', code: -32603 })).outcome, 'error')
})

test('NF-06/07: Flight `$$` escapes decode / re-encode and outlined `$<hex>` refs are flagged sentinels', () => {
  const req: WireEnvelopeInput = {
    method: 'POST',
    path: '/settings',
    headers: { 'next-action': 'abc123', 'content-type': 'text/plain' },
    body: '["$$literal","$1","$a0","$K2","plain"]',
  }
  const tree = decodeWireEnvelope(req)
  assert.equal(tree.format, 'next-flight-array')
  assert.equal(tree.nodes.get('body.0')?.value, '$literal')
  assert.equal(tree.nodes.get('body.1')?.meta?.flightSentinel, true)
  assert.equal(tree.nodes.get('body.2')?.meta?.flightSentinel, true)
  const out = encodeWireEnvelope(patchWireSlot(tree, 'body.4', '$probe'))
  assert.equal(out.body, '["$$literal","$1","$a0","$K2","$$probe"]')

  const mp = decodeWireEnvelope({
    method: 'POST',
    path: '/settings',
    headers: { 'next-action': 'abc123', 'content-type': 'multipart/form-data; boundary=fb' },
    body: multipartBody(
      [
        ['1_$ACTION_ID_abc', ''],
        ['1', '["$$x","$2"]'],
      ],
      'fb',
    ),
  })
  assert.equal(mp.nodes.get('body.1.0')?.value, '$x')
  assert.match(
    encodeWireEnvelope(patchWireSlot(mp, 'body.1.0', '$y')).body ?? '',
    /\["\$\$y","\$2"\]/,
  )
})

test('WD-21: RFC 2046 LWSP after a delimiter is accepted; a non-delimiter marker line is body text', () => {
  const padded = multipartBody(
    [
      ['a', 'v1'],
      ['b', 'v2'],
    ],
    'bnd',
    ' \t',
  )
  const tree = decodeWireEnvelope({
    method: 'POST',
    path: '/upload',
    headers: { 'content-type': 'multipart/form-data; boundary=bnd' },
    body: padded,
  })
  assert.equal(tree.nodes.get('body.a')?.value, 'v1')
  assert.equal(tree.nodes.get('body.b')?.value, 'v2')

  const inner = 'line\r\n--bndX not a delimiter'
  const body = multipartBody(
    [
      ['a', inner],
      ['b', 'v2'],
    ],
    'bnd',
  )
  const t2 = decodeWireEnvelope({
    method: 'POST',
    path: '/upload',
    headers: { 'content-type': 'multipart/form-data; boundary=bnd' },
    body,
  })
  assert.equal(t2.nodes.get('body.a')?.value, inner)
  assert.equal(
    t2.nodes.get('body.b')?.value,
    'v2',
    'parts after a look-alike line are never truncated',
  )

  const junk = decodeWireEnvelope({
    method: 'POST',
    path: '/upload',
    headers: { 'content-type': 'multipart/form-data; boundary=bnd' },
    body: '--bndJUNK\r\nx\r\n--bnd--',
  })
  assert.equal(
    junk.nodes.get('body'),
    undefined,
    'malformed framing fails closed (no partial parts)',
  )
  assert.equal(encodeWireEnvelope(junk).body, '--bndJUNK\r\nx\r\n--bnd--')
})

test('WD-20: repeated keys and literal `a[1]` keys never collide on a slot path', () => {
  const t1 = decodeWireEnvelope({ method: 'GET', path: '/s?a=1&a=2&a[1]=3' })
  const q1 = t1.leaves.filter(l => l.location === 'query').map(l => [l.path, l.value])
  assert.equal(new Set(q1.map(([p]) => p)).size, 3)
  const t2 = decodeWireEnvelope({ method: 'GET', path: '/s?a[1]=3&a=1&a=2' })
  assert.deepEqual(
    t2.leaves.map(l => [l.path, l.value]),
    [
      ['path.0', 's'],
      ['query.a[1]', '3'],
      ['query.a', '1'],
      ['query.a[2]', '2'],
    ],
  )
  assert.equal(encodeWireEnvelope(patchWireSlot(t2, 'query.a[2]', '9')).path, '/s?a[1]=3&a=1&a=9')
})

test('CC-06: unsafe 64-bit integers round-trip losslessly and patch as numbers', () => {
  const req: WireEnvelopeInput = {
    method: 'POST',
    path: '/api/msgs',
    headers: JSON_CT,
    body: '{"id":12345678901234567890,"name":"a"}',
  }
  const tree = decodeWireEnvelope(req)
  assert.equal(tree.nodes.get('body.id')?.value, '12345678901234567890')
  assert.equal(
    encodeWireEnvelope(patchWireSlot(tree, 'body.name', 'b')).body,
    '{"id":12345678901234567890,"name":"b"}',
  )
  assert.equal(
    encodeWireEnvelope(patchWireSlot(tree, 'body.id', '12345678901234567891')).body,
    '{"id":12345678901234567891,"name":"a"}',
  )
  assert.deepEqual(extractEnvelopeEntityIds(req), ['12345678901234567890'])
})

test('CC-08: over-deep subtrees are immutable `truncated` markers and patches below them fail closed', () => {
  let deep: unknown = { leaf: 'canary-deep' }
  for (let i = 0; i < 20; i += 1) deep = { n: deep }
  const body = JSON.stringify({ top: 'x', d: deep })
  const tree = decodeWireEnvelope({ method: 'POST', path: '/api/x', headers: JSON_CT, body })
  const truncated = [...tree.nodes.values()].filter(n => n.meta?.truncated === true)
  assert.equal(truncated.length, 1)
  assert.equal(truncated[0]!.mutable, false)
  assert.equal(
    tree.leaves.some(l => l.value === '[object Object]'),
    false,
  )
  assert.throws(() => patchWireSlot(tree, truncated[0]!.path, 'x'), /slot-codec/)
  assert.throws(() => patchWireSlot(tree, `${truncated[0]!.path}.n`, 'x'), /slot-codec/)
})

test('CC-10 / WD-11: path patches keep empty segments + trailing slash, strip origins, encode dot-segments', () => {
  const tree = decodeWireEnvelope({ method: 'GET', path: '/api/docs//123/' })
  assert.equal(encodeWireEnvelope(patchWireSlot(tree, 'path.2', '456')).path, '/api/docs//456/')
  assert.equal(encodeWireEnvelope(patchWireSlot(tree, 'path.2', '..')).path, '/api/docs//%2E%2E/')
  assert.equal(encodeWireEnvelope(patchWireSlot(tree, 'path.2', '.')).path, '/api/docs//%2E/')
  const abs = decodeWireEnvelope({ method: 'GET', path: 'https://app.example.test/api/docs/1?x=1' })
  assert.equal(abs.path, '/api/docs/1?x=1')
  assert.deepEqual(abs.framing.pathSegments, ['api', 'docs', '1'])
})

test('WD-10: query values decode `+` as space while untouched raw entries stay verbatim', () => {
  const tree = decodeWireEnvelope({ method: 'GET', path: '/search?q=a+b&page=1' })
  assert.equal(tree.nodes.get('query.q')?.value, 'a b')
  assert.equal(encodeWireEnvelope(tree).path, '/search?q=a+b&page=1')
  assert.equal(
    encodeWireEnvelope(patchWireSlot(tree, 'query.page', '2')).path,
    '/search?q=a+b&page=2',
  )
})

test('CC-13 / WD-23: entity ids are decided by value shape (never key names); segment checks are bounded and linear', () => {
  const uuid = '550e8400-e29b-41d4-a716-446655440000'
  const ids = extractEnvelopeEntityIds({
    method: 'POST',
    path: '/api/v1/orders/42',
    headers: JSON_CT,
    body: `{"userId":"bob","order_id":"o-2","ref":"${uuid}","note":"hello world","valid":"v1","n":7}`,
  })
  assert.deepEqual(ids.sort(), ['42', '7', uuid, 'o-2'].sort())
  const hostile = `${'a1'.repeat(20_000)}!`
  const t0 = performance.now()
  const segIds = extractEnvelopeEntityIds({ method: 'GET', path: `/api/${hostile}/x9/1234` })
  assert.ok(performance.now() - t0 < 200)
  assert.deepEqual(segIds, ['1234'])
})

test('CC-14: leaf and byte budgets are finite', () => {
  const wide = decodeWireEnvelope({
    method: 'POST',
    path: '/w',
    headers: JSON_CT,
    body: JSON.stringify(Array.from({ length: 20_050 }, (_, i) => i)),
  })
  assert.equal(wide.leaves.length, 20_000)
  assert.equal(wide.nodes.get('body.20049')?.meta?.truncated, true)
  const huge = `{"pad":"${'x'.repeat(1_100_000)}"}`
  const opaque = decodeWireEnvelope({ method: 'POST', path: '/h', headers: JSON_CT, body: huge })
  assert.equal(opaque.nodes.get('body'), undefined)
  assert.equal(encodeWireEnvelope(opaque).body, huge)
})

test('CC-15: header slot paths are case-insensitive for lookup and the control check', () => {
  const tree = decodeWireEnvelope({
    method: 'POST',
    path: '/api/x',
    headers: { ...JSON_CT, 'X-Team-Id': 't-1', Authorization: 'Bearer z' },
    body: '{}',
    allowHeaderNames: new Set(['x-team-id']),
  })
  assert.equal(
    encodeWireEnvelope(patchWireSlot(tree, 'header.x-team-id', 't-2')).headers['X-Team-Id'],
    't-2',
  )
  assert.throws(() => patchWireSlot(tree, 'header.Authorization', 'x'), /slot-codec/)
})
