/**
 * cprot-w2: the closed protocol unions (`DecodedOperation`, `DecodedResponse`) over the lossless wire planes, driven
 * through the real `decodeProtocolRequest` / `decodeProtocolResponse` / `foldOutcome` entry points (no mocks). Every
 * fail-closed reading sits beside the clean twin that must keep its exact one.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { isReadOnlyGraphqlPost } from '../src/server/protocol/graphql-document-ops.ts'
import {
  decodeProtocolRequest,
  decodeProtocolResponse,
  decodeRequestArgsMeta,
  protocolOperationsOverlapForPublicVeto,
  type ProtocolRequestInput,
  type ProtocolResponseInput,
} from '../src/server/protocol/operation-ir.ts'
import { multiplexedEnvelopeHasPartialData } from '../src/server/protocol/wire-outcome-control.ts'
import { foldOutcome } from '../src/server/protocol/wire-outcome.ts'

const post = (path: string, body: unknown): ProtocolRequestInput => ({
  method: 'POST',
  path,
  body: typeof body === 'string' ? body : JSON.stringify(body),
})
const ws = (body: unknown): ProtocolRequestInput => ({ ...post('/ws', body), method: 'WS' })
const ok = (json: unknown): ProtocolResponseInput => ({ status: 200, body: JSON.stringify(json) })
const call = (method: string, id: number) => ({ jsonrpc: '2.0', method, id })
const served = (id: number) => ({ jsonrpc: '2.0', id, result: { id: 'r1' } })
const fidelity = (req: ProtocolRequestInput) => {
  const { fidelity: f } = decodeProtocolRequest(req)
  return f.kind === 'exact' ? 'exact' : f.reason
}

describe('operation fidelity', () => {
  const SIO = '/socket.io/?EIO=4&transport=polling&sid=s'
  const DUP_READ = '{"query":"mutation{deleteAll}","query":"query{viewer}"}'
  const batch = (n: number) => Array.from({ length: n }, (_, i) => call('m', i))
  const cases: readonly (readonly [string, ProtocolRequestInput, string])[] = [
    ['REST body', post('/api/a', { id: 1 }), 'exact'],
    ['REST repeated key', post('/api/a', '{"id":1,"id":2}'), 'json_duplicate_key'],
    ['REST oversized', post('/api/a', `[${'0,'.repeat(140_000)}0]`), 'oversized_body'],
    ['GraphQL document', post('/graphql', { query: '{ viewer }' }), 'exact'],
    ['GraphQL repeated key', post('/graphql', DUP_READ), 'json_duplicate_key'],
    [
      'GraphQL two operations',
      post('/graphql', { query: 'query A{a} query B{b}' }),
      'graphql_truncated',
    ],
    [
      'GraphQL overflow',
      post(
        '/graphql',
        Array.from({ length: 33 }, () => ({ query: '{ viewer }' })),
      ),
      'batch_overflow',
    ],
    [
      'GraphQL hashless persisted query',
      post('/graphql', { extensions: { persistedQuery: {} } }),
      'graphql_persisted_unidentified',
    ],
    [
      'GraphQL URL document beside another body',
      post('/graphql?query={other}', { query: '{ viewer }' }),
      'url_body_carrier_conflict',
    ],
    [
      'tRPC input with a repeated key',
      { method: 'GET', path: `/api/trpc/a.b?input=${encodeURIComponent('{"id":1,"id":2}')}` },
      'json_duplicate_key',
    ],
    ['JSON-RPC full batch', post('/rpc', batch(32)), 'exact'],
    ['JSON-RPC overflow', post('/rpc', batch(33)), 'batch_overflow'],
    ['JSON-RPC bad member', post('/rpc', [call('a', 1), { id: 2 }]), 'invalid_batch_member'],
    ['WS typed frame', ws({ type: 'doc.get' }), 'exact'],
    ['WS type containing a sentinel word', ws({ type: 'unknown_sender' }), 'exact'],
    ['WS opaque frame', ws([]), 'ws_unknown_frame'],
    ['WS JSON-RPC overflow', ws(batch(33)), 'batch_overflow'],
    [
      'WS frame text with a repeated key',
      ws('{"type":"a","id":1,"id":2}\n{"type":"b"}'),
      'json_duplicate_key',
    ],
    ['Socket.IO event', post(SIO, '42["a",{"id":1}]'), 'exact'],
    ['Socket.IO repeated key', post(SIO, '42["a",{"id":1,"id":2}]'), 'json_duplicate_key'],
    ['Socket.IO malformed', post(SIO, 'zz'), 'socketio_malformed'],
  ]
  for (const [name, req, want] of cases) test(name, () => assert.equal(fidelity(req), want))

  test('a repeated GraphQL `query` key is no read, whichever document comes last', () => {
    assert.equal(decodeProtocolRequest(post('/graphql', DUP_READ)).isReadOperation, false)
    assert.equal(isReadOnlyGraphqlPost({ path: '/graphql', body: DUP_READ }), false)
    const one = '{"query":"query{viewer}"}'
    assert.equal(decodeProtocolRequest(post('/graphql', one)).isReadOperation, true)
    assert.equal(isReadOnlyGraphqlPost({ path: '/graphql', body: one }), true)
  })

  test('a BOM never hides a repeated key from the argument verdict', () => {
    const req = post('/api/a', '\uFEFF{"id":1,"id":2}')
    assert.equal(decodeRequestArgsMeta(req, decodeProtocolRequest(req)).decodeSucceeded, false)
  })
})

test('a wire frame type never spells a codec sentinel', () => {
  const opId = (body: unknown) => decodeProtocolRequest(ws(body)).opId
  assert.equal(opId({ type: 'handshake' }), 'msg:\\handshake')
  assert.equal(opId({ type: 'unknown' }), 'msg:\\unknown')
  assert.equal(opId('42["unknown"]'), 'msg:\\unknown')
  assert.equal(opId(''), 'msg:handshake')
  assert.equal(opId([]), 'msg:unknown')
})

describe('a reply with a repeated key has two readings', () => {
  const REQ = { method: 'GET', path: '/api/docs/1' }
  const read = (body: string) => {
    const d = decodeProtocolResponse(REQ, { status: 200, body })
    const ex = { status: 200, method: 'GET', pathAndQuery: '/api/docs/1', responseBody: body }
    return { d, fold: foldOutcome(ex).kind }
  }
  const refusal = (code: string) => `"error":{"code":"${code}"}`
  const DATA = '"data":{"id":"d1"}'

  test('a last-wins refusal the first copy contradicts is no refusal; its data keeps the veto', () => {
    const { d, fold } = read(`{"error":null,${refusal('FORBIDDEN')},${DATA}}`)
    assert.equal(d.outcome, 'error')
    assert.equal(d.outcome === 'error' && d.errorCause, 'duplicate_key')
    assert.equal(d.hasSubstantiveData, true)
    assert.equal(fold, 'error')
  })
  test('a shadowed first refusal never lifts the served reading publicness vetoes rest on', () => {
    const { d, fold } = read(`{${refusal('FORBIDDEN')},"error":null,${DATA}}`)
    assert.equal(d.outcome, 'ok')
    assert.equal(d.hasSubstantiveData, true)
    assert.equal(d.dataState, 'partial_beside_error')
    assert.equal(fold, 'ok')
  })
  test('an outcome both readings state stands, a dead session winning in either order', () => {
    assert.equal(read('{"items":[{"id":"i1"}],"items":[]}').fold, 'ok')
    for (const [a, b] of [
      ['FORBIDDEN', 'UNAUTHENTICATED'],
      ['UNAUTHENTICATED', 'FORBIDDEN'],
    ] as const) {
      const { d, fold } = read(`{${refusal(a)},${refusal(b)}}`)
      assert.equal(d.outcome === 'denied' && d.denial.kind, 'unauthenticated')
      assert.equal(d.outcome === 'denied' && d.cleanTypedEnvelope, false)
      assert.equal(fold, 'unauthenticated')
    }
    assert.equal(read(`{${refusal('FORBIDDEN')},${refusal('FORBIDDEN')},${DATA}}`).fold, 'error')
  })
  test('what the status line alone decides still stands', () => {
    const at = (status: number, headers = {}) => {
      const d = decodeProtocolResponse(REQ, { status, headers, body: '{"a":1,"a":2}' })
      return d.outcome === 'denied' ? d.denial : d.outcome
    }
    assert.deepEqual(at(403), { kind: 'forbidden', basis: 'http_status' })
    assert.deepEqual(at(302, { location: '/login' }), {
      kind: 'unauthenticated',
      basis: 'auth_redirect',
    })
    assert.equal(at(404), 'not_found')
  })
})

describe('denial evidence', () => {
  const GQL = post('/graphql', { query: '{ viewer { id } }' })
  const TRPC = { method: 'GET', path: '/api/trpc/doc.get' }
  const RPC = post('/rpc', call('doc.get', 1))
  const denialOf = (req: ProtocolRequestInput, res: ProtocolResponseInput) => {
    const d = decodeProtocolResponse(req, res)
    return d.outcome === 'denied' ? d.denial : d.outcome
  }

  test('a dead session wins over a refusal in either wire order (GraphQL errors, tRPC items)', () => {
    const codes = ['FORBIDDEN', 'UNAUTHENTICATED']
    for (const order of [codes, codes.toReversed()]) {
      const gql = denialOf(GQL, ok({ errors: order.map(code => ({ extensions: { code } })) }))
      const trpc = denialOf(
        { method: 'GET', path: '/api/trpc/a.b,c.d?batch=1' },
        ok(order.map(code => ({ error: { data: { code } } }))),
      )
      for (const d of [gql, trpc]) assert.equal(typeof d === 'object' && d.kind, 'unauthenticated')
    }
  })

  test('a login redirect reads alike on every request / response transport', () => {
    const login = { status: 302, headers: { location: '/login' } }
    for (const req of [GQL, TRPC, RPC, { method: 'GET', path: '/a' }, ws({ type: 'a' })])
      assert.deepEqual(denialOf(req, login), { kind: 'unauthenticated', basis: 'auth_redirect' })
    assert.equal(denialOf(GQL, { status: 302, headers: { location: '/home' } }), 'error')
  })

  test('a table code, a status hint and a tRPC numeric code stay apart', () => {
    const REST = { method: 'GET', path: '/a' }
    const code = (canonicalCode: string, isTableCode: boolean, kind = 'forbidden') => ({
      ...{ kind, basis: 'structured_code', canonicalCode, isTableCode },
    })
    assert.deepEqual(
      denialOf(REST, ok({ error: { code: 'accessDenied' } })),
      code('ACCESS_DENIED', true),
    )
    assert.deepEqual(denialOf(REST, ok({ error: { status: 403 } })), code('status_403', false))
    assert.deepEqual(
      denialOf(TRPC, ok({ error: { code: -32003, message: 'x' } })),
      code('FORBIDDEN', true),
    )
    assert.equal(
      denialOf(RPC, ok({ jsonrpc: '2.0', id: 1, error: { code: -32003, message: 'x' } })),
      'error',
    )
  })

  test('a compound frame type: a scoped refusal is its code, a dead-session word never is', () => {
    const typed = (type: string) =>
      denialOf(ws({ type: 'doc.get' }), { status: 101, body: JSON.stringify({ type }) })
    assert.deepEqual(typed('auth:access_denied'), {
      kind: 'forbidden',
      basis: 'structured_code',
      canonicalCode: 'ACCESS_DENIED',
      isTableCode: true,
    })
    assert.deepEqual(typed('login_forbidden'), {
      kind: 'unauthenticated',
      basis: 'transport_envelope',
    })
  })

  test('every codec mints the 401 / 403 kind its wire signal states', () => {
    const gql = (code: string) =>
      decodeProtocolResponse(GQL, ok({ errors: [{ extensions: { code } }] }))
    const frame = (type: string) =>
      decodeProtocolResponse(ws({ type: 'a' }), { status: 101, body: JSON.stringify({ type }) })
    const status = (code: number) => decodeProtocolResponse(TRPC, { status: code })
    const trpc = (code: number) => decodeProtocolResponse(TRPC, ok({ error: { code } }))
    const prose = (message: string) => decodeProtocolResponse(GQL, ok({ errors: [{ message }] }))
    for (const [d, kind] of [
      [gql('FORBIDDEN'), 'forbidden'],
      [gql('access_denied'), 'forbidden'],
      [gql('UNAUTHORIZED'), 'unauthenticated'],
      [gql('sessionExpired'), 'unauthenticated'],
      [frame('auth:access_denied'), 'forbidden'],
      [frame('login_forbidden'), 'unauthenticated'],
      [frame('error:401:forbidden'), 'unauthenticated'],
      [frame('auth_required'), 'unauthenticated'],
      [status(401), 'unauthenticated'],
      [status(403), 'forbidden'],
      [trpc(-32001), 'unauthenticated'],
      [trpc(-32003), 'forbidden'],
      [prose('Forbidden'), 'forbidden'],
      [prose('Session expired'), 'unauthenticated'],
    ] as const) {
      assert.ok(d.outcome === 'denied')
      assert.equal(d.denial.kind, kind, JSON.stringify(d.denial))
    }
  })

  test('cleanTypedEnvelope: one typed refusal and nothing served', () => {
    const clean = (json: unknown) => {
      const d = decodeProtocolResponse(GQL, ok(json))
      return d.outcome === 'denied' && d.cleanTypedEnvelope
    }
    const errors = [{ extensions: { code: 'FORBIDDEN' } }]
    assert.equal(clean({ data: null, errors }), true)
    assert.equal(clean({ data: { viewer: { id: 'u1' } }, errors }), false)
  })
})

test('SuperJSON `undefined` beside a sibling error is no partial data; any other meta may be', () => {
  const beside = (data: unknown) =>
    multiplexedEnvelopeHasPartialData('trpc', [
      { result: { data } },
      { error: { json: { code: -32001, message: 'x' } } },
    ])
  assert.equal(beside({ json: null, meta: { values: ['undefined'] } }), false)
  assert.equal(beside({ json: null, meta: { values: ['undefined'], v: 1 } }), false)
  assert.equal(beside({ json: null, meta: { values: ['undefined'], note: 'secret' } }), true)
  assert.equal(beside({ json: null, title: 'x' }), true)
})

describe('public-route veto', () => {
  const PROBE = [post('/rpc', call('public.get', 1)), ok(served(1))] as const
  const batchOf = (n: number) =>
    Array.from({ length: n }, (_, i) => call(i === n - 1 ? 'public.get' : 'other', i))
  /** Only the last call of the anonymous batch is served. */
  const lastServed = (n: number) =>
    ok(
      Array.from({ length: n }, (_, i) =>
        i === n - 1 ? served(i) : { jsonrpc: '2.0', id: i, error: { code: -32601, message: 'x' } },
      ),
    )
  const overlaps = (body: unknown, res: ProtocolResponseInput, path = '/rpc') =>
    protocolOperationsOverlapForPublicVeto(post(path, body), res, ...PROBE)

  test('a public call past the decode bound still vetoes', () => {
    assert.equal(overlaps(batchOf(33), lastServed(33)), true)
    assert.equal(overlaps(batchOf(32), lastServed(32)), true)
  })
  test('clean twins: an overflow that served nothing, another endpoint, and a disjoint call do not', () => {
    const refused = ok(batchOf(33).map(c => ({ jsonrpc: '2.0', id: c.id, error: { code: 403 } })))
    assert.equal(overlaps(batchOf(33), refused), false)
    assert.equal(overlaps(batchOf(33), lastServed(33), '/other-rpc'), false)
    assert.equal(overlaps(call('other', 1), ok(served(1))), false)
  })
  test('an anonymous reply with a repeated `result` is judged by each reading', () => {
    for (const results of [
      '"result":{"id":"r1"},"result":null',
      '"result":null,"result":{"id":"r1"}',
    ])
      assert.equal(
        overlaps(call('public.get', 1), {
          status: 200,
          body: `{"jsonrpc":"2.0","id":1,${results}}`,
        }),
        true,
      )
  })
})
