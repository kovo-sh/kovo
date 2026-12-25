/**
 * Hostile protocol shapes read through the public facades only (`operation-ir.ts`, `operation-calls.ts`, the approval
 * lease and admission readers): one pin per audited codec defect, each beside the clean twin it must not swallow
 * (defensive QA, pure in-process, no network). Per-codec depth lives in `cprot-w1-*` / `cprot-w2-*`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { readJsonRpcCarrier } from '../src/server/approval-lease-carriers.ts'
import { classifyRequestMutation } from '../src/server/boundary/transport/request-admission-mutation.ts'
import { scanLeaseBody } from '../src/server/core/scope/lease-body-walk.ts'
import {
  correlateJsonRpcBatch,
  operationCallIds,
  operationIsBatch,
} from '../src/server/protocol/operation-calls.ts'
import {
  decodeProtocolRequest,
  decodeProtocolResponse,
  protocolOperationsOverlapForPublicVeto,
  type ProtocolRequestInput,
  type ProtocolResponseInput,
  type ProtocolTransport,
} from '../src/server/protocol/operation-ir.ts'

const JSON_TYPE = { 'content-type': 'application/json' }
const call = (method: string, id: number) => ({ jsonrpc: '2.0', id, method })
const post = (path: string, body: unknown): ProtocolRequestInput => ({
  method: 'POST',
  path,
  headers: JSON_TYPE,
  body: typeof body === 'string' ? body : JSON.stringify(body),
})
const ws = (body: string): ProtocolRequestInput => ({ method: 'WS', path: '/ws', body })
const ok = (json: unknown): ProtocolResponseInput => ({ status: 200, body: JSON.stringify(json) })
const GQL = post('/graphql', { query: '{ note { id } }' })
const TRPC: ProtocolRequestInput = { method: 'GET', path: '/api/trpc/note.get' }
const ACTION: ProtocolRequestInput = {
  method: 'POST',
  path: '/settings',
  headers: { 'next-action': '7f3c91ab2d84e0a1b2c3d4e5f60718293a4b5c6d' },
  body: '[]',
}

/** `denied:<kind>` for a denial, else the outcome. */
function reading(req: ProtocolRequestInput, res: ProtocolResponseInput): string {
  const d = decodeProtocolResponse(req, res)
  return d.outcome === 'denied' ? `denied:${d.denial.kind}` : d.outcome
}

describe('replies: a dead session, a refusal and an error never trade places', () => {
  test('Flight digest 401 is a dead session; 403 stays a refusal', () => {
    const flight = (status: number) =>
      reading(ACTION, {
        status: 200,
        headers: { 'content-type': 'text/x-component' },
        body: `1:E{"digest":"NEXT_HTTP_ERROR_FALLBACK;${status}"}\n`,
      })
    assert.deepEqual([flight(401), flight(403)], ['denied:unauthenticated', 'denied:forbidden'])
  })

  test('two denials merge alike in either wire order', () => {
    const errors = (...codes: string[]) =>
      ok({ data: null, errors: codes.map(code => ({ message: 'x', extensions: { code } })) })
    assert.equal(reading(GQL, errors('FORBIDDEN', 'UNAUTHENTICATED')), 'denied:unauthenticated')
    assert.equal(reading(GQL, errors('UNAUTHENTICATED', 'FORBIDDEN')), 'denied:unauthenticated')
    assert.equal(reading(GQL, errors('FORBIDDEN', 'FORBIDDEN')), 'denied:forbidden')
  })

  test('a repeated `error` key is no credited refusal; one copy is', () => {
    const get: ProtocolRequestInput = { method: 'GET', path: '/api/notes/1' }
    const twice = '{"error":{"code":"FORBIDDEN"},"error":null,"id":"a"}'
    assert.equal(reading(get, { status: 200, body: twice }), 'ok')
    assert.equal(reading(get, ok({ error: { code: 'FORBIDDEN' } })), 'denied:forbidden')
  })

  test('a login redirect is a dead session on GraphQL, tRPC and Server Actions', () => {
    for (const req of [GQL, TRPC, ACTION])
      assert.equal(
        reading(req, { status: 302, headers: { location: '/login' } }),
        'denied:unauthenticated',
      )
  })

  test('literal `error: false` beside a JSON-RPC result is no error', () => {
    const member = { jsonrpc: '2.0', id: 1 }
    const rpc = post('/rpc', call('a', 1))
    assert.equal(reading(rpc, ok({ ...member, error: false, result: { id: 'a' } })), 'ok')
    assert.equal(reading(rpc, ok({ ...member, error: { code: -32000, message: 'x' } })), 'error')
  })

  test('a WS refusal scoped by `auth` is forbidden; a dead-session frame type never is', () => {
    const frame = (type: string) => reading(ws('{"type":"x"}'), ok({ type }))
    assert.equal(frame('auth:access_denied'), 'denied:forbidden')
    assert.equal(frame('login_forbidden'), 'denied:unauthenticated')
  })

  test('numeric -32003 is a tRPC refusal and an application error in JSON-RPC', () => {
    const error = { code: -32003, message: 'x' }
    assert.equal(reading(post('/rpc', call('a', 1)), ok({ jsonrpc: '2.0', id: 1, error })), 'error')
    assert.equal(reading(TRPC, ok({ error: { json: error } })), 'denied:forbidden')
  })

  test('SuperJSON `undefined` beside a refusal is no served data; a record is', () => {
    const req: ProtocolRequestInput = { method: 'GET', path: '/api/trpc/a.x,a.y?batch=1' }
    const refusal = {
      error: { json: { message: 'x', code: -32003, data: { code: 'FORBIDDEN' } } },
    }
    const serves = (data: unknown) =>
      decodeProtocolResponse(req, { ...ok([{ result: { data } }, refusal]), status: 207 })
        .hasSubstantiveData
    assert.equal(serves({ json: null, meta: { values: ['undefined'] } }), false)
    assert.equal(serves({ json: { id: 'a' } }), true)
  })
})

describe('requests: an operation known only in part is opaque', () => {
  const fidelity = (req: ProtocolRequestInput) => decodeProtocolRequest(req).fidelity

  test('an undecodable batch member', () => {
    assert.deepEqual(fidelity(post('/rpc', [call('a', 1), { id: 2 }])), {
      kind: 'opaque',
      reason: 'invalid_batch_member',
    })
    assert.deepEqual(fidelity(post('/rpc', [call('a', 1), call('b', 2)])), { kind: 'exact' })
  })

  test('a frame typed like a codec sentinel stays exact and never aliases it', () => {
    const typed = ['handshake', 'unknown', 'unknown_sender'].map(type =>
      decodeProtocolRequest(ws(JSON.stringify({ type }))),
    )
    for (const op of typed) assert.deepEqual(op.fidelity, { kind: 'exact' })
    const frameless = decodeProtocolRequest({ method: 'WS', path: '/ws' })
    const opaque = decodeProtocolRequest(ws('zz'))
    assert.equal(opaque.fidelity.kind, 'opaque')
    const keys = [...typed, frameless, opaque].map(op => op.operationKey)
    assert.equal(new Set(keys).size, keys.length)
  })

  test('a repeated GraphQL `query` key is never a read', () => {
    const twice = post('/graphql', '{"query":"mutation{share}","query":"query{ping}"}')
    assert.equal(decodeProtocolRequest(twice).isReadOperation, false)
    assert.equal(decodeProtocolRequest(GQL).isReadOperation, true)
  })

  test('an anonymous call served past the decode bound still vetoes', () => {
    const calls = Array.from({ length: 33 }, (_, i) => call(i === 32 ? 'note.get' : 'ping', i))
    const served = (c: { id: number }) => ({ jsonrpc: '2.0', id: c.id, result: { id: 'a' } })
    const vetoes = (anon: typeof calls) =>
      protocolOperationsOverlapForPublicVeto(
        post('/rpc', anon),
        ok(anon.map(served)),
        post('/rpc', call('note.get', 1)),
        ok(served({ id: 1 })),
      )
    assert.equal(vetoes(calls), true)
    assert.equal(vetoes(calls.slice(0, 3)), false)
  })

  test('a BOM before the body moves no golden key', () => {
    const body = JSON.stringify(call('note.get', 1))
    const bom = decodeProtocolRequest(post('/rpc', `\uFEFF${body}`))
    assert.equal(bom.operationKey, 'POST /rpc#jsonrpc:note.get')
    assert.equal(bom.operationKey, decodeProtocolRequest(post('/rpc', body)).operationKey)
  })
})

describe('leases and admission share the protocol reading', () => {
  test('an escaped JSON-RPC marker is refused, not read as plain HTTP', () => {
    const kind = (body: string) =>
      classifyRequestMutation({ method: 'POST', pathAndQuery: '/rpc', headers: JSON_TYPE, body })
        .kind
    assert.equal(
      kind('{"j\\u0073onrpc":"2.0","id":1,"method":"admin.delete"}'),
      'jsonrpc_malformed',
    )
    assert.equal(kind('{"id":1,"title":"a"}'), 'http_mutation')
  })

  test('lease methods are the decoded calls, verbatim; a partial batch has none', () => {
    const read = (body: unknown) => readJsonRpcCarrier(JSON.stringify(body), JSON_TYPE)
    const methodsOf = (body: unknown) => {
      const carrier = read(body)
      return carrier.kind === 'calls' ? carrier.methods : carrier.kind
    }
    assert.deepEqual(methodsOf([call('a:b', 1), call('batch:c', 2)]), ['a:b', 'batch:c'])
    assert.equal(methodsOf([call('a', 1), { id: 2, method: 'b' }]), 'malformed')
    const calls = Array.from({ length: 33 }, (_, i) => call('a', i))
    assert.equal(methodsOf(calls), 'malformed')
    assert.equal((methodsOf(calls.slice(0, 32)) as string[]).length, 32)
  })

  test('multipart fields reach the lease visitor; they are no URL-encoded text', () => {
    const scan = (name: string) =>
      scanLeaseBody(
        `--b\r\nContent-Disposition: form-data; name="${name}"\r\n\r\na=b\r\n--b--\r\n`,
        'multipart/form-data; boundary=b',
        key => (key === 'purge' ? 'flagged' : null),
      ).kind
    assert.deepEqual([scan('purge'), scan('title')], ['destructive', 'safe'])
  })
})

describe('calls of a decoded operation', () => {
  /** Keyed by the closed transport union: a new transport without a row fails `tsc`. */
  const ROWS: Readonly<
    Record<
      ProtocolTransport,
      readonly { req: ProtocolRequestInput; batch: boolean; ids: readonly string[] }[]
    >
  > = {
    rest: [{ req: { method: 'GET', path: '/api/notes' }, batch: false, ids: ['GET /api/notes'] }],
    'next-action': [
      { req: ACTION, batch: false, ids: [`next-action:${ACTION.headers!['next-action']}`] },
    ],
    graphql: [
      { req: GQL, batch: false, ids: ['gql:query:note'] },
      {
        req: post('/graphql', [{ query: '{ a }' }, { query: '{ b }' }]),
        batch: true,
        ids: ['gql:query:a', 'gql:query:b'],
      },
    ],
    trpc: [
      { req: TRPC, batch: false, ids: ['trpc:note.get'] },
      {
        req: { method: 'GET', path: '/api/trpc/a.x,a.y?batch=1' },
        batch: true,
        ids: ['trpc:a.x', 'trpc:a.y'],
      },
    ],
    jsonrpc: [
      { req: post('/rpc', call('a', 1)), batch: false, ids: ['jsonrpc:a'] },
      {
        req: post('/rpc', [call('a', 1), { id: 2 }]),
        batch: true,
        ids: ['jsonrpc:a', 'jsonrpc:+invalid'],
      },
    ],
    ws: [
      { req: ws('{"type":"note"}'), batch: false, ids: ['msg:note'] },
      { req: ws(JSON.stringify(call('a', 1))), batch: false, ids: ['msg:jsonrpc:a'] },
      {
        req: ws(JSON.stringify([call('a', 1), call('b', 2)])),
        batch: true,
        ids: ['jsonrpc:a', 'jsonrpc:b'],
      },
    ],
    socketio: [
      {
        req: { method: 'WS', path: '/socket.io/?EIO=4&transport=websocket', body: '42["note"]' },
        batch: false,
        ids: ['ns:/|event:note'],
      },
    ],
  }
  for (const [transport, rows] of Object.entries(ROWS))
    test(transport, () => {
      for (const { req, batch, ids } of rows) {
        const op = decodeProtocolRequest(req)
        assert.equal(op.transport, transport)
        assert.equal(operationIsBatch(op), batch)
        assert.deepEqual(operationCallIds(op), ids)
      }
    })

  test('a batch pairs calls with replies by id; a missing reply pairs nothing', () => {
    const request = JSON.stringify([call('a', 1), call('b', 2)])
    const replies = [
      { jsonrpc: '2.0', id: 2, result: { id: 'b' } },
      { jsonrpc: '2.0', id: 1, error: { code: -32000, message: 'x' } },
    ]
    assert.deepEqual(
      correlateJsonRpcBatch(request, JSON.stringify(replies))?.calls.map(c => [
        c.call[0],
        c.reply.kind,
      ]),
      [
        ['a', 'errored'],
        ['b', 'served'],
      ],
    )
    assert.equal(correlateJsonRpcBatch(request, JSON.stringify(replies.slice(1))), null)
  })
})
