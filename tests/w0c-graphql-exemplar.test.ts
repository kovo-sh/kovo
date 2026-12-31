import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer } from 'node:http'
import { test, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { GRAPHQL_DOCUMENT_PARSE_BUDGETS } from '../src/server/core/graphql/lexer.ts'
import { CANONICAL_UNIVERSE } from '../src/server/core/ids/exchange-universe.ts'
import { toCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { siblingFactIndexOf } from '../src/server/orchestration/judged-observed-denials.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { MAX_JSON_PARSE_CHARS } from '../src/server/protocol/wire-payload.ts'
import { authorityFlipReader } from '../src/server/verify/policy-corroboration/authority-flips.ts'
import { tapHop } from './helpers/route-hops.ts'
import { wireSummariesOf } from './helpers/run-wire-summaries.ts'

const PATH = '/graphql/'
const JSON_HEADERS = { 'content-type': 'application/json' }
const DENIED = { errors: [{ message: 'Access denied', extensions: { code: 'FORBIDDEN' } }] }
const padding = '#'.repeat(GRAPHQL_DOCUMENT_PARSE_BUDGETS.maxDocumentChars)
const ME = `${padding}\nquery Profile { profile: me { id } }`
const LARGE_BODY_ME = `${'#'.repeat(MAX_JSON_PARSE_CHARS)}\nquery Profile { profile: me { id } }`
const RECORDS = `${padding}\nquery Records { records { id } }`
const COMPOUND = `${padding}\nquery Dashboard { profile: me { id } entries: records { id } }`
const SCHEMA = {
  data: {
    __schema: {
      queryType: { name: 'Query' },
      mutationType: { name: 'Mutation' },
      types: [
        { kind: 'OBJECT', name: 'Query', fields: [{ name: 'me', args: [] }] },
        { kind: 'OBJECT', name: 'Mutation', fields: [{ name: 'updateItem', args: [] }] },
      ],
    },
  },
}

async function fixture(t: TestContext, guarded: boolean) {
  const server = createServer(async (req, res) => {
    res.setHeader('content-type', 'application/json')
    if (req.url === '/rest') return res.end(JSON.stringify({ data: { me: 'rest' } }))
    if (req.method !== 'POST' || req.url !== PATH) {
      res.statusCode = 404
      return res.end('{}')
    }
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(chunk)
    const { query } = JSON.parse(Buffer.concat(chunks).toString())
    if (query === ME || query === LARGE_BODY_ME)
      return res.end(JSON.stringify(guarded ? DENIED : { data: { profile: { id: 'a' } } }))
    if (query === RECORDS) return res.end(JSON.stringify(DENIED))
    if (query === COMPOUND) {
      const data = { profile: { id: 'a' }, entries: guarded ? null : [{ id: '1' }] }
      const errors = guarded ? [{ ...DENIED.errors[0], path: ['entries'] }] : undefined
      return res.end(JSON.stringify({ data, errors }))
    }
    return res.end(JSON.stringify(SCHEMA))
  })
  t.after(() => {
    const closed = new Promise<void>(resolve => server.close(() => resolve()))
    server.closeAllConnections()
    return closed
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const address = server.address()
  assert.ok(address && typeof address !== 'string')
  const origin = toCanonicalOrigin(`http://127.0.0.1:${address.port}`)!
  const ledger = new RunSurfaceLedger()
  const counters = new Map<string, number>()
  const adapter = new RunSurfaceAdapter({
    target: origin,
    ledger,
    personas: [{ id: 'ada', authenticated: true }],
    onAnomaly: () => {},
    counter: (name, n = 1) => counters.set(name, (counters.get(name) ?? 0) + n),
  })
  let seq = 0
  async function send(pathAndQuery: string, query?: string) {
    const method = 'POST'
    const url = `${origin}${pathAndQuery}`
    const body = JSON.stringify(query === undefined ? { format: 'summary' } : { query })
    const request = { method, headers: JSON_HEADERS, body }
    const decoded = decodeProtocolRequest({ origin, path: pathAndQuery, ...request })
    const response = await fetch(url, request)
    const text = await response.text()
    const id = `x${++seq}`
    const status = response.status
    const hop = tapHop({
      ...{ url, method, status, persona: 'ada', exchangeId: id, html: text, proveHop: false },
      req: request,
      operationKey: decoded.operationKey,
    })
    assert.ok(hop)
    adapter.recordHop(hop)
    const row = {
      ...{ id, origin, method, pathAndQuery, status, forkId: CANONICAL_UNIVERSE },
      ...{ personaHandle: 'ada', requestHeaders: JSON_HEADERS, requestBody: body },
      ...{ responseHeaders: JSON_HEADERS, responseBody: text },
    }
    return { row, hop, decoded }
  }
  return { origin, adapter, send, counters }
}

test('the exact GraphQL endpoint and oversized reads reach the advisory wire joins', async t => {
  const { origin, adapter, send } = await fixture(t, false)
  assert.equal((await send('/graphql', ME)).row.status, 404)
  const introspection = await send(PATH, '{ __schema { queryType { name } } }')
  assert.equal(
    adapter.foldHostIntrospection({ origin, path: PATH, text: introspection.row.responseBody }),
    2,
  )
  const mutation = adapter
    .coverage()
    .operations.find(o => o.op === 'POST /graphql#gql:mutation:updateItem')
  assert.deepEqual(
    { exemplar: mutation?.liveExemplar, state: mutation?.state },
    { exemplar: PATH, state: 'unsent' },
  )

  const [me, denied, compound] = [
    await send(PATH, ME),
    await send(PATH, RECORDS),
    await send(PATH, COMPOUND),
  ]
  assert.deepEqual(me.decoded.fidelity, { kind: 'opaque', reason: 'graphql_truncated' })
  assert.deepEqual(compound.hop.graphqlEnvelope, {
    kind: 'graphql_envelope',
    servedOperations: ['gql:query:me', 'gql:query:records'],
    failedOperations: [],
    errorReading: null,
  })
  const records = adapter
    .coverage()
    .operations.find(o => o.op === 'POST /graphql#gql:query:records')
  assert.deepEqual(
    records?.authEvidence.map(e => e.exchangeId),
    [denied.row.id, compound.row.id],
  )
  assert.equal(records?.liveExemplar, PATH)

  const rows = wireSummariesOf([me.row, denied.row])
  assert.deepEqual(
    rows.map(r => r.graphqlJoin?.opId),
    ['gql:query:me', 'gql:query:records'],
  )
  const facts = siblingFactIndexOf({
    rows,
    routes: [{ origin, method: 'POST', pathTemplate: `${PATH}#gql:query:records` }],
    personas: new Map([['ada', { tenantRef: null }]]),
    flips: authorityFlipReader(rows),
    identities: new Map(),
    readExchange: id =>
      id === me.row.id
        ? {
            ...{ exchangeId: id, seq: 1, origin, method: 'POST', path: PATH, status: 200 },
            ...{ actorPersona: 'ada', actorTenant: null, requestBody: me.row.requestBody },
            responseBody: me.row.responseBody,
          }
        : null,
  })({ origin, method: 'POST', pathTemplate: `${PATH}#gql:mutation:updateItem` })
  assert.deepEqual(
    facts.map(f => f.kind),
    ['unpaired_denial', 'identity_read'],
  )
  const overBodyLimit = await send(PATH, LARGE_BODY_ME)
  assert.deepEqual(overBodyLimit.decoded.fidelity, { kind: 'opaque', reason: 'oversized_body' })
  assert.equal(overBodyLimit.hop.opId, 'POST /graphql#gql:query:me')
  assert.equal(wireSummariesOf([overBodyLimit.row])[0]?.graphqlJoin?.reading, 'served')
})

test('a typed refusal and a failed compound member earn no served credit', async t => {
  const { adapter, send, counters } = await fixture(t, true)
  const [refused, compound, rest] = [
    await send(PATH, ME),
    await send(PATH, COMPOUND),
    await send('/rest'),
  ]
  assert.equal(refused.decoded.fidelity.kind, 'opaque')
  assert.equal(wireSummariesOf([refused.row])[0]?.graphqlJoin?.reading, 'refused_document')
  assert.deepEqual(compound.hop.graphqlEnvelope, {
    kind: 'graphql_envelope',
    servedOperations: ['gql:query:me'],
    failedOperations: ['gql:query:records'],
    errorReading: { kind: 'partial', erroredFields: ['records'] },
  })
  const ops = adapter.coverage().operations
  assert.equal(
    ops.some(o => o.op === 'POST /graphql#gql:query:records'),
    false,
  )
  assert.deepEqual(
    ops
      .find(o => o.op === 'POST /graphql#gql:query:me')
      ?.authEvidence.map(e => e.graphqlErrors?.kind ?? 'served'),
    ['refused', 'served'],
  )
  assert.deepEqual(rest.hop.graphqlEnvelope, { kind: 'none' })
  assert.equal(counters.get('route_ledger.graphql_result_only'), undefined)

  const undecoded = await send(PATH, `${padding}\nquery Unclosed { __schema { queryType`)
  assert.deepEqual(undecoded.hop.graphqlEnvelope, { kind: 'graphql_result_only' })
  assert.equal(counters.get('route_ledger.graphql_result_only'), 1)
  assert.equal(wireSummariesOf([undecoded.row])[0]?.graphqlJoin, null)
})
