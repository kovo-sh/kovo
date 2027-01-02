/**
 * A GraphQL API whose schema is past the response ceiling, or that is served under one trailing-slash spelling only,
 * still puts its operations on the run's surface; and one decoder names an over-budget request for the ledgers while the
 * kernel keeps it unobserved. Real broker sends against 127.0.0.1 apps, the real surface adapter, hop tap and wire decoder.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import {
  graphqlDecodeOf,
  wireFrameOperationOf,
} from '../src/server/boundary/browser/wire-frame-operation.ts'
import { GRAPHQL_DOCUMENT_PARSE_BUDGETS } from '../src/server/core/graphql/lexer.ts'
import { encodeWireMultipart } from '../src/server/core/http/multipart-rfc2046.ts'
import type { RuntimeMultipartPart } from '../src/server/core/ports/kovo-scan-runtime-http.ts'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { createGraphqlIntrospectionProbe } from '../src/server/engine/coding-swarm/graphql-introspection-probe.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  isObservedOperation,
  requestOperation,
} from '../src/server/kernel/support/observed-operation.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { stampOperation } from '../src/server/protocol/operation-stamp.ts'
import { MAX_JSON_PARSE_CHARS } from '../src/server/protocol/wire-payload.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { tapHop } from './helpers/route-hops.ts'
import { wireSummariesOf } from './helpers/run-wire-summaries.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

const field = (name: string, ...args: string[]) => ({ name, args: args.map(a => ({ name: a })) })
const QUERY = { name: 'Query', fields: [field('viewer')] }
const MUTATION = {
  name: 'Mutation',
  fields: [
    field('setPassword', 'token', 'password'),
    field('permissionGroupUpdate', 'id', 'input'),
  ],
}
const ROOTS = {
  data: { __schema: { queryType: QUERY, mutationType: MUTATION, subscriptionType: null } },
}
const WHOLE = {
  data: {
    __schema: {
      ...{ queryType: { name: 'Query' }, mutationType: { name: 'Mutation' } },
      types: [
        { kind: 'OBJECT', ...QUERY },
        { kind: 'OBJECT', ...MUTATION },
      ],
    },
  },
}
/** Past the broker's response ceiling. */
const HUGE = { ...WHOLE, extensions: { pad: 'x'.repeat(6 * 1024 * 1024) } }
const DISABLED = { errors: [{ message: 'introspection is disabled' }] }

interface Ask {
  readonly path: string
  /** The query for every type of the schema. */
  readonly isWhole: boolean
  readonly isSignedIn: boolean
}
interface Reply {
  readonly status?: number
  readonly body: unknown
  readonly location?: string
}

/** One run whose target answered `observed` as GraphQL, asked for its schema. */
async function introspect(t: TestContext, reply: (ask: Ask) => Reply, observed: readonly string[]) {
  const asks: Ask[] = []
  const { origin } = await listenDisposable(t, async (req, res) => {
    let text = ''
    for await (const chunk of req) text += String(chunk)
    const { query } = JSON.parse(text) as { query: string }
    const isSignedIn = req.headers.cookie !== undefined
    const ask = { path: req.url!, isWhole: query.includes('types {'), isSignedIn }
    asks.push(ask)
    const { status = 200, body, location } = reply(ask)
    res.writeHead(status, {
      'content-type': typeof body === 'string' ? 'text/html' : 'application/json',
      ...(location === undefined ? {} : { location }),
    })
    res.end(typeof body === 'string' ? body : JSON.stringify(body))
  })
  const host = await createSeamScanSharedHost()
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    {
      target: origin,
      personas: { ada: { cookies: { sid: 'sid-ada' }, tenant: 't1', role: 'owner' } },
    },
  )
  t.after(() => rt.dispose().finally(() => host.dispose()))
  const outcomes: string[] = []
  const counter = (name: string) => void outcomes.push(name)
  const adapter = new RunSurfaceAdapter({
    ...{ target: origin, ledger: rt.surfaceLedger, counter: () => {} },
    ...{ personas: rt.personas, onAnomaly: () => {} },
  })
  const probe = createGraphqlIntrospectionProbe({
    binding: rt.hostPassiveIntrospect,
    fold: answer => adapter.foldHostIntrospection(answer),
    counter,
  })
  for (const path of observed) probe.observe(requireCanonicalOrigin(origin), path, 'ada')
  await probe.drain()
  const { operations } = adapter.coverage()
  return {
    asks,
    outcomes: outcomes.map(name => name.replace('graphql_introspection.', '')),
    ops: operations.map(o => o.op),
    exemplarOf: (op: string) => operations.find(o => o.op === op)?.liveExemplar,
  }
}

const SET_PASSWORD = 'POST /graphql#gql:mutation:setPassword'
const GROUP_UPDATE = 'POST /graphql#gql:mutation:permissionGroupUpdate'

describe('a schema past the response ceiling', () => {
  it('TP: its root operations are asked for alone and recorded', async t => {
    const r = await introspect(t, ({ isWhole }) => ({ body: isWhole ? HUGE : ROOTS }), [
      '/graphql/',
    ])
    assert.deepEqual(r.outcomes, ['folded_roots'])
    assert.ok(r.ops.includes(SET_PASSWORD) && r.ops.includes(GROUP_UPDATE), r.ops.join('\n'))
    assert.equal(r.exemplarOf(SET_PASSWORD), '/graphql/')
    assert.deepEqual(
      r.asks.map(a => [a.isWhole, a.isSignedIn]),
      [
        [true, false],
        [false, false],
      ],
    )
  })

  it('TP: as the signed-in caller, when only that one is shown the schema', async t => {
    const r = await introspect(
      t,
      ({ isWhole, isSignedIn }) =>
        isSignedIn ? { body: isWhole ? HUGE : ROOTS } : { status: 401, body: {} },
      ['/graphql'],
    )
    assert.deepEqual(r.outcomes, ['folded_roots'])
    assert.ok(r.ops.includes(SET_PASSWORD))
    assert.deepEqual(
      r.asks.map(a => a.isSignedIn),
      [false, true, true],
    )
  })

  it('clean twin: when the root query is refused, it stays `truncated` and adds nothing', async t => {
    const r = await introspect(t, ({ isWhole }) => ({ body: isWhole ? HUGE : DISABLED }), [
      '/graphql',
    ])
    assert.deepEqual([r.outcomes, r.ops, r.asks.length], [['truncated'], [], 2])
  })
})

describe('a router that takes the POST at one trailing-slash spelling', () => {
  const only =
    (served: string, refusal: Reply) =>
    ({ path }: Ask): Reply =>
      path === served ? { body: WHOLE } : refusal
  for (const [name, observed, served, refusal] of [
    ['a redirect', '/graphql', '/graphql/', { status: 301, body: '', location: '/graphql/' }],
    ['a 404 page', '/graphql', '/graphql/', { status: 404, body: '<p>no page</p>' }],
    ['a 405', '/graphql/', '/graphql', { status: 405, body: {} }],
  ] as const)
    it(`TP: ${name} is followed by the other spelling, which is what the operations are placed on`, async t => {
      const r = await introspect(t, only(served, refusal), [observed])
      assert.deepEqual(r.outcomes, ['folded'])
      assert.deepEqual(
        r.asks.map(a => a.path),
        [observed, served],
      )
      assert.equal(r.exemplarOf(SET_PASSWORD), served)
    })

  it('two spellings that both answered are each asked once', async t => {
    const r = await introspect(t, only('/graphql/', { status: 404, body: '' }), [
      '/graphql',
      '/graphql/',
    ])
    assert.deepEqual(r.outcomes, ['disabled', 'folded'])
    assert.equal(r.asks.length, 2)
  })

  it('neither spelling, or the root path, ends as `disabled`', async t => {
    const gone = () => ({ status: 404, body: '' })
    const both = await introspect(t, gone, ['/graphql'])
    assert.deepEqual([both.outcomes, both.asks.length, both.ops], [['disabled'], 2, []])
    const root = await introspect(t, gone, ['/'])
    assert.deepEqual([root.outcomes, root.asks.length], [['disabled'], 1])
  })

  it('clean twin: disabled introspection stays `disabled` and asks no other path', async t => {
    for (const status of [200, 400, 404]) {
      const r = await introspect(t, () => ({ status, body: DISABLED }), ['/graphql'])
      assert.deepEqual([r.outcomes, r.ops], [['disabled'], []], `${status}`)
      assert.ok(r.asks.every(a => a.path === '/graphql'))
    }
  })
})

const ORIGIN = 'http://127.0.0.1:9'
const DOCUMENT =
  'mutation Save($file: Upload) { saved: permissionGroupUpdate(id: "7", file: $file) { id } }'
const LONG_DOCUMENT = `${'#'.repeat(GRAPHQL_DOCUMENT_PARSE_BUDGETS.maxDocumentChars)}\n${DOCUMENT}`
const BIG_FILE = 'x'.repeat(MAX_JSON_PARSE_CHARS)
const SERVED = JSON.stringify({ data: { saved: { id: '7' } } })
const OP = 'gql:mutation:permissionGroupUpdate'

const operationsOf = (query: string) => JSON.stringify({ query, variables: { file: null } })
const uploadOf = (operations: string, file = 'x'): readonly RuntimeMultipartPart[] => [
  { name: 'operations', value: operations },
  { name: 'map', value: '{"0":["variables.file"]}' },
  { name: '0', value: file, filename: 'a.txt', contentType: 'text/plain' },
]
/** The recorded request of an upload, as the broker frames it. */
function framed(parts: readonly RuntimeMultipartPart[]) {
  const sent = encodeWireMultipart(
    parts.map(({ value = '', contentType = null, ...head }) => ({
      ...head,
      contentType,
      content: value,
    })),
    'boundary-1',
  )
  assert.ok(sent.kind === 'encoded' && typeof sent.body === 'string')
  return {
    headers: { 'content-type': 'multipart/form-data; boundary=boundary-1' },
    body: sent.body,
  }
}
const json = (value: unknown) => ({
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify(value),
})

type Recorded = ReturnType<typeof framed>
const requestOf = ({ headers, body }: Recorded) => ({
  ...{ origin: ORIGIN, method: 'POST', path: '/graphql/', headers, body },
})
const readOf = (sent: Recorded) => {
  const req = requestOf(sent)
  return graphqlDecodeOf(req, decodeProtocolRequest(req))
}
const stampOf = ({ headers, body }: Recorded) =>
  stampOperation({
    ...{ origin: ORIGIN, method: 'POST', pathAndQuery: '/graphql/' },
    ...{ requestHeaders: headers, rawRequestBody: body },
  })
const summaryOf = ({ headers, body }: Recorded, responseBody = SERVED) =>
  wireSummariesOf([
    {
      ...{ origin: ORIGIN, method: 'POST', pathAndQuery: '/graphql/', status: 200 },
      ...{ personaHandle: 'ada', requestHeaders: headers, requestBody: body },
      ...{ responseHeaders: { 'content-type': 'application/json' }, responseBody },
    },
  ])[0]!

describe('one GraphQL reading of a recorded request', () => {
  for (const [name, parts] of [
    ['a document past the parser bound', uploadOf(operationsOf(LONG_DOCUMENT))],
    ['a file past the body bound', uploadOf(operationsOf(DOCUMENT), BIG_FILE)],
  ] as const)
    it(`TP: an upload with ${name} is named the same by every ledger, and by no kernel reading`, () => {
      const sent = framed(parts)
      const read = readOf(sent)
      assert.ok(read.kind === 'outlined', read.kind)
      assert.deepEqual([read.decoded.opId, read.decoded.fidelity.kind], [OP, 'opaque'])

      const hop = tapHop({
        ...{ url: `${ORIGIN}/graphql/`, method: 'POST', persona: 'ada', status: 200 },
        ...{ exchangeId: 'x1', json: JSON.parse(SERVED), operationKey: stampOf(sent).operationKey },
        req: { multipartParts: parts },
      })
      assert.equal(hop?.opId, `POST /graphql#${OP}`)
      assert.ok(hop.graphqlEnvelope.kind === 'graphql_envelope')
      assert.deepEqual(hop.graphqlEnvelope.servedOperations, [OP])
      const row = summaryOf(sent)
      assert.deepEqual([row.graphqlJoin?.opId, row.graphqlJoin?.reading], [OP, 'served'])
      const frame = wireFrameOperationOf({
        ...{ origin: ORIGIN, method: 'POST', url: `${ORIGIN}/graphql/`, body: sent.body },
        headers: new Map(Object.entries(sent.headers)),
      })
      assert.equal(frame.operationKey, `POST /graphql#${OP}`)

      // What Tier 1 binds: the kernel's own reading never names the outlined operation.
      assert.equal(stampOf(sent).operationKey.includes('permissionGroupUpdate'), false)
      assert.deepEqual([row.opId, row.call, row.target.calls], ['', null, []])
      const kernel = requestOperation({
        ...{ origin: ORIGIN, method: 'POST', pathAndQuery: '/graphql/' },
        ...{ requestHeaders: sent.headers, requestBody: sent.body },
      })
      assert.ok(!isObservedOperation(kernel) || kernel.transport === 'rest')
    })

  it('a short upload is read exactly, by the hop tap too', () => {
    const parts = uploadOf(operationsOf(DOCUMENT))
    const sent = framed(parts)
    assert.equal(readOf(sent).kind, 'exact')
    const hop = tapHop({
      ...{ url: `${ORIGIN}/graphql/`, method: 'POST', persona: 'ada', status: 200 },
      ...{ exchangeId: 'x2', json: JSON.parse(SERVED), operationKey: stampOf(sent).operationKey },
      req: { multipartParts: parts },
    })
    assert.ok(hop?.graphqlEnvelope.kind === 'graphql_envelope')
    assert.deepEqual(hop.graphqlEnvelope.servedOperations, [OP])
    const row = summaryOf(sent)
    assert.deepEqual([row.opId, row.graphqlJoin], [OP, null])
  })

  it('clean twin: an ambiguous, cut or non-GraphQL request is never outlined', () => {
    const long = operationsOf(LONG_DOCUMENT)
    const whole = framed(uploadOf(long))
    const cases: readonly (readonly [string, Recorded, string])[] = [
      [
        'two `operations` parts',
        framed([...uploadOf(long, BIG_FILE), ...uploadOf(long)]),
        'opaque',
      ],
      ['a cut upload', { ...whole, body: whole.body.slice(0, -40) }, 'not_graphql'],
      [
        'a repeated key in `operations`',
        framed(uploadOf(`{"query":${JSON.stringify(DOCUMENT)},${long.slice(1)}`)),
        'opaque',
      ],
      ['a REST upload', framed([{ name: 'operations', value: '["resize"]' }]), 'not_graphql'],
      ['a large REST upload', framed([{ name: 'a', value: BIG_FILE }]), 'opaque'],
      ['a REST body', json({ query: 'red shoes' }), 'not_graphql'],
      ['a large REST body', json({ query: 'red shoes', pad: BIG_FILE }), 'opaque'],
    ]
    for (const [name, sent, kind] of cases) {
      assert.equal(readOf(sent).kind, kind, name)
      const row = summaryOf(sent, '{"ok":true}')
      assert.deepEqual([row.graphqlJoin, row.target.calls], [null, []], name)
    }
  })
})
