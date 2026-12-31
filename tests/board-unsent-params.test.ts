/**
 * The declared parameters no request has sent yet, as `kovo-board open` prints them (Rung 1, hermetic, `$0`): real sends
 * through the broker, `createSeamSend`, the hop tap and the surface adapter to a loopback app, read back off the board
 * rows and the run's checkpoint. No internal mock.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { DatabaseSync } from 'node:sqlite'
import { after, before, describe, it } from 'node:test'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import {
  OriginBudgetBreaker,
  resolveHostTimeoutConfig,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import { UNTRACKED_DISPOSABLE_OBJECTS } from '../src/server/boundary/transport/run-disposable-objects.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { parseRepoRelativePath } from '../src/server/core/path/repo-relative-path.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { extractDeclaredRouteIR } from '../src/server/discovery/route-ir/declared-spec-routes.ts'
import { groupSdlDocuments } from '../src/server/discovery/route-ir/graphql-sdl-groups.ts'
import { renderFrontierItem } from '../src/server/engine/coding-swarm/board-frontier.ts'
import { groupUnsentParamNames } from '../src/server/engine/coding-swarm/param-frontier.ts'
import { createSeamSend } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  asPriorRun,
  readSurfaceCheckpoint,
  surfaceCheckpointOf,
  writeSurfaceCheckpoint,
} from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import { createRouteHopTap } from '../src/server/engine/coding-swarm/swarm-hop-tap.ts'
import { createV9BrokerTransport, type V9EgressCtx } from '../src/server/engine/live-egress.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { paramNamesOf } from '../src/server/protocol/param-name.ts'
import { primedEventStore } from './helpers/primed-event-store.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { createTestExecutionSeam, createTestSeamBridgeState } from './helpers/seam-test-factory.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const brokerStore = primedEventStore('dj2-board-unsent-params', after)

/** SYNTHETIC: every value sent here starts with it, and none may reach a row or a checkpoint. */
const VALUE = 'sentinelvalue'
const EMAIL = 'alice@app-a.test'

const FORM_PAGE = `<!doctype html><form action="/settings" method="post">
  <input type="hidden" name="_csrf" value="${VALUE}"><input name="title" value="${VALUE}">
  <input name="perm[${EMAIL}]"><select name="visibility"><option>${VALUE}</option></select></form>`

const property = (names: readonly string[]) =>
  Object.fromEntries(names.map(name => [name, { type: 'string' }]))
const SPEC = JSON.stringify({
  openapi: '3.0.3',
  info: { title: 'app-a', version: '1' },
  paths: {
    '/items/{id}': {
      post: {
        parameters: [
          { name: 'id', in: 'path', required: true, schema: { type: 'string' } },
          { name: 'sortBy', in: 'query', schema: { type: 'string' } },
          { name: 'x-trace', in: 'header', schema: { type: 'string' } },
        ],
        requestBody: {
          content: {
            'application/json': {
              schema: {
                type: 'object',
                properties: {
                  ...property(['title', 'sortBy']),
                  meta: { type: 'object', properties: property(['source', 'locale', 'tz']) },
                },
              },
            },
          },
        },
      },
    },
  },
})
const SDL = `type Query { me: String }
input ItemInput { title: String, ownerId: ID, visibility: String }
type Mutation { updateItem(id: ID!, input: ItemInput!): String  archiveItem(reason: String): String }`

const server = createServer((req, res) => {
  req.resume()
  req.on('end', () => {
    const isPage = req.url === '/form'
    res.writeHead(200, { 'content-type': isPage ? 'text/html' : 'application/json' })
    const answer = req.url === '/graphql' ? '{"data":{"me":"mia"}}' : '{"ok":true}'
    res.end(isPage ? FORM_PAGE : answer)
  })
})
let origin = ''
before(async () => {
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(async () => {
  server.closeAllConnections()
  await new Promise<void>(resolve => server.close(() => resolve()))
})

function egressCtx(factLog: HostFactLog): V9EgressCtx {
  const grant: Grant = {
    origin,
    tier: 3,
    maxRpsPerOrigin: 300,
    allowLocalLab: true,
    canRead: o => o === origin,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
    personas: new Map(),
  }
  let n = 0
  return {
    host: {
      runtime: liveHostRuntime,
      signal: new AbortController().signal,
      broker: new SealedRunBroker({ rejectUnauthorized: false, storage: brokerStore }),
      storage: { checkBudgetExceeded: () => false, noteEndpointProbe: () => {}, event: () => {} },
      exchangeRecorder: { record: () => ({ id: `bx-${++n}` }) },
      trace: { count: () => {} },
    },
    run: { id: 'run-dj2-board', scopeRevision: 1 },
    assignmentId: 'asg-dj2-board',
    grant,
    secrets: [],
    metrics: { terminationReason: 'completed', probesSent: 0 },
    recordedExchanges: [],
    exchangeMeta: new Map(),
    disposableObjects: UNTRACKED_DISPOSABLE_OBJECTS,
    principalTiers: new Map(),
    deadlineMs: Date.now() + 60_000,
    breaker: new OriginBudgetBreaker(resolveHostTimeoutConfig()),
    factLog,
  } as unknown as V9EgressCtx
}

const specRows = () =>
  extractDeclaredRouteIR({
    source: { kind: 'files', files: [{ path: 'api.json', content: SPEC }] },
    signal: null,
  }).records
const json = (value: unknown) => ({
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify(value),
})

function run(ledger = new RunSurfaceLedger()) {
  const factLog = new HostFactLog()
  const counters = new Map<string, number>()
  const adapter = new RunSurfaceAdapter({
    target: origin,
    ledger,
    counter: () => {},
    personas: [{ id: 'anonymous', authenticated: false }],
    onAnomaly: () => {},
  })
  const transport = createV9BrokerTransport(egressCtx(factLog))
  const seam = createTestExecutionSeam({
    storage: realRunStore(after, { runs: ['run-dj2-board'] }).store,
    swarmRuntime: { factLog, persistSwarmLead: () => {} },
    v9Transport: transport,
  })
  const st = createTestSeamBridgeState('run-dj2-board', seam, counters)
  const tap = createRouteHopTap(name => assert.fail(name))
  tap.subscribe((hop, sent) => {
    adapter.recordHop(hop)
    adapter.recordSentParams(hop, sent)
  })
  const { send } = createSeamSend(st, new Set(), tap.record, transport)
  const post = async (path: string, req: Partial<RuntimeHttpRequest> = {}): Promise<void> => {
    const round = { kind: 'no_round', reason: 'test' } as const
    const res = await send('anonymous', { method: 'POST', ...req, url: `${origin}${path}`, round })
    assert.equal(res.status, 200)
  }
  /** Every board row, less the origin and the port-dependent exchange ids. */
  const rows = (): string[] =>
    adapter.frontier().map(item => renderFrontierItem(item, 'open').replace(` @${origin}`, ''))
  const row = (op: string): string => {
    const [found, ...more] = rows().filter(r => r.split('\t')[1] === op)
    assert.ok(found !== undefined && more.length === 0, `${op} in ${rows().join('\n')}`)
    return found
  }
  /** The parameter cells of one row. */
  const cells = (op: string): string[] =>
    row(op)
      .split('\t')
      .filter(c => c.startsWith('unsentParams=') || c.startsWith('unreadRequests='))
  return { adapter, ledger, post, rows, row, cells }
}

const ITEM = 'POST /items/:id'
const UPDATE = 'POST /graphql#gql:mutation:updateItem'

describe('an operation a spec declares', () => {
  it('lists what no request sent, nested fields by path, query and body apart', async () => {
    const s = run()
    s.adapter.seedDeclaredRoutes(specRows())
    assert.deepEqual(s.cells(ITEM), [
      'unsentParams=query:sortBy,header:x-trace,body:title,body:sortBy,body:meta.{source,locale,tz}',
    ])
    await s.post('/items/7', json({ sortBy: VALUE, meta: { source: VALUE } }))
    assert.deepEqual(s.cells(ITEM), [
      'unsentParams=query:sortBy,header:x-trace,body:title,body:meta.{locale,tz}',
    ])
    await s.post('/items/7?sortBy=asc', json({ meta: { locale: VALUE } }))
    assert.deepEqual(s.cells(ITEM), ['unsentParams=header:x-trace,body:title,body:meta.tz'])
  })

  it('differs from an operation nothing declares only in its parameter cell, once all were sent', async () => {
    const [declared, bare] = [run(), run()]
    declared.adapter.seedDeclaredRoutes(specRows())
    bare.adapter.seedDeclaredRoutes(specRows().map(r => ({ ...r, paramSlots: [] })))
    const names = (s: ReturnType<typeof run>) => s.rows().map(r => r.split('\t')[1])
    assert.deepEqual(names(declared), names(bare))
    const all = { title: 1, sortBy: 1, meta: { source: 1, locale: 1, tz: 1 } }
    const sent = json(all)
    const headers = { ...sent.headers, 'X-Trace': VALUE }
    for (const s of [declared, bare]) await s.post('/items/7?sortBy=asc', { ...sent, headers })
    const explored =
      'explored_only=query:sortBy,header:x-trace,body:title,body:sortBy,body:meta.{source,locale,tz}'
    assert.deepEqual(
      declared.rows(),
      bare.rows().map(row => {
        if (row.split('\t')[1] !== ITEM) return row
        assert.ok(row.endsWith('\tparams=undeclared'), row)
        return row.replace('\tparams=undeclared', `\t${explored}`)
      }),
    )
    assert.deepEqual(declared.adapter.tally().openWork, bare.adapter.tally().openWork)
  })

  it('counts a request it could not read instead of calling its names absent', async () => {
    const s = run()
    s.adapter.seedDeclaredRoutes(specRows())
    const part = { name: 'title', value: 'x'.repeat(262_145) }
    await s.post('/items/7', { multipartParts: [part] })
    await s.post('/items/7', { ...json(0), body: '{"title":' })
    const [unsent, unread] = s.cells(ITEM)
    assert.match(unsent!, /body:title/)
    assert.equal(unread, 'unreadRequests=2')
  })

  it('lists them under the mount that serves the route', async () => {
    const s = run()
    const mounted = s.ledger.recordMount({ kind: 'served_spec', origin, path: '/api' })
    assert.equal(mounted.kind, 'recorded')
    const [route] = specRows()
    s.adapter.seedDeclaredRoutes([route!])
    s.adapter.declareSource([route!])
    const answer = (path: string, status: number) =>
      s.ledger.recordExchange({
        ...{ origin, method: 'GET', path, persona: 'anonymous', status, authenticated: false },
        ...{
          locationTemplate: null,
          credentialBearing: { kind: 'none' } as const,
          wireObservedServedIdParams: [],
          attestedOwners: [],
        },
        ...{ exchangeId: path, workerId: 'w1', roundId: 'r1', liveExemplar: null },
        universe: { kind: 'canonical' },
      })
    answer('/items/7', 404)
    answer('/api/items/7', 200)
    const MOUNTED = 'POST /api/items/:id'
    assert.match(s.cells(MOUNTED).join(), /query:sortBy,header:x-trace,body:title/)
    await s.post('/api/items/7?sortBy=asc', json({ title: VALUE }))
    assert.deepEqual(s.cells(MOUNTED), [
      'unsentParams=header:x-trace,body:sortBy,body:meta.{source,locale,tz}',
    ])
  })
})

describe('operations a schema or a form declares', () => {
  it('reads GraphQL arguments through variables, for each root field of a request', async () => {
    const s = run()
    const file = parseRepoRelativePath('schema.graphql')
    assert.ok(file.kind !== 'rejected')
    s.adapter.seedDeclaredGraphql(
      groupSdlDocuments([{ rel: 'schema.graphql', code: SDL }]).operations.map(
        ({ type, field, args, line, schemaGroup }) => ({
          opType: type === 'Query' ? ('query' as const) : ('mutation' as const),
          ...{ field, args, line, declaringFile: file.path, schemaGroup },
        }),
      ),
    )
    await s.post('/graphql', json({ query: '{ me }' }))
    assert.deepEqual(s.cells(UPDATE), [
      'unsentParams=graphql_arg:id,graphql_arg:input.{title,ownerId,visibility}',
    ])
    const query = `mutation M($i: ItemInput!) { updateItem(id: "7", input: $i) archiveItem(reason: "x") }`
    await s.post('/graphql', json({ query, variables: { i: { title: VALUE } } }))
    assert.deepEqual(s.cells(UPDATE), ['unsentParams=graphql_arg:input.{ownerId,visibility}'])
    assert.deepEqual(s.cells('POST /graphql#gql:mutation:archiveItem'), [])
    await s.post('/graphql', json({ query: 'mutation { updateItem(' }))
    assert.equal(s.cells(UPDATE).length, 1, 'an unparsed document names no root field')
  })

  it("lists a page form's fields before and after its first submit", async () => {
    const s = run()
    await s.post('/form', { method: 'GET' })
    assert.deepEqual(s.cells('POST /settings'), [
      'unsentParams=body:title,body:perm[:id],body:visibility',
    ])
    const headers = { 'content-type': 'application/x-www-form-urlencoded' }
    await s.post('/settings', { headers, body: `title=${VALUE}` })
    assert.deepEqual(s.cells('POST /settings'), ['unsentParams=body:perm[:id],body:visibility'])
    await s.post('/settings', { headers, body: `visibility=x&perm[${EMAIL}]=1` })
    assert.deepEqual(s.cells('POST /settings'), [])
  })
})

describe('what is kept', () => {
  it('round-trips declared names, sent ones too, and another run starts with none sent', async t => {
    const s = run()
    s.adapter.seedDeclaredRoutes(specRows())
    await s.post('/form', { method: 'GET' })
    await s.post('/settings', json({ title: VALUE }))
    await s.post('/settings', { ...json(0), body: '{' })
    // A map keyed by data, and a name nothing declares.
    await s.post('/items/7', json({ title: VALUE, [EMAIL]: VALUE, undeclaredname: VALUE }))
    const saved = JSON.stringify(surfaceCheckpointOf(s.ledger.snapshot()))
    const shown = JSON.stringify([s.rows(), s.adapter.coverage()])
    for (const secret of [VALUE, EMAIL, 'undeclaredname'])
      for (const text of [saved, shown]) assert.ok(!text.includes(secret), secret)

    const db = new DatabaseSync(':memory:')
    t.after(() => db.close())
    writeSurfaceCheckpoint({ db, runId: 'run-1' }, s.ledger.snapshot())
    const read = readSurfaceCheckpoint({ db, runId: 'run-1' })
    assert.ok(read.kind === 'loaded')
    const resumedAs = (surface: typeof read.surface) => {
      const ledger = new RunSurfaceLedger()
      ledger.restore(surface)
      const next = run(ledger)
      next.adapter.seedDeclaredRoutes(specRows())
      return next
    }
    const resumed = resumedAs(read.surface)
    for (const op of [ITEM, 'POST /settings']) assert.deepEqual(resumed.cells(op), s.cells(op))
    assert.deepEqual(s.cells('POST /settings'), [
      'unsentParams=body:perm[:id],body:visibility',
      'unreadRequests=1',
    ])
    const prior = asPriorRun(read.surface)
    for (const o of prior.operations) assert.deepEqual([o.sentParams, o.unreadRequests], [[], 0])
    assert.match(resumedAs(prior).cells(ITEM).join(), /body:title/)
  })

  it('groups a large schema without losing a name', () => {
    const paths = ['a', 'b', 'c'].flatMap(x => [
      `${x}id`,
      ...['p', 'q'].flatMap(y => Array.from('uvwxyz', z => `input.${x}.${y}${z}`)),
    ])
    const names = [...paramNamesOf('body', paths), ...paramNamesOf('query', ['input.a.pu'])]
    const grouped = groupUnsentParamNames(names)
    const expanded = grouped.flatMap(text => {
      const open = text.indexOf('{')
      if (open < 0) return [text]
      return text
        .slice(open + 1, -1)
        .split(',')
        .map(leaf => `${text.slice(0, open)}${leaf}`)
    })
    assert.deepEqual(expanded.toSorted(), names.map(n => `${n.plane}:${n.name}`).toSorted())
    assert.equal(grouped.length, 7)
  })
})
