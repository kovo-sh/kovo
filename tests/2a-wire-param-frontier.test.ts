/**
 * One route, several object selectors (Rung 1, hermetic, `$0`): the open work keeps `(method, path template, query
 * parameters that carried a served object id)` apart, so proving the object behind one parameter never closes another.
 * Which parameter names an object is read off the wire alone: its value equals an id the app served before. Real loopback
 * app, broker, egress, fact log, seam send, hop tap, verdict intake, surface ledger and board list; no internal mock.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import {
  OriginBudgetBreaker,
  resolveHostTimeoutConfig,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import {
  servedObjectIdsOf,
  UNTRACKED_DISPOSABLE_OBJECTS,
} from '../src/server/boundary/transport/run-disposable-objects.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import {
  frontierItemNamed,
  renderFrontierItem,
} from '../src/server/engine/coding-swarm/board-frontier.ts'
import { createSeamSend } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import {
  recordProveVerdict,
  RunSurfaceAdapter,
} from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  parseSurfaceCheckpoint,
  surfaceCheckpointOf,
} from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import {
  servedIdParamsReader,
  spelledServedIdParamsOf,
  withServedIdParams,
} from '../src/server/engine/coding-swarm/served-id-params.ts'
import { EXCHANGE_ID_HEADER } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import { createV9BrokerTransport, type V9EgressCtx } from '../src/server/engine/live-egress.ts'
import { type HostExchangeFactInput, HostFactLog } from '../src/server/host-fact-log.ts'
import { primedEventStore } from './helpers/primed-event-store.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { createTestExecutionSeam, createTestSeamBridgeState } from './helpers/seam-test-factory.ts'
import { declareClosedSchema } from './helpers/closed-schema.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const brokerStore = primedEventStore('p80-2a-wire-param-frontier', after)

/** SYNTHETIC ids the app serves: opaque, numeric and a plain word, so no shape tells one from a filter value. */
const FIRST = 'obj_7f3a9c21d4'
const SECOND = '90417'
const SLUG = 'north-team'
const PAGES: Readonly<Record<string, unknown>> = {
  '/api/catalog': {
    rows: [
      { id: FIRST, state: 'active' },
      { id: Number(SECOND) },
      { id: SLUG, parent: 'unlisted' },
    ],
  },
  '/api/late': { id: 'late-object' },
}

/** SYNTHETIC ids no JSON body ever names: only a `Location`, a served path, or a page's links and forms do. */
const MOVED = '70311'
const MOVED_TOO = '5e0c2f4a-91b7-4d3e-8a66-0f1d2c3b4a59'
const LINKED = '81422'
const SUBMITTED = '9b3e77aa10c4'
const BASED = '60233'
const FOREIGN = '33019'
const FOREIGN_TOO = '44128'
const FOREIGN_MOVED = '55237'
const REDIRECTS: Readonly<Record<string, string>> = {
  '/go/first': `/items/${MOVED}/edit`,
  '/go/second': `../items/${MOVED_TOO}/edit?tab=1`,
  '/go/away': `http://elsewhere.test/items/${FOREIGN_MOVED}/edit`,
}
const HTML_PAGES: Readonly<Record<string, string>> = {
  '/items': `<!doctype html><a href="/items/${LINKED}">one</a>
    <form action="&#47;teams/${SUBMITTED}/edit" method="post"></form><a href="/items/:id">template</a>
    <a href="http://elsewhere.test/items/${FOREIGN}">away</a>
    <form action="//elsewhere.test/teams/${FOREIGN_TOO}/edit"></form><!-- <a href="/items/12345"> -->`,
  '/based': `<base href="/teams/"><area href="${BASED}/edit">`,
  '/based-away': `<base href="http://elsewhere.test/"><a href="/items/${FOREIGN}">away</a>`,
  '/late-links': '<!doctype html><a href="/api/late?alpha=late-object&amp;page=2">late</a>',
  '/view': '<!doctype html><p>one shared page</p>',
}

const server = createServer((req, res) => {
  const { pathname } = new URL(req.url ?? '/', 'http://app.test')
  const location = REDIRECTS[pathname]
  if (location !== undefined) {
    res.writeHead(302, { location, 'content-type': 'text/plain' })
    return void res.end('moved')
  }
  const page = HTML_PAGES[pathname]
  if (page !== undefined) {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
    return void res.end(page)
  }
  if (pathname === '/gone/77401') {
    res.writeHead(404, { 'content-type': 'text/html' })
    return void res.end('<a href="/items/77402">none</a>')
  }
  res.writeHead(200, { 'content-type': 'application/json' })
  res.end(JSON.stringify(PAGES[pathname] ?? { ok: true }))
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
    run: { id: 'run-p80-2a', scopeRevision: 1 },
    assignmentId: 'asg-p80-2a',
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

/** One refutation per proof family every operation is asked. */
const REFUTED = [
  ['tenancy_canary', 'public_operation_veto'],
  ['xss_stored', 'public_operation_veto'],
  ['header_contract', 'public_operation_veto'],
] as const

function run() {
  const factLog = new HostFactLog()
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    target: origin,
    ledger,
    counter: () => {},
    personas: [{ id: 'anonymous', authenticated: false }],
    onAnomaly: () => {},
  })
  const transport = createV9BrokerTransport(egressCtx(factLog))
  const seam = createTestExecutionSeam({
    storage: realRunStore(after, { runs: ['run-p80-2a'] }).store,
    swarmRuntime: { factLog, persistSwarmLead: () => {} },
    v9Transport: transport,
  })
  const st = createTestSeamBridgeState('run-p80-2a', seam)
  const { send, servedIdParamsOf } = createSeamSend(
    st,
    new Set(),
    hop => adapter.recordHop(hop),
    transport,
  )
  const get = async (path: string, status = 200): Promise<string> => {
    const round = { kind: 'no_round', reason: 'test' } as const
    // One hop per exchange, as a prove-host hop goes out: a redirect answer is recorded itself, never its landing page.
    const single = { method: 'GET', url: `${origin}${path}`, round, followRedirects: false }
    const res = await send('anonymous', single)
    assert.equal(res.status, status)
    return res.headers[EXCHANGE_ID_HEADER]!
  }
  /** Settle every family on the exchange a probe of its own drew, `control` (another path of the operation) sent before it. */
  const prove = async (path: string, control?: string): Promise<void> => {
    const controls = control === undefined ? [] : [await get(control)]
    const exchangeId = await get(path)
    const receipt = { round1: { exchangeIds: [...controls, exchangeId] }, round2: null }
    declareClosedSchema(ledger, origin, `GET ${path.split('?', 1)[0]}`)
    for (const [oracle, reasonCode] of REFUTED) {
      const bumps: string[] = []
      recordProveVerdict(
        { ledger, factLog, servedIdParamsOf, bump: name => void bumps.push(name) },
        {
          ...({ confirmed: false, round: 1, failedStage: 'kernel_prove' } as const),
          ...{ oracle, reasonCode, receipt },
          decisive: {
            probe: {
              ...{ probeMethod: 'GET', dispatch: '', wireRoute: path.split('?', 1)[0]! },
              ...{ probeAnchor: 'tagged', persona: 'anonymous', protocolOp: '' },
              accessDecision: 'observed',
            },
          },
        },
        exchangeId,
      )
      assert.match(bumps.join(), /^surface\.prove_outcome\./)
    }
  }
  /** The names `kovo-board open` prints on `path`. */
  const open = (path = '/api/items'): string[] =>
    adapter
      .frontier()
      .map(item => renderFrontierItem(item, 'open').split('\t')[1]!)
      .filter(name => name.startsWith(`GET ${path}`))
      .map(name => name.replace(` @${origin}`, ''))
      .sort()
  /** One write with a body of a declared media type; returns its exchange id. */
  const post = async (path: string, type: string, body: string): Promise<string> => {
    const round = { kind: 'no_round', reason: 'test' } as const
    const headers = { 'content-type': type }
    const sent = { method: 'POST', url: `${origin}${path}`, headers, body, round }
    const res = await send('anonymous', sent)
    assert.equal(res.status, 200)
    return res.headers[EXCHANGE_ID_HEADER]!
  }
  return { adapter, ledger, factLog, servedIdParamsOf, get, post, prove, open }
}

const ALPHA = 'GET /api/items?alpha=:id'
const isAccessOpen = (r: { readonly outstandingProofFamilies: readonly string[] }): boolean =>
  r.outstandingProofFamilies.includes('authz')
const BETA = 'GET /api/items?beta=:id'
const BOTH = 'GET /api/items?alpha=:id&beta=:id'

describe('the open work of one route', () => {
  it('keeps two served-id parameters apart until each is proved', async () => {
    const s = run()
    await s.get('/api/catalog')
    await s.get(`/api/items?alpha=${FIRST}`)
    await s.get(`/api/items?beta=${SECOND}`)
    assert.deepEqual(s.open(), [ALPHA, BETA])
    await s.prove(`/api/items?alpha=${FIRST}`)
    assert.deepEqual(s.open(), [BETA], 'proving alpha closes alpha alone')
    const params = s.adapter
      .coverage()
      .open_operations.filter(r => r.pathTemplate === '/api/items' && isAccessOpen(r))
      .map(r => r.wireObservedServedIdParams)
    assert.deepEqual(params, [['beta']])
    await s.prove(`/api/items?beta=${SLUG}`)
    assert.deepEqual(s.open(), [], 'another served object in the same parameter is the same row')
  })

  it('has a row per combination, however many parameters and in whatever order', async () => {
    const s = run()
    await s.get('/api/catalog')
    await s.get(`/api/items?beta=${SECOND}&alpha=${FIRST}`)
    await s.get(`/api/items?alpha=${SECOND}&page=1&beta=${FIRST}`)
    await s.get(`/api/items?alpha=${FIRST}`)
    await s.get(`/api/items?gamma=${SLUG}&beta=${FIRST}&alpha=${SECOND}`)
    const three = 'GET /api/items?alpha=:id&beta=:id&gamma=:id'
    assert.deepEqual(s.open(), [ALPHA, BOTH, three])
    await s.prove(`/api/items?alpha=${FIRST}&beta=${SECOND}`)
    assert.deepEqual(s.open(), [ALPHA, BOTH, three], 'one round that names neither id covers one')
    await s.prove(
      `/api/items?alpha=${FIRST}&beta=${SECOND}`,
      `/api/items?alpha=${SLUG}&beta=${SECOND}`,
    )
    assert.deepEqual(s.open(), [ALPHA, three])
    await s.prove(`/api/items?alpha=${FIRST}`)
    assert.deepEqual(s.open(), [three])
  })

  it('never splits on a value the app served as no object id', async () => {
    const s = run()
    await s.get('/api/catalog')
    // `active` and `unlisted` were served, but not as an object's own id.
    for (const query of ['', '?filter=active', '?page=2', '?alpha=not-served', '?q=unlisted'])
      await s.get(`/api/items${query}`)
    assert.deepEqual(s.open(), ['GET /api/items'])
    await s.prove('/api/items?page=3')
    assert.deepEqual(s.open(), [])
  })

  it('reads an id as served only from an earlier answer', async () => {
    const s = run()
    await s.get('/api/late?alpha=late-object')
    assert.deepEqual(
      s.open('/api/late'),
      ['GET /api/late'],
      'its own answer is the first to show it',
    )
    await s.get('/api/late?alpha=late-object')
    assert.deepEqual(s.open('/api/late'), ['GET /api/late', 'GET /api/late?alpha=:id'])
  })

  it('reads a linked parameter as served on the first request, once its answer shows that id', async () => {
    const s = run()
    await s.get('/late-links')
    const linked = '/api/late?alpha=late-object&page=2'
    const first = await s.get(linked)
    assert.deepEqual(s.servedIdParamsOf(first), ['alpha'], 'the linked page number names no object')
    await s.get(linked)
    assert.deepEqual(s.open('/api/late'), ['GET /api/late?alpha=:id'], 'a replay is the same row')
  })

  it('is claimed by the name each row prints; a bare path never picks one of several', async () => {
    const s = run()
    await s.get('/api/catalog')
    await s.get(`/api/items?alpha=${FIRST}`)
    const claim = (text: string) => frontierItemNamed(s.adapter.frontier(), text)
    assert.equal(claim('GET /api/items').kind, 'found', 'the one open variant')
    await s.get(`/api/items?beta=${SECOND}`)
    for (const [name, params] of [
      [ALPHA, ['alpha']],
      [`${BETA} @${origin}`, ['beta']],
    ] as const) {
      const out = claim(name)
      assert.ok(out.kind === 'found' && out.item.kind === 'operation', name)
      assert.deepEqual(out.item.op.wireObservedServedIdParams, params)
    }
    assert.match(JSON.stringify(claim('GET /api/items')), /names several rows/)
    assert.match(JSON.stringify(claim('GET /api/items?gamma=:id')), /is no row of kovo-board open/)
  })

  it("never lends a readback's parameters to the browser's own request, which is stamped without a query", async () => {
    const { ledger, factLog, servedIdParamsOf, get } = run()
    await get('/api/catalog')
    const readback = await get(`/api/items?alpha=${FIRST}`)
    assert.deepEqual(servedIdParamsOf(readback), ['alpha'])
    const request = { origin, method: 'POST', path: '/api/email' }
    const navigatedTarget = { ...request, protocolOp: null, persona: null }
    const receipt = { exchangeIds: [readback], navigatedTarget }
    recordProveVerdict(
      { ledger, factLog, servedIdParamsOf, bump: () => {} },
      {
        ...({ confirmed: true, oracle: 'browser_csrf', round: 2 } as const),
        ...{ pathTemplate: '/api/email', probeMethod: 'POST' },
        receipt: { round1: receipt, round2: receipt },
      },
      readback,
    )
    const proved = ledger
      .snapshot()
      .operations.flatMap(o =>
        o.proofs.map(p => [o.identity.operation.template, p.wireObservedServedIdParams]),
      )
    assert.deepEqual(proved, [['/api/email', []]])
  })

  it('stays split when the run resumes from its checkpoint', async () => {
    const s = run()
    await s.get('/api/catalog')
    await s.get(`/api/items?beta=${SECOND}`)
    await s.prove(`/api/items?alpha=${FIRST}`)
    const saved = JSON.stringify(surfaceCheckpointOf(s.ledger.snapshot()))
    for (const id of [FIRST, SECOND]) assert.ok(!saved.includes(id), 'names only, never a value')
    const read = parseSurfaceCheckpoint(JSON.parse(saved))
    assert.ok(read.kind === 'loaded')
    const resumed = run()
    resumed.ledger.restore(read.surface)
    declareClosedSchema(resumed.ledger, origin, 'GET /api/items') // a resumed run reads its specs again
    assert.deepEqual(resumed.open(), [BETA])
  })
})

describe('an app that answers with pages and redirects', () => {
  const VIEW_ALPHA = 'GET /view?alpha=:id'
  const VIEW_BETA = 'GET /view?beta=:id'

  /** Two selectors of one HTML route stay two rows, and each proof closes its own. */
  async function assertSplit(s: ReturnType<typeof run>, first: string, second: string) {
    await s.get(`/view?alpha=${first}`)
    await s.get(`/view?beta=${second}`)
    assert.deepEqual(s.open('/view'), [VIEW_ALPHA, VIEW_BETA])
    await s.prove(`/view?alpha=${first}`)
    assert.deepEqual(s.open('/view'), [VIEW_BETA], 'proving alpha closes alpha alone')
    await s.prove(`/view?beta=${second}`)
    assert.deepEqual(s.open('/view'), [])
  }

  it('keeps two parameters apart when only a redirect Location served their ids', async () => {
    const s = run()
    await s.get('/go/first', 302)
    await s.get('/go/second', 302)
    await assertSplit(s, MOVED, MOVED_TOO)
  })

  it('keeps two parameters apart when only a link and a form action served their ids', async () => {
    const s = run()
    await s.get('/items')
    await assertSplit(s, LINKED, SUBMITTED)
  })

  it('reads a link through <base href>, and the path of a 2xx answer itself', async () => {
    const s = run()
    await s.get('/based')
    await s.get('/api/things/20846')
    await assertSplit(s, BASED, '20846')
  })

  it('never splits on an id another origin, a comment, a template or a refusal named', async () => {
    const s = run()
    await s.get('/go/away', 302)
    for (const page of ['/items', '/based-away']) await s.get(page)
    await s.get('/gone/77401', 404)
    const unserved = [FOREIGN, FOREIGN_TOO, FOREIGN_MOVED, '12345', ':id', '77401', '77402']
    for (const value of [...unserved, '2', 'active']) await s.get(`/view?alpha=${value}`)
    assert.deepEqual(s.open('/view'), ['GET /view'])
  })
})

describe('a request body that carries served ids', () => {
  const FORM = 'application/x-www-form-urlencoded'
  const JSON_TYPE = 'application/json; charset=utf-8'
  const openWrites = (s: ReturnType<typeof run>): string[] =>
    s.adapter
      .frontier()
      .map(item => renderFrontierItem(item, 'open').split('\t')[1]!)
      .filter(name => name.startsWith('POST /api/move'))
      .map(name => name.replace(` @${origin}`, ''))
      .sort()

  it('names the form field and the JSON path, one open row per distinct set', async () => {
    const s = run()
    await s.get('/api/catalog')
    const form = await s.post('/api/move', FORM, `item=${FIRST}&note=not-served&item=${SLUG}`)
    assert.deepEqual(s.servedIdParamsOf(form), ['item'])
    const body = { patch: { targetRef: FIRST, note: 'active' }, list: [{ to: Number(SECOND) }] }
    const json = await s.post('/api/move', JSON_TYPE, JSON.stringify(body))
    assert.deepEqual(s.servedIdParamsOf(json), ['list.to', 'patch.targetRef'])
    assert.deepEqual(openWrites(s), [
      'POST /api/move?item=:id',
      'POST /api/move?list.to=:id&patch.targetRef=:id',
    ])
  })

  /** What the reader names in one body sent after the catalog, straight off a fact log. */
  const namesIn = (
    rawRequestBody: string | null,
    requestHeaders: HostExchangeFactInput['requestHeaders'] = { 'Content-Type': JSON_TYPE },
    pathAndQuery = '/api/move',
  ): readonly string[] => {
    const log = new HostFactLog()
    const common = { origin: 'http://app.test', status: 200 }
    log.recordExchange({
      ...{ ...common, exchangeId: 'served', method: 'GET', pathAndQuery: '/api/catalog' },
      rawResponseBody: JSON.stringify(PAGES['/api/catalog']),
    })
    const sent = { exchangeId: 'sent', method: 'POST', pathAndQuery }
    log.recordExchange({ ...common, ...sent, requestHeaders, rawRequestBody })
    return servedIdParamsReader(log)('sent')
  }

  it('ignores every value the app served as no id, whatever its field is called', () => {
    assert.deepEqual(namesIn(JSON.stringify({ id: 'nope', userId: 'active', ok: true })), [])
    assert.deepEqual(namesIn('id=nope&userId=active', { 'content-type': FORM }), [])
    assert.deepEqual(namesIn(JSON.stringify({ text: `see ${FIRST}` })), [], 'exact values only')
    for (const none of [null, '', '{"item":', `"${FIRST}"`]) assert.deepEqual(namesIn(none), [])
  })

  it('reads the same set in any key order, beside the query, a list as one parameter', () => {
    const [a, b] = [{ x: FIRST }, { y: { z: [SLUG, FIRST] } }]
    for (const body of [
      { ...a, ...b },
      { ...b, ...a },
    ])
      assert.deepEqual(namesIn(JSON.stringify(body)), ['x', 'y.z'])
    const both = namesIn(JSON.stringify(b), undefined, `/api/move?alpha=${SECOND}`)
    assert.deepEqual(both, ['alpha', 'y.z'])
  })

  it('reads a form only where one is declared, and never a malformed one', () => {
    assert.deepEqual(namesIn(`item=${FIRST}`, { 'content-type': 'text/plain' }), [])
    assert.deepEqual(namesIn(`item=${FIRST}`, null), [], 'unrecorded headers declare no form')
    assert.deepEqual(namesIn(`item=${FIRST}&x=%zz`, { 'content-type': FORM }), [])
  })

  it('never lets a served id leave as a name, nor fails on a deeply nested body', () => {
    assert.deepEqual(namesIn(JSON.stringify({ rows: { [FIRST]: { parent: SLUG } } })), [
      'rows.:id.parent',
    ])
    const form = { 'content-type': FORM }
    const keyed = `items[${FIRST}][qty]=${SLUG}&filter[owner_id]=${FIRST}&items[]=${SLUG}`
    assert.deepEqual(namesIn(keyed, form), ['filter[owner_id]', 'items[:id][qty]', 'items[]'])
    const deep = `${'{"a":'.repeat(40)}${JSON.stringify(SLUG)}${'}'.repeat(40)}`
    assert.deepEqual(namesIn(deep), [Array(40).fill('a').join('.')])
  })
})

describe('the spelling of a row', () => {
  it('round-trips beside a declared branch, a protocol op and a name that needs encoding', () => {
    for (const op of ['GET /items', 'GET /items/new?source_id', 'POST /rpc#gql:query:item']) {
      const params = ['filter[owner]', 'x y']
      assert.deepEqual(spelledServedIdParamsOf(withServedIdParams(op, params)), params, op)
      assert.equal(withServedIdParams(op, []), op)
    }
    assert.equal(
      withServedIdParams('POST /rpc#gql:query:item', ['alpha']),
      'POST /rpc?alpha=:id#gql:query:item',
    )
  })

  it('takes object ids verbatim, and never a number the decode rounded', () => {
    const rounded = JSON.parse('{"id": 9007199254740993}')
    assert.deepEqual(servedObjectIdsOf([{ id: SLUG }, { nested: { uuid: 7 } }, rounded]), [
      SLUG,
      '7',
    ])
  })
})
