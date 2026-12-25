/**
 * R2-W3 (Rung 1, hermetic, `$0`, < 5s): the raw HTML affordance frontier and the raw captures beside it.
 *   (a) one row per operation: any form makes it `via: 'form'` with its fields, links stay raw and complete;
 *   (b) a `GET` a browser visit fetched is no longer unsent, and still owed an HTTP probe;
 *   (c) a served spec's `paramSlots` are published whoever saw the route first;
 *   (d) a second root spec is read although Phase-0 stopped at the first one, which is never re-emitted.
 */
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'

import { newRun } from '../src/domain.ts'
import { openBrowserScratchVisit } from '../src/server/boundary/browser/har-scratch-sink.ts'
import {
  runRuntimeDeclaredSpecDiscovery,
  type RuntimeSpecDiscoveryParams,
} from '../src/server/discovery/providers/runtime-spec-discovery.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import {
  HTML_AFFORDANCES_FILE,
  type HtmlAffordance,
} from '../src/server/engine/coding-swarm/html-affordance-indexer.ts'
import { phase0ServedSpecsOf } from '../src/server/engine/coding-swarm/phase0-served-spec-rows.ts'
import { writeRouteCoverage } from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import {
  RootFooterRows,
  UnprobedWriteRouteDeltas,
} from '../src/server/engine/coding-swarm/root-idle-surface.ts'
import type { UnsentHtmlAffordanceGap } from '../src/server/engine/coding-swarm/route-live-frontier.ts'
import type { SeamCodingSwarmRuntime } from '../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
import {
  OPENAPI_ROUTES_DOC,
  planeOpenapiRoutesOf,
} from '../src/server/engine/coding-swarm/seam-surface.ts'
import { mountSpecProbePortOf } from '../src/server/engine/coding-swarm/served-openapi-ops.ts'
import {
  SwarmRouteLedger,
  type WireAnomaly,
} from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import type { SwarmLlmPort } from '../src/server/engine/coding-swarm/worker-loop.ts'
import { Store } from '../src/server/store.ts'
import type { ProveExploreExchange } from '../src/server/verify/coding-prove/prove-explore.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const TARGET = 'http://app-a.test'

const tmp = (t: TestContext): string => {
  const dir = mkdtempSync(join(tmpdir(), 'r2-w3-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function harness(t: TestContext, target = TARGET) {
  const root = tmp(t)
  const scratchDir = join(root, 'scratch')
  mkdirSync(join(scratchDir, 'exchanges'), { recursive: true })
  const shared = { dir: join(root, 'shared'), containerDir: '/kovo-shared' }
  const counters: Record<string, number> = {}
  const posted: WireAnomaly[] = []
  const ledger = new SwarmRouteLedger({
    target,
    counter: (n, d = 1) => void (counters[n] = (counters[n] ?? 0) + d),
    personas: [{ id: 'alice', authenticated: true, tenant: 't1', role: 'member' }],
    onAnomaly: a => void posted.push(a),
  })
  let seq = 0
  const exchangeOf = (path: string, contentType: string, body: string): ProveExploreExchange => {
    const stem = `r${(seq += 1)}-e1`
    writeFileSync(join(scratchDir, 'exchanges', `${stem}.body`), body)
    return {
      ...{ exchangeId: stem, persona: 'alice', method: 'GET', path, status: 200 },
      ...{ bytes: body.length, preview: '', bodyDigest: stem, foreignCanaryHits: [] },
      archive: {
        artifact: `/kovo-scratch/exchanges/${stem}.body`,
        meta: `/kovo-scratch/exchanges/${stem}.meta.json`,
        ...{ contentType, bodyBytes: body.length, bodyDigest: stem, bodyTruncated: false },
      },
    }
  }
  const foldHtml = (exchanges: readonly ProveExploreExchange[] = []) =>
    ledger.foldHtmlAffordances({ exchanges, scratchDir, shared })
  const page = (path: string, html: string) => foldHtml([exchangeOf(path, 'text/html', html)])
  const servedSpec = (path: string, body: string) =>
    ledger.foldServedSpecs({
      exchanges: [exchangeOf(path, 'application/json', body)],
      ...{ exchangesDir: join(scratchDir, 'exchanges'), plane: shared.dir },
    })
  /** One closed browser visit of `url`, its frames also on the run's `wire-index.jsonl`. */
  const visit = (path: string, status: number, html: string) => {
    const v = openBrowserScratchVisit(
      { dir: join(scratchDir, 'browser'), containerDir: '/kovo-scratch/browser', shared },
      { scrub: s => s },
    )
    v.onFrame({
      ...{ method: 'GET', url: `${target}${path}`, origin: target, resourceType: 'document' },
      ...{ persona: 'alice', requestHeaders: {}, requestBody: null, requestBodyTruncated: false },
      ...{ status, mediaType: 'text/html', responseHeaders: {}, frameworkRpc: false },
      ...{ responseBody: html, responseBodyTruncated: false },
      capturedAt: '2026-01-01T00:00:00.000Z',
    })
    v.close([])
    ledger.foldRound({
      ...{ workerId: 'w1', roundId: `r${(seq += 1)}`, autoMatrix: [] },
      wireIndexFile: join(shared.dir, 'wire-index.jsonl'),
    })
    foldHtml()
  }
  const facts = () => ({ ...ledger.coverage(), untouchedDirs: [], thrashRoutes: [] })
  const unsent = (): UnsentHtmlAffordanceGap[] =>
    ledger.routeStrataGaps().filter(g => g.kind === 'unsent_html_affordance')
  const rows = new RootFooterRows()
  const footer = () =>
    rows.next({
      ...{ unassignedLeads: [], leadPacket: () => null, routes: facts(), counter: () => {} },
    })
  return { ledger, counters, posted, page, visit, servedSpec, facts, unsent, footer, shared }
}

describe('(a) F-06: a form is never shadowed by a link, and nothing is folded away', () => {
  test('link then form: via is upgraded, fields of every form are unioned', t => {
    const { page, unsent } = harness(t)
    page('/home', '<a href="/items?page=2">i</a>')
    assert.deepEqual(unsent(), [
      {
        ...{ kind: 'unsent_html_affordance', op: 'GET /items', via: 'link' },
        ...{ url: `${TARGET}/items`, queryNames: ['page'], fields: [], dispatchPairs: [] },
      },
    ])
    page('/find', '<form action="/items"><input name=q><input name=owner></form>')
    page('/more', '<form action="/items"><input name=q><input name=state></form>')
    page('/last', '<a href="/items?sort=x">i</a>')
    assert.deepEqual(unsent(), [
      {
        ...{ kind: 'unsent_html_affordance', op: 'GET /items', via: 'form' },
        ...{ url: `${TARGET}/items`, queryNames: ['page', 'sort'] },
        ...{ fields: ['q', 'owner', 'state'], dispatchPairs: [] },
      },
    ])
  })

  test('the footer names write forms with fields beside raw links, and a row again once it says more', t => {
    const { page, footer } = harness(t)
    page(
      '/home',
      `<a href="/posts/a-first-slug">a</a><a href="/posts/b-second-slug">b</a>
       <form method=post action="/items/7/share"><input name=to><input name=note></form>`,
    )
    assert.equal(
      footer(),
      `\nunsent_html_affordance: POST /items/:id/share via=form url=${TARGET}/items/7/share fields=to,note; ` +
        `GET /posts/a-first-slug via=link url=${TARGET}/posts/a-first-slug; ` +
        `GET /posts/b-second-slug via=link url=${TARGET}/posts/b-second-slug`,
    )
    assert.equal(footer(), '')
    page('/find', '<form action="/posts/a-first-slug"><input name=q></form>')
    assert.equal(
      footer(),
      `\nunsent_html_affordance: GET /posts/a-first-slug via=form url=${TARGET}/posts/a-first-slug fields=q`,
    )
    assert.equal(footer(), '')
  })

  test('the idle delta returns an upgraded row, never an unchanged one', t => {
    const { page, facts } = harness(t)
    const deltas = new UnprobedWriteRouteDeltas()
    const added = () =>
      deltas.nextFrontier(facts(), 'unsent_html_affordance').added.map(r => [r.op, r.via, r.fields])
    page('/home', '<a href="/items">i</a><a href="/teams">t</a>')
    assert.equal(added().length, 2)
    page('/find', '<form action="/items"><input name=q></form>')
    assert.deepEqual(added(), [['GET /items', 'form', ['q']]])
    assert.deepEqual(added(), [])
  })

  test('route-coverage.json and html-affordances.jsonl keep every row', t => {
    const { page, facts, shared } = harness(t)
    const slugs = Array.from({ length: 300 }, (_, i) => `/posts/entry-${'abc'[i % 3]}/part-x${i}y`)
    page('/home', slugs.map(s => `<a href="${s}">s</a>`).join(''))
    writeRouteCoverage({ hostDir: shared.dir, mountedAt: '/kovo-shared' }, facts())
    const read = (file: string) => readFileSync(join(shared.dir, file), 'utf8')
    const { routeStrataGaps } = JSON.parse(read('route-coverage.json')) as ReturnType<typeof facts>
    const lines = read(HTML_AFFORDANCES_FILE).trim().split('\n')
    const shown = new Set(lines.map(l => (JSON.parse(l) as HtmlAffordance).pathTemplate))
    const ops = routeStrataGaps.map(g => g.op)
    assert.deepEqual(
      ops,
      [...shown].map(p => `GET ${p}`),
    )
    assert.equal(ops.length, facts().routeStrataGaps.length)
    assert.equal(ops.length, slugs.length)
  })

  test('script-entry GET actions are shown as pairs on one unchanged operation key', t => {
    const { page, unsent, footer } = harness(t)
    page(
      '/home',
      `<a href="/index.php?r=users/list&page=2">u</a><a href="/index.php?r=audit/export">a</a>
       <a href="/items?tab=open">i</a>`,
    )
    assert.deepEqual(
      unsent().map(r => [r.op, r.dispatchPairs]),
      [
        ['GET /index.php', ['r=users/list', 'r=audit/export']],
        ['GET /items', []],
      ],
    )
    assert.match(footer(), /query=r,page dispatch=r=users\/list,r=audit\/export; GET \/items /)
  })
})

describe('(b) NA-03: a page the browser already fetched is not unsent', () => {
  test('a visit of /dashboard leaves only /settings, and /dashboard still owes an HTTP probe', t => {
    const { ledger, posted, visit, unsent } = harness(t)
    const nav = '<a href="/dashboard?tab=1">d</a><a href="/settings">s</a>'
    visit('/dashboard', 200, nav)
    assert.deepEqual(
      unsent().map(r => r.op),
      ['GET /settings'],
    )
    assert.deepEqual(ledger.probeCoverage().unprobedRoutes, ['GET /dashboard'])
    assert.deepEqual(
      posted.map(a => `${a.kind} ${a.pathTemplate}`),
      ['unexplored_template /dashboard'],
    )
    assert.equal(ledger.tally().wireSent, 0)
  })

  test('a failed visit, a write form on a visited page and an unvisited script action stay', t => {
    const { page, visit, unsent } = harness(t)
    visit('/broken', 500, '')
    visit('/profile', 200, '<form method=post><input name=email></form>')
    visit('/index.php?r=home', 200, '')
    page(
      '/nav',
      `<a href="/broken">b</a><a href="/profile">p</a>
       <a href="/index.php?r=home">h</a><a href="/index.php?r=audit">a</a>`,
    )
    assert.deepEqual(
      unsent().map(r => [r.op, r.fields, r.dispatchPairs]),
      [
        ['POST /profile', ['email'], []],
        ['GET /broken', [], []],
        ['GET /index.php', [], ['r=audit']],
      ],
    )
  })
})

const specOf = (title: string, paths: Record<string, unknown>): string =>
  JSON.stringify({ openapi: '3.0.3', info: { title, version: '1' }, paths })

const writeOp = (field: string) => ({
  requestBody: {
    content: {
      'application/json': {
        schema: { type: 'object', properties: { [field]: { type: 'string' } } },
      },
    },
  },
})

test('(c) F-08: a served spec publishes paramSlots after wire_index and html_form sightings', t => {
  const { ledger, page, visit, servedSpec, shared } = harness(t)
  visit('/reports', 200, '')
  page('/home', '<form method=post action="/items"><input name=title></form>')
  ledger.declareSource([{ method: 'PUT', pathTemplate: '/notes' }])
  ledger.seedDeclaredRoutes([{ method: 'POST', pathTemplate: '/declared' }])
  const query = { parameters: [{ name: 'from', in: 'query', schema: { type: 'string' } }] }
  const paths = {
    '/reports': { get: query },
    '/items': { post: writeOp('ownerId') },
    '/notes': { put: writeOp('body') },
    '/declared': { post: writeOp('x') },
  }
  servedSpec('/openapi.json', specOf('app-a', paths))
  const published = () =>
    planeOpenapiRoutesOf(shared.dir).map(r => [`${r.method} ${r.pathTemplate}`, r.paramSlots])
  const once = [
    ['GET /reports', [{ name: 'from', location: 'query' }]],
    ['POST /items', [{ name: 'ownerId', location: 'body' }]],
    ['PUT /notes', [{ name: 'body', location: 'body' }]],
  ]
  assert.deepEqual(published(), once, 'a declared row is already published')
  servedSpec('/v3/api-docs', specOf('app-a again', paths))
  assert.deepEqual(published(), once, 'a served row is published once')
})

/** A loopback target serving `served` (404 elsewhere). */
async function serve(t: TestContext, served: Readonly<Record<string, string>>): Promise<string> {
  const server = createServer((req, res) => {
    const body = served[req.url ?? '/']
    res.writeHead(body === undefined ? 404 : 200, { 'content-type': 'application/json' })
    res.end(body ?? '{}')
  })
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

/** One real Phase-0 runtime spec pass over loopback HTTP, recorded in a real `Store`. */
async function phase0(t: TestContext, origin: string) {
  const storage = new Store(tmp(t))
  t.after(() => storage.close())
  const project = storage.createProject({
    ...{ requestId: randomUUID(), name: 'two specs', environment: 'public' },
    seeds: ['https://app-a.example.test'],
  })
  const { id: runId } = storage.createRun(
    newRun.parse({ requestId: randomUUID(), projectId: project.id, goal: 'two specs' }),
  )
  const run = storage.run(runId)
  const worker = storage.makeWorker(run, 'threat_model', run.candidates[0], 'w', 'phase-0')
  const params = {
    ...{ storage, runId, scopeRevision: run.scopeRevision, tier: 1, budgetRequests: 0 },
    broker: {
      async executeHttp(req: { origin: string; pathAndQuery: string }) {
        const res = await fetch(`${req.origin}${req.pathAndQuery}`)
        const body = await res.text()
        return {
          ...{ status: res.status, respHeaders: Object.fromEntries(res.headers), body },
          ...{ bodyBytes: Buffer.byteLength(body), bodyTruncated: false },
          pathAndQuery: req.pathAndQuery,
        }
      },
    },
    grant: { canRead: (o: string) => o === origin },
    signal: AbortSignal.timeout(4_000),
    assignmentId: worker.id,
    onExchange: (ex: { pathAndQuery: string; status: number; body: string }) =>
      storage.recordExchange({
        ...{ runId, assignmentId: worker.id, scopeRevision: run.scopeRevision, origin },
        ...{ finalOrigin: origin, redirectOrigins: [], method: 'GET', durationMs: 1 },
        ...{ pathAndQuery: ex.pathAndQuery, status: ex.status, body: ex.body },
        ...{ mediaType: 'application/json', reqHeaders: {}, respHeaders: {} },
      }).id,
    requestTimeoutMs: 1_000,
    handoff: {
      ...{ liveOrigins: [origin], staticRowsByOrigin: {}, prepassRequestsUsed: 0 },
      observedPathsByOrigin: {},
    },
  } as unknown as RuntimeSpecDiscoveryParams
  await runRuntimeDeclaredSpecDiscovery(params)
  return { storage, runId }
}

describe('(d) F-10: every root spec is read, the Phase-0 one once', () => {
  const FIRST = specOf('public', { '/items': { get: {} } })
  const SECOND = specOf('internal', { '/audit': { delete: {} } })
  const SERVED = { '/openapi.json': FIRST, '/swagger.json': FIRST, '/v3/api-docs': SECOND }

  test('the root walk skips the Phase-0 document by digest and folds the second one', async t => {
    const origin = await serve(t, SERVED)
    const { storage, runId } = await phase0(t, origin)
    const { rows, primaryDigests } = phase0ServedSpecsOf(storage, runId, [origin])
    assert.deepEqual(
      rows.map(r => r.opKey),
      ['http:GET /items'],
      'Phase-0 stops at its first root document',
    )
    assert.deepEqual(primaryDigests, [createHash('sha256').update(FIRST).digest('hex')])
    const elsewhere = phase0ServedSpecsOf(storage, runId, ['http://127.0.0.1:9', origin])
    assert.deepEqual(
      elsewhere.primaryDigests,
      [],
      'a sibling origin document is not the target one',
    )

    const { ledger, counters, shared } = harness(t, origin)
    const send = async (_persona: string, req: { url: string }) => {
      const res = await fetch(req.url)
      const headers = Object.fromEntries(res.headers)
      return { status: res.status, headers, body: await res.text() }
    }
    const port = mountSpecProbePortOf(
      { broker: { send, factLogCount: () => 0 }, personas: [], authPaths: [] },
      new AbortController().signal,
    )
    ledger.openRootSpecProbe(primaryDigests)
    await ledger.probeMountSpecs(port, shared.dir)
    assert.deepEqual(
      planeOpenapiRoutesOf(shared.dir).map(r => [r.opKey, r.sourceFile]),
      [['http:DELETE /audit', `${origin}/v3/api-docs`]],
    )
    assert.equal(counters['route_ledger.served_spec_documents'], 1)
  })

  test('the engine opens the root although Phase-0 published a root spec', async t => {
    const target = await serve(t, SERVED)
    const rt = await createSeamScanRuntime({
      target,
      personas: { bob: { headers: { 'x-persona': 'bob' }, tenant: 't1', role: 'member' } },
      seedTemplates: [],
    })
    t.after(() => rt.dispose())
    let turns = 0
    let plane = ''
    const calls: readonly (readonly [string, object])[] = [
      ['bash', { command: `cat /kovo-shared/${OPENAPI_ROUTES_DOC}` }],
      ['finish_scan', { disposition: 'inconclusive', summary: 'done' }],
    ]
    const llm: SwarmLlmPort = {
      ...{ model: 'fixture', contextWindow: 200_000, calls: () => turns, spendUsd: () => 0 },
      complete: async req => {
        plane = req.messages.map(m => String(m.content ?? '')).join('\n')
        const [name, args] = calls[Math.min(turns, calls.length - 1)]!
        turns += 1
        const fn = { name, arguments: JSON.stringify(args) }
        return {
          text: '',
          toolCalls: [{ id: `c${turns}`, type: 'function' as const, function: fn }],
          ...{ finishReason: 'tool_calls', model: 'fixture' },
          usage: { inputTokens: 100, cachedInputTokens: 0, outputTokens: 10, costUsd: 0 },
        }
      },
    }
    const phase0SpecDigests = [createHash('sha256').update(FIRST).digest('hex')]
    const engineRt: SeamCodingSwarmRuntime = { ...rt, llm, phase0SpecDigests }
    await codingSwarmEngine.run(engineRt, { target: `${target}/`, budgetUsd: 50 })
    assert.ok(plane.includes('"opKey":"http:DELETE /audit"'), plane.slice(-2_000))
    assert.ok(
      !plane.includes('"opKey":"http:GET /items"'),
      'the Phase-0 document is not re-emitted',
    )
  })
})
