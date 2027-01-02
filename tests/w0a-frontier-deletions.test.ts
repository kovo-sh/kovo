import { NO_PROVES } from './helpers/root-surface-host.ts'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import {
  frontierItemNamed,
  renderFrontierItem,
} from '../src/server/engine/coding-swarm/board-frontier.ts'
import { renderRouteLedgerDiff } from '../src/server/engine/coding-swarm/kovo-run-diff.ts'
import { renderWorkerEvents } from '../src/server/engine/coding-swarm/root-session.ts'
import { rootOpenWorkOf } from '../src/server/engine/coding-swarm/root-open-work-lines.ts'
import { rootFrontierOf } from '../src/server/engine/coding-swarm/root-surface-facts.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import type { WireAnomaly } from '../src/server/engine/coding-swarm/seam-surface-anomaly.ts'
import { renderOpenWorkCounts } from '../src/server/engine/coding-swarm/surface-rows.ts'
import { routeHopOf } from '../src/server/engine/coding-swarm/swarm-hop-tap.ts'
import { closingVerdictOf } from './helpers/closing-verdict.ts'
import { declareClosedSchema } from './helpers/closed-schema.ts'
import { rootCaller } from './helpers/route-hops.ts'

const SHIPMENTS = '/api/shipments'
const CONFIRM = '/api/auth/2fa/confirm'
const ITEM = '/api/items/42'
const ADMIN = '/admin/list'
const BACKGROUND = Array.from(
  { length: 120 },
  (_, i) => `/background/${String.fromCharCode(97 + Math.floor(i / 26), 97 + (i % 26))}`,
)
const PERSONAS = [
  { id: 'owner', authenticated: true },
  { id: 'member', authenticated: true },
  { id: 'anonymous', authenticated: false },
]
const COVERAGE_FILE = '/kovo-shared/route-coverage.json'
const COVERAGE = `route_coverage=${COVERAGE_FILE}`
const FAMILIES = '(input_execution,header_contract)'

async function fixture(t: TestContext, clean: boolean) {
  const server = createServer((req, res) => {
    switch (`${req.method} ${req.url}`) {
      case `POST ${SHIPMENTS}`:
        res.writeHead(!clean && req.headers['x-fixture-persona'] === 'owner' ? 201 : 403).end()
        return
      case `POST ${CONFIRM}`:
        res.writeHead(clean ? 403 : 201).end()
        return
      case `PUT ${ITEM}`:
        res
          .writeHead(
            200,
            clean
              ? {
                  'content-disposition': 'attachment; filename="fixture.txt"',
                  'content-security-policy': "default-src 'none'; sandbox",
                }
              : {},
          )
          .end('fixture')
        return
      case `GET ${ADMIN}`:
        res.writeHead(403).end()
        return
      default:
        res.writeHead(req.url?.startsWith('/background/') ? 200 : 404).end()
    }
  })
  server.listen(0, '127.0.0.1')
  t.after(
    () =>
      new Promise<void>((resolve, reject) => {
        server.close(err => (err ? reject(err) : resolve()))
        server.closeAllConnections()
      }),
  )
  await once(server, 'listening')
  const address = server.address()
  assert.ok(address && typeof address === 'object')
  const target = `http://127.0.0.1:${address.port}`
  const plane = mkdtempSync(join(tmpdir(), 'kovo-w0a-'))
  t.after(() => rmSync(plane, { recursive: true, force: true }))
  const ledger = new RunSurfaceLedger()
  const anomalies: WireAnomaly[] = []
  const adapter = new RunSurfaceAdapter({
    target,
    ledger,
    personas: PERSONAS,
    counter: () => {},
    onAnomaly: a => anomalies.push(a),
  })
  adapter.declareSource([{ method: 'GET', pathTemplate: ADMIN }])

  let seq = 0
  const exercise = async (method: string, path: string, persona: string) => {
    const url = `${target}${path}`
    const response = await fetch(url, { method, headers: { 'x-fixture-persona': persona } })
    const responseBody = await response.text()
    const exchangeId = `x${++seq}`
    const roundId = `r${seq}`
    const { status } = response
    const hop = routeHopOf(
      {
        requestAuth: 'unattested',
        anonymousCarriers: persona === 'anonymous' ? { kind: 'bare' } : null,
        persona,
        status,
        exchangeId,
        responseBody,
        proveHop: true,
        pageUrl: url,
        req: {
          method,
          url,
          round: { kind: 'no_round', reason: 'test' },
          caller: rootCaller('w1'),
          routeStamp: { round: 0, wireRoute: path },
        },
        responseHeaders: Object.fromEntries(response.headers),
        operationKeyOf: () => null,
        servedIdParamsOf: () => [],
      },
      () => {},
    )
    assert.ok(hop)
    adapter.recordHop(hop)
    const delta = adapter.foldExplore({
      plane,
      workerId: 'w1',
      roundId,
      personaCount: PERSONAS.length,
      exchanges: [
        {
          method,
          path,
          persona,
          status,
          exchangeId,
          universe: { kind: 'canonical' as const },
          foreignCanaryHits: [],
          preview: responseBody,
          bytes: Buffer.byteLength(responseBody),
          bodyDigest: `sha256:${createHash('sha256').update(responseBody).digest('hex')}`,
        },
      ],
    })
    return { response, delta }
  }
  let prior: ReturnType<typeof rootFrontierOf> | null = null
  let batch = 0
  const push = () => {
    const frontier = rootFrontierOf(adapter.tally())
    const text = renderWorkerEvents(
      {
        frontier,
        routeCoverageFile: COVERAGE_FILE,
        batchId: `e${++batch}`,
        reports: [],
        quietWorkers: [],
        workers: [],
        openLeads: [],
        heldLeads: [],
      },
      prior,
    )
    prior = frontier
    return text
  }
  const unsentReads = () => [
    ...rootOpenWorkOf(adapter.tally(), [], [], NO_PROVES).unsent_source_reads.keys(),
  ]
  return { adapter, anomalies, exercise, ledger, push, target, unsentReads }
}

test('served twin reports only frontier changes and shows raw facts for untouched work', async t => {
  const { adapter, anomalies, exercise, push, unsentReads } = await fixture(t, false)
  for (const path of BACKGROUND) await exercise('GET', path, 'anonymous')
  const initial = push()
  assert.equal(rootFrontierOf(adapter.tally()).unprovedServedReads.length, BACKGROUND.length)
  assert.ok(initial.includes(`GET ${BACKGROUND.at(-1)}`))
  assert.equal(push(), `[worker events e2] reports=0 running=0\n${COVERAGE}`)

  await exercise('POST', SHIPMENTS, 'owner')
  const found = frontierItemNamed(adapter.frontier(), `POST ${SHIPMENTS}`)
  assert.equal(found.kind, 'found')
  assert.ok(
    renderFrontierItem(found.item, { kind: 'open' })
      .split('\t')
      .includes('untestedPersonas=member,anonymous'),
  )
  const { delta } = await exercise('POST', CONFIRM, 'anonymous')
  assert.deepEqual(
    delta.facts.map(({ kind, route, sightings }) => ({
      kind,
      route,
      answers: sightings.map(({ persona, status }) => [persona, status]),
    })),
    [{ kind: 'anon_2xx_write', route: `POST ${CONFIRM}`, answers: [['anonymous', 201]] }],
  )
  assert.match(renderRouteLedgerDiff(delta) ?? '', /anon_2xx_write \(anonymous 201 w1:r\d+\)/)
  assert.deepEqual(anomalies, [])

  await exercise('PUT', ITEM, 'owner')
  const tally = adapter.tally()
  const item = tally.open.find(row => row.method === 'PUT' && row.pathTemplate === '/api/items/:id')
  assert.equal(item?.proveAttempts, 0)
  assert.deepEqual(item.params, {
    kind: 'undeclared',
    sentCount: 0,
    unreadRequests: 0,
    triedInputOracles: [],
  })
  const changed = push()
  assert.deepEqual(changed.split('\n'), [
    '[worker events e3] reports=0 running=0',
    `frontier_added ${JSON.stringify({
      untriedServedWrites: [`POST ${SHIPMENTS}`, `POST ${CONFIRM}`, 'PUT /api/items/:id'],
      untriedFamilyWrites: [
        `POST ${SHIPMENTS} ${FAMILIES}`,
        `POST ${CONFIRM} ${FAMILIES}`,
        `PUT /api/items/:id ${FAMILIES}`,
      ],
      unprovedNonAuthzOps: [
        `POST ${SHIPMENTS} ${FAMILIES}`,
        `POST ${CONFIRM} ${FAMILIES}`,
        `PUT /api/items/:id ${FAMILIES}`,
      ],
    })}`,
    COVERAGE,
  ])
  assert.match(
    renderOpenWorkCounts({ ...tally.openWork, openLeadsCount: 0 }) ?? '',
    /\bunsent_source_reads=1\b/,
  )
  assert.deepEqual(unsentReads(), [`GET ${ADMIN}`])
  await exercise('GET', ADMIN, 'member')
  assert.deepEqual(unsentReads(), [])
  const refused = `GET ${ADMIN} (answered=member:403 untested=anonymous,owner)`
  assert.deepEqual(push().split('\n'), [
    '[worker events e4] reports=0 running=0',
    `frontier_added ${JSON.stringify({ probedUnservedOps: [refused] })}`,
    COVERAGE,
  ])
})

test('clean twin reports refusals and attachment headers as coverage and clears exercised work', async t => {
  const { adapter, anomalies, exercise, ledger, target, unsentReads } = await fixture(t, true)
  for (const path of BACKGROUND)
    assert.deepEqual((await exercise('GET', path, 'anonymous')).delta.facts, [])
  assert.deepEqual(unsentReads(), ['GET /admin/list'])
  const backgroundWork = rootFrontierOf(adapter.tally()).unprovedNonAuthzOps
  for (const { id } of PERSONAS) {
    const { response, delta } = await exercise('POST', SHIPMENTS, id)
    assert.equal(response.status, 403)
    assert.deepEqual(delta.facts, [])
  }
  const shipments = frontierItemNamed(adapter.frontier(), `POST ${SHIPMENTS}`)
  assert.equal(shipments.kind, 'found')
  assert.doesNotMatch(renderFrontierItem(shipments.item, { kind: 'open' }), /untestedPersonas=/)
  const confirm = await exercise('POST', CONFIRM, 'anonymous')
  assert.equal(confirm.response.status, 403)
  assert.deepEqual(confirm.delta.facts, [])
  const upload = await exercise('PUT', ITEM, 'owner')
  assert.equal(upload.response.status, 200)
  assert.match(upload.response.headers.get('content-disposition') ?? '', /^attachment;/)
  assert.equal(
    upload.response.headers.get('content-security-policy'),
    "default-src 'none'; sandbox",
  )
  assert.deepEqual(upload.delta.facts, [])
  assert.equal((await exercise('GET', ADMIN, 'member')).response.status, 403)

  const frontier = rootFrontierOf(adapter.tally())
  assert.deepEqual(frontier.unprovedNonAuthzOps, [
    ...backgroundWork,
    `PUT /api/items/:id ${FAMILIES}`,
  ])
  assert.deepEqual(unsentReads(), [])
  assert.doesNotMatch(
    renderOpenWorkCounts({ ...adapter.tally().openWork, openLeadsCount: 0 }) ?? '',
    /unsent_source_reads/,
  )
  assert.deepEqual(anomalies, [])

  declareClosedSchema(ledger, target, `PUT ${ITEM}`)
  for (const oracle of ['xss_stored', 'header_contract']) {
    const result = ledger.recordProve({
      origin: target,
      method: 'PUT',
      path: ITEM,
      oracle,
      persona: 'owner',
      attestedOwners: [],
      wireObservedServedIdParams: [],
      ...closingVerdictOf(oracle),
    })
    assert.equal(result.kind, 'recorded')
  }
  assert.deepEqual(rootFrontierOf(adapter.tally()).unprovedNonAuthzOps, backgroundWork)
})
