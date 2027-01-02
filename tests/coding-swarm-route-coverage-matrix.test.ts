/**
 * Raw route-coverage lists (Rung 1, hermetic, `$0`):
 *
 *   - the Root spills `/kovo-shared/route-coverage.json` atomically and appends the live route count + path to the
 *     `[host progress]` footer tail, never gating `finish_scan`;
 *   - `seedDeclaredRoutes` lists the plane's declared-spec `openapi-routes.jsonl` rows (`planeOpenapiRoutesOf`, file
 *     order) as `declared_spec` operations with zero `wire-index.jsonl` frames;
 *   - a declared route keeps its own path beside the mounted paths the wire answered.
 */
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, it } from 'node:test'

import type { ExploreScriptExchange } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  OPENAPI_ROUTES_DOC,
  type OpenapiRouteRow,
  planeOpenapiRoutesOf,
} from '../src/server/engine/coding-swarm/seam-surface.ts'
import {
  ROUTE_COVERAGE_FILE,
  type RouteCoverageFacts,
} from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import {
  RunSurfaceAdapter,
  type RunSurfaceAdapterOptions,
} from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { wasSent } from '../src/server/engine/coding-swarm/method-sibling-frontier.ts'
import { operationVariantsOf } from '../src/server/engine/coding-swarm/operation-variants.ts'
import { asPriorRun } from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import { tappedHop } from './helpers/route-hops.ts'
import { discoveredOps, liveRoutes } from './helpers/route-coverage.ts'
import {
  EMPTY_COVERAGE,
  emptySurfaceHost,
  EMPTY_TALLY,
  surfaceRow,
} from './helpers/root-surface-host.ts'
import { moneyLeft } from './helpers/main-part-money.ts'

const TARGET = 'http://127.0.0.1:9'
const NOW = 1_000_000
const dirs: string[] = []
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true })
})
const tmp = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'route-cov-'))
  dirs.push(d)
  return d
}

/** Owner and peer in two tenants, a lower role in the owner's tenant, an intermediate role in the peer's tenant. */
const PERSONAS: readonly RunSurfaceAdapterOptions['personas'][number][] = [
  { id: 'owner', authenticated: true },
  { id: 'peer', authenticated: true },
  { id: 'lower', authenticated: true },
  { id: 'mid', authenticated: true },
  { id: 'anon', authenticated: false },
]

let seq = 0
const ex = (
  persona: string,
  method: string,
  path: string,
  status: number,
): ExploreScriptExchange => ({
  exchangeId: `e${(seq += 1)}`,
  persona,
  method,
  path,
  status,
  bytes: 2,
  preview: '{}',
  bodyDigest: `sha256:${seq}`,
  universe: { kind: 'canonical' as const },
  foreignCanaryHits: [],
})

const specRow = (method: string, pathTemplate: string): OpenapiRouteRow => ({
  opKey: `${method} ${pathTemplate}`,
  method,
  pathTemplate,
  sourceFile: 'openapi.yaml',
  line: 1,
  security: { kind: 'undeclared' },
  paramSlots: [],
  paramRead: 'whole',
})

describe('RunSurfaceAdapter declared-spec seeding', () => {
  it('lists the plane openapi-routes.jsonl rows as discovered with zero wire-index frames', () => {
    const counts = new Map<string, number>()
    const ledger = new RunSurfaceAdapter({
      ledger: new RunSurfaceLedger(),
      target: TARGET,
      counter: (n, d = 1) => void counts.set(n, (counts.get(n) ?? 0) + d),
      personas: PERSONAS,
      onAnomaly: () => assert.fail('a seeded declared route is raw telemetry, never a lead'),
    })
    const plane = tmp()
    // The browser never captured a frame: the run's wire-index.jsonl does not exist.
    ledger.foldWireIndex(join(plane, 'wire-index.jsonl'))
    assert.deepEqual(discoveredOps(ledger), [])
    assert.deepEqual(planeOpenapiRoutesOf(plane), [], 'no published doc: nothing to seed')
    const rows = [
      specRow('delete', '/api/docs/{docId}'),
      specRow('POST', '/api/docs/'),
      specRow('get', '/api/docs'),
      specRow('GET', '/api/docs/{docId}'),
    ]
    writeFileSync(join(plane, OPENAPI_ROUTES_DOC), rows.map(r => `${JSON.stringify(r)}\n`).join(''))
    assert.deepEqual(planeOpenapiRoutesOf(plane), rows, 'the published rows read back verbatim')
    ledger.seedDeclaredRoutes(planeOpenapiRoutesOf(plane))
    assert.deepEqual(discoveredOps(ledger), [
      'DELETE /api/docs/:id',
      'POST /api/docs',
      'GET /api/docs',
      'GET /api/docs/:id',
    ])
    assert.equal(counts.get('route_ledger.declared_routes_seeded'), 4)
  })

  it('a mounted probe leaves every declared path alone', () => {
    const ledger = new RunSurfaceAdapter({
      ledger: new RunSurfaceLedger(),
      target: TARGET,
      counter: () => {},
      personas: PERSONAS,
      onAnomaly: () => {},
    })
    ledger.seedDeclaredRoutes([
      specRow('GET', '/api/v1/items/:id'),
      specRow('GET', '/users/{userId}'),
      specRow('GET', '/admin/users/{userId}'),
      specRow('GET', '/{slug}'),
    ])
    void ledger.foldExplore({
      workerId: 'w1',
      roundId: 'r1',
      exchanges: [
        ex('owner', 'GET', '/app-context/api/v1/items/42', 200),
        ex('owner', 'GET', '/admin/users/7', 200),
        ex('owner', 'GET', '/app-context/9', 200),
      ],
      personaCount: 5,
      plane: tmp(),
    })
    assert.deepEqual(discoveredOps(ledger), [
      'GET /api/v1/items/:id',
      'GET /users/:id',
      'GET /admin/users/:id',
      'GET /:id',
    ])
    assert.deepEqual(
      liveRoutes(ledger).map(r => r.op),
      ['GET /admin/users/:id', 'GET /app-context/api/v1/items/:id', 'GET /app-context/:id'],
    )
  })
})

function rootOf(routes: RouteCoverageFacts) {
  const counters: string[] = []
  const host: RootOrchestrationHost = {
    launch: () => {},
    isRunning: () => false,
    stopWorker: () => 'not_running',
    activeChildren: () => 0,
    uncollectedReports: () => 0,
    provesRun: () => ({ authz: 0, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    proveRejects: () => ({
      split: {
        policySealed: 0,
        notApplicable: 0,
        noRound: 0,
        hostUnarmed: 0,
        kernelOpen: 0,
        transient: 0,
      },
    }),
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    ...emptySurfaceHost(),
    anchoredDirs: () => routes.anchoredDirs,
    liveSourceDirs: () => ({ kind: 'listed', dirs: new Set(['lib/', 'src/admin/']) }),
    surfaceTally: () => ({ ...EMPTY_TALLY, wireSent: 1, live: 1 }),
    routeCoverage: () => routes,
    spendUsd: () => 0.25,
    mainPartMoney: () => moneyLeft(2, 0.25),
    elapsedSec: () => 30,
    counter: name => void counters.push(name),
  }
  const root = new RootOrchestrator({
    cfg: { budgetUsd: 2, deadlineMs: NOW + 600_000, concurrencyTopology: { explicitOverride: 3 } },
    board: new SwarmBoard(),
    host,
    rootId: 'root',
    hostMemory: () => ({ memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 }),
    leadPacket: () => null,
    now: () => NOW,
  })
  return { root, counters }
}

const FACTS: RouteCoverageFacts = {
  ...EMPTY_COVERAGE,
  operations: [surfaceRow('GET /api/docs/:id', { state: 'acted', liveExemplar: '/api/docs/7' })],
  anchoredDirs: ['lib/', 'src/admin/'],
  unvisitedDirs: [],
}

describe('the unsent lists of the tally', () => {
  const FILE = 'src/routes/items.ts'

  function surface(ledger = new RunSurfaceLedger()) {
    const adapter = new RunSurfaceAdapter({
      ...{ ledger, target: TARGET, personas: PERSONAS },
      ...{ counter: () => {}, onAnomaly: () => {} },
    })
    const partsOf = (op: string) => {
      const [method = '', path = ''] = op.split(' ')
      return { origin: TARGET, method, path }
    }
    let sent = 0
    return {
      ...{ adapter, ledger },
      discover: (op: string) =>
        ledger.recordDiscovery({ source: 'source_attested', ...partsOf(op) }),
      handle: (op: string, line: number) =>
        ledger.recordSourceHandler(partsOf(op), `${FILE}:${line}`, ''),
      send: (op: string, status: number) => {
        const { method, path } = partsOf(op)
        const exchangeId = `h${(sent += 1)}`
        const url = `${TARGET}${path}`
        adapter.recordHop(tappedHop({ url, method, persona: 'owner', status, exchangeId }))
      },
      unsent: () => {
        const { unsentMutating, unsentSourceReads } = adapter.tally().siblings
        return [...unsentMutating, ...unsentSourceReads]
      },
      open: () => adapter.tally().open.map(r => `${r.method} ${r.pathTemplate}`),
    }
  }

  it('name the acted siblings of a handler file, and a route the open list owes no proof family', () => {
    const s = surface()
    for (const op of ['POST /items', 'DELETE /items/:id']) s.discover(op)
    for (const [i, op] of ['POST /items', 'DELETE /items/:id', 'PUT /items/bulk'].entries())
      s.handle(op, i + 1)
    s.send('POST /items', 201)
    assert.deepEqual(
      s.unsent().map(r => [r.op, r.handlerFileSiblingsActed]),
      [
        ['DELETE /items/:id', ['POST /items']],
        ['PUT /items/bulk', ['POST /items']],
      ],
    )
    assert.ok(!s.open().includes('PUT /items/bulk'), 'nothing discovered it, so no family is owed')
  })

  it('count what only a resumed run sent as unsent, as its variants do, until this run sends it', () => {
    const before = surface()
    before.discover('DELETE /items/:id')
    before.discover('GET /items')
    before.send('DELETE /items/7', 204)
    before.send('GET /items', 200)
    before.send('POST /guess', 200) // only the earlier run ever named it
    const s = surface()
    s.ledger.restore(asPriorRun(before.ledger.snapshot()))
    const agree = () => {
      for (const o of s.ledger.snapshot().operations) {
        const hasFacts = operationVariantsOf(o, [o], () => true).some(
          v => v.answers.length + v.proofs.length > 0,
        )
        assert.equal(wasSent(o), hasFacts, o.identity.operation.key)
      }
    }
    agree()
    const names = () => s.unsent().map(r => r.op)
    assert.deepEqual(names(), ['DELETE /items/:id', 'GET /items'])
    assert.deepEqual([...s.open()].sort(), [...names()].sort(), 'both lists name the same work')
    assert.deepEqual(s.adapter.tally().siblings.getOnlyPaths, [], 'this run sent no GET')

    s.send('GET /items', 403)
    agree()
    assert.deepEqual(names(), ['DELETE /items/:id'])
    const coverage = s.adapter.coverage()
    assert.deepEqual(
      coverage.get_only_paths.map(p => [p.path, p.statuses]),
      [['/items', [403]]],
    )
    assert.equal(
      coverage.operations.find(o => o.op === 'GET /items')?.state,
      'probed_unserved',
      'the 2xx of the earlier run is no act of this one',
    )
  })

  it('clean twin: a later session of the same run keeps what it sent', () => {
    const before = surface()
    before.discover('DELETE /items/:id')
    before.send('DELETE /items/7', 204)
    const s = surface()
    s.ledger.restore(before.ledger.snapshot())
    assert.deepEqual(s.unsent(), [])
  })
})

describe('Root route-coverage spill and footer', () => {
  it('spills route-coverage.json atomically and appends the raw counts + path to the footer tail', async () => {
    const { root, counters } = rootOf(FACTS)
    root.spillRouteCoverage()
    assert.equal(
      counters.at(-1),
      'root.route_coverage.plane_unbound',
      'an unbound plane is counted',
    )
    const before = root.hostFacts()
    assert.match(
      before,
      / anchored_dirs=2\/2 route_ledger=0d\/1s unsent_operations=0 live_routes=1 verbs_sent\([^)]*\) declared_spec_ops=0$/,
      'no path cited before a spill',
    )
    const hostDir = tmp()
    root.bindSharedPlane({ hostDir, mountedAt: '/kovo-shared' })
    await root.flushRouteCoverage()
    assert.deepEqual(JSON.parse(readFileSync(join(hostDir, ROUTE_COVERAGE_FILE), 'utf8')), FACTS)
    assert.deepEqual(
      readdirSync(hostDir),
      [ROUTE_COVERAGE_FILE],
      'atomic write leaves no temp file',
    )
    const footer = root.hostFacts()
    assert.ok(footer.startsWith(before), 'append-only footer tail')
    assert.equal(footer.slice(before.length), ' route_coverage=/kovo-shared/route-coverage.json')
  })

  it('finish_scan spills route-coverage.json and is never held by its facts', async () => {
    const { root } = rootOf(FACTS)
    const hostDir = tmp()
    root.bindSharedPlane({ hostDir, mountedAt: '/kovo-shared' })
    const out = await root.dispatch({
      id: 'c-finish',
      type: 'function',
      function: {
        name: 'finish_scan',
        arguments: JSON.stringify({ disposition: 'inconclusive', summary: 'covered' }),
      },
    })
    assert.equal(out.kind, 'finished')
    assert.deepEqual(JSON.parse(readFileSync(join(hostDir, ROUTE_COVERAGE_FILE), 'utf8')), FACTS)
    const finish = JSON.parse(readFileSync(join(hostDir, 'finish-facts.json'), 'utf8'))
    assert.equal(finish.footer.routeCoverageFile, '/kovo-shared/route-coverage.json')
  })
})
