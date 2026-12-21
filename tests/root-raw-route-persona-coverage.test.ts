/**
 * PULSE2B3-P0 S3 Rung-1 gate (< 5s, `$0`): raw `(route x persona-stratum)` probe coverage for the Root.
 *
 *   - `SwarmRouteLedger.probeCoverage()`: a browser-discovered `METHOD /template` no explore round sent and no prove
 *     named is `unprobedRoutes`; an explored route whose every sighting answered `404` is `notFoundOnlyRoutes` with
 *     the persona strata that sent it;
 *   - `ProveThrashTally`: operations settled non-confirmed more than once (never confirmed), most attempts first;
 *   - the Root footer appends `unprobed_routes` / `notfound_only_routes` / `prove_thrash_max` (elided at zero) beside
 *     the `left=... / <sec>s` runway, `wait_for_workers` idle facts carry the full lists and `remainingWallSec`;
 *   - `finish_scan` is accepted on the first call with every list open (zero forced continue, zero turn/phase gate).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, it } from 'node:test'

import type { ExploreScriptExchange } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { proveDispositionOf } from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import type { RouteCoverageFacts } from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import {
  RootOrchestrator,
  type RootIdleSurfaceFacts,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import {
  emptyConfirmedBySeverity,
  proofProximityFactsOf,
  proofProximityRadar,
  type ProofProximityFacts,
} from '../src/server/engine/coding-swarm/proof-proximity.ts'
import { ProveThrashTally } from '../src/server/engine/coding-swarm/root-route-probe-coverage.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import {
  SwarmRouteLedger,
  type LedgerPersona,
} from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'

const TARGET = 'http://127.0.0.1:9'
const NOW = 1_000_000
const dirs: string[] = []
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true })
})
const tmp = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'route-probe-cov-'))
  dirs.push(d)
  return d
}

const PERSONAS: readonly LedgerPersona[] = [
  { id: 'owner', authenticated: true, tenant: 't1', role: 'r-high' },
  { id: 'peer', authenticated: true, tenant: 't2', role: 'r-high' },
  { id: 'anon', authenticated: false, tenant: null, role: null },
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
  foreignCanaryHits: [],
})

const reject = (opId: string, oracle = 'cross_tenant_read') =>
  proveDispositionOf({ oracle, opId }, { confirmed: false, reasonCode: 'enforced_control' })
const gap = (opId: string, oracle = 'cross_tenant_read') =>
  proveDispositionOf({ oracle, opId }, { confirmed: false, reasonCode: 'no_differential' })
const confirm = (opId: string, oracle = 'cross_tenant_read') =>
  proveDispositionOf({ oracle, opId }, { confirmed: true, receiptId: 'rc' })

describe('SwarmRouteLedger.probeCoverage: unprobed and 404-only (route x persona-stratum) facts', () => {
  it('lists discovered-but-never-probed templates and 404-only routes with their strata', () => {
    const ledger = new SwarmRouteLedger({
      target: TARGET,
      counter: () => {},
      personas: PERSONAS,
      onAnomaly: () => {},
    })
    const plane = tmp()
    const wireIndexFile = join(plane, 'wire-index.jsonl')
    const frame = (method: string, url: string, line: number) =>
      JSON.stringify({ method, url, persona: 'owner', status: 200, visit: 'v1', line })
    writeFileSync(
      wireIndexFile,
      `${[
        frame('GET', '/api/alpha/7', 1),
        frame('GET', '/api/beta', 2),
        frame('POST', '/api/gamma', 3),
      ].join('\n')}\n`,
    )
    ledger.foldExplore({
      workerId: 'w1',
      roundId: 'r1',
      personaCount: 3,
      plane,
      exchanges: [
        ex('owner', 'GET', '/api/beta', 200),
        ex('owner', 'GET', '/api/delta/1', 404),
        ex('peer', 'GET', '/api/delta/2', 404),
        ex('anon', 'GET', '/api/eps', 404),
        ex('owner', 'GET', '/api/eps', 200),
      ],
    })
    ledger.foldRound({ workerId: 'w1', roundId: 'r1', autoMatrix: [], wireIndexFile })
    ledger.settleProve(gap('POST /api/gamma')) // any prove names the route: probed, whatever its verdict

    const cov = ledger.probeCoverage()
    assert.deepEqual(cov.unprobedRoutes, ['GET /api/alpha/:id'])
    assert.deepEqual(cov.notFoundOnlyRoutes, [
      { op: 'GET /api/delta/:id', strata: ['tenant=t1,role=r-high', 'tenant=t2,role=r-high'] },
    ])
    assert.deepEqual(
      ledger.coverage().unprobedRoutes,
      cov.unprobedRoutes,
      'coverage() carries the probe lists into route-coverage.json',
    )

    ledger.foldExplore({
      workerId: 'w2',
      roundId: 'r2',
      personaCount: 3,
      plane,
      exchanges: [ex('peer', 'GET', '/api/alpha/9', 403), ex('anon', 'GET', '/api/delta/3', 401)],
    })
    const after = ledger.probeCoverage()
    assert.deepEqual(after.unprobedRoutes, [], 'an explore send probes the discovered template')
    assert.deepEqual(after.notFoundOnlyRoutes, [], 'a non-404 sighting clears 404-only')
  })
})

describe('ProveThrashTally: repeated non-confirming prove attempts per operation', () => {
  it('ranks never-confirmed operations settled non-confirmed more than once', () => {
    const t = new ProveThrashTally()
    for (let i = 0; i < 3; i += 1) t.settle(reject('GET /api/x/1', 'idor'))
    t.settle(gap('GET /api/once'))
    t.settle(gap('PATCH /api/w/1'))
    t.settle(reject('PATCH /api/w/2'))
    t.settle(gap('GET /api/z'))
    t.settle(gap('GET /api/z'))
    t.settle(confirm('GET /api/z'))
    t.settle(proveDispositionOf({ oracle: 'idor' }, { confirmed: false, reasonCode: 'x' }))
    assert.deepEqual(t.routes(), [
      { op: 'GET /api/x/:id idor', nonConfirming: 3 },
      { op: 'PATCH /api/w/:id cross_tenant_read', nonConfirming: 2 },
    ])
  })
})

function rootOf(routes: RouteCoverageFacts) {
  const counters: string[] = []
  const idle: (RootIdleSurfaceFacts | null)[] = []
  const host: RootOrchestrationHost = {
    launch: () => assert.fail('no launch expected'),
    isRunning: () => false,
    stopWorker: () => 'not_running',
    activeChildren: () => 0,
    uncollectedReports: () => 0,
    activeWorkerFacts: () => [],
    waitForWorkers: async (_waitSec, idleSurface) => {
      const surface = idleSurface()
      idle.push(surface)
      return { text: JSON.stringify({ idleSurface: surface }), reports: 0, openLeads: 0 }
    },
    provesRun: () => ({ authz: 5, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    proveRejects: () => ({
      split: { notApplicable: 0, gap: 0, transient: 0 },
      lastByWorker: new Map(),
    }),
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    openFrontier: () => ({ tier0Open: [] }),
    sourceModulesProgress: () => ({ inspected: 0, total: 0, dirsTouched: 0, dirsTotal: 0 }),
    unprobedRouteFamilies: () => [],
    routeCoverage: () => routes,
    spendUsd: () => 0.5,
    elapsedSec: () => 100,
    counter: name => void counters.push(name),
  }
  const root = new RootOrchestrator({
    cfg: { budgetUsd: 2, deadlineMs: NOW + 480_000, concurrencyTopology: { explicitOverride: 3 } },
    board: new SwarmBoard(() => {}),
    host,
    rootId: 'root',
    now: () => NOW,
  })
  const call = (name: string, args: object) =>
    root.dispatch({
      id: name,
      type: 'function',
      function: { name, arguments: JSON.stringify(args) },
    })
  return { root, counters, idle, call }
}

const OPEN: RouteCoverageFacts = {
  unprovedLive2xxOps: [],
  routeStrataGaps: [],
  untouchedDirs: [],
  unprobedRoutes: ['GET /api/alpha/:id', 'POST /api/gamma'],
  notFoundOnlyRoutes: [{ op: 'GET /api/delta/:id', strata: ['tenant=t1,role=r-high'] }],
  observedLivePrefixes: [],
  unprefixedNotFoundOnly: [],
  thrashRoutes: [
    { op: 'GET /api/x/:id idor', nonConfirming: 31 },
    { op: 'PATCH /api/w/:id cross_tenant_read', nonConfirming: 2 },
  ],
}

describe('Root dynamic observation: raw probe coverage, remaining wall time, free finish_scan', () => {
  it('appends raw counts beside the runway on the footer and full lists on idle wait facts', async () => {
    const { root, idle, call } = rootOf(OPEN)
    const footer = root.hostFacts()
    assert.match(footer, /^left=\$1\.50 \(75%\) \/ 480s /)
    assert.match(
      footer,
      / unprobed_routes=2 unprobed_write_routes=1 notfound_only_routes=1 prove_thrash_max=31\(GET \/api\/x\/:id idor\)$/,
    )
    assert.doesNotMatch(footer, /must|should|before finishing|continue/i, 'zero coaching prose')

    await call('wait_for_workers', { waitSec: 1 })
    assert.deepEqual(idle.at(-1), {
      slots: 'idle',
      idleWorkerSlots: 2,
      remainingWallSec: 480,
      tier0Open: [],
      unprovedLive2xxOps: [],
      unprobedWriteRoutes: ['POST /api/gamma'],
      noWriteSiblingOps: [],
      observedReadOnlyIdRoutes: [],
      unprobedRouteFamilies: [],
      unprobedRouteCount: OPEN.unprobedRoutes.length,
      routeCoverageFile: null,
      notFoundOnlyRoutes: OPEN.notFoundOnlyRoutes,
      thrashRoutes: OPEN.thrashRoutes.map(t => ({ ...t, unsentWriteSiblings: [] })),
      proofProximity: proofProximityFactsOf(
        proofProximityRadar(OPEN),
        emptyConfirmedBySeverity(),
        0,
      ),
    })
    const radar = (idle.at(-1) as { proofProximity: ProofProximityFacts }).proofProximity
    assert.equal(radar.facts, 'confirmed_by_sev=0/0/0/0 unescalated_footholds=0 info_gain_5t=0')
    assert.deepEqual(
      radar.footholds.map(r => [r.op, r.vQed]),
      [['GET /api/delta/:id', 0.5]],
      'the 404-only route is the one observed unit; refuted thrash rows score 0',
    )
  })

  it('elides every probe-coverage segment at zero (lossless, append-only footer)', () => {
    const { root } = rootOf({
      ...OPEN,
      unprobedRoutes: [],
      notFoundOnlyRoutes: [],
      observedLivePrefixes: [],
      unprefixedNotFoundOnly: [],
      thrashRoutes: [],
    })
    assert.doesNotMatch(root.hostFacts(), /unprobed_routes|notfound_only_routes|prove_thrash_max/)
  })

  it('accepts finish_scan on the very first call with every coverage list open', async () => {
    const { root, counters, call } = rootOf(OPEN)
    root.beginTurn()
    const out = await call('finish_scan', { disposition: 'inconclusive', summary: 'done' })
    assert.equal(out.kind, 'finished', 'zero forced continue, zero turn/phase gate')
    assert.ok(counters.includes('root.finish.inconclusive'))
  })
})
