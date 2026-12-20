/**
 * DJ-2 S4 (< 5s, hermetic):
 *   (a) the route-IR `source` walk is language-agnostic: Java / PHP / Python / Ruby / C# / Go handlers are walked
 *       through the shared polyglot set exactly like JS/TS (TS declarations and non-source files stay ineligible);
 *   (b) a designed role-partitioned `status_split` (each attested role one answer, denials 401 / 403) posts no board
 *       lead, while a same-role cross-tenant split, an anonymous 2xx, and a 404 split still do;
 *   (c) `kovo.matrix(url, init)` sends one `user.fetch` per distinct attested `(tenant, role)` stratum plus anonymous,
 *       in roster order, and returns one status / byte-length row per stratum;
 *   (d) `finish_scan` with > 15% bounded runway left and zero confirmed returns ONE raw-fact reflection listing the
 *       unproved 2xx ops and untested strata; the next call applies (never a loop); unbounded or spent runs never reflect.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import type { ExploreScriptExchange } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { walkRouteIRFiles } from '../src/server/discovery/route-ir/walker.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
  type RootToolOutcome,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import type { RouteCoverageFacts } from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import {
  SwarmRouteLedger,
  type LedgerPersona,
  type WireAnomaly,
} from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import { kovoMatrixApi } from '../src/server/verify/coding-prove/prove-matrix.ts'

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})
const tempDir = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-dj2-s4-'))
  roots.push(d)
  return d
}

describe('(a) language-agnostic route-IR source walk', () => {
  it('walks Java / PHP / Python / Ruby / C# / Go handlers like JS/TS', () => {
    const root = tempDir()
    const files: Record<string, string> = {
      'src/main/java/app/ItemController.java': 'class ItemController {}\n',
      'app/Http/Controllers/ItemController.php': '<?php class ItemController {}\n',
      'app/views.py': 'def item(request): pass\n',
      'app/controllers/items_controller.rb': 'class ItemsController; end\n',
      'Controllers/ItemsController.cs': 'class ItemsController {}\n',
      'cmd/server/main.go': 'package main\n',
      'web/server.ts': 'export const h = () => 1\n',
      'web/types.d.ts': 'export type T = 1\n',
      'README.md': '# app\n',
      'node_modules/dep/index.js': 'module.exports = {}\n',
    }
    for (const [rel, body] of Object.entries(files)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), body)
    }
    const walk = walkRouteIRFiles(root, 'source')
    assert.deepEqual(
      walk.files.map(f => f.path),
      [
        'Controllers/ItemsController.cs',
        'app/Http/Controllers/ItemController.php',
        'app/controllers/items_controller.rb',
        'app/views.py',
        'cmd/server/main.go',
        'src/main/java/app/ItemController.java',
        'web/server.ts',
      ],
    )
    assert.deepEqual(walk.coverage, { eligibleFiles: 7, ineligibleFiles: 2, emptyReason: null })
  })
})

const TARGET = 'http://127.0.0.1:9'
const ROSTER: readonly LedgerPersona[] = [
  { id: 'adminA', authenticated: true, tenant: 'a', role: 'admin' },
  { id: 'memberA', authenticated: true, tenant: 'a', role: 'member' },
  { id: 'memberB', authenticated: true, tenant: 'b', role: 'member' },
  { id: 'anonymous', authenticated: false, tenant: null, role: null },
]
let seq = 0
const ex = (persona: string, method: string, path: string, status: number): ExploreScriptExchange => ({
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

function ledger() {
  const counters: Record<string, number> = {}
  const leads: WireAnomaly[] = []
  const l = new SwarmRouteLedger({
    target: TARGET,
    counter: (name, delta = 1) => {
      counters[name] = (counters[name] ?? 0) + delta
    },
    personas: ROSTER,
    onAnomaly: a => void leads.push(a),
  })
  const plane = tempDir()
  const fold = (exchanges: ExploreScriptExchange[]) =>
    l.foldExplore({ workerId: 'w1', roundId: 'r1', exchanges, personaCount: ROSTER.length, plane })
  return { counters, leads, fold }
}

describe('(b) role-partitioned status_split demotion', () => {
  it('a designed admin-2xx / member-403 split stays a raw delta fact and posts no lead', () => {
    const h = ledger()
    const delta = h.fold([
      ex('adminA', 'GET', '/api/admin/users', 200),
      ex('memberA', 'GET', '/api/admin/users', 403),
      ex('memberB', 'GET', '/api/admin/users', 403),
    ])
    assert.deepEqual(
      delta.facts.map(f => f.kind),
      ['status_split'],
    )
    assert.deepEqual(h.leads, [])
    assert.equal(h.counters['route_ledger.status_split_role_partitioned'], 1)
  })

  it('a same-role cross-tenant split, an anonymous 2xx, and a 404 split still post leads', () => {
    const h = ledger()
    h.fold([ex('memberA', 'GET', '/api/items/1', 200), ex('memberB', 'GET', '/api/items/1', 403)])
    h.fold([ex('adminA', 'GET', '/api/report', 200), ex('anonymous', 'GET', '/api/report', 401)])
    h.fold([ex('adminA', 'GET', '/api/files/1', 200), ex('memberA', 'GET', '/api/files/1', 404)])
    assert.deepEqual(
      h.leads.map(l => `${l.kind} ${l.method} ${l.pathTemplate}`),
      ['status_split GET /api/items/:id', 'status_split GET /api/report', 'status_split GET /api/files/:id'],
    )
    assert.equal(h.counters['route_ledger.status_split_role_partitioned'], undefined)
  })
})

describe('(c) kovo.matrix multi-stratum fan-out', () => {
  it('sends one user.fetch per distinct (tenant, role) stratum plus anonymous, in roster order', async () => {
    const sent: string[] = []
    const user = (id: string, tenant: string | null, role: string | null, authenticated = true) => ({
      id,
      tenant,
      role,
      authenticated,
      fetch: async (url: unknown, init?: unknown) => {
        sent.push(`${id} ${(init as { method?: string } | undefined)?.method ?? 'GET'} ${String(url)}`)
        const body = new TextEncoder().encode(id === 'anonymous' ? '' : `{"who":"${id}"}`)
        const res = {
          status: id === 'anonymous' ? 401 : 200,
          bodyTruncated: false,
          exchangeId: `x-${id}`,
          clone: () => res,
          bytes: async () => body,
        }
        return res
      },
    })
    const matrix = kovoMatrixApi([
      user('ownerA', 'a', 'member'),
      user('peerA', 'a', 'member'),
      user('adminA', 'a', 'admin'),
      user('outsiderB', 'b', 'member'),
      user('ghost', null, null),
      user('anonymous', null, null, false),
    ])
    const rows = await matrix('/api/items/42', { method: 'GET' })
    assert.deepEqual(sent, [
      'ownerA GET /api/items/42',
      'adminA GET /api/items/42',
      'outsiderB GET /api/items/42',
      'ghost GET /api/items/42',
      'anonymous GET /api/items/42',
    ])
    assert.deepEqual(
      rows.map(r => `${r.stratum} ${r.persona} ${r.status} ${r.bytes} ${r.exchangeId}`),
      [
        'tenant=a,role=member ownerA 200 16 x-ownerA',
        'tenant=a,role=admin adminA 200 16 x-adminA',
        'tenant=b,role=member outsiderB 200 19 x-outsiderB',
        'persona=ghost ghost 200 15 x-ghost',
        'anonymous anonymous 401 0 x-anonymous',
      ],
    )
    await assert.rejects(matrix(42), /kovo\.matrix requires a url/)
  })
})

const NOW = 1_000_000
const EMPTY_ROUTES: RouteCoverageFacts = { unprovedLive2xxOps: [], routeStrataGaps: [], untouchedDirs: [] }

function root(o: {
  confirmed: number
  spendUsd: number
  elapsedSec: number
  routes: RouteCoverageFacts
  cfg: { budgetUsd: number; deadlineMs?: number }
}) {
  const counters: string[] = []
  const host: RootOrchestrationHost = {
    launch: () => {},
    isRunning: () => false,
    stopWorker: () => 'not_running',
    activeChildren: () => 0,
    uncollectedReports: () => 0,
    activeWorkerFacts: () => [],
    waitForWorkers: async () => ({ text: '{}', reports: 0, openLeads: 0 }),
    provesRun: () => ({ authz: 0, nonAuthz: 0 }),
    confirmed: () => ({ authz: o.confirmed, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    proveRejects: () => ({ split: { notApplicable: 0, gap: 0, transient: 0 }, lastByWorker: new Map() }),
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    openFrontier: () => ({ tier0Open: [] }),
    sourceModulesProgress: () => ({ inspected: 0, total: 0, dirsTouched: 0, dirsTotal: 0 }),
    unprobedRouteFamilies: () => [],
    routeCoverage: () => o.routes,
    spendUsd: () => o.spendUsd,
    elapsedSec: () => o.elapsedSec,
    counter: name => void counters.push(name),
  }
  const r = new RootOrchestrator({
    cfg: { ...o.cfg, concurrencyTopology: { explicitOverride: 2 } },
    board: new SwarmBoard(() => {}),
    host,
    rootId: 'root',
    now: () => NOW,
  })
  const finish = () =>
    r.dispatch({
      id: 'f',
      type: 'function',
      function: { name: 'finish_scan', arguments: JSON.stringify({ disposition: 'inconclusive', summary: 's' }) },
    })
  return { counters, finish }
}

const GAPS: RouteCoverageFacts = {
  unprovedLive2xxOps: [
    { op: 'PATCH /api/items/:id', strata2xx: ['tenant=a,role=member', 'tenant=b,role=member'], sightings: [] },
  ],
  routeStrataGaps: [
    { kind: 'missing_strata', op: 'GET /api/orders/:id', missing: ['tenant=b,role=member'] },
    { kind: 'no_write_sibling', op: 'GET /api/orders' },
  ],
  untouchedDirs: [],
}
const textOf = (r: RootToolOutcome): string => (r.kind === 'output' ? r.text : '')

describe('(d) one-shot raw-fact finish_scan reflection', () => {
  it('reflects once with the concrete unproved ops and untested strata, then applies the next call', async () => {
    const h = root({
      confirmed: 0,
      spendUsd: 1,
      elapsedSec: 60,
      routes: GAPS,
      cfg: { budgetUsd: 10, deadlineMs: NOW + 540_000 },
    })
    const first = await h.finish()
    assert.equal(first.kind, 'output')
    assert.equal(
      textOf(first),
      [
        '[host facts] finish_scan not applied (one-time runway reflection; the next finish_scan applies): ' +
          'confirmed=0 budget_left=90% wall_left=90%',
        'unproved_2xx_ops (1):',
        '  PATCH /api/items/:id strata_2xx=tenant=a,role=member|tenant=b,role=member',
        'untested_strata (1):',
        '  tenant=b,role=member GET /api/orders/:id',
      ].join('\n'),
    )
    assert.deepEqual(await h.finish(), { kind: 'finished', disposition: 'inconclusive', summary: 's' })
    assert.equal(h.counters.filter(c => c === 'root.finish.runway_reflection').length, 1)
  })

  it('never reflects on unbounded, nearly spent, or fact-less runs', async () => {
    const cases = [
      root({ confirmed: 0, spendUsd: 0, elapsedSec: 0, routes: GAPS, cfg: { budgetUsd: 0 } }),
      root({ confirmed: 0, spendUsd: 9, elapsedSec: 60, routes: GAPS, cfg: { budgetUsd: 10, deadlineMs: NOW + 540_000 } }),
      root({ confirmed: 0, spendUsd: 1, elapsedSec: 540, routes: GAPS, cfg: { budgetUsd: 10, deadlineMs: NOW + 60_000 } }),
      root({ confirmed: 0, spendUsd: 1, elapsedSec: 60, routes: EMPTY_ROUTES, cfg: { budgetUsd: 10 } }),
    ]
    for (const h of cases) {
      assert.equal((await h.finish()).kind, 'finished')
      assert.ok(!h.counters.includes('root.finish.runway_reflection'))
    }
  })

  it('a confirmed run with no unproved op or missing stratum applies at once', async () => {
    const h = root({
      confirmed: 1,
      spendUsd: 1,
      elapsedSec: 60,
      routes: { ...GAPS, unprovedLive2xxOps: [], routeStrataGaps: [GAPS.routeStrataGaps[1]!] },
      cfg: { budgetUsd: 10 },
    })
    assert.equal((await h.finish()).kind, 'finished')
  })
})
