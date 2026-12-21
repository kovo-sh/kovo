/**
 * Phase-1 untouched-surface raw host facts and the zero-prove child notice (Rung 1, hermetic, `$0`):
 *
 *   - the Root footer carries `dirs_touched=<X>/<Y>` and `unprobed_route_families=<N>` (raw facts, never a gate);
 *   - `wait_for_workers` appends the untouched tier-0 / unprobed route-family names only while a worker slot is idle;
 *   - the run route ledger keys families by the one shared `extractRouteFamily` (any template-placeholder syntax folds),
 *     and any settled prove retires its family;
 *   - a `verify` child's FIRST prose-only reply with `prove_calls=0` and runway left earns ONE raw-count notice; a second
 *     prose-only reply ends the session cleanly; the Turn-0 prompt head never carries these facts.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, it } from 'node:test'

import { summarizeCoverage } from '../src/server/core/coverage/coverage-summary.ts'
import type { CoverageLedgerSnapshot } from '../src/server/core/coverage/coverage-summary.ts'
import type { ExploreScriptExchange } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  createSourceModulesTelemetry,
  withSourceModulesTelemetry,
} from '../src/server/engine/coding-swarm/coordinator-coverage-facts.ts'
import { proveDispositionOf } from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import {
  RootOrchestrator,
  type RootFrontierLead,
  type RootIdleSurfaceFacts,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { narrationNotice } from '../src/server/engine/coding-swarm/root-session.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import {
  buildWorkerSystemPrompt,
  type WorkerPromptRuntime,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { SwarmRouteLedger } from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import { WorkerActivity } from '../src/server/engine/coding-swarm/worker-activity.ts'

const NOW = 1_000_000
const dirs: string[] = []
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true })
})

const lead = (method: string, pathTemplate: string): RootFrontierLead => ({
  key: `${method} ${pathTemplate}`,
  parentKey: null,
  method,
  pathTemplate,
  oracleFamily: 'cross_tenant_read',
  handlerRef: null,
  attempts: 0,
  outcome: 'open',
})

function harness(o: { active: number; families: readonly string[] }) {
  const idle: (RootIdleSurfaceFacts | null)[] = []
  const host: RootOrchestrationHost = {
    launch: () => {},
    isRunning: () => false,
    stopWorker: () => 'not_running',
    activeChildren: () => o.active,
    uncollectedReports: () => 0,
    activeWorkerFacts: () => [],
    waitForWorkers: async (_waitSec, idleSurface) => {
      const surface = idleSurface()
      idle.push(surface)
      return { text: JSON.stringify({ idleSurface: surface }), reports: 0, openLeads: 0 }
    },
    provesRun: () => ({ authz: 0, nonAuthz: 0 }),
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
    openFrontier: () => ({ tier0Open: [lead('GET', '/api/items/:id')] }),
    sourceModulesProgress: () => ({ inspected: 3, total: 9, dirsTouched: 2, dirsTotal: 5 }),
    unprobedRouteFamilies: () => o.families,
    routeCoverage: () => ({
      unprovedLive2xxOps: [],
      routeStrataGaps: [],
      untouchedDirs: [],
      unprobedRoutes: [],
      notFoundOnlyRoutes: [],
      observedLivePrefixes: [],
      unprefixedNotFoundOnly: [],
      thrashRoutes: [],
    }),
    spendUsd: () => 0.25,
    elapsedSec: () => 30,
    counter: () => {},
  }
  const root = new RootOrchestrator({
    cfg: { budgetUsd: 2, deadlineMs: NOW + 600_000, concurrencyTopology: { explicitOverride: 3 } },
    board: new SwarmBoard(() => assert.fail('no truncation expected')),
    host,
    rootId: 'root',
    now: () => NOW,
  })
  return { root, idle }
}

const waitCall = {
  id: 'c-wait',
  type: 'function' as const,
  function: { name: 'wait_for_workers', arguments: '{}' },
}

describe('Root untouched-surface raw facts', () => {
  it('the footer carries dirs_touched and unprobed_route_families', () => {
    const { root } = harness({ active: 0, families: ['/api/orders', '/api/users'] })
    const footer = root.hostFacts()
    assert.match(footer, / source_modules=3\/9 dirs_touched=2\/5 unprobed_route_families=2/)
  })

  it('wait_for_workers names the untouched surface only while a worker slot is idle', async () => {
    const families = ['/api/orders']
    const open = harness({ active: 1, families })
    const out = await open.root.dispatch(waitCall)
    assert.deepEqual(open.idle, [
      {
        slots: 'idle',
        idleWorkerSlots: 1,
        remainingWallSec: 600,
        tier0Open: ['GET /api/items/:id cross_tenant_read'],
        unprovedLive2xxOps: [],
        unprobedWriteRoutes: [],
        noWriteSiblingOps: [],
        observedReadOnlyIdRoutes: [],
        unprobedRouteFamilies: ['/api/orders'],
        unprobedRouteCount: 0,
        routeCoverageFile: null,
        notFoundOnlyRoutes: [],
        observedLivePrefixes: [],
        unprefixedNotFoundOnly: [],
        thrashRoutes: [],
        proofProximity: {
          facts: 'confirmed_by_sev=0/0/0/0 unescalated_footholds=0 info_gain_5t=0',
          footholds: [],
          frontierRows: 0,
          topUcb: null,
        },
      },
    ])
    assert.match(out.kind === 'output' ? out.text : '', /"\/api\/orders"/)
    const full = harness({ active: 2, families })
    await full.root.dispatch(waitCall)
    assert.deepEqual(
      full.idle,
      [null],
      'every slot busy, no live write sibling unsent: nothing to name',
    )
  })

  it('route families use the shared extractRouteFamily key; any settled prove names its family', () => {
    const d = mkdtempSync(join(tmpdir(), 'cov-facts-'))
    dirs.push(d)
    const ledger = new SwarmRouteLedger({
      target: 'http://127.0.0.1:9',
      counter: () => {},
      personas: [],
      onAnomaly: () => {},
    })
    const ex = (path: string, i: number): ExploreScriptExchange => ({
      exchangeId: `e${i}`,
      persona: 'a',
      method: 'GET',
      path,
      status: 302,
      bytes: 2,
      preview: '{}',
      bodyDigest: `sha256:${i}`,
      foreignCanaryHits: [],
    })
    ledger.foldExplore({
      workerId: 'w1',
      roundId: 'r1',
      exchanges: [ex('/api/users/12', 1), ex('/api/users', 2), ex('/api/orders/7/lines', 3)],
      personaCount: 1,
      plane: d,
    })
    assert.deepEqual(ledger.unprobedRouteFamilies(), ['/api/orders/lines', '/api/users'])
    // A non-settling (transient) prove still probed its family.
    const input = { oracle: 'cross_tenant_read', opId: 'GET /api/users/12' }
    ledger.settleProve(proveDispositionOf(input, { confirmed: false, errorClass: 'http_error' }))
    assert.deepEqual(ledger.unprobedRouteFamilies(), ['/api/orders/lines'])
    // pmr-d3601acfd455: a prove opId written with a non-`:id` placeholder syntax probes the wire-observed family.
    const braced = { oracle: 'cross_tenant_read', opId: 'GET /api/orders/{orderId}/lines' }
    ledger.settleProve(proveDispositionOf(braced, { confirmed: false, errorClass: 'http_error' }))
    assert.deepEqual(ledger.unprobedRouteFamilies(), [])
  })

  it('dirs_touched rides the telemetry overlay and the ledger summary alike', () => {
    const t = createSourceModulesTelemetry(
      ['src/a.ts', 'src/b.ts', 'lib/c.ts', 'root.ts'],
      () => {},
    )
    t.observeRead('/repos/app-a/src/a.ts')
    t.observeRead('src/b.ts')
    assert.deepEqual(t.progress(), { inspected: 2, total: 4, dirsTouched: 1, dirsTotal: 3 })
    assert.deepEqual(
      t.untouchedDirs(),
      ['./', 'lib/'],
      'sorted set diff of every dir minus touched',
    )
    const snapshot = {
      version: 1,
      whiteBox: true,
      dynamicDiscovery: false,
      obligations: [],
      surfaces: [],
      sourceModules: [
        { rel: 'src/a.ts', tier: 0, inspected: true },
        { rel: 'lib/c.ts', tier: 0, inspected: false },
      ],
      saturation: { kind: 'none' },
      seedsRejected: 0,
      staticAssetSeedsSkipped: 0,
    } as unknown as CoverageLedgerSnapshot
    const ledger = summarizeCoverage(snapshot, { kind: 'continue' } as never, null)
    assert.equal(ledger.sourceModules.dirsTouched, 1)
    assert.equal(ledger.sourceModules.dirsTotal, 2)
    assert.deepEqual(ledger.sourceModules.untouchedDirs, ['lib/'])
    assert.equal(withSourceModulesTelemetry(ledger, t), ledger, 'ledger-tracked counts win')
    const empty = { ...ledger, sourceModules: { ...ledger.sourceModules, total: 0 } }
    const overlaid = withSourceModulesTelemetry(empty, t).sourceModules
    assert.deepEqual([overlaid.dirsTouched, overlaid.dirsTotal], [1, 3])
    assert.deepEqual(overlaid.untouchedDirs, ['./', 'lib/'])
    t.dispose()
  })
})

describe('zero-prove child prose-reply notice', () => {
  const proseTurn = (a: WorkerActivity): 'reply' | string => {
    a.noteTurn({ text: 'Done: the routes answered 302/404.', toolCalls: [] })
    return a.textOnlyTurn().kind
  }
  const child = { kind: 'child', mode: 'verify', brief: 'probe' } as const

  it('first prose reply of a zero-prove verify child gets one raw-count notice; the second ends cleanly', () => {
    const a = new WorkerActivity()
    a.noteCommand()
    a.noteCommand()
    a.noteExplore([{ method: 'GET', path: '/api/x', status: 302 }], 0)
    const counters: string[] = []
    assert.equal(proseTurn(a), 'reply')
    const first = narrationNotice(child, a, n => void counters.push(n), true)
    assert.equal(
      first,
      '[host notice] No tool called (prose only). live_probes=1 prove_calls=0 source_reads=2',
    )
    assert.equal(proseTurn(a), 'reply')
    assert.equal(
      narrationNotice(child, a, () => {}, true),
      null,
      'second prose reply: session ends',
    )
    assert.deepEqual(counters, ['worker.prose_reply_notice'])
  })

  it('no notice once a prove ran, for an audit child, or with no runway left', () => {
    const proved = new WorkerActivity()
    proved.noteProveAttempt()
    proseTurn(proved)
    assert.equal(proved.proseReplyNotice({ mode: 'verify', runwayRemains: true }), null)
    const audit = new WorkerActivity()
    proseTurn(audit)
    assert.equal(audit.proseReplyNotice({ mode: 'audit', runwayRemains: true }), null)
    const late = new WorkerActivity()
    proseTurn(late)
    assert.equal(late.proseReplyNotice({ mode: 'verify', runwayRemains: false }), null)
  })

  it('a tool call re-arms exactly one notice (append-only, never a cage)', () => {
    const a = new WorkerActivity()
    proseTurn(a)
    assert.notEqual(a.proseReplyNotice({ mode: 'verify', runwayRemains: true }), null)
    a.noteTurn({ text: '', toolCalls: [{}] })
    proseTurn(a)
    assert.notEqual(a.proseReplyNotice({ mode: 'verify', runwayRemains: true }), null)
    proseTurn(a)
    assert.equal(a.proseReplyNotice({ mode: 'verify', runwayRemains: true }), null)
  })

  it('the Turn-0 prompt head is byte-identical and carries no per-session counts', () => {
    const rt = {
      repo: { root: '/repo', readFile: async () => '' },
      allowedOrigins: ['http://a.test'],
      personas: [
        {
          id: 'pa',
          authenticated: true,
          tenant: 't',
          role: 'r',
          originAllowlist: ['http://a.test'],
        },
      ],
      kernel: { listOracles: () => ['bola'], runProofScript: async () => ({ confirmed: false }) },
      telemetry: { recordCounter: () => {} },
    } as unknown as WorkerPromptRuntime
    const before = buildWorkerSystemPrompt(rt, 'http://a.test/', 'child_verify')
    const a = new WorkerActivity()
    proseTurn(a)
    a.proseReplyNotice({ mode: 'verify', runwayRemains: true })
    assert.equal(buildWorkerSystemPrompt(rt, 'http://a.test/', 'child_verify'), before)
    assert.equal(before.includes('prove_calls=0'), false)
  })
})
