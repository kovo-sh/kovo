/**
 * Phase-1 untouched-surface raw host facts and the zero-prove child notice (Rung 1, hermetic, `$0`):
 *
 *   - the Root footer carries `dirs_touched=<X>/<Y>` and `unprobed_route_families=<N>` (raw facts, never a gate);
 *   - `wait_for_workers` appends the untouched tier-0 / unprobed route-family names only while a worker slot is idle;
 *   - the run route ledger keys families by the one shared `extractRouteFamily` (any template-placeholder syntax folds),
 *     and any settled prove retires its family;
 *   - a child's prose-only reply gets no Root narration notice (its one warning: `WorkerTurnShape.endWarning`); the Turn-0 prompt head is byte-identical.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, it } from 'node:test'

import { summarizeCoverage } from '../src/server/core/coverage/coverage-summary.ts'
import type { CoverageLedgerSnapshot } from '../src/server/core/coverage/coverage-summary.ts'
import type { ExploreScriptExchange } from '../src/server/core/ports/kovo-scan-runtime.ts'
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
    activeModes: () => ({ finder: 0, prover: 0 }),
    uncollectedReports: () => 0,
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
      split: { notApplicable: 0, noRound: 0, hostUnarmed: 0, kernelOpen: 0, transient: 0 },
    }),
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    openFrontier: () => ({ tier0Open: [lead('GET', '/api/items/:id')] }),
    sourceModulesProgress: () => ({ inspected: 3, total: 9, dirsTouched: 2, dirsTotal: 5 }),
    unprobedRouteFamilies: () => o.families,
    routeCoverage: () => ({
      redirected_writes: [],
      unprovedLive2xxOps: [],
      routeStrataGaps: [],
      untouchedDirs: [],
      unprobedRoutes: [],
      notFoundOnlyRoutes: [],
      unprobedRoutesByOrigin: {},
      liveRoutes: [],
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
    hostMemory: { memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 },
    leadPacket: () => null,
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
    assert.match(
      footer,
      / source_modules=3\/9 dirs_touched=2\/5 route_ledger=unbound unprobed_route_families=2/,
    )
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
        unprobedWriteRoutes: { total: 0, added: [], file: null },
        observedLivePaths: { total: 0, added: [] },
        unprobedLivePrefixOps: { total: 0, added: [] },
        unsentHtmlAffordances: { total: 0, added: [] },
        noWriteSiblingOps: [],
        observedReadOnlyIdRoutes: [],
        unprobedRouteFamilies: ['/api/orders'],
        unprobedRouteCount: 0,
        routeCoverageFile: null,
        notFoundOnlyRoutes: [],
        thrashRoutes: [],
        untouchedDirs: [],
        provesRun: { authz: 0, nonAuthz: 0 },
        repeatedRejectClasses: [],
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

  it('route families use the shared extractRouteFamily key; only a confirmed prove closes its family', () => {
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
    // A transient GET prove judged nothing: its family stays open until a confirmation closes it.
    const input = { oracle: 'cross_tenant_read', opId: 'GET /api/users/12' }
    ledger.settleProve(proveDispositionOf(input, { confirmed: false, errorClass: 'http_error' }))
    assert.deepEqual(ledger.unprobedRouteFamilies(), ['/api/orders/lines', '/api/users'])
    const inapplicable = { confirmed: false, reasonCode: 'not_applicable' } as const
    ledger.settleProve(proveDispositionOf(input, inapplicable))
    assert.deepEqual(ledger.unprobedRouteFamilies(), ['/api/orders/lines', '/api/users'])
    const settled = { confirmed: true, receiptId: 'rc-1' } as const
    ledger.settleProve(proveDispositionOf(input, settled))
    assert.deepEqual(ledger.unprobedRouteFamilies(), ['/api/orders/lines'])
    // pmr-d3601acfd455: a prove opId written with a non-`:id` placeholder syntax probes the wire-observed family.
    const braced = { oracle: 'cross_tenant_read', opId: 'GET /api/orders/{orderId}/lines' }
    ledger.settleProve(proveDispositionOf(braced, settled))
    assert.deepEqual(ledger.unprobedRouteFamilies(), [])
  })

  it('dirs_touched rides the ledger summary', () => {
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
  })
})

describe('child prose-only reply', () => {
  it('is no Root narration: a child gets no narration notice', () => {
    assert.equal(narrationNotice({ kind: 'child', brief: 'probe' }), null)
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
    assert.equal(buildWorkerSystemPrompt(rt, 'http://a.test/', 'child_verify'), before)
    assert.equal(before.includes('prove_calls=0'), false)
  })
})
