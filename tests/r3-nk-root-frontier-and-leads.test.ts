/**
 * The Root's two visibility facts, over real host state (`$0`, no LLM):
 *   (a) every pending obligation reaches the Root's frontier: a wire-seeded read (tier 2) too, a settled row never;
 *   (b) a lead is off `unassigned_leads` only while a worker spawned on it runs, or once its exact route and oracle
 *       is confirmed on the board. A worker that stops without that gives the lead back.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import type { CoverageActor } from '../src/server/core/coverage/coverage-summary.ts'
import { HostCoverageLedger } from '../src/server/core/coverage/host-coverage-ledger.ts'
import { coverageFactsOf } from '../src/server/engine/coding-swarm/root-coverage-frontier.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { SwarmBoard, type LeadAnchor } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type { MinimalSwarmRuntime } from '../src/server/engine/coding-swarm/worker-loop.ts'
import { operationKey } from './helpers/branded-seams.ts'

const ORIGIN = 'https://app-a.test'
const MEMBER: CoverageActor = { role: 'member', authenticated: true }

function frontierOf(ledger: HostCoverageLedger) {
  const runtime: Pick<MinimalSwarmRuntime, 'getCoverageSummary'> = {
    getCoverageSummary: () => ledger.exportSummary(),
  }
  const facts = coverageFactsOf(runtime as MinimalSwarmRuntime)
  assert.ok(facts)
  return () => facts.openFrontier().tier0Open.map(o => `${o.method} ${o.pathTemplate}`)
}

describe('(a) the Root frontier carries every pending tier', () => {
  test('a wire-seeded tier-2 GET is listed after the tier-0 write; a settled row is not', () => {
    const ledger = new HostCoverageLedger({
      actors: [MEMBER],
      oracleFamiliesFor: () => ['cross_tenant_read'],
      whiteBox: false,
      dynamicDiscovery: false,
    })
    const open = frontierOf(ledger)
    ledger.seedWireOperation({ origin: ORIGIN, method: 'GET', pathTemplate: '/api/invoices/:id' })
    const [read] = ledger.exportSnapshot().obligations
    assert.equal(read?.tier, 2)
    assert.deepEqual(open(), ['GET /api/invoices/:id'])

    ledger.seedWireOperation({ origin: ORIGIN, method: 'PATCH', pathTemplate: '/api/notes/:id' })
    assert.deepEqual(open(), ['PATCH /api/notes/:id', 'GET /api/invoices/:id'], 'best tier first')

    ledger.settle(read.key, 'not_applicable', 'no_tenant_boundary', null)
    assert.deepEqual(open(), ['PATCH /api/notes/:id'])
  })
})

const ANCHOR: LeadAnchor = {
  route: operationKey('GET /api/invoices/:id'),
  oracle: 'cross_tenant_read',
}

/** A Root over the real board; `running` is the worker pool's live set (a worker leaves it when it stops). */
function rootHarness() {
  const board = new SwarmBoard(() => assert.fail('no truncation expected'))
  const running = new Set<string>()
  const host: RootOrchestrationHost = {
    launch: spec => void running.add(spec.workerId),
    isRunning: id => running.has(id),
    stopWorker: () => 'not_running',
    activeChildren: () => running.size,
    activeModes: () => ({ finder: 0, prover: running.size }),
    uncollectedReports: () => 0,
    waitForWorkers: async () => ({ text: '{}', reports: 0, openLeads: 0 }),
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
    openFrontier: () => ({ tier0Open: [] }),
    sourceModulesProgress: () => ({ inspected: 0, total: 0, dirsTouched: 0, dirsTotal: 0 }),
    unprobedRouteFamilies: () => [],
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
    spendUsd: () => 0,
    elapsedSec: () => 1,
    counter: () => {},
  }
  const root = new RootOrchestrator({
    cfg: { budgetUsd: 20, concurrencyTopology: { explicitOverride: 8 } },
    ...{ board, host, rootId: 'root', leadPacket: () => null, now: () => 0 },
    hostMemory: { memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 },
  })
  const spawn = async (args: object): Promise<void> => {
    const raw = JSON.stringify({ area: 'src/api', brief: 'prove it', ...args })
    const call = { name: 'spawn_worker', arguments: raw }
    const out = await root.dispatch({ id: 'c', type: 'function', function: call })
    assert.match(out.kind === 'output' ? out.text : '', /^spawned w\d+ /)
  }
  /** The footer's `unassigned_leads` count (the segment is elided at 0). */
  const unassigned = (): number =>
    Number(/ unassigned_leads=(\d+)/.exec(root.hostFacts())?.[1] ?? '0')
  const confirm = (receiptId: string, oracle: string, op: string): void => {
    const proof = { kind: 'worker_script', scriptSource: 'return 1' } as const
    const base = { kind: 'agentic', workerId: 'w1', receiptId, proof } as const
    assert.ok(board.markConfirmed({ ...base, oracle, operationKey: operationKey(op) }))
  }
  return { board, spawn, unassigned, confirm, stop: (id: string) => running.delete(id) }
}

describe('(b) a lead is hidden by a running worker or its own confirmation only', () => {
  test('a worker that stops unconfirmed gives its lead back', async () => {
    const h = rootHarness()
    h.board.postLead('w9', 'src/api', 'owner check skipped', ANCHOR)
    assert.equal(h.unassigned(), 1)
    await h.spawn({ lead: 1 })
    assert.equal(h.unassigned(), 0, 'its worker runs')
    h.stop('w1')
    assert.equal(h.unassigned(), 1)
    await h.spawn({ lead: 1 })
    assert.equal(h.unassigned(), 0, 'a respawn takes it again')
  })

  test('only a confirmation of the exact route and oracle keeps it hidden after the stop', async () => {
    const h = rootHarness()
    h.board.postLead('w9', 'src/api', 'owner check skipped', ANCHOR)
    await h.spawn({ lead: 1 })
    h.stop('w1')
    h.confirm('r1', 'cross_tenant_read', 'GET /api/notes/:id')
    h.confirm('r2', 'cross_tenant_read', 'DELETE /api/invoices/:id')
    h.confirm('r3', 'mass_assignment', 'GET /api/invoices/:id')
    assert.equal(h.unassigned(), 1, 'another route, method or oracle settles nothing')
    h.confirm('r4', 'cross_tenant_read', 'GET /api/invoices/:id')
    assert.equal(h.unassigned(), 0)
  })

  test('pass@k: hidden while either worker runs, back once both stopped unconfirmed', async () => {
    const h = rootHarness()
    h.board.postLead('w9', 'src/api', 'owner check skipped', ANCHOR)
    const attempt = { group: 'g1', k: 2 }
    await h.spawn({ lead: 1, attempt })
    await h.spawn({ lead: 1, attempt })
    assert.equal(h.unassigned(), 0)
    h.stop('w2')
    assert.equal(h.unassigned(), 0, 'w1 still runs')
    h.stop('w1')
    assert.equal(h.unassigned(), 1)
  })
})
