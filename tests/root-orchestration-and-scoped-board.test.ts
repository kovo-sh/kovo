import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'

import { resolveMaxSubWorkers } from '../src/server/core/budgets/run-safety-budgets-workload.ts'
import type { KovoConcurrencyTopology } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { openBoardLeadsSince } from '../src/server/engine/coding-swarm/board-lead-claims.ts'
import {
  recordSharedReconRefusal,
  SeamBrokerRefusal,
} from '../src/server/engine/coding-swarm/broker-refusal.ts'
import { renderWorkerFocusLines } from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import {
  RefusedWriteFrontier,
  refusedWriteLeadSink,
} from '../src/server/engine/coding-swarm/refused-write-lead.ts'
import {
  UNTRACKED_COVERAGE_FACTS,
  withRefusedWriteFrontier,
} from '../src/server/engine/coding-swarm/root-coverage-frontier.ts'
import type { RootIdleSurfaceFacts } from '../src/server/engine/coding-swarm/root-idle-surface.ts'
import {
  callerWorkerIdOf,
  laneHopOf,
  roundCancelOf,
  withRootIdentity,
  workerAssignmentIdOf,
} from '../src/server/engine/coding-swarm/seam-worker-identity.ts'
import { SwarmWorkerPool } from '../src/server/engine/coding-swarm/swarm-worker-loop.ts'
import {
  createSwarmRunLedger,
  type MinimalSwarmRuntime,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import type { RuntimeRoundCaller } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
  type RootWorkerSpec,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { COORDINATOR_SWARM_TOOLS } from '../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import {
  canonicalLeaseArea,
  GENERAL_LANE,
  leaseAreasOverlap,
  renderSwarmBoardEvent,
  SwarmBoard,
  WHOLE_TARGET_LEASE_AREA,
} from '../src/server/engine/coding-swarm/swarm-board.ts'
import type { SwarmLlmToolCall } from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import {
  RUN_WORKER_CONCURRENCY_DEFAULTS,
  RUN_WORKER_CONCURRENCY_HARD_CEILINGS,
} from '../src/server/run-safety-budgets.ts'

const TABLES = { RUN_WORKER_CONCURRENCY_DEFAULTS, RUN_WORKER_CONCURRENCY_HARD_CEILINGS }
const NOW = 1_000_000

const call = (name: string, args: unknown): SwarmLlmToolCall => ({
  id: `c-${name}`,
  type: 'function',
  function: { name, arguments: JSON.stringify(args) },
})

function harness(topology: KovoConcurrencyTopology, provesRun = 0) {
  const board = new SwarmBoard(() => assert.fail('no truncation expected'))
  const launched: RootWorkerSpec[] = []
  const counters: string[] = []
  const host: RootOrchestrationHost = {
    launch: spec => void launched.push(spec),
    isRunning: id => launched.some(s => s.workerId === id),
    stopWorker: () => 'not_running',
    activeChildren: () => launched.length,
    uncollectedReports: () => 0,
    activeWorkerFacts: () => [],
    waitForWorkers: async waitSec => ({
      text: JSON.stringify({ wokeOn: 'heartbeat', waitSec: waitSec ?? null }),
      reports: 0,
      openLeads: 0,
    }),
    provesRun: () => ({ authz: provesRun, nonAuthz: 0 }),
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
    counter: name => void counters.push(name),
  }
  const root = new RootOrchestrator({
    cfg: { budgetUsd: 2, deadlineMs: NOW + 600_000, concurrencyTopology: topology },
    board,
    host,
    rootId: 'root',
    now: () => NOW,
  })
  return { board, root, launched, counters }
}

describe('resolveMaxSubWorkers', () => {
  it('explicit override pins total agents; max_children = max_agents - 1', () => {
    const solo = resolveMaxSubWorkers({ explicitOverride: 1 }, 50, 3600, TABLES)
    assert.deepEqual(solo, {
      maxAgents: 1,
      maxChildren: 0,
      ceilingChildren: 0,
      source: 'explicit_override',
      clamped: false,
    })
    const four = resolveMaxSubWorkers({ explicitOverride: 4, maxAgents: 2 }, 0.01, 10, TABLES)
    assert.equal(four.maxChildren, 3)
    const huge = resolveMaxSubWorkers({ explicitOverride: 500 }, 1, 60, TABLES)
    assert.equal(huge.maxAgents, RUN_WORKER_CONCURRENCY_HARD_CEILINGS.maxWorkerConcurrency + 1)
    assert.equal(huge.clamped, true)
  })

  it('opens with the budget lanes under the host agent ceiling, capped by maxAgents', () => {
    // $0.45 affords 3 lanes.
    assert.equal(resolveMaxSubWorkers(undefined, 0.45, 600, TABLES).maxChildren, 3)
    // The host agent ceiling (11 agents) binds $10's 66 lanes.
    assert.deepEqual(resolveMaxSubWorkers({}, 10, 11, TABLES), {
      maxAgents: 11,
      maxChildren: 10,
      ceilingChildren: 10,
      source: 'scaled',
      clamped: true,
    })
    // The budget cannot afford one lane: solo opening (burn sizing may still widen it).
    assert.equal(resolveMaxSubWorkers(undefined, 0.1, 600, TABLES).maxChildren, 0)
    const capped = resolveMaxSubWorkers({ maxAgents: 3 }, 10, 3600, TABLES)
    assert.deepEqual(capped, {
      maxAgents: 3,
      maxChildren: 2,
      ceilingChildren: 2,
      source: 'max_agents',
      clamped: false,
    })
    const unbounded = resolveMaxSubWorkers(undefined, undefined, 200, TABLES)
    assert.equal(unbounded.maxChildren, 199)
    assert.throws(() => resolveMaxSubWorkers({ explicitOverride: 0 }, 1, 60, TABLES), RangeError)
    assert.throws(() => resolveMaxSubWorkers({ maxAgents: 1.5 }, 1, 60, TABLES), RangeError)
  })
})

describe('RootOrchestrator control tools', () => {
  it('spawns lease-free audit + leased verify workers; overlapping verify areas are refused', async () => {
    const { board, root, launched } = harness({ explicitOverride: 4 })
    const a = await root.dispatch(
      call('spawn_worker', { mode: 'audit', area: './src//api/', brief: 'read guards' }),
    )
    assert.equal(a.kind, 'output')
    assert.match(a.kind === 'output' ? a.text : '', /^spawned w1 mode=audit area='src\/api'/)
    assert.equal(board.areaOwner('src/api'), undefined, 'an audit worker holds no lease')
    const b = await root.dispatch(
      call('spawn_worker', { mode: 'verify', area: 'src/api/users', brief: 'probe' }),
    )
    assert.match(
      b.kind === 'output' ? b.text : '',
      /^spawned w2 mode=verify area='src\/api\/users'/,
    )
    const refused = await root.dispatch(
      call('spawn_worker', { mode: 'verify', area: 'src/api', brief: 'probe' }),
    )
    assert.equal(
      refused.kind === 'output' && refused.text,
      "[host facts] spawn_worker refused: area 'src/api' overlaps lease 'src/api/users' held by w2",
    )
    const c = await root.dispatch(
      call('spawn_worker', { mode: 'verify', area: 'src/apiv2', brief: 'probe' }),
    )
    assert.match(c.kind === 'output' ? c.text : '', /^spawned w3 mode=verify/)
    assert.deepEqual(
      launched.map(s => [s.workerId, s.mode, s.area]),
      [
        ['w1', 'audit', 'src/api'],
        ['w2', 'verify', 'src/api/users'],
        ['w3', 'verify', 'src/apiv2'],
      ],
    )
    assert.equal(board.areaOwner('src/api/users'), 'w2')
    const bad = await root.dispatch(
      call('spawn_worker', { mode: 'exploit', area: 'x', brief: 'y' }),
    )
    assert.match(bad.kind === 'output' ? bad.text : '', /mode \(audit \| verify\)/)
    const climb = await root.dispatch(
      call('spawn_worker', { mode: 'audit', area: '../etc', brief: 'y' }),
    )
    assert.match(climb.kind === 'output' ? climb.text : '', /not a repo-relative path prefix/)
  })

  it('keeps spawn_worker in the run-constant schema and refuses cleanly at max_children = 0', async () => {
    assert.deepEqual(
      COORDINATOR_SWARM_TOOLS.map(t => t.name),
      ['spawn_worker', 'wait_for_workers', 'message_worker', 'stop_worker', 'finish_scan'],
    )
    const { root, launched } = harness({ explicitOverride: 1 })
    assert.equal(root.topology.maxChildren, 0)
    const out = await root.dispatch(
      call('spawn_worker', { mode: 'audit', area: 'src', brief: 'x' }),
    )
    assert.deepEqual(out, {
      kind: 'output',
      text: '[host facts] spawn_worker refused: active_children=0 max_children=0',
    })
    assert.equal(launched.length, 0)
  })

  it('accepts the first valid finish_scan with proves_run=0 and runway left (no reflection)', async () => {
    const { root, counters } = harness({ explicitOverride: 2 })
    const missing = await root.dispatch(call('finish_scan', { summary: 'done' }))
    assert.match(
      missing.kind === 'output' ? missing.text : '',
      /disposition \(verified \| inconclusive/,
    )
    assert.equal(root.disposition, null)
    const first = await root.dispatch(
      call('finish_scan', { disposition: 'inconclusive', summary: 'nothing proven' }),
    )
    assert.deepEqual(first, {
      kind: 'finished',
      disposition: 'inconclusive',
      summary: 'nothing proven',
    })
    assert.equal(root.disposition, 'inconclusive')
    assert.equal(
      counters.some(c => c.startsWith('root.finish.reflection')),
      false,
    )
    const after = await root.dispatch(
      call('spawn_worker', { mode: 'audit', area: 'a', brief: 'b' }),
    )
    assert.match(
      after.kind === 'output' ? after.text : '',
      /already accepted \(disposition=inconclusive\)/,
    )
  })

  it('accepts call #1 after proves ran, and narration-only turns never terminate', async () => {
    const { root } = harness({ explicitOverride: 2 }, 3)
    const n = root.narrationOnly()
    assert.equal(n.kind, 'continue')
    assert.equal(
      n.notice,
      '[host notice] No tool called (narration only). active_workers=0 idle_slots=1 ' +
        'spend=$0.25/$2.00 elapsed=30s/630s.',
    )
    assert.equal(root.disposition, null)
    const fin = await root.dispatch(call('finish_scan', { disposition: 'budget', summary: 's' }))
    assert.deepEqual(fin, { kind: 'finished', disposition: 'budget', summary: 's' })
  })

  it('routes wait_for_workers to the host and message_worker to a targeted board note', async () => {
    const { board, root } = harness({ explicitOverride: 3 })
    const w = await root.dispatch(call('wait_for_workers', { waitSec: 5 }))
    assert.deepEqual(w, { kind: 'output', text: '{"wokeOn":"heartbeat","waitSec":5}' })
    const neg = await root.dispatch(call('wait_for_workers', { waitSec: -1 }))
    assert.match(neg.kind === 'output' ? neg.text : '', /positive number/)
    const absent = await root.dispatch(call('message_worker', { workerId: 'w9', message: 'hi' }))
    assert.match(
      absent.kind === 'output' ? absent.text : '',
      /^\[host facts\] message_worker refused: w9 is not running/,
    )
    await root.dispatch(call('spawn_worker', { mode: 'audit', area: 'lib', brief: 'b' }))
    const sent = await root.dispatch(
      call('message_worker', { workerId: 'w1', message: 'check lib/auth' }),
    )
    assert.match(sent.kind === 'output' ? sent.text : '', /^queued for w1 as board #2/)
    const scoped = board.readScopedDeltaFor('w1', 0)
    assert.deepEqual(scoped.events.map(renderSwarmBoardEvent), [
      '#2 note (root -> w1) check lib/auth',
    ])
  })
})

describe('SwarmBoard scoped deltas and canonical leases', () => {
  it('canonicalizes lease areas and detects whole-segment prefix overlap only', () => {
    assert.equal(canonicalLeaseArea(' ./src\\api// '), 'src/api')
    assert.equal(canonicalLeaseArea('a/../b'), null)
    assert.equal(canonicalLeaseArea(' / '), null)
    assert.equal(leaseAreasOverlap('src/api', 'src/api/users'), true)
    assert.equal(leaseAreasOverlap('src/api/', './src/api'), true)
    assert.equal(leaseAreasOverlap('src/api', 'src/apiv2'), false)
    assert.equal(leaseAreasOverlap('auth flow', 'billing'), false)
    const board = new SwarmBoard(() => {})
    assert.equal(board.claimArea('w1', 'src/api'), true)
    const conflict = board.claimLease('w2', 'src/api/users', GENERAL_LANE)
    assert.deepEqual(conflict.kind === 'conflict' && [conflict.held.area, conflict.held.owner], [
      'src/api',
      'w1',
    ])
    assert.equal(
      board.claimLease('w1', 'src/api/users', GENERAL_LANE).kind,
      'claimed',
      'own lease never conflicts',
    )
    assert.equal(board.claimLease('w2', 'web', GENERAL_LANE).kind, 'claimed')
  })

  it('delivers only confirmations, own messages and overlapping-lease lifecycle (O(N), not full fan-out)', () => {
    const board = new SwarmBoard(() => {})
    const spawn = (id: string, area: string) => {
      board.claimArea(id, area)
      board.recordWorkerLifecycle(id, { phase: 'spawned', mode: 'verify', area })
    }
    spawn('w1', 'src/api')
    spawn('w2', 'src/api/admin')
    spawn('w3', 'web')
    board.postNote('w2', 'w2 untargeted fact')
    board.postMessage('root', 'w3', 'for w3 only')
    board.postMessage('root', 'w1', 'for w1 only')
    board.markConfirmed({
      kind: 'floor',
      workerId: 'w3',
      oracle: 'idor',
      receiptId: 'r1',
      operationKey: 'GET /x',
    })
    board.recordWorkerLifecycle('w2', { phase: 'stopped', reason: 'done', proveCalls: 0 })
    board.recordWorkerLifecycle('w3', { phase: 'stopped', reason: 'done', proveCalls: 0 })

    const w1 = board.readScopedDeltaFor('w1', 0)
    assert.equal(w1.cursor, board.head)
    assert.deepEqual(w1.events.map(renderSwarmBoardEvent), [
      '#2 w2 spawned (verify) on src/api/admin',
      '#6 note (root -> w1) for w1 only',
      '#7 confirmed idor on GET /x by w3 (receipt r1)',
      '#8 w2 stopped: done (prove_calls=0)',
    ])
    const w3 = board.readScopedDeltaFor('w3', 0)
    assert.deepEqual(
      w3.events.map(e => e.seq),
      [5],
    )
    // Cursor composes: only events after the cursor are scanned and filtered.
    assert.deepEqual(
      board.readScopedDeltaFor('w1', 7).events.map(e => e.seq),
      [8],
    )
    assert.throws(() => board.readScopedDeltaFor('w1', board.head + 1), RangeError)
    board.dispose()
    assert.throws(() => board.readScopedDeltaFor('w1', 0), /after dispose/)
  })
})

describe('c90 M4-A: zero-lease audit workers and coverage-aware open board leads', () => {
  const spawn = (mode: string, area: string) =>
    call('spawn_worker', { mode, area, brief: `${mode} ${area}` })
  const out = (o: Awaited<ReturnType<RootOrchestrator['dispatch']>>): string =>
    o.kind === 'output' ? o.text : ''

  it('a running audit worker never blocks verify on its area; overlapping verify workers still exclude', async () => {
    const { board, root, counters } = harness({ explicitOverride: 5 })
    assert.match(out(await root.dispatch(spawn('audit', 'src/api'))), /^spawned w1 mode=audit/)
    assert.match(
      out(await root.dispatch(spawn('audit', 'src/api/users'))),
      /^spawned w2 mode=audit/,
    )
    assert.equal(counters.filter(c => c === 'board.audit_lease_skipped').length, 2)
    assert.match(out(await root.dispatch(spawn('verify', 'src/api'))), /^spawned w3 mode=verify/)
    assert.equal(
      out(await root.dispatch(spawn('verify', 'src/api/users'))),
      "[host facts] spawn_worker refused: area 'src/api/users' overlaps lease 'src/api' held by w3",
    )
    assert.equal(counters.filter(c => c === 'root.spawn.refused_lease').length, 1)
    assert.equal(board.areaOwner('src/api'), 'w3')
    assert.deepEqual(
      board
        .readDeltaSince(0)
        .events.flatMap(e =>
          e.kind === 'lifecycle' && e.phase === 'spawned' ? [[e.workerId, e.mode]] : [],
        ),
      [
        ['w1', 'audit'],
        ['w2', 'audit'],
        ['w3', 'verify'],
      ],
    )
  })

  it('a lead stays open through an audit spawn and clears once a verify worker covers it', async () => {
    const { board, root } = harness({ explicitOverride: 5 })
    board.postLead('w9', 'src/billing', 'tenant id flows unchecked')
    assert.match(root.hostFacts(), / board_leads_unclaimed=1 /)
    await root.dispatch(spawn('audit', 'src/billing'))
    assert.match(
      root.hostFacts(),
      / board_leads_unclaimed=1 /,
      'an audit spawn never clears a lead',
    )
    await root.dispatch(spawn('verify', 'src/billing/invoices'))
    assert.doesNotMatch(root.hostFacts(), /board_leads_unclaimed=/)
  })

  it('a verify stop without a prove re-opens the lead; a proving stop without a confirmation is only attempted', () => {
    const board = new SwarmBoard(() => {})
    board.postLead('w9', 'src/billing', 'lead')
    board.recordWorkerLifecycle('w1', { phase: 'spawned', mode: 'verify', area: 'src/billing' })
    const open = () =>
      openBoardLeadsSince(board.readDeltaSince(0).events, 0).openLeads.map(l => l.seq)
    assert.deepEqual(open(), [])
    board.recordWorkerLifecycle('w1', { phase: 'stopped', reason: 'finished', proveCalls: 0 })
    assert.deepEqual(open(), [1], 'stopped without a prove: the lead is open again')
    board.recordWorkerLifecycle('w2', { phase: 'spawned', mode: 'verify', area: 'src' })
    board.recordWorkerLifecycle('w3', { phase: 'spawned', mode: 'verify', area: 'src/billing/x' })
    board.recordWorkerLifecycle('w3', { phase: 'stopped', reason: 'finished', proveCalls: 0 })
    assert.deepEqual(open(), [], 'w2 still covers it after w3 stops')
    board.recordWorkerLifecycle('w2', { phase: 'stopped', reason: 'finished', proveCalls: 3 })
    assert.deepEqual(
      open(),
      [1],
      'proving without a board confirmation leaves the lead attempted, unclaimed',
    )
    // A verify worker running when a lead is posted covers it; a lead posted after every verify stop is open.
    board.postLead('w9', 'web', 'later lead')
    assert.deepEqual(open(), [1, 8])
    board.recordWorkerLifecycle('w4', { phase: 'spawned', mode: 'audit', area: 'web' })
    board.recordWorkerLifecycle('w4', { phase: 'stopped', reason: 'finished', proveCalls: 0 })
    assert.deepEqual(open(), [1, 8], 'audit lifecycle never covers a lead')
  })

  it('a lead never counts its own poster as cover: running, proving stop, or re-cover hand-off', () => {
    const board = new SwarmBoard(() => {})
    const open = () =>
      openBoardLeadsSince(board.readDeltaSince(0).events, 0).openLeads.map(l => l.seq)
    board.recordWorkerLifecycle('w1', { phase: 'spawned', mode: 'verify', area: 'src' })
    board.postLead('w1', 'src/billing', 'hand-off from inside my own lease')
    assert.deepEqual(open(), [2], 'the poster is not delivered its own lead, so it never covers it')
    board.recordWorkerLifecycle('w1', { phase: 'stopped', reason: 'finished', proveCalls: 4 })
    assert.deepEqual(open(), [2], "the poster's own proves never settle its hand-off")
    // A peer covers the poster's lead; when the peer stops without a prove, the hand-off skips the poster.
    board.recordWorkerLifecycle('w2', { phase: 'spawned', mode: 'verify', area: 'src/billing' })
    board.recordWorkerLifecycle('w3', { phase: 'spawned', mode: 'verify', area: 'src' })
    board.postLead('w3', 'src/billing/refunds', 'second hand-off')
    assert.deepEqual(open(), [], 'w2 covers both leads')
    board.recordWorkerLifecycle('w2', { phase: 'stopped', reason: 'finished', proveCalls: 0 })
    assert.deepEqual(open(), [6], "w3 re-covers w1's lead but never its own")
    board.recordWorkerLifecycle('w3', { phase: 'stopped', reason: 'finished', proveCalls: 2 })
    assert.deepEqual(
      open(),
      [2, 6],
      "w3's proving stop without a confirmation settles neither lead",
    )
  })
})

describe('W5-5: Root refused writes, whole-target leads, idle open-lead re-surfacing, out-of-lens hand-off', () => {
  const ORIGIN = 'http://127.0.0.1:4013'

  it("the Root's refused DELETE becomes a board lead and a tier0Open obligation (root_agent caller)", async () => {
    const board = new SwarmBoard(() => assert.fail('no truncation expected'))
    const frontier = new RefusedWriteFrontier()
    const counters: string[] = []
    const sink = refusedWriteLeadSink(board, frontier, 'root', n => void counters.push(n))
    const sent: unknown[] = []
    const base = {
      broker: { send: async (_persona: string, req: unknown) => void sent.push(req) },
      kernel: {
        runProofScript: async (input: unknown) => void sent.push(input),
        runExploreScript: async (input: unknown) => void sent.push(input),
      },
    } as unknown as MinimalSwarmRuntime
    const rootRt = withRootIdentity(base, 'root', sink)
    await rootRt.broker.send('alice', { method: 'DELETE', url: `${ORIGIN}/api/items/12` })
    const caller = (sent[0] as { caller: RuntimeRoundCaller }).caller
    assert.equal(caller.kind, 'root_agent')
    // The Root keeps the run-session assignment and run signal; it holds no tenant lane.
    const run = new AbortController().signal
    assert.equal(workerAssignmentIdOf('sess', caller), 'sess')
    assert.equal(callerWorkerIdOf(caller, 'root'), 'root')
    assert.equal(roundCancelOf(run, caller), run)
    assert.equal(laneHopOf(caller, 't1'), 'unlaned')
    const refusal = new SeamBrokerRefusal(
      'BROKER_DENIED',
      ORIGIN,
      'shared_recon_destructive_refused',
    )
    recordSharedReconRefusal(refusal, caller, 'DELETE', '/api/items/12')
    const open = withRefusedWriteFrontier(UNTRACKED_COVERAGE_FACTS, frontier).openFrontier()
    assert.deepEqual(
      open.tier0Open.map(l => l.key),
      ['refused_write:DELETE /api/items/{id}'],
    )
    const leads = openBoardLeadsSince(board.readDeltaSince(0).events, 0).openLeads
    assert.deepEqual(
      leads.map(l => [l.workerId, l.targetArea, l.route]),
      [['root', 'api/items/{id}', 'DELETE /api/items/{id}']],
    )
    assert.deepEqual(counters, ['board.refused_write_posted'])
  })

  it("a 'whole-target' lead reaches running verify workers but only a whole-target worker covers it", () => {
    assert.equal(leaseAreasOverlap(WHOLE_TARGET_LEASE_AREA, 'src/api'), true)
    assert.equal(leaseAreasOverlap('src/api', ` ${WHOLE_TARGET_LEASE_AREA} `), true)
    assert.equal(leaseAreasOverlap('src/api', 'web'), false)
    const board = new SwarmBoard(() => {})
    assert.equal(board.claimArea('w1', 'src/api'), true)
    board.recordWorkerLifecycle('w1', { phase: 'spawned', mode: 'verify', area: 'src/api' })
    const lead = board.postLead(
      'host',
      WHOLE_TARGET_LEASE_AREA,
      'cross-principal 2xx on GET /api/x',
    )
    assert.equal(lead.kind, 'posted')
    const delivered = board.readScopedDeltaFor('w1', 0).events
    assert.ok(
      delivered.some(e => e.kind === 'note' && e.audience === 'lead'),
      'the whole-target lead reaches the running sub-area verify worker',
    )
    const open = () =>
      openBoardLeadsSince(board.readDeltaSince(0).events, 0).openLeads.map(l => l.targetArea)
    assert.deepEqual(open(), [WHOLE_TARGET_LEASE_AREA], 'a sub-area verify worker never covers it')
    board.recordWorkerLifecycle('w1', { phase: 'stopped', reason: 'finished', proveCalls: 0 })
    board.recordWorkerLifecycle('w2', {
      phase: 'spawned',
      mode: 'verify',
      area: WHOLE_TARGET_LEASE_AREA,
    })
    assert.deepEqual(open(), [], 'a whole-target verify worker covers it')
  })

  it('an idle worker slot re-surfaces every unclaimed lead when none changed since the last wait', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'w5-5-idle-'))
    const controller = new AbortController()
    const board = new SwarmBoard(() => {})
    const counters: string[] = []
    const pool = new SwarmWorkerPool({
      // No worker is launched: the pool only reads the board.
      rt: { telemetry: { recordCounter: () => {} } } as unknown as MinimalSwarmRuntime,
      llm: {
        model: 'm',
        complete: async () => assert.fail('no LLM call expected'),
        calls: () => 0,
        spendUsd: () => 0,
      },
      board,
      refusedWrites: new RefusedWriteFrontier(),
      ledger: createSwarmRunLedger(),
      target: 'http://127.0.0.1:9/',
      sessionPrefix: 'w5-5',
      signal: controller.signal,
      admitTurn: () => true,
      budgetUsd: 1,
      deadlineMs: () => null,
      contextWindow: 200_000,
      toolOutputMaxBytes: 64_000,
      scratchRoot: dir,
      counter: n => void counters.push(n),
      failRun: err => {
        throw err
      },
      now: Date.now,
    })
    const idle = { slots: 'idle' } as RootIdleSurfaceFacts
    const busy = { slots: 'busy', noWriteSiblingOps: [] } as unknown as RootIdleSurfaceFacts
    const leadsOf = async (surface: RootIdleSurfaceFacts | null) => {
      const r = JSON.parse((await pool.waitForWorkers(0.01, () => surface)).text) as {
        openLeadCount: number
        openLeads: { seq: number }[]
      }
      return [r.openLeadCount, r.openLeads.map(l => l.seq)]
    }
    try {
      board.postLead('w9', 'src/billing', 'tenant id flows unchecked')
      assert.deepEqual(await leadsOf(null), [1, [1]], 'a new lead is delivered once')
      assert.deepEqual(await leadsOf(busy), [1, []], 'busy slots: no re-delivery')
      assert.deepEqual(await leadsOf(null), [1, []])
      assert.deepEqual(await leadsOf(idle), [1, [1]], 'an idle slot re-surfaces the unclaimed lead')
      assert.deepEqual(counters.filter(n => n === 'root.idle_open_leads_resurfaced').length, 1)
    } finally {
      controller.abort()
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('a lens-scoped worker brief carries the one-line out-of-lens hand-off; a lens-less one does not', () => {
    const handoff =
      'If you spot a concrete defect outside your lens, post it with ' +
      "`kovo-board lead <area> --route 'METHOD /path' <text>` so another lane verifies it."
    const lensed = renderWorkerFocusLines({ lens: 'cross_tenant', attempt: null, leadLine: null })
    assert.equal(lensed.at(-1), handoff)
    assert.equal(lensed.filter(l => l === handoff).length, 1)
    const plain = renderWorkerFocusLines({ lens: null, attempt: null, leadLine: '#3 lead x' })
    assert.ok(!plain.includes(handoff))
  })

  it('the KV-cached session prompts stay at the exact token budget (2139/1698/1940)', () => {
    const r = spawnSync(process.execPath, ['scripts/lib/session-prompt-token-budget.mts'], {
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /"root":2139,"child_audit":1698,"child_verify":1940/)
  })
})
