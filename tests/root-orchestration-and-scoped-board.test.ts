import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { resolveMaxSubWorkers } from '../src/server/core/budgets/run-safety-budgets-workload.ts'
import type { KovoConcurrencyTopology } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  canonicalLeaseArea,
  leaseAreasOverlap,
  RootOrchestrator,
  type RootOrchestrationHost,
  type RootWorkerSpec,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { COORDINATOR_SWARM_TOOLS } from '../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import { renderSwarmBoardEvent, SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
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
    activeChildren: () => launched.length,
    uncollectedReports: () => 0,
    waitForWorkers: async waitSec =>
      JSON.stringify({ wokeOn: 'heartbeat', waitSec: waitSec ?? null }),
    provesRun: () => ({ authz: provesRun, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    openFrontier: () => ({ tier0Open: [] }),
    sourceModulesProgress: () => ({ inspected: 0, total: 0 }),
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
      source: 'explicit_override',
      clamped: false,
    })
    const four = resolveMaxSubWorkers({ explicitOverride: 4, maxAgents: 2 }, 0.01, 10, TABLES)
    assert.equal(four.maxChildren, 3)
    const huge = resolveMaxSubWorkers({ explicitOverride: 500 }, 1, 60, TABLES)
    assert.equal(huge.maxAgents, RUN_WORKER_CONCURRENCY_HARD_CEILINGS.maxWorkerConcurrency + 1)
    assert.equal(huge.clamped, true)
  })

  it('scales children by BOTH budget and window lanes, capped by maxAgents', () => {
    // $0.45 affords 3 lanes, 600 s affords 7: the budget binds.
    assert.equal(resolveMaxSubWorkers(undefined, 0.45, 600, TABLES).maxChildren, 3)
    // 160 s affords 2 lanes.
    assert.equal(resolveMaxSubWorkers({}, 10, 160, TABLES).maxChildren, 2)
    // Neither affords one lane: solo Root.
    assert.equal(resolveMaxSubWorkers(undefined, 0.1, 600, TABLES).maxChildren, 0)
    const capped = resolveMaxSubWorkers({ maxAgents: 3 }, 10, 3600, TABLES)
    assert.deepEqual(capped, { maxAgents: 3, maxChildren: 2, source: 'max_agents', clamped: false })
    const unbounded = resolveMaxSubWorkers(undefined, undefined, undefined, TABLES)
    assert.equal(unbounded.maxChildren, RUN_WORKER_CONCURRENCY_DEFAULTS.maxScaled)
    assert.throws(() => resolveMaxSubWorkers({ explicitOverride: 0 }, 1, 60, TABLES), RangeError)
    assert.throws(() => resolveMaxSubWorkers({ maxAgents: 1.5 }, 1, 60, TABLES), RangeError)
  })
})

describe('RootOrchestrator control tools', () => {
  it('spawns audit | verify workers on canonical leases and refuses overlapping areas', async () => {
    const { board, root, launched } = harness({ explicitOverride: 4 })
    const a = await root.dispatch(
      call('spawn_worker', { mode: 'audit', area: './src//api/', brief: 'read guards' }),
    )
    assert.equal(a.kind, 'output')
    assert.match(a.kind === 'output' ? a.text : '', /^spawned w1 mode=audit area='src\/api'/)
    const b = await root.dispatch(
      call('spawn_worker', { mode: 'verify', area: 'src/api/users', brief: 'probe' }),
    )
    assert.equal(
      b.kind === 'output' && b.text,
      "[host facts] spawn_worker refused: area 'src/api/users' overlaps lease 'src/api' held by w1",
    )
    const c = await root.dispatch(
      call('spawn_worker', { mode: 'verify', area: 'src/apiv2', brief: 'probe' }),
    )
    assert.match(c.kind === 'output' ? c.text : '', /^spawned w2 mode=verify/)
    assert.deepEqual(
      launched.map(s => [s.workerId, s.mode, s.area]),
      [
        ['w1', 'audit', 'src/api'],
        ['w2', 'verify', 'src/apiv2'],
      ],
    )
    assert.equal(board.areaOwner('src/api'), 'w1')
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
      ['spawn_worker', 'wait_for_workers', 'message_worker', 'finish_scan'],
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

  it('gives ONE proves_run=0 reflection on the first finish_scan, then accepts an explicit disposition', async () => {
    const { root, counters } = harness({ explicitOverride: 2 })
    const missing = await root.dispatch(call('finish_scan', { summary: 'done' }))
    assert.match(
      missing.kind === 'output' ? missing.text : '',
      /disposition \(verified \| inconclusive/,
    )
    const first = await root.dispatch(
      call('finish_scan', { disposition: 'verified', summary: 'done' }),
    )
    assert.equal(first.kind, 'output')
    assert.match(
      first.kind === 'output' ? first.text : '',
      /^\[host facts\] finish_scan not applied yet .*: spend=\$0\.25\/\$2\.00 seconds_to_deadline=600 .*proves_run=0/,
    )
    assert.equal(root.disposition, null)
    const second = await root.dispatch(
      call('finish_scan', { disposition: 'inconclusive', summary: 'nothing proven' }),
    )
    assert.deepEqual(second, {
      kind: 'finished',
      disposition: 'inconclusive',
      summary: 'nothing proven',
    })
    assert.equal(root.disposition, 'inconclusive')
    assert.equal(counters.filter(c => c === 'root.finish.reflection').length, 1)
    const after = await root.dispatch(
      call('spawn_worker', { mode: 'audit', area: 'a', brief: 'b' }),
    )
    assert.match(
      after.kind === 'output' ? after.text : '',
      /already accepted \(disposition=inconclusive\)/,
    )
  })

  it('reflects once even after proves ran (C49 6B), and narration-only turns never terminate', async () => {
    const { root } = harness({ explicitOverride: 2 }, 3)
    const n = root.narrationOnly()
    assert.equal(n.kind, 'continue')
    assert.match(
      n.notice,
      /^\[host notice\] No tool called .*idle_slots=1 .*call finish_scan when done/,
    )
    assert.equal(root.disposition, null)
    const first = await root.dispatch(call('finish_scan', { disposition: 'budget', summary: 's' }))
    assert.equal(first.kind, 'output')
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
    assert.deepEqual(board.leaseConflict('w2', 'src/api/users/'), { area: 'src/api', owner: 'w1' })
    assert.equal(board.leaseConflict('w1', 'src/api/users'), null, 'own lease never conflicts')
    assert.equal(board.leaseConflict('w2', 'web'), null)
  })

  it('delivers only confirmations, own messages and overlapping-lease lifecycle (O(N), not full fan-out)', () => {
    const board = new SwarmBoard(() => {})
    const spawn = (id: string, area: string) => {
      board.claimArea(id, area)
      board.recordWorkerLifecycle(id, { phase: 'spawned', area })
    }
    spawn('w1', 'src/api')
    spawn('w2', 'src/api/admin')
    spawn('w3', 'web')
    board.postNote('w2', 'w2 untargeted fact')
    board.postMessage('root', 'w3', 'for w3 only')
    board.postMessage('root', 'w1', 'for w1 only')
    board.markConfirmed({ workerId: 'w3', oracle: 'idor', receiptId: 'r1', operationKey: 'GET /x' })
    board.recordWorkerLifecycle('w2', { phase: 'stopped', reason: 'done' })
    board.recordWorkerLifecycle('w3', { phase: 'stopped', reason: 'done' })

    const w1 = board.readScopedDeltaFor('w1', 0)
    assert.equal(w1.cursor, board.head)
    assert.deepEqual(w1.events.map(renderSwarmBoardEvent), [
      '#2 w2 spawned on src/api/admin',
      '#6 note (root -> w1) for w1 only',
      '#7 confirmed idor on GET /x by w3 (receipt r1)',
      '#8 w2 stopped: done',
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
