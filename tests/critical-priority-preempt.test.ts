/**
 * TD-FASTTRACK b: a `critical` (P0) job never parks on merge-train pressure and never starves behind non-critical
 * pool traffic.
 *  - kovo-dispatch-pressure `pressureReason`: a critical merge / fleet lane is admitted as `p0`; named reasons are kept;
 *    a non-critical job fabricates none. `namedCriticalReason`: the merge ticket carries only a named reason.
 *  - merge-train-pressure `admit`: `priority: critical` with no reason is admitted (`critical_priority`) far over
 *    target, while a `normal` run in the same state parks (negative control).
 *  - kovo-dispatch-dag-lease `nodeTicketFacts`: the critical reason rides the merge-train ticket handoff.
 *  - pool-scheduler `selectNode`: a critical coding-worker / pre-enqueue-check is placed on a node whose free cores a
 *    live merge-gate lease reserves (`gate_cores_reserved` for normal), and still waits on the RAM ceiling.
 *  - pool-scheduler `pickWithLeases`: a waiting critical pick posts itself on the admission board, a non-critical
 *    pre-enqueue-check yields its node (`priority_yield`), and the critical pick takes itself down once placed.
 *    A pre-queue Docker suite (`low`) yields to a landing's that waits, and to nobody else.
 *    So does a speculative merge gate; the landing gate yields to nobody.
 *  - pool-scheduler-priority `withPlacementLane`: the job-done pre-enqueue env carries a critical lane to its picks.
 * Pure in-process (temp state dir, in-memory lease store + board); no child processes.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync, appendFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { namedCriticalReason, pressureReason } from '../scripts/lib/kovo-dispatch-pressure.mts'
import { admit } from '../scripts/lib/merge-train-pressure.mts'
import { inflightWeight, leaseInflight } from '../scripts/lib/pool-headroom-cost.mts'
import { LAUNCH_CPU_DECAY_MS } from '../scripts/lib/pool-headroom-limits.mts'
import { createMemoryLeaseStore } from '../scripts/lib/pool-leases.mjs'
import { mergeGateLaneCmd, type GatePriorityLane } from '../scripts/lib/gate-priority-lane.mts'
import {
  gatePickPriority,
  memoryBoard,
  placementLane,
  preEnqueueCpuLane,
  withPlacementLane,
  type WaiterBoard,
} from '../scripts/lib/pool-scheduler-priority.mts'

type Row = Record<string, unknown>
type Decision = { action: string; reason?: string; node?: string; behind?: string }
const { nodeTicketFacts } = (await import(
  '../scripts/lib/kovo-dispatch-dag-lease.mjs' as string
)) as {
  nodeTicketFacts: (job: Row) => { priority?: string; criticalReason: string | null }
}
const { pickWithLeases, selectNode } = (await import(
  '../scripts/pool-scheduler.mjs' as string
)) as {
  selectNode: (nodes: Row[], job: string, inflight: Row, opts: Row) => Decision
  pickWithLeases: (
    nodes: Row[],
    opts: Row,
    leaseOpts: { store: unknown; board: WaiterBoard; env: Record<string, string> },
  ) => { decision: Decision }
}

const GB = 1024 * 1024
const MIN = 60_000
const W1 = 'kovo-worker-1'
const node = (memAvailGb = 110) => ({
  name: W1,
  host: W1,
  local: false,
  interactive: false,
  online: true,
  load1: 6,
  load5: 6,
  nproc: 32,
  memTotalKb: 128 * GB,
  memAvailKb: memAvailGb * GB,
  hasClaude: true,
  hasDocker: true,
  hasKvm: true,
  heavyProcs: { total: 0 },
  diskAvailGb: 500,
  activeContainers: 0,
  activeEphemeralContainers: 0,
})
/** One live merge-gate lease on W1, 10 min old (its launch reservation fully decayed). */
const gateInflight = (cores: number) => {
  const now = Date.now()
  const lease = {
    id: 'g',
    node: W1,
    jobKind: 'merge-gate',
    cores,
    ramGb: 8,
    startedAt: now - 10 * MIN,
    renewedAt: now,
  }
  return leaseInflight([{ ...lease, ttlMs: 15 * MIN, expiresAt: now + 15 * MIN }], now)
}
const quiet = <T>(fn: () => T): T => {
  const write = process.stderr.write
  process.stderr.write = (() => true) as typeof process.stderr.write
  try {
    return fn()
  } finally {
    process.stderr.write = write
  }
}

describe('lease fold behind the gate-core reservation (pool-headroom-cost)', () => {
  it('launch CPU decays to 0, RAM to its residual, gate cores fold apart from leased cores', () => {
    const now = 1_000_000_000
    const halfMs = LAUNCH_CPU_DECAY_MS / 2
    const { a, b, ...rest } = leaseInflight(
      [
        { node: 'a', jobKind: 'merge-gate', cores: 8, ramGb: 10, startedAt: now - halfMs },
        { node: 'a', jobKind: 'coding-worker', cores: 4, ramGb: 8, startedAt: now },
        { node: 'b', jobKind: 'worker-gate', cores: '6', ramGb: 8, startedAt: now - 60 * MIN },
        { jobKind: 'merge-gate', cores: 99 },
      ],
      now,
    )
    assert.deepEqual(rest, {}, 'a lease without a node folds nowhere')
    assert.deepEqual(a, {
      cores: 4.5,
      ramGb: 10 * inflightWeight(halfMs) + 2,
      jobs: 2,
      gates: 1,
      leasedCores: 0.5,
      gateCoresLeased: 8,
      gateCoresLaunch: 4,
      cpuFloorJobs: 0,
      mergeGates: 1,
    })
    assert.deepEqual([b?.cores, b?.leasedCores, b?.ramGb, b?.gates], [0, 6, 4, 1])
  })
})

describe('critical reason defaults (kovo-dispatch)', () => {
  it('a critical merge or fleet lane defaults to p0; explicit reasons win; non-critical fabricates none', () => {
    assert.equal(pressureReason({ mergePriority: 'critical' }, {}), 'p0')
    assert.equal(pressureReason({ priority: 'critical' }, {}), 'p0')
    assert.equal(pressureReason({}, { priority: 'critical' }), 'p0')
    assert.equal(
      pressureReason({ priority: 'critical', criticalReason: 'main-red' }, {}),
      'main-red',
    )
    assert.equal(
      pressureReason({}, { priority: 'critical', criticalReason: 'merge-infra' }),
      'merge-infra',
    )
    assert.equal(pressureReason({ priority: 'normal' }, { priority: 'critical' }), null)
    assert.equal(pressureReason({ mergePriority: 'high' }, {}), null)
  })

  it('top worker priority alone never makes the merge ticket an emergency', () => {
    assert.equal(namedCriticalReason({}, {}), null)
    assert.equal(namedCriticalReason({ criticalReason: 'main-red' }, {}), 'main-red')
    assert.equal(namedCriticalReason({}, { criticalReason: 'merge-infra' }), 'merge-infra')
  })

  it('the merge-train ticket handoff carries the critical reason', () => {
    const facts = nodeTicketFacts({ stream: 's', mergePriority: 'critical', criticalReason: 'p0' })
    assert.deepEqual([facts.priority, facts.criticalReason], ['critical', 'p0'])
    assert.equal(nodeTicketFacts({ stream: 's' }).criticalReason, null)
  })
})

describe('merge-train-pressure admits critical priority far over target', () => {
  it('priority critical without a reason is admitted; a normal run in the same state parks', async t => {
    const root = mkdtempSync(join(tmpdir(), 'p0-pressure-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    const state = join(root, 'state')
    mkdirSync(state, { recursive: true })
    mkdirSync(join(root, 'gate'), { recursive: true })
    const entries = Array.from({ length: 4 }, (_, i) => ({
      branch: `agents/q${i}`,
      state: 'queued',
      enqueuedAt: new Date(Date.now() - 50 * MIN).toISOString(), // waiting 50 min: over the 20 min target
    }))
    const queue = { schema: 'kovo.merge-train-queue/v1', updatedAt: null, entries }
    writeFileSync(join(state, 'merge-train-queue.json'), JSON.stringify(queue))
    const landing = {
      schemaVersion: 1,
      sha: '1'.padStart(40, '0'),
      branch: 'agents/old',
      stream: 'old',
    }
    const event = { ...landing, priority: 'normal', changedFiles: ['a.txt'], touchesKernel: false }
    const mergedAt = new Date(Date.now() - 50 * MIN).toISOString()
    appendFileSync(
      join(state, 'main-landings.jsonl'),
      `${JSON.stringify({ ...event, mergedAt })}\n`,
    )
    const env = { HOME: root, KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: join(root, 'gate') }
    const run = { mode: 'implement', criticalReason: null, lease: [], repair: null } as const
    const req = { ...run, held: false }
    const p0 = await admit({ ...req, stream: 'p0-fix', priority: 'critical' }, env, process.pid)
    assert.deepEqual(p0, {
      kind: 'admit',
      stream: 'p0-fix',
      why: { kind: 'exempt', reason: 'critical_priority' },
    })
    const plain = await admit({ ...req, stream: 'feat', priority: 'normal' }, env, process.pid)
    assert.equal(plain.kind, 'park')
  })
})

describe('pool-scheduler P0 placement', () => {
  it('placementLane: CLI value, else KOVO_JOB_PRIORITY, else normal; unknown values throw', () => {
    assert.equal(placementLane(undefined, {}), 'normal')
    assert.equal(placementLane(undefined, { KOVO_JOB_PRIORITY: 'P0' }), 'critical')
    assert.equal(placementLane('high', { KOVO_JOB_PRIORITY: 'critical' }), 'high')
    assert.throws(() => placementLane('urgent', {}), /priority must be/)
  })

  it('withPlacementLane hands a critical job lane to its job-done pre-enqueue picks', () => {
    const env = { PATH: '/bin' }
    const lane = placementLane(undefined, withPlacementLane(env, 'critical'))
    assert.equal(lane, 'critical')
    assert.equal(withPlacementLane(env, undefined), env)
    assert.equal(placementLane(undefined, withPlacementLane(env, null)), 'normal')
    // On its node the critical check also runs ahead of the coding workers; any other one yields to them.
    assert.equal(preEnqueueCpuLane(withPlacementLane(env, 'critical')), 'speculative')
    assert.equal(preEnqueueCpuLane(withPlacementLane(env, 'high')), 'advisory')
    assert.equal(preEnqueueCpuLane(env), 'advisory')
  })

  it('a critical coding-worker / pre-enqueue-check / kernel-review is placed past gate_cores_reserved; normal waits', () => {
    const inflight = gateInflight(27) // all but 0.2 of the usable cores: no room for even a 0.5-core job
    for (const job of ['coding-worker', 'pre-enqueue-check', 'kernel-review']) {
      const normal = selectNode([node()], job, inflight, { priority: 'normal' }) as Decision
      const p0 = selectNode([node()], job, inflight, { priority: 'critical' }) as Decision
      assert.deepEqual([normal.action, normal.reason], ['wait', 'gate_cores_reserved'], job)
      assert.deepEqual([p0.action, p0.node], ['place', W1], job)
    }
  })

  it('a critical pick still respects the RAM safety ceiling', () => {
    const p0 = selectNode([node(6)], 'coding-worker', gateInflight(20), {
      priority: 'critical',
    }) as Decision
    assert.deepEqual([p0.action, p0.reason], ['wait', 'insufficient_ram'])
  })

  it('a waiting critical pick holds its node: non-critical checks yield until it is placed', () => {
    const board = memoryBoard()
    const store = createMemoryLeaseStore()
    const pick = (rows: Row[], o: Row) =>
      quiet(
        () =>
          pickWithLeases(rows, { job: 'pre-enqueue-check', ...o }, { store, board, env: {} })
            .decision as Decision,
      )
    const p0Wait = pick([node(6)], { priority: 'critical', leasePid: process.pid })
    assert.equal(p0Wait.action, 'wait')
    assert.deepEqual(
      board.list().map(w => [w.priority, w.pid, w.nodes]),
      [['critical', process.pid, [W1]]],
    )
    const feature = pick([node()], { priority: 'normal', leasePid: process.ppid, noLease: true })
    assert.deepEqual(
      [feature.action, feature.reason, feature.behind],
      ['wait', 'priority_yield', 'pre-enqueue-check:critical'],
    )
    const featureWorker = pick([node()], {
      job: 'coding-worker',
      leasePid: process.ppid,
      noLease: true,
    })
    assert.equal(featureWorker.reason, 'priority_yield')
    const gate = pick([node()], { job: 'worker-gate', leasePid: process.ppid, noLease: true })
    assert.equal(gate.action, 'place', 'only coding-worker / pre-enqueue-check yield')
    const p0Placed = pick([node()], { priority: 'critical', leasePid: process.pid, noLease: true })
    assert.deepEqual([p0Placed.action, board.list().length], ['place', 0])
    const after = pick([node()], { priority: 'normal', leasePid: process.ppid, noLease: true })
    assert.equal(after.action, 'place')
  })

  describe('Docker suites of a landing and of a pre-queue check (both `merge-train-check`)', () => {
    const W2 = 'kovo-worker-2'
    const setup = () => {
      const board = memoryBoard()
      const store = createMemoryLeaseStore()
      const pick = (rows: Row[], o: Row) =>
        quiet(
          () =>
            pickWithLeases(
              rows,
              { job: 'merge-train-check', noLease: true, leasePid: process.ppid, ...o },
              { store, board, env: {} },
            ).decision,
        )
      const landing = (rows: Row[], o: Row = {}) =>
        pick(rows, { priority: 'critical', leasePid: process.pid, ...o })
      return { board, pick, landing }
    }

    it('a pre-queue suite yields to a landing that waits, and is placed once none does', () => {
      const { board, pick, landing } = setup()
      assert.equal(pick([node()], { priority: 'low' }).action, 'place')
      assert.equal(landing([node(2)]).action, 'wait')
      const held = pick([node()], { priority: 'low' })
      assert.deepEqual(
        [held.action, held.reason, held.behind],
        ['wait', 'priority_yield', 'merge-train-check:critical'],
      )
      // The merge train's own row tools ask in `normal`: they wait for no suite.
      assert.equal(pick([node()], { priority: 'normal' }).action, 'place')
      assert.deepEqual([landing([node()]).action, board.list().length], ['place', 0])
      assert.equal(pick([node()], { priority: 'low' }).action, 'place')
    })

    it("a speculative merge gate yields to a landing's suite that waits; the landing gate never does", () => {
      const { pick, landing } = setup()
      const gate = (lane: GatePriorityLane) =>
        pick([node()], { job: 'merge-gate', priority: gatePickPriority(lane) })
      assert.equal(gate('speculative').action, 'place', 'nothing waits')
      assert.equal(landing([node(2)]).action, 'wait')
      const held = gate('speculative')
      assert.deepEqual(
        [held.action, held.reason, held.behind],
        ['wait', 'priority_yield', 'merge-train-check:critical'],
      )
      assert.equal(gate('landing').action, 'place')
      assert.equal(gate('speculative_critical').action, 'place', "a critical ticket's gate")
      assert.equal(landing([node()]).action, 'place')
      assert.equal(gate('speculative').action, 'place', 'the suite has its worker')
    })

    it("a critical ticket's speculative gate still runs in the speculative CPU lane", () => {
      const cmd = 'bash scripts/worker-gate.sh'
      const speculative = mergeGateLaneCmd('speculative', cmd)
      assert.match(speculative, /KOVO_GATE_PRIORITY_LANE=speculative;/)
      assert.equal(mergeGateLaneCmd('speculative_critical', cmd), speculative)
    })

    it('a speculative merge gate does not wait for a critical job of another kind', () => {
      const { pick, landing } = setup()
      assert.equal(landing([node(2)], { job: 'coding-worker' }).action, 'wait')
      const priority = gatePickPriority('speculative')
      assert.equal(pick([node()], { job: 'merge-gate', priority }).action, 'place')
    })

    it('a pre-queue suite does not wait for a critical job that is no landing', () => {
      const { pick, landing } = setup()
      assert.equal(landing([node(2)], { job: 'coding-worker' }).action, 'wait')
      assert.equal(pick([node()], { priority: 'low' }).action, 'place')
    })

    it('a landing that needs Podman holds only the nodes that have it', () => {
      const { board, pick, landing } = setup()
      const other = { ...node(), name: W2, host: W2 }
      const podman = { ...node(2), hasPodman: true }
      assert.equal(landing([podman, other], { requiredCap: 'podman' }).action, 'wait')
      assert.deepEqual(
        board.list().map(w => w.nodes),
        [[W1]],
      )
      const beside = pick([{ ...podman, ...node() }, other], { priority: 'low' })
      assert.deepEqual([beside.action, beside.node], ['place', W2])
    })

    it('a landing suite still meets the memory refusal', () => {
      const got = setup().landing([node(2)])
      assert.deepEqual([got.action, got.reason], ['wait', 'pool_saturated'])
    })
  })
})
