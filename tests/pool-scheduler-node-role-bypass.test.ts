/**
 * GATE-NODE a node roles hold on every pre-enqueue placement path, not only inside pool-scheduler `selectNode`:
 *  - GATE-NODE-SHARE a: the merge_checks_first kovo-worker-3 takes a `pre-enqueue-check` while it runs no merge gate (a
 *    merge-train check books one core and does not count: W3-DOCKER-SHARE a), on the scheduler's pick and on the shard
 *    floor pick alike; while it runs one the check waits
 *    (`node_gate_running`, a transient capacity wait; still a late-join slot) and lands there once the lease ends;
 *  - every other class stays refused there, and a merge gate or train check still takes the node first beside a check;
 *  - the floor pick never leases a shard onto a `gateDisabled` node while a warm-farm scan holds a lock there, and
 *    leaves it a late-join slot for when the scan ends;
 *  - a retry pick classifies selectNode's permanent `refuse` as a refuse (never a cast-through wait that would spawn a
 *    shard on an undefined node).
 * Hermetic: injected node rows, real scheduler/headroom placement, in-memory lease transaction (< 1s).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  headroomRetryPick,
  placePreEnqueuePeers,
  preEnqueuePoolLibs,
} from '../scripts/lib/pre-enqueue-shard-run.mts'
import { newJobWait } from '../scripts/lib/pool-critical-waiter.mts'
import { createMemoryLeaseStore } from '../scripts/lib/pool-leases.mjs'
import { memoryBoard } from '../scripts/lib/pool-scheduler-priority.mts'
import { joinShardLine } from '../scripts/lib/pre-enqueue-shard-line.mts'
import { JOB_PROFILES } from '../scripts/lib/pool-profiles.mjs'
import { defaultShardedGateDeps } from '../scripts/lib/remote-sharded-gate.mts'

type Lib = Awaited<ReturnType<typeof preEnqueuePoolLibs>>
type Row = Parameters<Lib['roleAdmittedNodes']>[0][number]

const GB = 1024 * 1024
const W = (i: number) => `kovo-worker-${i}`
const node = (name: string): Row =>
  ({
    name,
    host: name,
    local: false,
    interactive: false,
    online: true,
    load1: 0,
    load5: 0,
    nproc: 32,
    memTotalKb: 128 * GB,
    memAvailKb: 120 * GB,
    hasClaude: true,
    hasDocker: true,
    hasKvm: true,
    heavyProcs: { total: 0 },
    diskAvailGb: 500,
    activeContainers: 0,
    activeEphemeralContainers: 0,
  }) as unknown as Row

const real = await preEnqueuePoolLibs()
type Decision = {
  readonly action: string
  readonly node?: string
  readonly reason?: string
  readonly rejected?: readonly { readonly node: string; readonly reason: string }[]
}
// Untyped .mjs modules (no allowJs): typed dynamic imports.
const { CAPACITY_WAIT_REASONS, leaseInflight, pickWithLeases, selectNode } = (await import(
  '../scripts/pool-scheduler.mjs' as string
)) as {
  CAPACITY_WAIT_REASONS: readonly string[]
  leaseInflight: (leases: readonly Lease[], now: number) => Record<string, object>
  selectNode: (nodes: Row[], job: string, inflight?: object, opts?: object) => Decision
  pickWithLeases: (
    nodes: Row[],
    o: { job: string; priority?: string; nodeName?: string },
    leaseOpts: { store: object; env: Record<string, string> },
  ) => { decision: Decision; lease: { id: string; node: string } | null }
}
const { readLeaseSnapshot, releasePlacementLease } = (await import(
  '../scripts/lib/pool-leases.mjs' as string
)) as {
  readLeaseSnapshot: (o: { store: object }) => { gateDemand: unknown }
  releasePlacementLease: (id: string, o: { store: object }) => boolean
}
type Lease = {
  readonly node: string
  readonly jobKind: string
  readonly cores: number
  readonly ramGb: number
  readonly startedAt: number
}
/** A live lease past the launch-CPU decay. */
const lease = (on: string, jobKind: string): Lease => {
  const { cores, ramGb } = JOB_PROFILES[jobKind]!
  return { node: on, jobKind, cores, ramGb, startedAt: Date.now() - 10 * 60_000 }
}
const CHECK = 'pre-enqueue-check'
const MERGE_KINDS = ['merge-gate', 'merge-train-check'] as const
const HELD_BACK = 'node_gate_running'
let leaseSeq = 0
/** Real selection; the lease ledger is an in-memory stand-in (a place leases, anything else does not). */
const transact = (select: (s: object) => { action: string }, leases: readonly Lease[] = []) => {
  const inflightByNode = leaseInflight(leases, Date.now())
  const decision = select({ leases, inflightByNode, lastPlacedAt: {}, gateDemand: null })
  return { decision, lease: decision.action === 'place' ? { id: `L${++leaseSeq}` } : null }
}
/** A shard line no other check stands in. */
const ownLine = () => joinShardLine(memoryBoard(), {}, () => {})
const hermetic = (rows: Row[], headroom: 'none' | 'real', leases: readonly Lease[] = []): Lib =>
  ({
    ...real,
    probePool: async () => ({ nodes: rows }),
    transactPlacement: ({ select }: { select: (s: object) => { action: string } }) =>
      transact(select, leases),
    pickWithLeases: (nodes: Row[], o: { job: string; minHeadroom: number }) => {
      // `none`: every node is below shard headroom, so placement falls through to the floor pick.
      const minHeadroom = headroom === 'none' ? 2 : o.minHeadroom
      return transact(
        s =>
          real.selectNode(nodes, o.job, (s as { inflightByNode: object }).inflightByNode, {
            minHeadroom,
          }) as { action: string },
        leases,
      )
    },
  }) as unknown as Lib

describe('pre-enqueue placement honours the merge_checks_first role of kovo-worker-3', () => {
  it('floor picks lease kovo-worker-3 only while it runs no merge gate, else keep it as a slot', async () => {
    const place = (leases: readonly Lease[]) => {
      const lib = hermetic([node(W(1)), node(W(2)), node(W(3))], 'none', leases)
      return placePreEnqueuePeers(
        lib,
        [],
        [],
        5,
        ownLine(),
        () => {},
        newJobWait('pre-enqueue-check', false),
      )
    }
    for (const leases of [[], [lease(W(3), CHECK)], [lease(W(3), 'merge-train-check')]]) {
      const idle = await place(leases)
      assert.deepEqual(idle.picks.map(p => p.node).sort(), [W(1), W(2), W(3)])
      assert.equal(idle.unplaced, 0)
    }
    const busy = await place([lease(W(3), 'merge-gate')])
    assert.deepEqual(busy.picks.map(p => p.node).sort(), [W(1), W(2)])
    assert.equal(busy.unplaced, 1)
  })

  it('floor picks skip a gateDisabled node while a scan runs there and keep it as a late-join slot', async () => {
    const place = (scanLocks: number) => {
      const slow = { ...node(W(4)), gateDisabled: true, scanLocks } as Row
      const beside = { ...node(W(1)), scanLocks } as Row // a gate node takes checks beside its scan
      return placePreEnqueuePeers(
        hermetic([slow, beside], 'none'),
        [],
        [],
        5,
        ownLine(),
        () => {},
        newJobWait('pre-enqueue-check', false),
      )
    }
    const busy = await place(1)
    assert.deepEqual(
      busy.picks.map(p => p.node),
      [W(1)],
    )
    assert.equal(busy.unplaced, 1)
    const idle = await place(0)
    assert.deepEqual(idle.picks.map(p => p.node).sort(), [W(1), W(4)])
    assert.equal(idle.unplaced, 0)
  })

  const wait = newJobWait('pre-enqueue-check', false)
  it('a retry whose only candidate is kovo-worker-3 is placed when idle and waits while a gate runs there', () => {
    const rows = [node(W(3))]
    const idle = headroomRetryPick(hermetic(rows, 'real'), rows, wait)
    assert.ok(idle.action === 'place' && idle.node === W(3), JSON.stringify(idle))
    assert.deepEqual(
      headroomRetryPick(hermetic(rows, 'real', [lease(W(3), 'merge-gate')]), rows, wait),
      { action: 'wait', reason: HELD_BACK },
    )
    const beside = headroomRetryPick(
      hermetic(rows, 'real', [lease(W(3), 'merge-train-check')]),
      rows,
      wait,
    )
    assert.ok(beside.action === 'place' && beside.node === W(3), JSON.stringify(beside))
  })

  it("a retry classifies the scheduler's permanent refuse as a refuse, never a wait", () => {
    const refused = { decision: { action: 'refuse', reason: 'node_role_gate_only' }, lease: null }
    const lib = {
      ...hermetic([node(W(3))], 'real'),
      pickWithLeases: () => refused,
    } as unknown as Lib
    assert.deepEqual(headroomRetryPick(lib, [node(W(3))], wait), refused.decision)
  })

  it('an unleased decision that is neither wait nor refuse fails closed (never run on an undefined node)', () => {
    const lib = {
      ...hermetic([node(W(2))], 'real'),
      pickWithLeases: () => ({ decision: { action: 'place', node: W(2) }, lease: null }),
    } as unknown as Lib
    assert.throws(() => headroomRetryPick(lib, [node(W(2))], wait), /unleased decision "place"/)
  })

  it('a retry on an admitted node is a leased place carrying node and host', () => {
    const lib = hermetic([node(W(2))], 'real')
    const pick = headroomRetryPick(lib, [node(W(2))], wait)
    assert.equal(pick.action, 'place')
    assert.ok(pick.action === 'place' && pick.node === W(2) && pick.host === W(2) && pick.leaseId)
  })
})

describe('GATE-NODE-SHARE a: kovo-worker-3 takes pre-queue checks while no merge gate runs there', () => {
  const quiet = <T>(fn: () => T): T => {
    const write = process.stderr.write
    process.stderr.write = (() => true) as typeof process.stderr.write
    try {
      return fn()
    } finally {
      process.stderr.write = write
    }
  }
  const under = (...leases: Lease[]) => leaseInflight(leases, Date.now())
  /** No free CPU at all, as a check bursting over every core leaves it. */
  const burst = (name: string) => ({ ...node(name), load1: 40, load5: 40 }) as Row

  it('a check waits while a gate holds the node and lands there once the lease ends, a train check never holds it', () => {
    assert.ok(CAPACITY_WAIT_REASONS.includes(HELD_BACK), 'every poller re-polls it')
    for (const kind of MERGE_KINDS)
      // A train check books one core. `critical` drops the gate-core fold and so does an idle train: neither may drop the rule.
      for (const priority of ['normal', 'critical']) {
        const at = `${kind} ${priority}`
        const leaseOpts = { store: createMemoryLeaseStore() as object, env: {} }
        const pick = (job: string) =>
          quiet(() => pickWithLeases([node(W(3))], { job, priority }, leaseOpts))
        const gate = pick(kind)
        assert.equal(gate.lease?.node, W(3), at)
        const held = pick(CHECK)
        if (kind === 'merge-train-check') {
          assert.equal(held.lease?.node, W(3), at)
          continue
        }
        assert.deepEqual([held.decision.action, held.decision.reason], ['wait', HELD_BACK], at)
        assert.equal(held.lease, null, at)
        assert.ok(releasePlacementLease(gate.lease!.id, leaseOpts), at)
        assert.equal(pick(CHECK).lease?.node, W(3), at)
      }
  })

  it('a held node beside permanently refused ones is still a wait, and a free sibling takes the check', () => {
    const inflight = under(lease(W(3), 'merge-gate'))
    const draining = { ...node(W(1)), state: 'draining' } as Row
    const wait = selectNode([draining, node(W(3))], CHECK, inflight)
    assert.deepEqual([wait.action, wait.reason], ['wait', HELD_BACK])
    const spill = selectNode([node(W(1)), node(W(3))], CHECK, inflight)
    assert.deepEqual([spill.action, spill.node], ['place', W(1)])
    assert.deepEqual(
      spill.rejected?.map(r => [r.node, r.reason]),
      [[W(3), HELD_BACK]],
    )
  })

  it('every other non-merge kind stays permanently refused there, idle or not', () => {
    const others = Object.keys(JOB_PROFILES).filter(
      k => k !== CHECK && !(MERGE_KINDS as readonly string[]).includes(k),
    )
    for (const kind of ['coding-worker', 'docker-build', 'bench-scan', 'worker-gate', 'kvm-cert'])
      assert.ok(others.includes(kind), kind)
    for (const kind of others)
      for (const inflight of [{}, under(lease(W(3), 'merge-gate')), under(lease(W(3), CHECK))]) {
        const d = selectNode([node(W(3))], kind, inflight)
        assert.deepEqual([d.action, d.reason], ['refuse', 'node_role_gate_only'], kind)
      }
  })

  it('a gate or train check still takes the node first beside a check, even one that uses every core', () => {
    const inflight = under(lease(W(3), CHECK))
    for (const kind of MERGE_KINDS)
      for (const w3 of [node(W(3)), burst(W(3))]) {
        const d = selectNode([node(W(1)), node(W(2)), w3], kind, inflight)
        assert.deepEqual([d.action, d.node], ['place', W(3)], kind)
        assert.equal(selectNode([w3], kind, inflight).node, W(3), `${kind} pinned`)
      }
    // Without a check there, the same load is not the check's: the gate goes to a node with headroom, as before.
    assert.equal(selectNode([node(W(1)), burst(W(3))], 'merge-gate').node, W(1))
    // A node already running a gate is not idle, check or no check: the next gate spreads.
    const both = under(lease(W(3), CHECK), lease(W(3), 'merge-gate'))
    assert.equal(selectNode([node(W(1)), node(W(3))], 'merge-gate', both).node, W(1))
  })

  it('a sharded gate leases the node beside a check that uses every core, weighed at the shard floor', async () => {
    const rows = [node(W(1)), burst(W(3))]
    const lib = {
      ...hermetic(rows, 'real', [lease(W(3), CHECK)]),
      loadPoolConfig: () => rows,
      leasesDisabled: () => false,
      releasePlacementLease: () => true,
    } as unknown as Lib
    const placed = await defaultShardedGateDeps(async () => lib).placeNodes('graph', 1, [])
    assert.deepEqual(
      placed.nodes.map(n => n.name),
      [W(3)],
    )
    assert.ok(placed.nodes[0]!.capacity > 0)
  })

  it('a check never records gate demand', () => {
    const store = createMemoryLeaseStore() as object
    const pick = (job: string) =>
      quiet(() => pickWithLeases([node(W(3))], { job }, { store, env: {} }))
    pick('merge-gate')
    assert.equal(pick(CHECK).decision.reason, HELD_BACK)
    assert.equal(readLeaseSnapshot({ store }).gateDemand, null)
  })
})
