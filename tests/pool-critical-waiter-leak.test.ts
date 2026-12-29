/**
 * A critical pre-enqueue pick drops its admission-board waiter whenever it stops waiting (pool-critical-waiter
 * `dropCriticalWait`, owner-scoped via pre-enqueue-shard-run `withCriticalWaitScope`): the headroom pass posts a
 * `pre-enqueue-check:critical` waiter on every candidate node while it waits; falling through to a floor pick, timing
 * out or throwing must take it down, so a later normal pick on a free node places instead of yielding to a stale waiter.
 * Real `pickWithLeases` / `dropCriticalWait` over one in-memory lease store + board; the rest of the libs are stubs.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { createMemoryLeaseStore } from '../scripts/lib/pool-leases.mjs'
import { memoryBoard, type WaiterBoard } from '../scripts/lib/pool-scheduler-priority.mts'
import { joinShardLine } from '../scripts/lib/pre-enqueue-shard-line.mts'
import {
  placePreEnqueuePeers,
  withCriticalWaitScope,
} from '../scripts/lib/pre-enqueue-shard-run.mts'

type Row = Record<string, unknown>
type Decision = { action: string; reason?: string; node?: string; behind?: string }
type LeaseOpts = { store?: unknown; board: WaiterBoard; env?: Record<string, string> }
type Lib = Parameters<typeof placePreEnqueuePeers>[0]
type PoolRow = Parameters<typeof placePreEnqueuePeers>[1][number]
const { pickWithLeases, dropCriticalWait } = (await import(
  '../scripts/pool-scheduler.mjs' as string
)) as {
  pickWithLeases: (
    nodes: Row[],
    opts: Row,
    leaseOpts: LeaseOpts,
  ) => { decision: Decision; lease: null | { id: string } }
  dropCriticalWait: (job: string, ownerPid: number, leaseOpts: LeaseOpts) => void
}

const GB = 1024 * 1024
const W1 = 'kovo-worker-1'
/** `memAvailGb` 6: below the RAM safety ceiling, so even a critical pick waits (posting its waiter); 110: free. */
const node = (memAvailGb = 110): PoolRow & Row =>
  ({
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
  }) as unknown as PoolRow & Row
const quiet = async <T>(fn: () => Promise<T> | T): Promise<T> => {
  const write = process.stderr.write
  process.stderr.write = (() => true) as typeof process.stderr.write
  try {
    return await fn()
  } finally {
    process.stderr.write = write
  }
}

/** A shard line no other check stands in. */
const ownLine = () => joinShardLine(memoryBoard(), {}, () => {})

/**
 * A critical pre-enqueue lane: the headroom pass is the real scheduler pick (a RAM-starved node, so it waits and posts
 * its waiter); the floor pick (`transactPlacement`) records how many waiters it saw, then places or throws.
 */
function criticalLib(floor: 'place' | 'throw') {
  const board = memoryBoard()
  const store = createMemoryLeaseStore()
  const seenAtFloor: number[] = []
  const lib = {
    SHARD_GATE_MIN_HEADROOM: 0.25,
    JOB_PROFILES: { 'pre-enqueue-check': { cores: 8, ramGb: 20, containers: 0 } },
    probePool: async () => ({ nodes: [node(6)] }),
    roleAdmittedNodes: (nodes: Row[]) => nodes,
    pickWithLeases: (nodes: Row[], o: Row) =>
      pickWithLeases(nodes, { ...o, priority: 'critical' }, { store, board, env: {} }),
    dropCriticalWait: (job: string, pid: number) => dropCriticalWait(job, pid, { board }),
    shardFloorStragglerCheck: (n: { name: string }) => ({
      node: n.name,
      containers: null,
      cpuPsi: null,
      verdict: 'clean',
    }),
    shardForeignLoadCheck: (n: { name: string }) => ({
      node: n.name,
      foreignCores: null,
      withShardPerCore: null,
      verdict: 'unknown',
    }),
    withContainerReservations: (nodes: Row[]) => nodes,
    selectCheckFloorNode: (nodes: { name: string; host: string }[]) => ({
      action: 'place',
      node: nodes[0].name,
      host: nodes[0].host,
      effectiveFreeRatio: 0.1,
      headroom: { usableCores: 16 },
    }),
    leaseTtlMs: () => 60_000,
    parsePickDecision: (text: string) => JSON.parse(text),
    transactPlacement: (tx: { select: (s: object) => Decision }) => {
      seenAtFloor.push(board.list().length)
      if (floor === 'throw') throw new TypeError('floor pick bug')
      const decision = tx.select({
        gateDemand: null,
        leases: [],
        inflightByNode: {},
        lastPlacedAt: {},
      })
      return { decision, lease: { id: 'F1' } }
    },
  } as unknown as Lib
  /** A normal pre-enqueue pick on the (free) node, as a sibling check would make it. */
  const normalPick = () =>
    pickWithLeases(
      [node()],
      { job: 'pre-enqueue-check', priority: 'normal', leasePid: process.ppid, noLease: true },
      {
        store,
        board,
        env: {},
      },
    ).decision
  return { lib, board, seenAtFloor, normalPick }
}

describe('a critical pre-enqueue pick never leaves a stale board waiter', () => {
  it('falling through to a floor pick drops the waiter: a later normal pick places, never priority_yield', async () => {
    const { lib, board, seenAtFloor, normalPick } = criticalLib('place')
    const { picks } = await quiet(() =>
      placePreEnqueuePeers(lib, [node()], [], 1, ownLine(), () => {}),
    )
    assert.deepEqual(
      picks.map(p => p.node),
      [W1],
      'the floor pick placed the shard',
    )
    assert.deepEqual(
      seenAtFloor,
      [0],
      'the waiting headroom pass posted a waiter, dropped before the floor pick',
    )
    assert.equal(board.list().length, 0)
    const after = await quiet(() => normalPick())
    assert.equal(after.action, 'place', JSON.stringify(after))
  })

  it('a throw after the headroom wait still drops the waiter and propagates', async () => {
    const { lib, board, normalPick } = criticalLib('throw')
    await assert.rejects(
      quiet(() => placePreEnqueuePeers(lib, [node()], [], 1, ownLine(), () => {})),
      /floor pick bug/,
    )
    assert.equal(board.list().length, 0)
    assert.equal((await quiet(() => normalPick())).action, 'place')
  })

  it('a scope that times out waiting, or throws mid-wait, drops the waiter it posted', async () => {
    for (const end of ['timeout', 'throw'] as const) {
      const { lib, board, normalPick } = criticalLib('place')
      const run = withCriticalWaitScope(lib, async () => {
        const d = lib.pickWithLeases([node(6)], {
          job: 'pre-enqueue-check',
          minHeadroom: 0.25,
          leasePid: process.pid,
        })
        assert.equal(d.lease, null)
        assert.equal(board.list().length, 1, 'the waiting pick posted its waiter')
        const blocked = normalPick()
        assert.equal(blocked.reason, 'priority_yield', 'a live waiter holds its node')
        if (end === 'throw') throw new Error('poll failed')
        return d.decision
      })
      if (end === 'throw')
        await assert.rejects(
          quiet(() => run),
          /poll failed/,
        )
      else await quiet(() => run)
      assert.equal(board.list().length, 0, `${end}: waiter dropped`)
      assert.equal((await quiet(() => normalPick())).action, 'place', end)
    }
  })

  it("a merge gate's critical waiter is never posted on a gateDisabled node: a coding pick there never yields", async () => {
    const board = memoryBoard()
    const store = createMemoryLeaseStore()
    const slow = { ...node(), name: 'kovo-slow', host: 'kovo-slow', gateDisabled: true }
    const critical = await quiet(() =>
      pickWithLeases(
        [node(6), slow],
        { job: 'merge-gate', priority: 'critical', leasePid: process.pid, noLease: true },
        { store, board, env: {} },
      ),
    )
    assert.equal(critical.decision.action, 'wait', JSON.stringify(critical.decision))
    assert.deepEqual(
      board.list().map(w => w.nodes),
      [[W1]],
      'the waiter holds only the node that can take the gate',
    )
    const coding = await quiet(
      () =>
        pickWithLeases(
          [slow],
          { job: 'coding-worker', priority: 'normal', leasePid: process.ppid, noLease: true },
          { store, board, env: {} },
        ).decision,
    )
    assert.equal(coding.action, 'place', JSON.stringify(coding))
    assert.equal(coding.node, 'kovo-slow')
  })
})
