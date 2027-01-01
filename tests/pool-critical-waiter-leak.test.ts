/**
 * A critical pre-enqueue pick drops its admission-board waiter whenever it stops waiting (pool-critical-waiter
 * `openCriticalWait`, owner-scoped via pre-enqueue-shard-run `withCriticalWaitScope`): the headroom pass posts a
 * `pre-enqueue-check:critical` waiter on every candidate node while it waits; falling through to a floor pick, timing
 * out or throwing must take it down, so a later normal pick on a free node places instead of yielding to a stale waiter.
 * A post-job offload's capacity wait (post-job-capacity-wait) keeps the same promise on every way out.
 * Real `pickWithLeases` / `openCriticalWait` over one in-memory lease store + board; the rest of the libs are stubs.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'

import { newJobWait, priorityBoard } from '../scripts/lib/pool-critical-waiter.mts'
import { createMemoryLeaseStore } from '../scripts/lib/pool-leases.mjs'
import { memoryBoard, type WaiterBoard } from '../scripts/lib/pool-scheduler-priority.mts'
import { offloadWithCapacityWait } from '../scripts/lib/post-job-capacity-wait.mts'
import { runOnPoolNodeAtRef } from '../scripts/lib/post-job-remote-offload.mts'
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
const { pickWithLeases, openCriticalWait } = (await import(
  '../scripts/pool-scheduler.mjs' as string
)) as {
  pickWithLeases: (
    nodes: Row[],
    opts: Row,
    leaseOpts: LeaseOpts,
  ) => { decision: Decision; lease: null | { id: string } }
  openCriticalWait: (job: string, ownerPid: number, leaseOpts: LeaseOpts) => () => void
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
    openCriticalWait: (job: string, pid: number) => openCriticalWait(job, pid, { board }),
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
      placePreEnqueuePeers(
        lib,
        [node()],
        [],
        1,
        ownLine(),
        () => {},
        newJobWait('pre-enqueue-check', false),
      ),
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
      quiet(() =>
        placePreEnqueuePeers(
          lib,
          [node()],
          [],
          1,
          ownLine(),
          () => {},
          newJobWait('pre-enqueue-check', false),
        ),
      ),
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
          wait: newJobWait('pre-enqueue-check', false),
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

const ROOT = resolve(import.meta.dirname, '..')
const SUITE = 'merge-train-check'
const tmp = mkdtempSync(join(tmpdir(), 'critical-waiter-'))
after(() => rmSync(tmp, { recursive: true, force: true }))

/**
 * A critical post-job offload whose `pick` is the real `pickWithLeases` on a board of its own; `nodes[i]` is the
 * node pick i sees (the last repeats), or the error its transport throws. `between`: the board's waiters at each sleep.
 */
function offloadRig(nodes: readonly (Row | Error)[], cwd = ROOT) {
  const ledger = join(mkdtempSync(join(tmp, 'rig-')), 'leases.json')
  const env = { ...process.env, KOVO_JOB_PRIORITY: 'critical', KOVO_POOL_LEASES_PATH: ledger }
  const board = priorityBoard(env)
  const store = createMemoryLeaseStore()
  const between: number[] = []
  let [picks, now] = [0, 0]
  const run = {
    label: 'suite',
    cwd,
    env,
    timeoutMs: 45_000,
    say: () => {},
    jobKind: SUITE,
    baseRef: 'HEAD',
    argv: ['true'],
    writes: [],
    requiredCap: null,
    wait: null,
    scheduler: (args: readonly string[]) => {
      if (args[0] !== 'pick') return { status: 0, stdout: '{}', stderr: '' }
      const at = nodes[Math.min(picks++, nodes.length - 1)]!
      if (at instanceof Error) throw at
      const pid = Number(args[args.indexOf('--lease-pid') + 1])
      const job = args[args.indexOf('--job') + 1]
      const { decision, lease } = pickWithLeases(
        [at],
        { job, leasePid: pid },
        { store, env, board },
      )
      const d = { ...decision, leaseId: lease?.id }
      return { status: 0, stdout: JSON.stringify(d), stderr: '' }
    },
  }
  const sleep = (ms: number) => {
    between.push(board.list().length)
    now += ms
  }
  const clock = {
    now: () => now,
    sleep,
    mark: () => ({ path: null, offset: 0 }),
    wake: (_since: unknown, ms: number) => (sleep(ms), 'journal_off' as const),
  }
  /** What another process's low-priority pre-queue Docker suite is told on a free node. */
  const lowSuite = () =>
    pickWithLeases(
      [node()],
      { job: SUITE, priority: 'low', leasePid: process.ppid, noLease: true },
      { store: createMemoryLeaseStore(), board, env: {} },
    ).decision
  const wait = () =>
    offloadWithCapacityWait({ ...run, clock }, held => runOnPoolNodeAtRef({ ...run, wait: held }))
  return { run, board, between, lowSuite, wait }
}

describe('two critical waits of one process for one job share the waiter', () => {
  const pick = (lib: Lib, at: PoolRow) =>
    lib.pickWithLeases([at], {
      job: 'pre-enqueue-check',
      minHeadroom: 0.25,
      leasePid: process.pid,
      wait: newJobWait('pre-enqueue-check', false),
    })

  for (const end of ['gives up', 'places'] as const)
    it(`the first ${end}: the second keeps its waiter until it ends too`, async () => {
      const { lib, board } = criticalLib('place')
      const second = Promise.withResolvers<void>()
      const waiting = withCriticalWaitScope(lib, async () => {
        await quiet(() => pick(lib, node(6)))
        await second.promise
      })
      await withCriticalWaitScope(lib, async () => {
        const { lease } = await quiet(() => pick(lib, node(end === 'places' ? 110 : 6)))
        assert.equal(lease !== null, end === 'places')
      })
      assert.equal(board.list().length, 1, 'the second wait still stands on the board')
      second.resolve()
      await waiting
      assert.equal(board.list().length, 0)
    })
})

describe('a critical post-job offload never leaves a stale board waiter', () => {
  it('given up after its time is spent: the waiter stood between the picks and is gone after', async () => {
    const r = offloadRig([node(6)])
    const out = await quiet(r.wait)
    assert.ok(out.where === 'unplaced' && out.cause === 'capacity', JSON.stringify(out))
    assert.match(out.reason, /capacity wait spent/)
    assert.ok(r.between.length > 0 && r.between.every(n => n === 1), `${r.between}`)
    assert.equal(r.board.list().length, 0)
    assert.equal((await quiet(r.lowSuite)).action, 'place')
  })

  it('a pick that throws after a waiting one', async () => {
    const r = offloadRig([node(6), new Error('transport broke')])
    await assert.rejects(quiet(r.wait), /transport broke/)
    assert.deepEqual(r.between, [1])
    assert.equal(r.board.list().length, 0)
  })

  it('a repo the pool does not serve', async () => {
    const r = offloadRig([node(6)], tmp)
    const out = await quiet(r.wait)
    assert.match(out.where === 'unplaced' ? out.reason : '', /repo-not-pool-served/)
    assert.equal(r.board.list().length, 0)
  })

  it('placed after a wait', async () => {
    const r = offloadRig([node(6), node()])
    assert.equal((await quiet(r.wait)).where, 'remote')
    assert.deepEqual(r.between, [1])
    assert.equal(r.board.list().length, 0)
  })

  it('a single pick without a capacity wait', async () => {
    const r = offloadRig([node(6)])
    assert.equal((await quiet(() => runOnPoolNodeAtRef(r.run))).where, 'unplaced')
    assert.equal(r.board.list().length, 0)
  })
})
