/**
 * Concurrent sharded merge gates spread across idle gate-capable nodes (GATE-25S-FIX g-c), hermetic, < 2s:
 *  - a second sharded gate never re-picks the merge_checks_first kovo-worker-3 while the first gate's live lease runs
 *    there, even after the 60s launch-CPU decay zeroed that lease's billed cores; an idle kovo-worker-3 still goes first;
 *  - the gate-lease rank penalty (pool-placement-spread `placementRankPenalty`) and the shard floor pick
 *    (pool-headroom `selectShardFloorNode`) rank a gate-holding node behind an idle sibling;
 *  - one gate never takes two shards on one machine through two pool rows aliasing the same host;
 *  - the gateDisabled kovo-worker-4 never takes a shard;
 *  - the shard floor skips a node whose load outside the pool's slices (`pressure.poolCpuShare`) leaves no core for a
 *    shard while another node can take it, still floor-places the same load when it is pool-worker load (it yields to
 *    kovo-gates.slice), and fails open (every node placed) when every node is saturated that way;
 *  - the pre-queue check's floor pick (pre-enqueue-shard-run `placePreEnqueuePeers`) takes the node running the fewest
 *    checks among those a further shard fits, and waits (`checks_over_capacity`) when none fits, whatever the load is;
 *  - `selectShardFloorNode` refuses a call that omits a held-shard count (never a silent 0).
 *  - the last try of a sharded gate (`idleNode`) takes the least loaded calm node the gate runs nothing on, never an
 *    overloaded one: its whole load plus one task is at or under one per core, while a pre-queue check needs room for a
 *    whole shard there. Its new lease books that one core, until a whole shard goes on there; one it already holds keeps
 *    its lease, which counts as no load, and a pick that waits records no gate demand. `othersLoad` judges that node once nothing of the try is in the CPU window any more;
 *  - the straggler guard (pool-headroom-straggler) skips on a known hot reading and never on a missing one.
 * Real scheduler / headroom / ranking code; the lease ledger is an in-memory stand-in whose leases start 10 minutes
 * ago (past LAUNCH_CPU_DECAY_MS).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'

import {
  createBaseCheckClassifier,
  makeRerunChecksOnBase,
} from '../scripts/lib/merge-batch-main-red-checks.mts'
import { newJobWait } from '../scripts/lib/pool-critical-waiter.mts'
import { shardFloorStragglerCheck } from '../scripts/lib/pool-headroom-straggler.mts'
import { placementRankPenalty } from '../scripts/lib/pool-placement-spread.mts'
import { LAST_TRY_CORES, shardPickCapacity } from '../scripts/lib/pool-shard-floor-foreign.mts'
import { memoryBoard } from '../scripts/lib/pool-scheduler-priority.mts'
import { joinShardLine } from '../scripts/lib/pre-enqueue-shard-line.mts'
import { placePreEnqueuePeers, preEnqueuePoolLibs } from '../scripts/lib/pre-enqueue-shard-run.mts'
import {
  defaultShardedGateDeps,
  poolLibs,
  type ShardNode,
} from '../scripts/lib/remote-sharded-gate.mts'
import { othersLoadAfter } from '../scripts/lib/sharded-gate-cross-host-retry.mts'

type Inflight = Record<string, unknown>
type Picked = { action: string; node: string }
// Untyped .mjs modules (no allowJs): typed dynamic imports.
const { leaseInflight, selectShardFloorNode } = (await import(
  '../scripts/lib/pool-headroom.mjs' as string
)) as {
  leaseInflight: (leases: readonly object[], now: number) => Inflight
  selectShardFloorNode: (nodes: readonly object[], inflight: Inflight, o: object) => Picked
}
const { selectNode } = (await import('../scripts/pool-scheduler.mjs' as string)) as {
  selectNode: (nodes: readonly object[], job: string, inflight: Inflight, o: object) => Picked
}

// Hermetic gate-health state (drainUnhealthyGateNodes reads `<state>/gate`): never the runner host's.
const STATE = mkdtempSync(join(tmpdir(), 'gate-shard-spread-'))
const priorState = process.env.KOVO_STATE_DIR
process.env.KOVO_STATE_DIR = STATE
after(() => {
  if (priorState === undefined) delete process.env.KOVO_STATE_DIR
  else process.env.KOVO_STATE_DIR = priorState
  rmSync(STATE, { recursive: true, force: true })
})

const GB = 1024 * 1024
const HELD_NONE = { lastPlacedAt: {}, cleanHeldShards: 0, fitHeldShards: 0 }
const AGED_MS = 10 * 60_000
const W = (i: number) => `kovo-worker-${i}`
type Row = { readonly name: string; readonly host: string; readonly [k: string]: unknown }
const node = (name: string, extra: Record<string, unknown> = {}): Row => ({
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
  ...extra,
})
const FLEET = (): Row[] =>
  [0, 1, 2, 3].map(i => node(W(i))).concat(node(W(4), { gateDisabled: true }))

type Lease = {
  id: string
  node: string
  jobKind: string
  cores: number
  ramGb: number
  startedAt: number
}
const agedGateLease = (on: string, id = `seed-${on}`): Lease => ({
  id,
  node: on,
  jobKind: 'merge-gate',
  cores: 8,
  ramGb: 8,
  startedAt: Date.now() - AGED_MS,
})

const real = await poolLibs()
type Lib = typeof real
/** Real pool libs over `rows`, with an in-memory ledger whose every lease is already past the launch-CPU decay. */
function hermeticLib(rows: Row[], leases: Lease[]): Lib {
  let seq = 0
  return {
    ...real,
    probePool: async () => ({ nodes: rows }),
    loadPoolConfig: () => rows,
    leasesDisabled: () => false,
    releasePlacementLease: (id: string) => {
      const i = leases.findIndex(l => l.id === id)
      if (i >= 0) leases.splice(i, 1)
      return i >= 0
    },
    transactPlacement: ({ select, lease }) => {
      const now = Date.now()
      const decision = select({
        leases,
        inflightByNode: leaseInflight(leases, now),
        lastPlacedAt: {},
      }) as {
        action: string
        node?: string
      }
      if (decision.action !== 'place') return { decision, lease: null }
      const spec = lease(decision)
      if (!spec) return { decision, lease: null }
      const rec = {
        ...(spec as Lease),
        id: `L${++seq}`,
        node: String(decision.node),
        startedAt: now - AGED_MS,
      }
      leases.push(rec)
      return { decision, lease: rec }
    },
  } as Lib
}
const place = async (lib: Lib, limit: number): Promise<readonly ShardNode[]> =>
  (await defaultShardedGateDeps(async () => lib).placeNodes('graph', limit, [])).nodes

describe('concurrent sharded merge gates spread across idle gate-capable nodes', () => {
  it('a second gate spreads onto idle nodes instead of piling onto the first gate (after launch decay)', async () => {
    const rows = FLEET()
    const leases: Lease[] = []
    const lib = hermeticLib(rows, leases)
    const a = (await place(lib, 2)).map(n => n.name)
    assert.equal(a[0], W(3), `idle merge_checks_first node goes first: ${a}`)
    const b = (await place(lib, 2)).map(n => n.name)
    assert.equal(b.length, 2, String(b))
    assert.deepEqual(
      b.filter(n => a.includes(n)),
      [],
      `batch B ${b} must not share a node with batch A ${a}`,
    )
    assert.deepEqual([...a, ...b].sort(), [W(0), W(1), W(2), W(3)])
  })

  it('a single pick skips a busy kovo-worker-3 and still prefers it when idle', () => {
    const rows = FLEET()
    // kovo-worker-3 slightly busier than its idle siblings: the role preference alone puts it first.
    rows[3] = node(W(3), { load1: 2, load5: 2 })
    const idle = selectNode(rows, 'merge-gate', {}, {})
    assert.equal(idle.node, W(3))
    const busy = selectNode(
      rows,
      'merge-gate',
      leaseInflight([agedGateLease(W(3))], Date.now()),
      {},
    )
    assert.equal(busy.action, 'place')
    assert.ok([W(0), W(1), W(2)].includes(busy.node), busy.node)
  })

  it('never splits one gate across two pool rows aliasing the same host', async () => {
    const rows = [node(W(3)), node(W(0)), node('kovo-worker-0-alias', { host: W(0) })]
    const picked = await place(hermeticLib(rows, []), 3)
    assert.deepEqual(picked.map(p => p.host).sort(), [W(0), W(3)])
  })
})

describe('the idle node of a last try', () => {
  const held = (i: number): ShardNode => ({
    name: W(i),
    host: W(i),
    leaseId: `held-${i}`,
    capacity: 8,
  })
  /** The gate holds nodes 0, 1 and 2 and runs something on node 0. */
  const idle = async (rows: Row[]) => {
    const leases = [0, 1, 2].map(i => agedGateLease(W(i), `held-${i}`))
    const tracked: unknown[] = []
    const lib = hermeticLib(rows, leases)
    const spied = {
      ...lib,
      transactPlacement: (o: Parameters<Lib['transactPlacement']>[0]) => {
        tracked.push(o.trackGateDemand)
        return lib.transactPlacement(o)
      },
    }
    const pick = await defaultShardedGateDeps(async () => spied).idleNode(
      [held(0)],
      [held(1), held(2)],
      () => true,
    )
    assert.ok(!tracked.includes(true), String(tracked))
    const over = pick.kind === 'none_calm' ? pick.over.map(c => c.node).sort() : []
    return { pick: pick.kind === 'calm' ? pick.node : null, over, leases: leases.map(l => l.id) }
  }
  const load = (i: number, cores: number, extra: object = {}) =>
    node(W(i), { load1: cores, load5: cores, ...extra })
  const OWN = ['held-0', 'held-1', 'held-2']

  it('takes its own idle node under its old lease when that is the least loaded', async () => {
    const { pick, leases } = await idle([load(0, 0), load(1, 20), load(2, 2), load(3, 12)])
    assert.deepEqual(pick, held(2))
    assert.deepEqual(leases, OWN)
  })

  it('leases a node it does not hold when that one is less loaded, never a busy one', async () => {
    const { pick, leases } = await idle([load(0, 0), load(1, 20), load(2, 12), load(3, 2)])
    assert.equal(pick?.name, W(3))
    assert.deepEqual(leases, [...OWN, pick?.leaseId])
  })

  it('books one core and the memory of a shard, and the cores of a shard once one goes on there', async () => {
    const store = createMemoryLeaseStore()
    const lib = {
      ...real,
      ...{ probePool: async () => ({ nodes: [load(0, 30)] }), loadPoolConfig: () => [load(0, 30)] },
      transactPlacement: (o: object) => transactPlacement({ ...o, store }),
      renewPlacementLease: (id: string, o: object) => renewPlacementLease(id, { ...o, store }),
    } as unknown as Lib
    const deps = defaultShardedGateDeps(async () => lib)
    const pick = await deps.idleNode([], [], () => true)
    assert.ok(pick.kind === 'calm')
    const booked = () => store.ledger.leases.map(l => [l.id, l.jobKind, l.cores, l.ramGb])
    const { cores, ramGb } = real.JOB_PROFILES['merge-gate']
    const { leaseId } = pick.node
    assert.deepEqual(booked(), [[leaseId, 'merge-gate', LAST_TRY_CORES, ramGb]])
    for (const alone of [false, true]) {
      deps.book(pick.node, alone)
      await delay(0)
      renewPlacementLease(leaseId, { store }) // the heartbeat leaves the booking as it is
      assert.deepEqual(booked(), [[leaseId, 'merge-gate', alone ? LAST_TRY_CORES : cores, ramGb]])
    }
  })

  it('takes no overloaded node, not even the least bad one, and names them', async () => {
    const loaded = await idle([load(0, 0), load(1, 40), saturated(W(2), 0.95)])
    assert.deepEqual([loaded.pick, loaded.over, loaded.leases], [null, [W(1), W(2)], OWN])
  })

  it('needs room for one task, not for a shard, on a machine of any size', async () => {
    const small = { nproc: 8 }
    for (const calm of [load(1, 30), load(1, 31), load(1, 6, small), load(1, 7, small)])
      assert.equal((await idle([load(0, 0), calm])).pick?.name, W(1), JSON.stringify(calm))
    for (const full of [load(1, 31.5), load(1, 7.5, small)])
      assert.deepEqual((await idle([load(0, 0), full])).over, [W(1)], JSON.stringify(full))
  })

  it('finds none when only the busy node is left', async () => {
    assert.deepEqual(await idle([load(0, 0)]), { pick: null, over: [], leases: OWN })
  })

  it('idle leases of other waiting gates keep no node from being calm', async () => {
    const leases = ['x', 'y'].map(id => agedGateLease(W(3), id))
    const deps = defaultShardedGateDeps(async () =>
      hermeticLib([node(W(3), { nproc: 16 })], leases),
    )
    assert.equal((await deps.idleNode([], [], () => true)).kind, 'calm')
  })

  it('a fault of the probe is no answer about the nodes', async () => {
    const lib = { ...hermeticLib(FLEET(), []), probePool: () => Promise.reject(new Error('ssh')) }
    const { value } = await logged(() =>
      defaultShardedGateDeps(async () => lib as Lib).idleNode([], [], () => true),
    )
    assert.deepEqual(value, { kind: 'none_calm', over: [] })
  })
})

describe('the load other work puts on the node of an ended last try', () => {
  /**
   * The node's probe in simulated seconds from the try's end (0): `cpuBusyRatio` is measured since the newest sample that
   * is 5 s old, as pool-psi-probe.mts does it, and every busy core is outside `kovo.slice`, a test's containers included.
   */
  const after = async (busy: (at: number) => number, probes: readonly number[], share = 0) => {
    let now = 0
    let samples: readonly number[] = [-60]
    const reading = (at: number) => {
      const from = samples.find(s => at - s >= 5) ?? at - 0.2
      if (at - (samples[0] ?? -60) >= 5) samples = [at, samples[0] ?? at]
      const steps = Array.from({ length: 100 }, (_, i) =>
        busy(from + ((i + 0.5) * (at - from)) / 100),
      )
      return steps.reduce((a, b) => a + b, 0) / steps.length
    }
    for (const at of probes) reading(at) // other processes probe the node too
    const atEnd = [...samples]
    const naive = reading(0)
    samples = atEnd
    const lib = {
      loadPoolConfig: () => FLEET(),
      probePool: async ({ nodes }: { nodes: readonly object[] }) => {
        assert.deepEqual(
          nodes.map(n => (n as Row).name),
          [W(0)],
        )
        const pressure = { cpuBusyRatio: reading(now), poolCpuShare: share }
        return { nodes: [node(W(0), { load1: 90, pressure })] }
      },
    }
    const at = { name: W(0), host: W(0), leaseId: 'L', capacity: 8 }
    const sleep = async (ms: number) => void (now += ms / 1000)
    const check = await othersLoadAfter(lib, at, null, { sleep, say: assert.fail })
    return { naive, verdict: check.verdict }
  }
  const untilEnd = (at: number) => (at < 0 ? 1 : 0)

  it("is not the try's own, whenever the node was last probed", async () => {
    for (const probes of [[], [-20], [-7, -2], [-4.9], [-0.1]]) {
      const { naive, verdict } = await after(untilEnd, probes)
      assert.ok(naive > 0.9, 'a reading at the end of the try shows its own containers as foreign')
      assert.equal(verdict, 'fits', String(probes))
    }
  })

  it('is over while other work goes on, and unknown without its share', async () => {
    assert.equal((await after(() => 1, [-2])).verdict, 'over')
    assert.equal((await after(() => 1, [-2], 0.9)).verdict, 'fits', 'load of the pool slices')
    assert.equal((await after(() => 1, [-2], -1)).verdict, 'unknown')
  })

  it('is over only when it leaves no core for the one task of the try', async () => {
    assert.equal((await after(() => 30 / 32, [-2])).verdict, 'fits')
    assert.equal((await after(() => 31.5 / 32, [-2])).verdict, 'over')
  })

  it('a node that answers no probe is unknown', async () => {
    const lib = { ...real, loadPoolConfig: () => FLEET(), probePool: async () => ({ nodes: [] }) }
    const io = { sleep: async () => {}, say: assert.fail }
    const at = { name: W(0), host: W(0), leaseId: 'L', capacity: 8 }
    assert.equal((await othersLoadAfter(lib, at, null, io)).verdict, 'unknown')
  })
})

describe('gate-lease-aware ranking', () => {
  it('placementRankPenalty charges a live gate lease beyond its plain lease share', () => {
    const n = node(W(0))
    const plain = placementRankPenalty(n, 'merge-gate', { cores: 0, ramGb: 0, jobs: 1 }, 4)
    const gate = placementRankPenalty(n, 'merge-gate', { cores: 0, ramGb: 0, jobs: 1, gates: 1 }, 4)
    assert.ok(gate > plain, `${gate} > ${plain}`)
  })

  it('placementRankPenalty adds live CPU pressure: max(psi some max(avg10, avg60) share, load1/nproc - 1)', () => {
    const cpu = (avg10: number, avg60: number) => ({
      cpu: { avg10, avg60, peak: Math.max(avg10, avg60) },
    })
    const pen = (o: Record<string, unknown>) =>
      placementRankPenalty(node(W(0), o), 'coding-worker', undefined, 4)
    assert.equal(pen({}), 0)
    assert.equal(pen({ pressure: cpu(45, 30) }), 0.45)
    assert.equal(pen({ pressure: cpu(10, 40) }), 0.4) // a stall that left avg10 still ranks the node down
    assert.equal(pen({ load1: 48, load5: 48, nproc: 32 }), 0.5) // oversubscribed run queue, no PSI
    assert.equal(pen({ load1: 16, load5: 16, nproc: 32 }), 0) // load within cores is already in headroom
  })

  it('the shard floor pick prefers a gate-free node over a freer node holding a decayed gate lease', () => {
    const rows = [node(W(0)), node(W(1), { load1: 6, load5: 6 })]
    const inflight = leaseInflight([agedGateLease(W(0))], Date.now())
    const d = selectShardFloorNode(rows, inflight, HELD_NONE)
    assert.equal(d.action, 'place')
    assert.equal(d.node, W(1))
    // Without live gate leases the freer node still wins.
    assert.equal(selectShardFloorNode(rows, {}, HELD_NONE).node, W(0))
  })
})

/** A fully busy 32-core node whose CPU time is `poolShare` pool-slice load (the rest runs outside `kovo.slice`). */
const saturated = (name: string, poolShare: number): Row =>
  node(name, {
    load1: 57,
    load5: 57,
    pressure: {
      cpu: null,
      memory: null,
      io: null,
      procsRunning: null,
      procsBlocked: null,
      cpuBusyRatio: 1,
      poolCpuShare: poolShare,
      unreadable: [],
    },
  })
/** Stderr lines written while `fn` runs (the placement log channel). */
async function logged<T>(fn: () => Promise<T>): Promise<{ value: T; lines: string[] }> {
  const lines: string[] = []
  const write = process.stderr.write.bind(process.stderr)
  process.stderr.write = ((chunk: string | Uint8Array) => {
    lines.push(...String(chunk).split('\n').filter(Boolean))
    return true
  }) as typeof process.stderr.write
  try {
    return { value: await fn(), lines }
  } finally {
    process.stderr.write = write
  }
}
const names = (picked: readonly ShardNode[]): string[] => picked.map(p => p.name).sort()

describe('shard floor counts load that does not yield to kovo-gates.slice', () => {
  it('skips a node saturated by load outside the pool slices while another node takes the shard', async () => {
    // kovo-worker-3 idle (headroom pass); 1 and 2 busy with pool-worker load; 0 busy with a VM outside kovo.slice.
    const rows = [saturated(W(0), 0.1), saturated(W(1), 0.95), saturated(W(2), 0.95), node(W(3))]
    const { value, lines } = await logged(() => place(hermeticLib(rows, []), 4))
    assert.deepEqual(names(value), [W(1), W(2), W(3)])
    const skip = lines.filter(l => l.startsWith(`SHARD_FLOOR_FOREIGN_SKIP node=${W(0)} `))
    assert.ok(skip.length > 0, lines.join('\n'))
    assert.match(skip[0]!, /nonyielding_cores=28\.8 with_shard_per_core=1\.15 fit_held=\d/)
  })

  it('still floor-places the same saturation when it is pool-worker load (it yields to the gate slice)', async () => {
    const rows = [saturated(W(0), 0.95), saturated(W(1), 0.95), saturated(W(2), 0.95), node(W(3))]
    const { value, lines } = await logged(() => place(hermeticLib(rows, []), 4))
    assert.deepEqual(names(value), [W(0), W(1), W(2), W(3)])
    assert.deepEqual(
      lines.filter(l => l.startsWith('SHARD_FLOOR_FOREIGN')),
      [],
    )
  })

  it('fails open when every node is saturated by non-yielding load: never fewer than one shard', async () => {
    const rows = [0, 1, 2, 3].map(i => saturated(W(i), 0))
    const { value, lines } = await logged(() => place(hermeticLib(rows, []), 4))
    assert.ok(value.length >= 1, 'at least one shard')
    assert.deepEqual(names(value), [W(0), W(1), W(2), W(3)])
    assert.ok(value.every(n => n.capacity > 0))
    assert.equal(lines.filter(l => l.startsWith('SHARD_FLOOR_FOREIGN_FAIL_OPEN')).length, 4)
  })

  it('an unsampled pool share (legacy probe, no cgroup v2) is never skipped', () => {
    const rows = [node(W(0), { load1: 64, load5: 64 })]
    const d = selectShardFloorNode(rows, {}, { ...HELD_NONE, fitHeldShards: 1 })
    assert.equal(d.action, 'place')
    assert.equal(d.node, W(0))
  })

  it('the floor-raised balancer weight stops at the cores non-yielding load leaves', () => {
    const at = (foreignCores: number | null) =>
      shardPickCapacity(
        { effectiveFreeRatio: 0, headroom: { usableCores: 27.2 }, foreignLoad: { foreignCores } },
        0.05,
      )
    assert.equal(at(null), 0.05 * 27.2)
    assert.equal(at(4), 0.05 * 27.2)
    assert.ok(Math.abs(at(26.7) - 0.5) < 1e-9, String(at(26.7)))
    assert.equal(at(40), 0.05 * 27.2, 'a fail-open pick with no room keeps the plain floor weight')
  })

  it('refuses a call that omits a held-shard count (never a silent 0)', () => {
    const rows = [node(W(0))]
    assert.throws(
      () => selectShardFloorNode(rows, {}, { lastPlacedAt: {}, cleanHeldShards: 0 }),
      /fitHeldShards must be a held-shard count/,
    )
    assert.throws(
      () => selectShardFloorNode(rows, {}, { lastPlacedAt: {}, fitHeldShards: 0 }),
      /cleanHeldShards must be a held-shard count/,
    )
  })

  it('pre-enqueue floor pick: the only candidate is saturated, so nothing is placed', async () => {
    type PreLib = Awaited<ReturnType<typeof preEnqueuePoolLibs>>
    const pre = await preEnqueuePoolLibs()
    // kovo-worker-1 holds the run's shard; kovo-worker-0 is saturated.
    const rows = [saturated(W(0), 0.1), node(W(1))]
    const leases: Lease[] = []
    let seq = 0
    const transact = (select: (s: object) => { action: string; node?: string }) => {
      const now = Date.now()
      const decision = select({
        leases,
        inflightByNode: leaseInflight(leases, now),
        lastPlacedAt: {},
        gateDemand: null,
      })
      return { decision, lease: decision.action === 'place' ? { id: `P${++seq}` } : null }
    }
    const lib = {
      ...pre,
      probePool: async () => ({ nodes: rows }),
      transactPlacement: ({ select }: { select: (s: object) => { action: string } }) =>
        transact(select),
      // Every peer is below shard headroom: placement falls through to the floor pick.
      pickWithLeases: (nodes: Row[], o: { job: string }) =>
        transact(() => pre.selectNode(nodes, o.job, {}, { minHeadroom: 2 }) as { action: string }),
    } as unknown as PreLib
    const lines: string[] = []
    const { picks, unplaced } = await placePreEnqueuePeers(
      lib,
      [],
      [W(1)],
      4,
      ownLine(),
      l => lines.push(l),
      checkWait(),
    )
    assert.deepEqual(picks, [], lines.join('\n'))
    assert.equal(unplaced, 1)
    assert.deepEqual(lines, [
      `CHECK_FLOOR_OVER node=${W(0)} checks=0 load_cores=32 with_shard_per_core=1.25`,
      'pre-enqueue shard floor pick: none (checks_over_capacity)',
    ])
  })
})

const { createMemoryLeaseStore, renewPlacementLease, transactPlacement } = (await import(
  '../scripts/lib/pool-leases.mjs' as string
)) as {
  createMemoryLeaseStore: () => { readonly ledger: { readonly leases: Lease[] } }
  renewPlacementLease: (id: string, o: object) => object | null
  transactPlacement: (o: object) => { lease: { id: string } | null }
}
/** A shard line no other check stands in. */
const ownLine = (board = memoryBoard()) => joinShardLine(board, {}, () => {})
const checkWait = () => newJobWait('pre-enqueue-check', false)
/** A 32-core node with `cores` of measured load; its idle workers' leases leave the headroom pass nothing to give. */
const loaded = (name: string, cores: number): Row =>
  node(name, { load1: cores, load5: cores, pressure: { cpuBusyRatio: cores / 32 } })

describe('pre-queue checks spread, then wait, instead of stacking', () => {
  /** Floor picks only (no node passes the headroom pass) over one real in-memory lease ledger. */
  const pool = async (rows: Row[]) => {
    const pre = await preEnqueuePoolLibs()
    const store = createMemoryLeaseStore()
    const lib = {
      ...pre,
      probePool: async () => ({ nodes: rows }),
      transactPlacement: (o: object) => transactPlacement({ ...o, store }),
      pickWithLeases: () => ({
        decision: { action: 'wait', reason: 'pool_saturated' },
        lease: null,
      }),
    } as unknown as typeof pre
    const seed = (on: string, jobKind: string, cores: number, startedAt = Date.now()) =>
      transactPlacement({
        store,
        now: startedAt,
        jobKind,
        select: () => ({ action: 'place', node: on, local: false }),
        lease: () => ({ jobKind, pid: process.pid, ttlMs: 60 * 60_000, cores, ramGb: 0 }),
      })
    const checksOn = () =>
      rows.map(
        r => store.ledger.leases.filter(l => l.node === r.name && l.jobKind === CHECK).length,
      )
    const lines: string[] = []
    const one = (line = ownLine()) =>
      placePreEnqueuePeers(lib, [], [], 1, line, l => lines.push(l), checkWait()).then(
        p => p.picks[0]?.node,
      )
    return { lib, store, seed, checksOn, one, lines }
  }
  const CHECK = 'pre-enqueue-check'

  it('takes the node running the fewest checks, then the least loaded one', async () => {
    const p = await pool([loaded(W(0), 2), loaded(W(1), 12), loaded(W(2), 10)])
    p.seed(W(0), CHECK, 8, Date.now() - AGED_MS)
    assert.equal(await p.one(), W(2), 'worker 0 is the least loaded, but already runs a check')
    assert.equal(await p.one(), W(1))
  })

  it('a burst picking at the same moment spreads, stops at capacity, and goes on when a check ends', async () => {
    const p = await pool([0, 1, 2, 3].map(i => loaded(W(i), 4)))
    // No probe moves during the burst: only the leases show the siblings.
    const burst = await Promise.all(Array.from({ length: 12 }, () => p.one()))
    const placed = burst.filter(n => n !== undefined).length
    assert.deepEqual(p.checksOn(), [3, 3, 3, 3], `${placed} placed`)
    assert.equal(
      await p.one(),
      undefined,
      'a 13th shard would put every node over one task per core',
    )
    assert.equal(p.lines.at(-1), 'pre-enqueue shard floor pick: none (checks_over_capacity)')
    const ended = p.store.ledger.leases.findIndex(l => l.node === W(2))
    p.store.ledger.leases.splice(ended, 1)
    assert.equal(await p.one(), W(2))
  })

  it('a check alone in the pool gets every node, however many idle workers are leased there', async () => {
    const p = await pool([0, 1, 2].map(i => loaded(W(i), 3)))
    for (const i of [0, 1, 2])
      for (let k = 0; k < 40; k++) p.seed(W(i), 'coding-worker', 0.5, Date.now() - AGED_MS)
    const { picks, unplaced } = await placePreEnqueuePeers(
      p.lib,
      [],
      [],
      9,
      ownLine(),
      () => {},
      checkWait(),
    )
    assert.deepEqual(picks.map(x => x.node).sort(), [W(0), W(1), W(2)])
    assert.equal(unplaced, 0)
  })

  it('a machine with room for the one task of a last try, but not for a shard, takes no check', async () => {
    const p = await pool([loaded(W(0), 30)])
    assert.equal(await p.one(), undefined)
    assert.equal(
      p.lines[0],
      `CHECK_FLOOR_OVER node=${W(0)} checks=0 load_cores=30 with_shard_per_core=1.19`,
    )
  })

  it('a node whose load the probe could not read takes no check', async () => {
    const p = await pool([node(W(0), { load1: null, load5: null })])
    assert.equal(await p.one(), undefined)
  })

  it('a freed node goes to the oldest waiting check; younger ones take only what it does not want', async () => {
    const rows = [loaded(W(0), 31), loaded(W(1), 31)]
    const p = await pool(rows)
    const board = memoryBoard()
    const older = ownLine(board)
    await delay(2) // a later join time
    const younger = ownLine(board)
    assert.equal(await p.one(older), undefined)
    rows[0] = loaded(W(0), 2)
    assert.equal(
      await p.one(younger),
      undefined,
      'worker 0 is free, and the older check waits for it',
    )
    assert.match(p.lines.at(-1)!, /2 node\(s\) left to an older waiting check/)
    rows.push(loaded(W(2), 2))
    assert.equal(await p.one(younger), W(2), 'the older check never asked for worker 2')
    assert.equal(await p.one(older), W(0))
    rows[1] = loaded(W(1), 2)
    older.leave()
    assert.equal(await p.one(younger), W(1), 'a check that stopped waiting holds nothing back')
  })
})

/**
 * MAIN_RED base check re-run (merge-batch-main-red-checks `makeRerunChecksOnBase`, `local` parked): placed by the
 * sharded gate's one-node rule (merge-batch-base-rerun-place), so a pool saturated by worker jobs still runs it and
 * the batch gets a verdict; only a pool with no online node for the whole budget stays inconclusive. Real headroom /
 * floor pick over the hermetic ledger; the fake scheduler answers only `remote-exec` / `release` (a `pick` would be the
 * refused path).
 */
describe('MAIN_RED base check re-run takes a merge-gate slot on a worker-saturated pool', () => {
  const BASE = 'c'.repeat(40)
  const PHASE = 'static: base-ratchet'
  const baseOut = (code: number) =>
    [
      'KOVO_BASE_CHECKS_LISTED=1',
      `KOVO_BASE_CHECKS_EXIT=${code}`,
      `KOVO_BASE_CHECK={"label":"base-ratchet","code":${code}}`,
    ].join('\n')
  const POOL_ENV = ['KOVO_COMPUTE_POOL', 'KOVO_POOL_OFF'] as const

  /** One classified base re-run over `rows` (registry parks `local`), the scheduler calls and the routing lines. */
  async function classify(rows: Row[], baseCode: number, sleep?: (ms: number) => Promise<void>) {
    const saved = POOL_ENV.map(k => [k, process.env[k]] as const)
    process.env.KOVO_COMPUTE_POOL = JSON.stringify(rows.map(r => ({ name: r.name, host: r.host })))
    delete process.env.KOVO_POOL_OFF
    const leases: Lease[] = []
    const calls: string[] = []
    const lines: string[] = []
    const scheduler = (args: readonly string[]) => {
      calls.push(String(args[0]))
      if (args[0] === 'remote-exec') {
        const json = JSON.stringify({
          ok: true,
          exitCode: 0,
          host: args[args.indexOf('--host') + 1],
        })
        return { status: 0, stdout: `${json}\n`, stderr: baseOut(baseCode) }
      }
      if (args[0] === 'release') return { status: 0, stdout: '{"released":true}\n', stderr: '' }
      throw new Error(`unexpected pool-scheduler ${args.join(' ')}`)
    }
    const gate = defaultShardedGateDeps(async () => hermeticLib(rows, leases))
    let clock = 0 // a wait moves it, no test time passes
    try {
      const rerun = makeRerunChecksOnBase({
        git: () => ({ status: 0, signal: null, stdout: '', stderr: '' }),
        scheduler: async () => scheduler,
        gate: async () =>
          sleep
            ? {
                ...gate,
                now: () => clock,
                sleep: async ms => {
                  clock += ms
                  await sleep(ms)
                },
              }
            : gate,
        say: l => lines.push(l),
      })
      const verdict = await createBaseCheckClassifier({
        repo: STATE,
        rerunChecksOnBase: rerun,
        say: l => lines.push(l),
      })(BASE, [PHASE], 'not_asked')
      return { verdict, calls, lines, leases }
    } finally {
      for (const [k, v] of saved) v === undefined ? delete process.env[k] : (process.env[k] = v)
    }
  }
  const busyFleet = () => [saturated(W(0), 0.95), saturated(W(1), 0.95)]

  it('the worker-gate pick the re-run used to take refuses this pool (pool_saturated)', () => {
    const d = selectNode(busyFleet(), 'worker-gate', {}, {}) as Picked & { reason?: string }
    assert.equal(d.action, 'wait')
    assert.equal(d.reason, 'pool_saturated')
  })

  it('a red base on a saturated pool is a conclusive red-main verdict', async () => {
    const r = await classify(busyFleet(), 1)
    assert.deepEqual(r.verdict, { kind: 'red', red: [PHASE], unmatched: [] }, r.lines.join('\n'))
    assert.deepEqual(r.calls, ['remote-exec', 'release'])
    assert.equal(r.leases.length, 1, 'one merge-gate lease taken for the re-run')
    assert.equal(r.leases[0]?.jobKind, 'merge-gate')
    assert.ok(
      r.lines.some(l => /POST_JOB_OFFLOAD host=kovo-worker-[01] /.test(l)),
      r.lines.join('\n'),
    )
  })

  it('a green base on a saturated pool is a branch failure', async () => {
    const r = await classify(busyFleet(), 0)
    assert.deepEqual(r.verdict, { kind: 'branch', clean: [PHASE] }, r.lines.join('\n'))
    assert.deepEqual(r.calls, ['remote-exec', 'release'])
  })

  it('a pool with no free gate RAM waits for a slot and runs once one frees', async () => {
    const rows: Row[] = busyFleet().map(n => ({ ...n, memAvailKb: 2 * GB }))
    const r = await classify(rows, 1, async () => {
      rows.splice(0, rows.length, ...busyFleet())
    })
    assert.equal(r.verdict.kind, 'red', r.lines.join('\n'))
    assert.equal(r.lines.filter(l => l.startsWith('BASE_RERUN_GATE_PLACEMENT ')).length, 1)
    assert.deepEqual(r.calls, ['remote-exec', 'release'])
  })

  it('a probe that reaches no node once waits and runs on the next one', async () => {
    const rows: Row[] = busyFleet().map(n => ({ ...n, online: false }))
    const r = await classify(rows, 0, async () => {
      rows.splice(0, rows.length, ...busyFleet())
    })
    assert.deepEqual(r.verdict, { kind: 'branch', clean: [PHASE] }, r.lines.join('\n'))
    assert.equal(r.lines.filter(l => l.includes('wait busy=none_online ')).length, 1)
    assert.deepEqual(r.calls, ['remote-exec', 'release'])
  })

  it('an all-offline pool stays inconclusive and runs nothing', async () => {
    const r = await classify(
      busyFleet().map(n => ({ ...n, online: false })),
      1,
      async () => {},
    )
    assert.equal(r.verdict.kind, 'inconclusive', JSON.stringify(r.verdict))
    if (r.verdict.kind !== 'inconclusive') return
    assert.match(r.verdict.detail, /no online headless pool node/)
    assert.equal(r.verdict.fault, 'unplaced', 'the pool is at fault, never a head (faultClass)')
    assert.deepEqual([r.calls, r.leases], [[], []])
  })
})

describe('straggler verdict of a floor candidate (pool-headroom-straggler)', () => {
  const verdict = (activeEphemeralContainers: number | null, avg10: number | null) =>
    shardFloorStragglerCheck({
      name: 'a',
      activeEphemeralContainers,
      pressure: { cpu: { avg10 } },
    }).verdict

  it('skips at either threshold, even when the other reading is missing', () => {
    assert.equal(verdict(11, 24.9), 'clean')
    assert.equal(verdict(12, 0), 'skip')
    assert.equal(verdict(0, 25), 'skip')
    assert.equal(verdict(null, 25), 'skip')
  })

  it('reports a missing reading as unknown and falls back to the unsplit container count', () => {
    assert.equal(verdict(null, 0), 'unknown')
    assert.equal(verdict(0, null), 'unknown')
    assert.deepEqual(shardFloorStragglerCheck({ name: 'b', activeContainers: 40 }), {
      node: 'b',
      containers: 40,
      cpuPsi: null,
      verdict: 'skip',
    })
  })
})
