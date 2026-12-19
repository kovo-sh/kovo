/**
 * Concurrent sharded merge gates spread across idle gate-capable nodes (GATE-25S-FIX g-c), hermetic, < 2s:
 *  - a second sharded gate never re-picks the merge_checks_first kovo-worker-3 while the first gate's live lease runs
 *    there, even after the 60s launch-CPU decay zeroed that lease's billed cores; an idle kovo-worker-3 still goes first;
 *  - the gate-lease rank penalty (pool-placement-spread `placementRankPenalty`) and the shard floor pick
 *    (pool-headroom `selectShardFloorNode`) rank a gate-holding node behind an idle sibling;
 *  - one gate never takes two shards on one machine through two pool rows aliasing the same host;
 *  - the gateDisabled kovo-worker-4 never takes a shard.
 * Real scheduler / headroom / ranking code; the lease ledger is an in-memory stand-in whose leases start 10 minutes
 * ago (past LAUNCH_CPU_DECAY_MS).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'

import { placementRankPenalty } from '../scripts/lib/pool-placement-spread.mts'
import {
  defaultShardedGateDeps,
  poolLibs,
  type ShardNode,
} from '../scripts/lib/remote-sharded-gate.mts'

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
      const rec = {
        ...(lease() as Lease),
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
    const d = selectShardFloorNode(rows, inflight, {})
    assert.equal(d.action, 'place')
    assert.equal(d.node, W(1))
    // Without live gate leases the freer node still wins.
    assert.equal(selectShardFloorNode(rows, {}, {}).node, W(0))
  })
})
