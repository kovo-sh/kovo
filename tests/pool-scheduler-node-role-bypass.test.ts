/**
 * GATE-NODE a node roles hold on every pre-enqueue placement path, not only inside pool-scheduler `selectNode`:
 *  - the shard floor pick (pool-headroom `selectShardFloorNode`, which never checks roles) never leases a
 *    `pre-enqueue-check` shard onto the merge_checks_first kovo-worker-3, nor counts it as a late-join slot;
 *  - the floor pick never leases a shard onto a `gateDisabled` node while a warm-farm scan holds a lock there, and
 *    leaves it a late-join slot for when the scan ends;
 *  - a retry pick whose only candidate is kovo-worker-3 classifies selectNode's permanent `refuse` as a refuse
 *    (never a cast-through wait that would spawn a shard on an undefined node).
 * Hermetic: injected node rows, real scheduler/headroom placement, in-memory lease transaction (< 1s).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  headroomRetryPick,
  placePreEnqueuePeers,
  preEnqueuePoolLibs,
} from '../scripts/lib/pre-enqueue-shard-run.mts'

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
let leaseSeq = 0
/** Real selection; the lease ledger is an in-memory stand-in (a place leases, anything else does not). */
const transact = (select: (s: object) => { action: string }) => {
  const decision = select({ leases: [], inflightByNode: {}, lastPlacedAt: {}, gateDemand: null })
  return { decision, lease: decision.action === 'place' ? { id: `L${++leaseSeq}` } : null }
}
const hermetic = (rows: Row[], headroom: 'none' | 'real'): Lib =>
  ({
    ...real,
    probePool: async () => ({ nodes: rows }),
    transactPlacement: ({ select }: { select: (s: object) => { action: string } }) =>
      transact(select),
    pickWithLeases: (nodes: Row[], o: { job: string; minHeadroom: number }) => {
      // `none`: every node is below shard headroom, so placement falls through to the floor pick.
      const minHeadroom = headroom === 'none' ? 2 : o.minHeadroom
      return transact(
        () => real.selectNode(nodes, o.job, {}, { minHeadroom }) as { action: string },
      )
    },
  }) as unknown as Lib

describe('pre-enqueue placement honours the merge_checks_first role of kovo-worker-3', () => {
  it('floor picks never lease kovo-worker-3 and never count it as a late-join slot', async () => {
    const lib = hermetic([node(W(1)), node(W(2)), node(W(3))], 'none')
    const { picks, unplaced } = await placePreEnqueuePeers(lib, [], [], 5, () => {})
    assert.ok(!picks.some(p => p.node === W(3)), JSON.stringify(picks))
    assert.deepEqual(picks.map(p => p.node).sort(), [W(1), W(2)])
    assert.equal(unplaced, 0)
  })

  it('floor picks skip a gateDisabled node while a scan runs there and keep it as a late-join slot', async () => {
    const place = (scanLocks: number) => {
      const slow = { ...node(W(4)), gateDisabled: true, scanLocks } as Row
      const beside = { ...node(W(1)), scanLocks } as Row // a gate node takes checks beside its scan
      return placePreEnqueuePeers(hermetic([slow, beside], 'none'), [], [], 5, () => {})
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

  it('a retry whose only candidate is kovo-worker-3 is a permanent refuse, never a placement', () => {
    const lib = hermetic([node(W(3))], 'real')
    assert.notEqual(headroomRetryPick(lib, [node(W(3))]).action, 'place')
    assert.deepEqual(headroomRetryPick(lib, [node(W(3))]), {
      action: 'refuse',
      reason: 'node_role_gate_only',
    })
  })

  it('an unleased decision that is neither wait nor refuse fails closed (never run on an undefined node)', () => {
    const lib = {
      ...hermetic([node(W(2))], 'real'),
      pickWithLeases: () => ({ decision: { action: 'place', node: W(2) }, lease: null }),
    } as unknown as Lib
    assert.throws(() => headroomRetryPick(lib, [node(W(2))]), /unleased decision "place"/)
  })

  it('a retry on an admitted node is a leased place carrying node and host', () => {
    const lib = hermetic([node(W(2))], 'real')
    const pick = headroomRetryPick(lib, [node(W(2))])
    assert.equal(pick.action, 'place')
    assert.ok(pick.action === 'place' && pick.node === W(2) && pick.host === W(2) && pick.leaseId)
  })
})
