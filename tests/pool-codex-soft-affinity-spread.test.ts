/**
 * Codex soft affinity is a rank bias, never a hard first pass (lib/codex-headroom-spill.mts `withCodexSoftAffinity`,
 * lib/pool-placement-spread.mts `placementRankPenalty`):
 *  - all idle: a non-Codex coding job still picks a non-attested node over the idle codexAttested one;
 *  - the non-attested nodes loaded (one with >= 4 live coding leases, the others gate-busy): the job spills onto the
 *    idle codexAttested node instead of dogpiling the loaded one;
 *  - a codex job still places only on codexAttested nodes; merge gates keep the affinity through pool-gate-rank;
 *  - the coord-backlog drainer's war-room backfill gate counts coding waves it started earlier in the same tick (no
 *    pool lease yet) through `liveInflight`, placed exactly as planWave's `admitByHeadroom` reserves them.
 * Hermetic: injected node rows + in-flight folds through the real selectNode (the real `pool-scheduler.mjs pick`
 * process: tests/pool-codex-soft-affinity-process.test.ts).
 */
import assert from 'node:assert/strict'
import { dirname, join, resolve } from 'node:path'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { after, before, describe, it } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  CODEX_SOFT_AFFINITY_LEASES,
  withCodexSoftAffinity,
} from '../scripts/lib/codex-headroom-spill.mts'
import {
  BACKFILL_HEADROOM_RATIO,
  clusterHeadroomRatio,
  spareCapacityGate,
} from '../scripts/lib/coord-backlog-drainer-backfill.mts'
import {
  liveInflight,
  REMOTE_DEMAND,
  type ProbedNode,
} from '../scripts/lib/coord-backlog-drainer-capacity.mts'
import type { LeaseSnapshot } from '../scripts/lib/pool-leases.mjs'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCHEDULER = join(ROOT, 'scripts/pool-scheduler.mjs')
// pool-scheduler.mjs ships no typings (tsconfig has no allowJs): load it through a typed dynamic import.
const { selectNode } = (await import(pathToFileURL(SCHEDULER).href)) as {
  selectNode: (nodes: Row[], kind: string, inflight: object, opts: object) => Decision
}
const GB = 1024 * 1024
const W = (i: number) => `kovo-worker-${i}`
type Row = { name: string; [field: string]: unknown }
const node = (name: string, o: Record<string, unknown> = {}): Row => ({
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
  codexAttested: false,
  ...o,
})
const fleet = () => [
  node(W(0), { codexAttested: true, hasCodex: true }),
  node(W(1)),
  node(W(2)),
  node(W(4), { gateDisabled: true }),
]
/** `jobs` live coding-worker leases on a node (0.5 core / 2 GiB each, fully ramped). */
const coding = (jobs: number) => ({ cores: 0.5 * jobs, ramGb: 2 * jobs, jobs })
type Decision = { action: string; node?: string }
const pick = (nodes: Row[], kind: string, inflight: Record<string, unknown> = {}, opts = {}) =>
  selectNode(nodes, kind, inflight, opts)

describe('codex soft affinity spreads instead of starving the codexAttested node', () => {
  it('all idle: a non-Codex coding job picks a non-attested node', () => {
    const d = pick(fleet(), 'coding-worker')
    assert.equal(d.action, 'place')
    assert.notEqual(d.node, W(0))
  })

  it('a non-attested node one lease ahead still wins over the idle attested node', () => {
    const d = pick(fleet(), 'coding-worker', {
      [W(1)]: coding(1),
      [W(2)]: coding(1),
      [W(4)]: coding(1),
    })
    assert.notEqual(d.node, W(0))
  })

  it('non-attested nodes loaded (worker-4 at 4 leases, worker-1/2 gate-busy): spills onto idle worker-0', () => {
    // Gate-busy: worker-1/2 run live merge gates (load + a gate lease each) and stay admissible but ranked down.
    const nodes = [
      node(W(0), { codexAttested: true, hasCodex: true }),
      node(W(1), { load1: 20 }),
      node(W(2), { load1: 20 }),
      node(W(4), { gateDisabled: true }),
    ]
    const inflight = { [W(1)]: coding(1), [W(2)]: coding(1), [W(4)]: coding(4) }
    assert.equal(pick(nodes, 'coding-worker', inflight).node, W(0))
    // Idle worker-0 keeps taking the burst until it carries the affinity margin over worker-4.
    const d1 = pick(nodes, 'coding-worker', { ...inflight, [W(0)]: coding(1) })
    assert.equal(d1.node, W(0))
  })

  it('a codex job places only on codexAttested nodes', () => {
    const nodes = fleet()
    const d = pick(nodes, 'codex-worker', {}, { requiredCap: 'codex' })
    assert.deepEqual([d.action, d.node], ['place', W(0)])
    const busy = pick(nodes, 'codex-worker', { [W(0)]: coding(6) }, { requiredCap: 'codex' })
    assert.equal(busy.node, W(0))
    assert.equal(
      withCodexSoftAffinity(nodes, { jobKind: 'codex-worker', requiredCap: null }),
      nodes,
    )
  })

  it('merge gates keep the affinity through the gate ranker', () => {
    assert.notEqual(pick(fleet().slice(0, 3), 'merge-gate').node, W(0))
  })

  it('annotates only the codex-reserved nodes, and only when both groups exist', () => {
    const marked = withCodexSoftAffinity(fleet(), { jobKind: 'coding-worker', requiredCap: null })
    assert.deepEqual(
      marked.map(n => n.softAffinityLeases ?? 0),
      [CODEX_SOFT_AFFINITY_LEASES, 0, 0, 0],
    )
    const onlyAttested = [node(W(0), { codexAttested: true, hasCodex: true })] as { name: string }[]
    const job = { jobKind: 'coding-worker', requiredCap: null }
    assert.equal(withCodexSoftAffinity(onlyAttested, job), onlyAttested)
  })
})

describe("drainer backfill gate counts this tick's unleased starting waves", () => {
  // Hermetic scheduler state for the in-process selectNode placements.
  const priorState = process.env.KOVO_STATE_DIR
  const state = mkdtempSync(join(tmpdir(), 'drainer-backfill-headroom-'))
  before(() => {
    process.env.KOVO_STATE_DIR = state
  })
  after(() => {
    rmSync(state, { recursive: true, force: true })
    if (priorState === undefined) delete process.env.KOVO_STATE_DIR
    else process.env.KOVO_STATE_DIR = priorState
  })
  // Two idle remote workers whose free RAM sits just above the 40% backfill threshold.
  const backfillNode = (name: string): ProbedNode => ({
    name,
    host: name,
    local: false,
    interactive: false,
    online: true,
    load1: 0,
    load5: 0,
    nproc: 16,
    memTotalKb: 64 * GB,
    memAvailKb: 30 * GB,
    hasClaude: true,
    hasDocker: true,
    hasKvm: true,
    heavyProcs: { total: 0 },
    diskAvailGb: 500,
    activeContainers: 0,
    activeEphemeralContainers: 0,
  })
  const nodes = [backfillNode('w0'), backfillNode('w1')]
  const empty = { leases: [], lastPlacedAt: {}, gateDemand: null } as unknown as LeaseSnapshot
  const now = 1_800_000_000_000
  const gate = (starting: number) => {
    const reserved = Array.from({ length: starting }, () => REMOTE_DEMAND)
    const inflight = liveInflight({ nodes, snapshot: empty, reserved, now })
    const clusterHeadroom = clusterHeadroomRatio(nodes, inflight)
    const decision = spareCapacityGate({
      mergeQueueDepth: 0,
      maxMergeQueueDepth: 4,
      clusterHeadroom,
    })
    return { inflight, clusterHeadroom, decision }
  }

  it('admits on the pre-dispatch fleet with no starting waves', () => {
    const { inflight, clusterHeadroom, decision } = gate(0)
    assert.deepEqual(inflight, {})
    assert.ok(clusterHeadroom !== null && clusterHeadroom > BACKFILL_HEADROOM_RATIO)
    assert.equal(decision.kind, 'admit')
  })

  it('yields once unleased waves started earlier this tick consume the spare headroom', () => {
    const { inflight, clusterHeadroom, decision } = gate(2)
    assert.equal(
      Object.values(inflight).reduce((sum, row) => sum + row.jobs, 0),
      2,
    )
    assert.ok(clusterHeadroom !== null && clusterHeadroom <= BACKFILL_HEADROOM_RATIO)
    assert.deepEqual(decision, { kind: 'yield', reason: 'low-headroom', clusterHeadroom })
  })

  it('counts a starting wave the same as a ledger lease on its placed node', () => {
    const starting = gate(1)
    const [placed] = Object.keys(starting.inflight)
    assert.ok(placed)
    const lease = { node: placed, jobKind: REMOTE_DEMAND.jobKind, ...starting.inflight[placed] }
    const snapshot = {
      ...empty,
      leases: [{ ...lease, startedAt: now }],
    } as unknown as LeaseSnapshot
    const leased = liveInflight({ nodes, snapshot, reserved: [], now })
    assert.equal(clusterHeadroomRatio(nodes, leased), starting.clusterHeadroom)
  })
})
