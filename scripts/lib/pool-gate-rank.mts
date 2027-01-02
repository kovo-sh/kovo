/**
 * pool-gate-rank: merge-gate remote ranking for scripts/pool-scheduler.mjs `selectNode`. Every merge-gate placement
 * path places through it: `pick` / `pickWithLeases`, the merge-batch headless rescue, and the sharded gate's
 * per-shard headroom picks (remote-sharded-gate `placeInto`).
 *
 * Measured failure (FLEET-SAT-C1): merge gates ran on `local` (0% headroom) and a container-heavy worker while two
 * 0-container remotes sat ~95% idle. Causes: the NEAR_TIE_RATIO band let LRP / pool order beat a strictly
 * higher-headroom node, active Docker containers never entered the ranking (only the admission ceiling), and the
 * rank-only spread could hand `local` the pick while a remote sat above the headless gate floor.
 *
 * Over the nodes the caller's own selection admits alone (admission, gate caps and floors are untouched):
 *  1. any admitted remote at >= HEADLESS_GATE_FLOOR.ratio effective headroom takes the gate: never `local`;
 *  2. otherwise a `local` decision stands (the coordinator fallback when no remote is eligible) and a remote
 *     decision is re-ranked over every admitted remote;
 *  3. rank: the score `effectiveFreeRatio - placementRankPenalty` strictly descending (no near-tie band), then least
 *     recently placed, then pool order. The penalty (pool-placement-spread, shared by every job kind) folds container
 *     occupancy (active ephemeral containers / pool-disk-quota `maxActiveContainersFor`), one fleet share per live
 *     lease plus one more per live gate lease (its billed CPU decays after launch while its shards keep running), and
 *     benchmark processes. A sharded gate spreads because its picks exclude the nodes it holds; a second concurrent
 *     gate spreads because the first one's gate leases rank its nodes behind idle gate-capable siblings.
 * The returned decision carries `gateRank` (the ranked candidates, chosen first), logged as GATE_RANK lines.
 */
import {
  containerOccupancy,
  liveGateLeases,
  placementRankPenalty,
  type Inflight,
  type PoolNode,
} from './pool-placement-spread.mts'

/**
 * Inputs owned by untyped .mjs modules, injected by the caller (no top-level await here: it would reorder the
 * pool-scheduler import cycle). `floorRatio` = pool-headroom HEADLESS_GATE_FLOOR.ratio; `lastPlacedAt` maps node
 * name -> epoch ms of its last placement.
 */
export type GateRankOpts = {
  readonly floorRatio: number
  readonly lastPlacedAt: Readonly<Record<string, unknown>> | undefined
}

/** A selectNode()-shaped decision: only the fields ranking reads are typed; the rest pass through. */
export type RankDecision = {
  readonly action: 'place' | 'wait'
  readonly node?: string
  readonly local?: boolean
  readonly effectiveFreeRatio?: number
  readonly rejected?: readonly unknown[]
  readonly scores?: readonly unknown[]
  readonly gateRank?: readonly GateRankRow[]
}
export type GateRankRow = {
  readonly node: string
  readonly gates: number
  readonly headroom: number
  readonly containers: number
  readonly score: number
}

const round4 = (v: number): number => Math.round(v * 1e4) / 1e4
const finite = (v: unknown): number | null =>
  typeof v === 'number' && Number.isFinite(v) ? v : null

/**
 * The `merge_checks_first` nodes a merge check still tries first: those holding no live merge-gate lease (a pre-queue
 * check running there is no gate). Once every preferred node runs a gate, pool-scheduler `selectNode` scores the whole admitted set, so a concurrent sharded gate
 * spreads onto idle gate-capable siblings instead of piling onto the busy preferred host.
 */
export function idlePreferredGateNodes<N extends PoolNode>(
  preferred: readonly N[],
  inflightByNode: Readonly<Record<string, Inflight | undefined>> | undefined,
): N[] {
  return preferred.filter(n => !((inflightByNode?.[n.name]?.mergeGates ?? 0) > 0))
}

/**
 * Re-rank one placed merge-gate `decision` over the remotes of `nodes`. `selectOn(subset)` reruns the caller's own
 * selection (admission, floors, gate cap) on a subset.
 */
export function rankGateRemotes<
  N extends PoolNode & { readonly local?: boolean },
  D extends RankDecision,
>(
  nodes: readonly N[],
  decision: D,
  inflightByNode: Readonly<Record<string, Inflight | undefined>> | undefined,
  selectOn: (subset: N[]) => D,
  { floorRatio, lastPlacedAt }: GateRankOpts,
): D {
  if (decision?.action !== 'place') return decision
  const rows: Array<
    GateRankRow & { readonly d: D; readonly order: number; readonly placedAt: number }
  > = []
  nodes.forEach((n, order) => {
    if (n.local) return
    const d = selectOn([n])
    const headroom = finite(d?.effectiveFreeRatio)
    if (d?.action !== 'place' || headroom === null) return
    const inflight = inflightByNode?.[n.name]
    const containers = round4(containerOccupancy(n))
    const score = round4(headroom - placementRankPenalty(n, 'merge-gate', inflight, nodes.length))
    const gates = liveGateLeases(inflight)
    rows.push({
      node: n.name,
      gates,
      headroom,
      containers,
      score,
      d,
      order,
      placedAt: Number(lastPlacedAt?.[n.name]) || 0,
    })
  })
  const strong = rows.filter(r => r.headroom >= floorRatio)
  const pool = strong.length > 0 ? strong : decision.local ? [] : rows
  if (pool.length === 0) return decision
  pool.sort((a, b) => b.score - a.score || a.placedAt - b.placedAt || a.order - b.order)
  const gateRank = pool.map(({ node, gates, headroom, containers, score }) => ({
    node,
    gates,
    headroom,
    containers,
    score,
  }))
  return {
    ...pool[0]!.d,
    rejected: decision.rejected ?? [],
    scores: decision.scores ?? [],
    gateRank,
  }
}

/** `GATE_RANK job=<kind> node=<n> gates=<g> headroom=<r> containers=<occ> score=<s>` lines (chosen node first). */
export function formatGateRank(
  decision: RankDecision | null | undefined,
  jobKind: string,
): string[] {
  const rows = Array.isArray(decision?.gateRank) ? decision.gateRank : []
  const chosen = decision?.action === 'place' ? decision.node : ''
  return rows.map(
    r =>
      `GATE_RANK job=${jobKind} node=${r.node} gates=${r.gates} headroom=${r.headroom} containers=${r.containers}` +
      ` score=${r.score}${r.node === chosen ? ' chosen' : ''}`,
  )
}
