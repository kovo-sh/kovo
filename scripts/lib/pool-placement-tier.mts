/**
 * pool-placement-tier: the configured order in which jobs go to machines (compute-pool.json `placementTier`, an integer
 * >= 1; pool-registry validates it). A lower tier goes first; a node without the field ranks after every node that has it.
 * This is the only reader of the field, and it only orders nodes that already admit the job: a full tier never makes a
 * job wait while a later one has room. With the field on no node every comparison is a tie: today's keys decide.
 *
 * `spendRank` orders the nodes of one tier for one batch only: a new Gemini session's candidates by quota spend
 * (agy-session-start). run-batch-pool-planner sets it on a job's view; it is never in the pool registry.
 *
 * Zero dependencies.
 */

/** A pool node as the order reads it. */
export interface TieredNode {
  readonly placementTier?: number
  readonly spendRank?: number
}

const tierOf = (node: TieredNode): number => node.placementTier ?? Infinity

/** Sort comparator: the lower tier first, 0 inside one tier. */
export function byPlacementTier(a: TieredNode, b: TieredNode): number {
  const [x, y] = [tierOf(a), tierOf(b)]
  return x === y ? 0 : x < y ? -1 : 1
}

/** Sort comparator: `byPlacementTier`, then the lower `spendRank`; 0 when neither separates the two. */
export function byPlacementOrder(a: TieredNode, b: TieredNode): number {
  return byPlacementTier(a, b) || (a.spendRank ?? 0) - (b.spendRank ?? 0)
}

/** `nodes` split into groups `byPlacementOrder` ties, the first group first; each keeps the order of `nodes`. */
export function placementTiers<N extends TieredNode>(nodes: readonly N[]): N[][] {
  const tiers: N[][] = []
  for (const node of nodes.toSorted(byPlacementOrder)) {
    const last = tiers.at(-1)
    if (last && byPlacementOrder(last[0]!, node) === 0) last.push(node)
    else tiers.push([node])
  }
  return tiers
}
