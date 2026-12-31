/**
 * pool-placement-tier: the configured order in which jobs go to machines (compute-pool.json `placementTier`, an integer
 * >= 1; pool-registry validates it). A lower tier goes first; a node without the field ranks after every node that has it.
 * This is the only reader of the field, and it only orders nodes that already admit the job: a full tier never makes a
 * job wait while a later one has room. With the field on no node every comparison is a tie: today's keys decide.
 *
 * Zero dependencies.
 */

/** A pool node as the order reads it. */
export interface TieredNode {
  readonly placementTier?: number
}

const tierOf = (node: TieredNode): number => node.placementTier ?? Infinity

/** Sort comparator: the lower tier first, 0 inside one tier. */
export function byPlacementTier(a: TieredNode, b: TieredNode): number {
  const [x, y] = [tierOf(a), tierOf(b)]
  return x === y ? 0 : x < y ? -1 : 1
}

/** `nodes` split by tier, the first tier first; each tier keeps the order of `nodes`. */
export function placementTiers<N extends TieredNode>(nodes: readonly N[]): N[][] {
  return [...new Set(nodes.map(tierOf))]
    .sort((a, b) => (a < b ? -1 : 1))
    .map(tier => nodes.filter(n => tierOf(n) === tier))
}
