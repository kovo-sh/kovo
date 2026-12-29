/**
 * pool-cpu-floor: the capacity wait of one pick, and the ONE rule that turns such a wait into a place on its best node.
 *
 *  - `capacityWait` (pool-headroom `selectNodeForProfile`, no admitted node fits): the wait names the freest node. For a
 *    `cpuFloor` profile (pool-profiles: `merge-train-check`; or one run-batch job's `cpuFloor`: a session resumed on
 *    its pinned node) whose node(s) are short of CPU only, it also carries
 *    `cpuFloor`, the least loaded of them. Refused nodes (lifecycle, offline, capability, disk, `io` PSI) never become
 *    rows, and a row short of RAM or under its memory / IO pressure ceilings is not `cpuShortOnly`, so neither is a pick.
 *  - `placeOnFloor` (pool-scheduler `selectNode`): places that node with reason `floor`. It runs once, on the decision
 *    over every capable node, so a node with real headroom always wins over a floor place.
 *  - `placeOnBestNode`: the shared wait -> place shape, also run-batch's progress floor (run-batch-leases).
 *
 * CPU is elastic and the check is seconds long: a busy node slows it a little, while waiting for a gate to end stalls
 * the landing. Nodes with fewer live `cpuFloor` leases (pool-headroom `leaseInflight` `cpuFloorJobs`) come first, so
 * concurrent floor picks spread.
 */

/** Decision reason of a place made below the CPU headroom floor. */
export const CPU_FLOOR_REASON = 'floor'

type FloorNode = { readonly name: string; readonly local?: boolean; readonly host?: string }
type RowHeadroom = { readonly effectiveFreeRatio: number; readonly freeCores: number }
/** One admitted node of a pick, scored by `selectNodeForProfile`. */
type Row = {
  readonly node: FloorNode
  readonly h: RowHeadroom
  readonly coresFit: boolean
  /** RAM, memory pressure and IO pressure all pass the job's floor: only CPU can keep the job off this node. */
  readonly cpuShortOnly: boolean
  /** Live leases of `cpuFloor` kinds on the node. */
  readonly cpuFloorJobs: number
}
type CpuFloorPick = { readonly node: string; readonly headroom: RowHeadroom }
type Wait = {
  readonly action: 'wait'
  readonly reason: string
  readonly bestHeadroom: number
  readonly bestNode: string
  readonly rejected: readonly unknown[]
  readonly cpuFloor?: CpuFloorPick
}

/** The wait of a pick whose `rows` (freest first, never empty) all fall short. `cpuFloor` is the profile's flag. */
export function capacityWait(
  rows: readonly Row[],
  opts: {
    readonly healthyRatio: number
    readonly cpuFloor: boolean
    readonly rejected: readonly unknown[]
  },
): Wait {
  const top = rows[0]
  const healthy = top.h.effectiveFreeRatio >= opts.healthyRatio
  // Stable sort: rows equal on every key keep the pick's own order (fewest slots, least recently placed).
  const floor = opts.cpuFloor
    ? rows
        .filter(r => r.cpuShortOnly)
        .sort(
          (a, b) =>
            a.cpuFloorJobs - b.cpuFloorJobs ||
            b.h.effectiveFreeRatio - a.h.effectiveFreeRatio ||
            b.h.freeCores - a.h.freeCores,
        )[0]
    : undefined
  return {
    action: 'wait',
    reason: !healthy ? 'pool_saturated' : top.coresFit ? 'insufficient_ram' : 'insufficient_cores',
    bestHeadroom: top.h.effectiveFreeRatio,
    bestNode: top.node.name,
    rejected: opts.rejected,
    ...(floor ? { cpuFloor: { node: floor.node.name, headroom: floor.h } } : {}),
  }
}

/** `decision` (a wait) as a place on `node` at `ratio` effective headroom. */
export function placeOnBestNode<D extends object>(
  decision: D,
  node: FloorNode,
  ratio: number | null,
) {
  return {
    ...decision,
    action: 'place' as const,
    node: node.name,
    local: !!node.local,
    ...(node.host ? { host: node.host } : {}),
    effectiveFreeRatio: ratio,
  }
}

/** `decision` unchanged, or its `cpuFloor` pick placed (reason `floor`). `nodes`: the candidates it was made over. */
export function placeOnFloor<D extends { readonly cpuFloor?: CpuFloorPick }>(
  decision: D,
  nodes: readonly FloorNode[],
) {
  const { cpuFloor, ...wait } = decision
  const node = cpuFloor && nodes.find(n => n.name === cpuFloor.node)
  if (!cpuFloor || !node) return decision
  const { headroom } = cpuFloor
  const placed = placeOnBestNode(wait, node, headroom.effectiveFreeRatio)
  return { ...placed, reason: CPU_FLOOR_REASON, headroom }
}
