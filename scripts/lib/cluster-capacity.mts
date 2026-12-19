/**
 * Online cluster core capacity, auto-discovered from the pool scheduler's own probe journal: every pool-scheduler
 * `probePool` call (dispatch placement, pool-daemon, drainer, `pool-scheduler status`) appends one pool-events
 * `probe` record per online node whose `cores` is that node's nproc. Local-only (no SSH), sub-second.
 *
 * Capacity = the sum of each placeable node's latest probe `cores` inside CAPACITY_PROBE_WINDOW_MS. Placeable nodes
 * come from loadPoolConfig (which already drops `disabled: true` and `brokerNode` entries) minus any node whose
 * lifecycle `state` is not `online` (draining / terminated / preempted nodes take no new placements). A node with
 * no fresh probe is not attested online and adds 0 cores; no attested node at all is `no_fresh_probe` (the radar's
 * idle check then reports `unknown_capacity`, never a guess).
 */
import { readPoolEvents } from './pool-events.mjs'
import type { PoolEvent } from './pool-events.mjs'
import type { PoolNodeConfig } from './pool-registry.mts'

type Env = Readonly<Record<string, string | undefined>>

/** A probe older than this no longer attests the node online (matches pool-events computeClusterSkew's window). */
export const CAPACITY_PROBE_WINDOW_MS = 30 * 60_000

export interface ProbedNodeCores {
  name: string
  cores: number
  probedAt: number
}
export type ClusterCapacity =
  | { status: 'probed'; totalCores: number; nodes: ProbedNodeCores[]; windowMs: number }
  | { status: 'no_fresh_probe'; windowMs: number }

type PlaceableNode = Pick<PoolNodeConfig, 'name' | 'state'>

/** Pure fold: latest in-window probe `cores` per placeable node, summed. */
export function capacityFromProbes(
  nodes: readonly PlaceableNode[],
  events: readonly PoolEvent[],
  now: number,
): ClusterCapacity {
  const windowMs = CAPACITY_PROBE_WINDOW_MS
  const placeable = new Set(
    nodes.filter(n => n.state === undefined || n.state === 'online').map(n => n.name),
  )
  const latest = new Map<string, ProbedNodeCores>()
  for (const e of events) {
    if (e.type !== 'probe' || e.node === undefined || !placeable.has(e.node)) continue
    if (e.ts < now - windowMs || e.ts > now) continue
    const prev = latest.get(e.node)
    if (prev && prev.probedAt > e.ts) continue
    // A legacy probe line without `cores` is the node's latest attestation but carries no capacity: it adds 0.
    latest.set(e.node, { name: e.node, cores: e.cores ?? 0, probedAt: e.ts })
  }
  const probed = [...latest.values()]
    .filter(n => n.cores > 0)
    .sort((a, b) => a.name.localeCompare(b.name))
  if (!probed.length) return { status: 'no_fresh_probe', windowMs }
  const totalCores = probed.reduce((s, n) => s + n.cores, 0)
  return { status: 'probed', totalCores, nodes: probed, windowMs }
}

/** Read the probe journal (pool-events path resolved from `env`) and fold it with capacityFromProbes. */
export function readClusterCapacity({
  nodes,
  env,
  now,
}: {
  nodes: readonly PlaceableNode[]
  env: Env
  now: number
}): ClusterCapacity {
  const { events } = readPoolEvents({ env, sinceMs: now - CAPACITY_PROBE_WINDOW_MS })
  return capacityFromProbes(nodes, events, now)
}
