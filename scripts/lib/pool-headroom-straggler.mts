/**
 * Straggler guard of the sharded merge gate's floor pick (pool-headroom.mjs `selectShardFloorNode`): the thresholds and
 * one node's verdict. Split from pool-headroom.mjs, which re-exports `shardFloorStragglerCheck`.
 */
import type { FloorStragglerCheck } from './sharded-gate-floor-straggler.mts'

/** The probed node fields the guard reads. */
interface StragglerNode {
  readonly name: string
  readonly activeEphemeralContainers?: number | null
  readonly activeContainers?: number | null
  readonly pressure?: { readonly cpu?: { readonly avg10?: number | null } | null } | null
}

/**
 * Straggler floor guard thresholds (SCHEDULER-SURGICAL-FIXES: a): operator-specified tunables, not truncations. While a
 * sharded gate holds >= SHARD_FLOOR_SKIP_MIN_HELD_SHARDS clean shards, a floor candidate running
 * >= SHARD_FLOOR_SKIP_CONTAINERS active ephemeral containers or at CPU PSI `some avg10` >= SHARD_FLOOR_SKIP_CPU_PSI_PCT
 * would be the gate's straggler shard: it is skipped (the held shards' tail queue absorbs its work).
 */
// kovo-cap: physical:SHARD_FLOOR_STRAGGLER_CONTAINERS (SCHEDULER-SURGICAL-FIXES)
const SHARD_FLOOR_SKIP_CONTAINERS = 12
// kovo-cap: physical:SHARD_FLOOR_STRAGGLER_CPU_PSI (SCHEDULER-SURGICAL-FIXES)
const SHARD_FLOOR_SKIP_CPU_PSI_PCT = 25
// kovo-cap: physical:SHARD_FLOOR_STRAGGLER_MIN_HELD (SCHEDULER-SURGICAL-FIXES; >= SHARD_MIN_NODES = 2)
export const SHARD_FLOOR_SKIP_MIN_HELD_SHARDS = 3

/**
 * Straggler verdict of one probed node: `skip` when a KNOWN reading crosses a threshold, `unknown` when neither
 * crosses and at least one reading is missing (never skipped, but reported so the caller logs it), else `clean`.
 * Containers: active ephemeral containers (`activeContainers` when the probe lacks the split, as `dockerAdmission`).
 */
export function shardFloorStragglerCheck(node: StragglerNode): FloorStragglerCheck {
  const raw = Number.isFinite(node?.activeEphemeralContainers)
    ? node.activeEphemeralContainers
    : node?.activeContainers
  const containers = raw !== undefined && Number.isFinite(raw) ? raw : null
  const psi = node?.pressure?.cpu?.avg10
  const cpuPsi = psi !== undefined && Number.isFinite(psi) ? psi : null
  const hot =
    (containers !== null && containers >= SHARD_FLOOR_SKIP_CONTAINERS) ||
    (cpuPsi !== null && cpuPsi >= SHARD_FLOOR_SKIP_CPU_PSI_PCT)
  const verdict = hot ? 'skip' : containers === null || cpuPsi === null ? 'unknown' : 'clean'
  return { node: node?.name, containers, cpuPsi, verdict }
}
