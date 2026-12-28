/**
 * Straggler floor guard wiring of the sharded gate's floor picks (SCHEDULER-SURGICAL-FIXES: a; remote-sharded-gate.mts
 * `placeFloorInto`). The thresholds and the per-node verdict live in pool-headroom-straggler.mts
 * (`shardFloorStragglerCheck`, applied inside pool-headroom.mjs `selectShardFloorNode`); this module counts the gate's clean held shards and logs every verdict the
 * pick reported.
 */

/** One floor candidate's straggler verdict (pool-headroom `shardFloorStragglerCheck`). */
export interface FloorStragglerCheck {
  readonly node: string
  readonly containers: number | null
  readonly cpuPsi: number | null
  readonly verdict: 'skip' | 'unknown' | 'clean'
}

/**
 * Shards this gate holds whose node is not itself a straggler: `heldNames` (earlier holds + this round's picks)
 * judged against their probe `rows`. A held node with no probe row (a local shard 1) or an `unknown` reading counts
 * as clean, the same fail-open rule as the candidate verdict.
 */
export function countCleanHeldShards<R extends { readonly name: string }>(
  rows: readonly R[],
  heldNames: readonly string[],
  check: (row: R) => FloorStragglerCheck,
): number {
  const byName = new Map(rows.map(r => [r.name, r]))
  return heldNames.filter(name => {
    const row = byName.get(name)
    return row === undefined || check(row).verdict !== 'skip'
  }).length
}

/**
 * `SHARD_FLOOR_SKIP node=… containers=… cpu_psi=… held=…` per skipped candidate and `SHARD_FLOOR_UNKNOWN …` per
 * candidate the guard could not judge (not skipped), from a floor pick's `floorChecks`.
 */
export function logFloorStragglerChecks(
  decision: object,
  held: number,
  log: (line: string) => void,
): void {
  const checks = (decision as { floorChecks?: readonly FloorStragglerCheck[] }).floorChecks ?? []
  for (const c of checks) {
    const tag = c.verdict === 'skip' ? 'SHARD_FLOOR_SKIP' : 'SHARD_FLOOR_UNKNOWN'
    const containers = c.containers ?? 'unknown'
    const psi = c.cpuPsi ?? 'unknown'
    log(`${tag} node=${c.node} containers=${containers} cpu_psi=${psi} held=${held}`)
  }
}
