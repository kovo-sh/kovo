/**
 * Non-yielding CPU load guard of the sharded merge gate's floor pick (pool-headroom `selectShardFloorNode`, wired by
 * remote-sharded-gate.mts `placeFloorInto`).
 *
 * The floor pick places a shard on a busy node because shards run in `kovo-gates.slice`, whose CPUWeight outweighs the
 * pool's worker slices: pool load yields. Load outside the pool's `kovo.slice` (a lab VM, a hand-run process, a rootful
 * container) does not: the shard competes with it on equal terms. The probe's `pressure.poolCpuShare` (pool-psi-probe:
 * cgroup v2 `usage_usec` of `kovo.slice` over the root's, same 200 ms window as `cpuBusyRatio`) splits the node's CPU
 * load (pool-headroom `dualHorizonCpuLoad`, the scheduler's own signal) into the pool's share and the rest:
 *
 *   foreignCores = cpuLoad x (1 - poolCpuShare)
 *
 * A node whose foreign load plus one shard's billed merge-gate cores exceeds OVERLOAD_LOAD_PER_CORE (one runnable
 * task per core, the merge-gate-load-placement fit definition) is `over`: the floor pick skips it while another node
 * can take the shard (a candidate that is not `over`, or a shard the gate already holds on such a node). When nothing
 * else can, it stays eligible (fail open for throughput: never fewer than one shard). An unsampled share (no cgroup v2,
 * no `kovo.slice`, a legacy probe line) is `unknown` and never skipped.
 *
 * Zero dependencies (pool-headroom imports this module; merge-gate-load-placement re-exports the definition).
 */

/** One runnable task per core. This is a definition, not a tunable cap (no env knob). */
export const OVERLOAD_LOAD_PER_CORE = 1.0

/** The probePool() fields the guard reads beside the caller-supplied CPU load. */
export interface ForeignLoadProbe {
  readonly name: string
  readonly nproc?: number
  readonly pressure?: { readonly poolCpuShare?: number | null } | null
}

export type ForeignLoadVerdict = 'over' | 'fits' | 'unknown'

export interface ForeignLoadCheck {
  readonly node: string
  /** Non-yielding CPU load in cores (`cpuLoad x (1 - poolCpuShare)`); null when the share was not sampled. */
  readonly foreignCores: number | null
  /** (foreignCores + one shard's billed cores) / nproc: the fit predicate's input; null when unknown. */
  readonly withShardPerCore: number | null
  readonly verdict: ForeignLoadVerdict
}

const round2 = (v: number): number => Math.round(v * 100) / 100

/** Foreign-load verdict of one probed node: `cpuLoad` = its dual-horizon CPU load, `shardCores` = billed shard cores. */
export function foreignLoadCheck(
  node: ForeignLoadProbe,
  cpuLoad: number,
  shardCores: number,
): ForeignLoadCheck {
  const share = node.pressure?.poolCpuShare
  const nproc = node.nproc
  const known =
    typeof share === 'number' &&
    share >= 0 &&
    share <= 1 &&
    Number.isFinite(cpuLoad) &&
    cpuLoad >= 0 &&
    typeof nproc === 'number' &&
    nproc > 0
  if (!known)
    return { node: node.name, foreignCores: null, withShardPerCore: null, verdict: 'unknown' }
  const foreignCores = cpuLoad * (1 - share)
  const withShardPerCore = (foreignCores + shardCores) / nproc
  return {
    node: node.name,
    foreignCores: round2(foreignCores),
    withShardPerCore: round2(withShardPerCore),
    verdict: withShardPerCore > OVERLOAD_LOAD_PER_CORE ? 'over' : 'fits',
  }
}

/**
 * Shards a gate holds on nodes that are not `over`: `heldNames` judged against their probe `rows`; a held node with no
 * row (a local shard 1) or an `unknown` reading counts (the candidates' fail-open rule).
 */
export function countFitHeldShards<R extends { readonly name: string }>(
  rows: readonly R[],
  heldNames: readonly string[],
  check: (row: R) => ForeignLoadCheck,
): number {
  const byName = new Map(rows.map(r => [r.name, r]))
  return heldNames.filter(name => {
    const row = byName.get(name)
    return row === undefined || check(row).verdict !== 'over'
  }).length
}

/**
 * The floor candidates left after the guard: `over` rows are skipped while another node can take the shard (a
 * candidate not `over`, or `fitHeldShards` > 0); otherwise every row stays (fail open).
 */
export function dropForeignOverloaded<R extends { readonly foreign: ForeignLoadCheck }>(
  rows: readonly R[],
  fitHeldShards: number,
): { readonly rows: R[]; readonly skipped: ForeignLoadCheck[] } {
  const fits = rows.filter(r => r.foreign.verdict !== 'over')
  if (fits.length === 0 && fitHeldShards <= 0) return { rows: [...rows], skipped: [] }
  return { rows: fits, skipped: rows.filter(r => r.foreign.verdict === 'over').map(r => r.foreign) }
}

/**
 * A shard pick's balancer weight in free core-equivalents from a place decision (selectNode / selectShardFloorNode):
 * `effectiveFreeRatio x usableCores`, raised toward `floorRatio x usableCores` (floor picks: worker load yields to the
 * gate slice) only as far as the node's non-yielding load leaves room (`usableCores - foreignCores`). A fail-open pick
 * with no such room keeps the plain floor weight. NaN when the decision carries no probed capacity.
 */
export function shardPickCapacity(decision: object, floorRatio: number): number {
  const d = decision as {
    effectiveFreeRatio?: unknown
    headroom?: { usableCores?: unknown }
    foreignLoad?: { foreignCores?: unknown }
  }
  const ratio = d.effectiveFreeRatio
  const cores = d.headroom?.usableCores
  if (typeof ratio !== 'number' || typeof cores !== 'number') return NaN
  const floor = floorRatio * cores
  const foreign = d.foreignLoad?.foreignCores
  const room = typeof foreign === 'number' ? cores - foreign : floor
  return Math.max(Math.max(0, ratio) * cores, room > 0 ? Math.min(floor, room) : floor)
}

/**
 * Placement log lines of a floor pick: `SHARD_FLOOR_FOREIGN_SKIP node=… nonyielding_cores=… with_shard_per_core=…
 * fit_held=…` per skipped candidate, and `SHARD_FLOOR_FOREIGN_FAIL_OPEN …` when the pick itself is `over` (nothing
 * else could take the shard).
 */
export function logForeignLoadChecks(
  decision: object,
  fitHeld: number,
  log: (line: string) => void,
): void {
  const d = decision as {
    action?: unknown
    foreignSkips?: readonly ForeignLoadCheck[]
    foreignLoad?: ForeignLoadCheck
  }
  const line = (tag: string, c: ForeignLoadCheck): void =>
    log(
      `${tag} node=${c.node} nonyielding_cores=${c.foreignCores ?? 'unknown'} ` +
        `with_shard_per_core=${c.withShardPerCore ?? 'unknown'} fit_held=${fitHeld}`,
    )
  for (const c of d.foreignSkips ?? []) line('SHARD_FLOOR_FOREIGN_SKIP', c)
  if (d.action === 'place' && d.foreignLoad?.verdict === 'over')
    line('SHARD_FLOOR_FOREIGN_FAIL_OPEN', d.foreignLoad)
}
