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
 * Pre-queue checks use the same fit definition over a node's WHOLE load (`checkFloorLoad`, `rankCheckFloor`: pool-headroom
 * `selectCheckFloorNode`): their shards run in the advisory lane, which nothing yields to. A node that does not fit is
 * never taken (no fail open): the check keeps running on the node it has and polls again. The last try of a sharded gate's
 * timed-out files takes its node the same way (remote-sharded-gate.mts `placeCalmNode`), and `othersLoadCheck` says
 * afterwards whether other work overloaded that node. Both bill it `LAST_TRY_CORES`, not a shard's cores: it runs one test
 * process at a time, so a node of any size is calm with one core's worth of load to spare.
 *
 * Imports only the zero-dependency machine order (pool-headroom imports this module; merge-gate-load-placement re-exports
 * the definition).
 */
import { byPlacementTier } from './pool-placement-tier.mts'
import type { TieredNode } from './pool-placement-tier.mts'

/** One runnable task per core. This is a definition, not a tunable cap (no env knob). */
export const OVERLOAD_LOAD_PER_CORE = 1.0
/** What a last try (`Shard.alone`) is billed: it is one runnable task. A definition too, no cap. */
export const LAST_TRY_CORES = 1

/** The probePool() fields the guard reads beside the caller-supplied CPU load. */
export interface ForeignLoadProbe {
  readonly name: string
  readonly nproc?: number
  readonly pressure?: {
    readonly poolCpuShare?: number | null
    readonly cpuBusyRatio?: number | null
  } | null
}

export type ForeignLoadVerdict = 'over' | 'fits' | 'unknown'

export interface ForeignLoadCheck {
  readonly node: string
  /** Non-yielding CPU load in cores (`cpuLoad x (1 - poolCpuShare)`); null when the share was not sampled. */
  readonly foreignCores: number | null
  /** (foreignCores + the billed cores of the shard or last try) / nproc: the fit predicate's input; null when unknown. */
  readonly withShardPerCore: number | null
  readonly verdict: ForeignLoadVerdict
}

const round2 = (v: number): number => Math.round(v * 100) / 100

/** Runnable tasks per core of a node carrying `loadCores` once a shard (or last try) billed `shardCores` joins it. */
const perCoreWithShard = (loadCores: number, shardCores: number, nproc: number): number =>
  (loadCores + shardCores) / nproc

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
  const withShardPerCore = perCoreWithShard(foreignCores, shardCores, nproc)
  return {
    node: node.name,
    foreignCores: round2(foreignCores),
    withShardPerCore: round2(withShardPerCore),
    verdict: withShardPerCore > OVERLOAD_LOAD_PER_CORE ? 'over' : 'fits',
  }
}

/**
 * Whether work outside the pool's slices leaves `node` no room for a last try, by the busy cores of a CPU window in which
 * that try was over. Its own Docker containers are outside `kovo.slice` too, so no reading taken while they ran can tell
 * the two apart; nor can the 1-minute load average, which still carries them. No busy-core sample: `unknown`.
 */
export function othersLoadCheck(node: ForeignLoadProbe): ForeignLoadCheck {
  const busyCores = (node.pressure?.cpuBusyRatio ?? NaN) * (node.nproc ?? NaN)
  return foreignLoadCheck(node, busyCores, LAST_TRY_CORES)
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

/** Wait reason of a pre-queue check's floor pick: one more shard would put every node it may use over one task per core. */
export const CHECKS_OVER_CAPACITY_REASON = 'checks_over_capacity'

/** The lease fields `countChecks` reads (a pool ledger row). */
interface CheckLease {
  readonly node?: unknown
  readonly jobKind?: unknown
  readonly cores?: unknown
}
/** The pre-queue checks one node runs now: their live leases and billed cores, the ones just taken included. */
export interface RunningChecks {
  readonly count: number
  readonly cores: number
}
const NO_CHECKS: RunningChecks = Object.freeze({ count: 0, cores: 0 })

/** Live `jobKind` leases per node, read inside the placement transaction (a sibling's lease of a moment ago counts). */
export function countChecks(
  leases: readonly CheckLease[],
  jobKind: string,
): ReadonlyMap<string, RunningChecks> {
  const out = new Map<string, RunningChecks>()
  for (const l of leases) {
    if (l.jobKind !== jobKind || typeof l.node !== 'string') continue
    const at = out.get(l.node) ?? NO_CHECKS
    out.set(l.node, { count: at.count + 1, cores: at.cores + (Number(l.cores) || 0) })
  }
  return out
}

/** One node's whole load as the floor pick of a pre-queue check, or of a last try, judges it. */
export interface CheckFloorLoad {
  readonly node: string
  /** Pre-queue checks running there. */
  readonly checks: number
  /** Load in cores: measured load plus launching leases, never below the running checks' billed cores. */
  readonly loadCores: number
  readonly loadPerUsableCore: number
  /** (loadCores + the billed cores of what joins, `shardCores`) / nproc: the fit predicate's input. */
  readonly withShardPerCore: number
  readonly verdict: 'over' | 'fits'
}

/**
 * `liveCores`: the node's measured CPU load (null: the probe sampled none, so nothing shows the shard fits: `over`).
 * `launchCores`: what its freshest leases are billed until the load shows them. A running check whose suites have not
 * started yet still counts at its billed cores. Idle API-bound workers do not: only their measured load does.
 * `shardCores`: what the joining work is billed, a check shard's cores or `LAST_TRY_CORES`.
 */
export function checkFloorLoad(o: {
  readonly node: string
  readonly nproc: number
  readonly usableCores: number
  readonly liveCores: number | null
  readonly launchCores: number
  readonly running: RunningChecks | undefined
  readonly shardCores: number
}): CheckFloorLoad {
  const { count, cores } = o.running ?? NO_CHECKS
  const loadCores = Math.max((o.liveCores ?? Infinity) + o.launchCores, cores)
  const withShard = perCoreWithShard(loadCores, o.shardCores, o.nproc)
  return {
    node: o.node,
    checks: count,
    loadCores: round2(loadCores),
    loadPerUsableCore: o.usableCores > 0 ? loadCores / o.usableCores : Infinity,
    withShardPerCore: round2(withShard),
    verdict: withShard <= OVERLOAD_LOAD_PER_CORE ? 'fits' : 'over',
  }
}

/** The nodes one more check shard fits: lowest `placementTier` first, then fewest running checks first, then least loaded, then least recently placed. */
export function rankCheckFloor<
  R extends {
    readonly node: TieredNode
    readonly check: CheckFloorLoad
    readonly placedAt: number
  },
>(rows: readonly R[]): { readonly fit: R[]; readonly over: CheckFloorLoad[] } {
  const fit = rows
    .filter(r => r.check.verdict === 'fits')
    .sort(
      (a, b) =>
        byPlacementTier(a.node, b.node) ||
        a.check.checks - b.check.checks ||
        a.check.loadPerUsableCore - b.check.loadPerUsableCore ||
        a.placedAt - b.placedAt,
    )
  return { fit, over: rows.flatMap(r => (r.check.verdict === 'over' ? [r.check] : [])) }
}

/** `CHECK_FLOOR_OVER node=… checks=… load_cores=… with_shard_per_core=…` per node a check's floor pick passed over. */
export function logCheckFloorLoads(decision: object, log: (line: string) => void): void {
  for (const c of (decision as { overCapacity?: readonly CheckFloorLoad[] }).overCapacity ?? [])
    log(
      `CHECK_FLOOR_OVER node=${c.node} checks=${c.checks} load_cores=${c.loadCores} ` +
        `with_shard_per_core=${c.withShardPerCore}`,
    )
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
