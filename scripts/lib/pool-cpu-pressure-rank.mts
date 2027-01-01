/**
 * pool-cpu-pressure-rank: the live CPU-pressure term of the rank-only placement spread
 * (pool-placement-spread `placementRankPenalty`, every `selectNode` path).
 *
 * Headroom (pool-headroom `computeHeadroom`) already uses CPU PSI as a *ceiling* (`freeCpuRatio <= 1 - cpu avg10%`).
 * A ceiling only changes the result when it falls below the free-core ratio. An I/O-bound coding lease is billed
 * 0.5 core, so on a wide node that is already contended (sustained `some` CPU stall 20-50%, run queue past its
 * cores) the free-core ratio still looks good and the node keeps winning the ranking. This term subtracts the node's
 * sustained stall share from its RANK headroom, so a contended node loses to cooler eligible siblings in proportion
 * to how contended it is. There are no node names, no thresholds and no exclusions. Admission (place vs wait, roles,
 * gateDisabled, merge_checks_first) never reads it.
 *
 * Signals (an unknown signal contributes 0, as with every other pool-headroom pressure reading):
 *  - `psiCpu`: `/proc/pressure/cpu` `some` max(avg10, avg60) in percent. avg60 is included because the rank should
 *    follow the sustained stall level; a stall that has dropped out of avg10 still counts.
 *  - `loadPerCore`: `load1 / nproc`. Headroom already folds load up to the core count (free cores bottom out at 0),
 *    so only the oversubscribed part `loadPerCore - 1` adds information here.
 * penalty = max(psiCpu / 100, loadPerCore - 1), clamped to [0, 1], in headroom-ratio units.
 */

/** The probed node fields this term reads (pool-scheduler probeLocal / parseRemoteProbe). */
export type CpuPressureNode = {
  readonly name: string
  readonly load1?: unknown
  readonly nproc?: unknown
  readonly pressure?: {
    readonly cpu?: { readonly avg10?: unknown; readonly avg60?: unknown } | null
  } | null
  readonly [field: string]: unknown
}

export type CpuPressureRank = {
  readonly node: string
  /** `some` CPU stall percent, max(avg10, avg60), or null when unprobed. */
  readonly psiCpu: number | null
  /** load1 / nproc, or null when either reading is missing. */
  readonly loadPerCore: number | null
  /** Rank penalty in headroom-ratio units, in [0, 1]. */
  readonly penalty: number
}

const nonNegative = (v: unknown): number | null =>
  typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : null
const clamp01 = (v: number) => Math.min(1, Math.max(0, v))
const round3 = (v: number) => Math.round(v * 1000) / 1000

/** The live CPU-pressure rank term of one probed node. */
export function cpuPressureRank(node: CpuPressureNode): CpuPressureRank {
  const cpu = node?.pressure?.cpu
  const a10 = nonNegative(cpu?.avg10)
  const a60 = nonNegative(cpu?.avg60)
  const psiCpu = a10 === null && a60 === null ? null : Math.max(a10 ?? 0, a60 ?? 0)
  const load1 = nonNegative(node?.load1)
  const nproc = nonNegative(node?.nproc)
  const loadPerCore = load1 !== null && nproc !== null && nproc > 0 ? load1 / nproc : null
  const penalty = clamp01(Math.max((psiCpu ?? 0) / 100, (loadPerCore ?? 0) - 1))
  return {
    node: node?.name,
    psiCpu: psiCpu === null ? null : round3(psiCpu),
    loadPerCore: loadPerCore === null ? null : round3(loadPerCore),
    penalty: round3(penalty),
  }
}

/**
 * How many runnable tasks share a core of `node`, never below 1 (also when unprobed): how much slower one more task runs
 * there. Headroom cannot tell it, since it folds load up to the core count only: a full node and an overrun one look alike.
 */
export const tasksPerCore = (node: CpuPressureNode): number =>
  Math.max(1, cpuPressureRank(node).loadPerCore ?? 1)

/** The rank penalty alone (pool-placement-spread `placementRankPenalty`). */
export function cpuPressureRankPenalty(node: CpuPressureNode): number {
  return cpuPressureRank(node).penalty
}

/**
 * One `POOL_CPU_PRESSURE_RANK` telemetry line for a pick over `nodes`: each candidate's psi / load-per-core /
 * penalty, chosen node first. Returns null when no candidate carries a penalty, so idle fleets add no log line.
 */
export function formatCpuPressureRank(
  jobKind: string,
  nodes: readonly CpuPressureNode[],
  decision: { readonly action?: string; readonly node?: unknown } | null | undefined,
): string | null {
  const ranks = nodes.map(cpuPressureRank)
  if (!ranks.some(r => r.penalty > 0)) return null
  const chosen = decision?.action === 'place' ? String(decision.node) : ''
  const ordered = [...ranks.filter(r => r.node === chosen), ...ranks.filter(r => r.node !== chosen)]
  const fmt = (v: number | null) => (v === null ? '-' : String(v))
  const cells = ordered.map(
    r =>
      `${r.node}:psi=${fmt(r.psiCpu)},load=${fmt(r.loadPerCore)},penalty=${r.penalty}${r.node === chosen ? ',chosen' : ''}`,
  )
  return `POOL_CPU_PRESSURE_RANK job=${jobKind} ${cells.join(' ')}`
}
