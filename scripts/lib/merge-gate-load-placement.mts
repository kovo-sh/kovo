/**
 * GATE-CPU-PRIORITY: load-aware merge-gate placement (pure). Ranks the eligible nodes of a fan-out / bisect / rolling
 * pick (`local` included when it pads) by 1-minute load per core, then by the scheduler's effective free ratio.
 *
 * A node above OVERLOAD_LOAD_PER_CORE (one runnable task per core) is skipped while a less-loaded eligible node exists.
 * When every node is overloaded, only the least-loaded one is picked (`only_option`). Missing load data (no load1 or
 * no core count) counts as overloaded and ranks last (fail closed). `local` is a pad: when picked it always goes
 * after the picked remotes (headless first).
 */

/** One runnable task per core. This is a definition, not a tunable cap (no env knob). */
export const OVERLOAD_LOAD_PER_CORE = 1.0

export interface GatePlacementCandidate {
  readonly name: string
  readonly local: boolean
  readonly load1: number | undefined
  readonly nproc: number | undefined
  /** selectNode() effectiveFreeRatio (tie-break after load per core). */
  readonly freeRatio: number
}

export type GatePlacementReason = 'picked' | 'skipped_overloaded' | 'only_option'

export interface GatePlacementDecision {
  readonly name: string
  readonly loadPerCore: number | null
  readonly reason: GatePlacementReason
}

export interface GatePlacementPlan {
  /** Picked node names: remotes by rank, then `local` when picked. */
  readonly hosts: readonly string[]
  /** One decision per candidate, in rank order. */
  readonly decisions: readonly GatePlacementDecision[]
}

/** 1-minute load / cores; null when the probe carried no usable load or core count. */
export function loadPerCore(load1: number | undefined, nproc: number | undefined): number | null {
  if (typeof load1 !== 'number' || !Number.isFinite(load1) || load1 < 0) return null
  if (typeof nproc !== 'number' || !Number.isFinite(nproc) || nproc <= 0) return null
  return load1 / nproc
}

const fits = (lpc: number | null): boolean => lpc !== null && lpc <= OVERLOAD_LOAD_PER_CORE
const loadKey = (lpc: number | null): number => lpc ?? Number.POSITIVE_INFINITY
const cmp = (a: number, b: number): number => (a < b ? -1 : a > b ? 1 : 0)

export function planGatePlacement(
  candidates: readonly GatePlacementCandidate[],
): GatePlacementPlan {
  const ranked = candidates
    .map((c, order) => ({ c, order, lpc: loadPerCore(c.load1, c.nproc) }))
    .sort(
      (a, b) =>
        cmp(loadKey(a.lpc), loadKey(b.lpc)) || b.c.freeRatio - a.c.freeRatio || a.order - b.order,
    )
  const anyFits = ranked.some(r => fits(r.lpc))
  const decisions = ranked.map((r, i): GatePlacementDecision => ({
    name: r.c.name,
    loadPerCore: r.lpc,
    reason: fits(r.lpc) ? 'picked' : !anyFits && i === 0 ? 'only_option' : 'skipped_overloaded',
  }))
  const picked = ranked.filter((_, i) => decisions[i]?.reason !== 'skipped_overloaded')
  const hosts = [...picked.filter(r => !r.c.local), ...picked.filter(r => r.c.local)].map(
    r => r.c.name,
  )
  return { hosts, decisions }
}

/** `GATE_PLACEMENT host=<h> load_per_core=<x> reason=<picked|skipped_overloaded|only_option>` */
export function formatGatePlacementLine(d: GatePlacementDecision): string {
  const lpc = d.loadPerCore === null ? 'unknown' : d.loadPerCore.toFixed(2)
  return `GATE_PLACEMENT host=${d.name} load_per_core=${lpc} reason=${d.reason}`
}
