/**
 * GATE-CPU-PRIORITY: load-aware merge-gate placement (pure). Ranks the eligible nodes of a fan-out / bisect / rolling
 * pick (`local` included when it pads) by CPU load per core, then by the scheduler's effective free ratio.
 *
 * CPU load is the pool scheduler's own signal (pool-headroom `dualHorizonCpuLoad`: live busy cores floored by the
 * 1-minute load average), never the raw load average alone: right after a red batch gate + its base re-run the
 * 1-minute average stays above one per core on every node for about a minute while the cores are idle, so a raw-load1
 * ranker kept one node of the N the scheduler admitted and the solo fan-out ran its members one after another.
 *
 * A node fits only when its CPU load PLUS the cores of every gate this plan already reserved on it PLUS the gate being
 * placed (the scheduler's billed merge-gate profile cores) stays within OVERLOAD_LOAD_PER_CORE (one runnable task per
 * core): judging the measured load alone let one fan-out put a gate on every node whose load sat just under one per
 * core and over-subscribe all of them. Each picked candidate charges the plan's reservation ledger before the next
 * candidate is judged, so one plan never claims more cores than the measured headroom. A node that does not fit is
 * skipped while another fits; the nodes that fit go lowest `placementTier` first (pool-placement-tier). When none fits, only the least-loaded one is picked (`only_option`). Missing load data (neither a
 * load average nor a busy-core sample, or no core count) counts as overloaded and ranks last (fail closed). `local` is
 * a pad: when picked it always goes after the picked remotes (headless first).
 */
import { byPlacementTier } from './pool-placement-tier.mts'
import type { TieredNode } from './pool-placement-tier.mts'
import { OVERLOAD_LOAD_PER_CORE } from './pool-shard-floor-foreign.mts'

const headroom = (await import(new URL('./pool-headroom.mjs', import.meta.url).href)) as {
  dualHorizonCpuLoad(node: LoadProbe): number
}

/** The probePool() fields the CPU load and the machine order read. */
export interface LoadProbe extends TieredNode {
  readonly load1?: number
  readonly nproc?: number
  readonly pressure?: { readonly cpuBusyRatio?: number }
}

/** A node's CPU load in cores (the scheduler's dual-horizon load); undefined when the probe sampled neither horizon. */
function nodeCpuLoad(node: LoadProbe): number | undefined {
  const ratio = node.pressure?.cpuBusyRatio
  const sampled =
    (typeof node.load1 === 'number' && Number.isFinite(node.load1) && node.load1 >= 0) ||
    (typeof ratio === 'number' && Number.isFinite(ratio) && ratio >= 0 && ratio <= 1)
  return sampled ? headroom.dualHorizonCpuLoad(node) : undefined
}

// One runnable task per core: one definition, shared with the sharded gate's non-yielding load floor guard.
export { OVERLOAD_LOAD_PER_CORE }

export interface GatePlacementCandidate {
  readonly name: string
  readonly local: boolean
  /** The node's probePool() load fields: CPU load = the scheduler's dual-horizon load over them. */
  readonly probe: LoadProbe
  /** selectNode() effectiveFreeRatio (tie-break after load per core). */
  readonly freeRatio: number
}

export type GatePlacementReason = 'picked' | 'skipped_overloaded' | 'only_option'

export interface GatePlacementDecision {
  readonly name: string
  readonly loadPerCore: number | null
  /** (CPU load + cores this plan reserved on the node + this gate's cores) / nproc: the fit predicate's input. */
  readonly withGatePerCore: number | null
  readonly reason: GatePlacementReason
}

export interface GatePlacementPlan {
  /** Picked node names: remotes by rank, then `local` when picked. */
  readonly hosts: readonly string[]
  /** One decision per candidate, in rank order. */
  readonly decisions: readonly GatePlacementDecision[]
}

/** CPU load / cores; null when the probe carried no usable load or core count. */
export function loadPerCore(cpuLoad: number | undefined, nproc: number | undefined): number | null {
  if (typeof cpuLoad !== 'number' || !Number.isFinite(cpuLoad) || cpuLoad < 0) return null
  if (typeof nproc !== 'number' || !Number.isFinite(nproc) || nproc <= 0) return null
  return cpuLoad / nproc
}

const fits = (lpc: number | null): boolean => lpc !== null && lpc <= OVERLOAD_LOAD_PER_CORE
const loadKey = (lpc: number | null): number => lpc ?? Number.POSITIVE_INFINITY
const cmp = (a: number, b: number): number => (a < b ? -1 : a > b ? 1 : 0)

/**
 * Plan gate placement. `gateCores` is the billed cores of ONE gate (pool-scheduler `resolveProfile(jobKind).cores`);
 * each candidate entry is one gate slot, judged with the cores this plan already reserved on that node.
 */
export function planGatePlacement(
  candidates: readonly GatePlacementCandidate[],
  gateCores: number,
): GatePlacementPlan {
  if (!(Number.isFinite(gateCores) && gateCores >= 0))
    throw new RangeError(
      `planGatePlacement: gateCores must be a finite core count >= 0 (got ${gateCores})`,
    )
  const ranked = candidates
    .map((c, order) => {
      const cpuLoad = nodeCpuLoad(c.probe)
      const lpc = loadPerCore(cpuLoad, c.probe.nproc)
      return {
        c,
        order,
        cpuLoad,
        lpc,
        rankKey: loadPerCore(
          cpuLoad === undefined ? undefined : cpuLoad + gateCores,
          c.probe.nproc,
        ),
      }
    })
    .sort(
      (a, b) =>
        cmp(loadKey(a.rankKey), loadKey(b.rankKey)) ||
        b.c.freeRatio - a.c.freeRatio ||
        a.order - b.order,
    )
  const reserved = new Map<string, number>()
  const byLoad = ranked.map(r => {
    const held = reserved.get(r.c.name) ?? 0
    const withGate = loadPerCore(
      r.cpuLoad === undefined ? undefined : r.cpuLoad + held + gateCores,
      r.c.probe.nproc,
    )
    if (fits(withGate)) reserved.set(r.c.name, held + gateCores)
    return { ...r, withGate }
  })
  const anyFits = byLoad.some(r => fits(r.withGate))
  // The machine order ranks nodes that fit; with none, the least loaded one stays first.
  const judged = anyFits
    ? byLoad.toSorted((a, b) => byPlacementTier(a.c.probe, b.c.probe))
    : byLoad
  const decisions = judged.map((r, i): GatePlacementDecision => ({
    name: r.c.name,
    loadPerCore: r.lpc,
    withGatePerCore: r.withGate,
    reason: fits(r.withGate)
      ? 'picked'
      : !anyFits && i === 0
        ? 'only_option'
        : 'skipped_overloaded',
  }))
  const picked = judged.filter((_, i) => decisions[i]?.reason !== 'skipped_overloaded')
  const hosts = [...picked.filter(r => !r.c.local), ...picked.filter(r => r.c.local)].map(
    r => r.c.name,
  )
  return { hosts, decisions }
}

/** `GATE_PLACEMENT host=<h> load_per_core=<x> with_gate=<y> reason=<picked|skipped_overloaded|only_option>` */
export function formatGatePlacementLine(d: GatePlacementDecision): string {
  const fmt = (v: number | null): string => (v === null ? 'unknown' : v.toFixed(2))
  return `GATE_PLACEMENT host=${d.name} load_per_core=${fmt(d.loadPerCore)} with_gate=${fmt(d.withGatePerCore)} reason=${d.reason}`
}
