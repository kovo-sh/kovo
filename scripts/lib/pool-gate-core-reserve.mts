/**
 * pool-gate-core-reserve (GATE-SLO-TAIL b): a live merge-gate lease keeps its cores reserved on its node for every
 * lower-priority placement while the lease lives.
 *
 * pool-headroom `leaseInflight` decays every lease's CPU launch reservation to 0 over LAUNCH_CPU_DECAY_MS (the live
 * load then carries the job). A merge-gate shard's load is bursty (tsc, then fast-suite waves, I/O lulls between),
 * so between bursts its cores looked free and coding workers piled onto the node running the shard, stretching
 * 51-78 s shards to 150-344 s. This module keeps the shard's core allocation off-limits to lower classes:
 *
 *  - Reservation of node N = min(N's usable physical cores, sum of the `cores` recorded on N's live merge-gate leases)
 *    (the shard slot allocation the gate leased: no node cap is invented here, and a node never reserves more cores
 *    than it physically has after its OS reserve).
 *  - Lower classes (pool-admission-order `static-check` and `worker`) see N's free cores reduced by the part of that
 *    reservation the decayed launch fold no longer counts (`reserved - launch`), so nothing is deducted twice at launch.
 *  - This module is the only owner of a live merge-gate lease's cores: `foldGateCoreLease` keeps them out of
 *    pool-lease-cpu-floor's `leasedCores`, so every path that drops the gate fold (pool-scheduler-priority
 *    `withoutGateCoreFold`: the idle-train borrow and the P0 path) releases all of them.
 *  - A `merge-gate` placement never sees the reservation: gate shards are never blocked by gate-core reservations.
 *  - The fold is recomputed from the pruned live lease set on every placement, so a released or expired gate lease
 *    restores full admission on the next pick (no stale lock-out).
 *
 * A `yieldsGateNodes` profile (pool-profiles: `pre-enqueue-check`) goes further: it never shares a node holding a live
 * merge-gate lease at all (`gateBusyRefusal`), so an advisory check never bursts beside a landing shard.
 *
 * A node that would admit the job without the reservation but not with it is refused with `gate_cores_reserved`
 * (pool-headroom TRANSIENT_REFUSAL_REASONS / CAPACITY_WAIT_REASONS): the job spills to another node or waits.
 * pool-scheduler `pickWithLeases` emits the `POOL_GATE_CORE_RESERVE` telemetry line (`formatGateCoreReserve`).
 */

import type { WorkloadClass } from './pool-admission-order.mts'

/** Refusal / wait reason of a node whose free cores fit the job only by eating a live merge-gate reservation. */
export const GATE_CORES_RESERVED_REASON = 'gate_cores_reserved'

/** The job kind whose live leases reserve cores (pool-admission-order class `merge-gate`). */
const MERGE_GATE_KIND = 'merge-gate'

/** Per-node merge-gate lease fold: undecayed leased cores, plus the decayed launch share already in `cores`. */
export type GateCoreFold = { gateCoresLeased: number; gateCoresLaunch: number }

/**
 * Fold one lease's billed cores (`launchWeight`: its decayed CPU weight) into the node accumulator: a merge-gate
 * lease's into the gate fold, every other lease's into pool-lease-cpu-floor `leasedCores` (one owner per lease).
 */
export function foldGateCoreLease(
  acc: GateCoreFold & { leasedCores: number },
  jobKind: unknown,
  cores: number,
  launchWeight: number,
): void {
  if (jobKind !== MERGE_GATE_KIND) {
    acc.leasedCores += cores
    return
  }
  acc.gateCoresLeased += cores
  acc.gateCoresLaunch += cores * launchWeight
}

/** Whether a job of `workloadClass` must leave live merge-gate cores alone. */
export function respectsGateCores(workloadClass: WorkloadClass): boolean {
  switch (workloadClass) {
    case 'merge-gate':
      return false
    case 'static-check':
    case 'worker':
      return true
    default:
      return assertNever(workloadClass)
  }
}

function assertNever(value: never): never {
  throw new TypeError(`pool-gate-core-reserve: unknown workload class ${JSON.stringify(value)}`)
}

/**
 * The whole-node refusal of a `yieldsGateNodes` profile on a node folding >= 1 live merge-gate lease (its leased
 * cores as `gateCoresReserved`), else null. Refused as `gate_cores_reserved`: a transient wait, never a bestNode.
 */
export function gateBusyRefusal(
  prof: { readonly yieldsGateNodes?: unknown },
  inflight: Partial<GateCoreFold> | undefined,
): { readonly gateCoresReserved: number } | null {
  if (prof.yieldsGateNodes !== true) return null
  const leased = finiteNonNegative(inflight?.gateCoresLeased)
  return leased > 0 ? { gateCoresReserved: round(leased, 2) } : null
}

/** The headroom fields the reservation rewrites (pool-headroom `computeHeadroom` output). */
export type ReservableHeadroom = {
  readonly usableCores: number
  readonly freeCores: number
  readonly freeCpuRatio: number
  readonly freeRamRatio: number
  readonly ioCeiling: number
  readonly effectiveFreeRatio: number
}

const finiteNonNegative = (v: unknown): number => {
  const n = Number(v)
  return Number.isFinite(n) && n > 0 ? n : 0
}
const round = (v: number, d: number): number => Math.round(v * 10 ** d) / 10 ** d
const clamp01 = (v: number): number => (Number.isFinite(v) ? Math.min(1, Math.max(0, v)) : 0)

/**
 * The lower-class view of one node's headroom: `gateCoresReserved` (min(usable cores, leased gate cores)) and the
 * free cores / CPU ratio / effective ratio after the reservation share the launch fold no longer deducts.
 * `inflight` is the node's `leaseInflight` entry; a hand-built inflight without the gate fold reserves nothing.
 */
export function withGateCoreReserve<H extends ReservableHeadroom>(
  h: H,
  inflight: Partial<GateCoreFold> | undefined,
): H & { readonly gateCoresReserved: number } {
  const usable = Math.max(0, h.usableCores)
  const reserved = Math.min(usable, finiteNonNegative(inflight?.gateCoresLeased))
  const topUp = Math.max(0, reserved - finiteNonNegative(inflight?.gateCoresLaunch))
  if (topUp === 0) return { ...h, gateCoresReserved: round(reserved, 2) }
  const freeCores = h.freeCores - topUp
  const freeCpuRatio = Math.min(h.freeCpuRatio, usable > 0 ? clamp01(freeCores / usable) : 0)
  return {
    ...h,
    freeCores: round(freeCores, 2),
    freeCpuRatio: round(freeCpuRatio, 3),
    effectiveFreeRatio: round(Math.min(freeCpuRatio, h.freeRamRatio, h.ioCeiling), 3),
    gateCoresReserved: round(reserved, 2),
  }
}

type DecisionLike = {
  readonly action: string
  readonly reason?: string
  readonly node?: string
  readonly headroom?: { readonly gateCoresReserved?: number }
  readonly rejected?: ReadonlyArray<{
    readonly node: string
    readonly reason: string
    readonly gateCoresReserved?: number
  }>
}

/**
 * The `POOL_GATE_CORE_RESERVE` stderr line of one lower-class pick that met a live gate-core reservation (refused
 * nodes and their reserved cores, or the reservation on the placed node), else null (nothing reserved).
 */
export function formatGateCoreReserve(
  job: string,
  workloadClass: WorkloadClass,
  decision: DecisionLike,
): string | null {
  if (!respectsGateCores(workloadClass)) return null
  const refused = (decision.rejected ?? []).filter(r => r.reason === GATE_CORES_RESERVED_REASON)
  const placedReserve =
    decision.action === 'place' ? finiteNonNegative(decision.headroom?.gateCoresReserved) : 0
  if (refused.length === 0 && placedReserve === 0) return null
  const reserved = [
    ...refused.map(r => `${r.node}:${finiteNonNegative(r.gateCoresReserved)}`),
    ...(placedReserve > 0 ? [`${decision.node}:${placedReserve}`] : []),
  ]
  const outcome =
    decision.action === 'place' ? `node=${decision.node}` : `reason=${decision.reason ?? '-'}`
  return (
    `POOL_GATE_CORE_RESERVE job=${job} class=${workloadClass} action=${decision.action} ${outcome}` +
    ` gate_cores_reserved=${reserved.join(',')} refused=${refused.length}`
  )
}
