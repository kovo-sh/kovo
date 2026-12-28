/**
 * pool-admission-order: priority-ordered reservation (c89 M1 / E3) behind every pool placement. It replaces the
 * per-node gate count caps (formerly MAX_CONCURRENT_GATES_HEADLESS / _INTERACTIVE) with physical invariants.
 *
 * Workload classes, in reservation order (`WORKLOAD_CLASS_RANK`, lower reserves first):
 *  - `merge-gate`: the merge train's merged-tree gate and its own landing checks (`merge-train-check`: R3-05
 *    kernel checks, generated-JSON row tools). It reserves first, is never held, and never sees the live gate-core
 *    reservation. Only a `merge-gate` job kind records gate demand or reserves gate cores.
 *  - `static-check`: the other gate kinds (pool-headroom GATE_JOB_KINDS: pre-enqueue-check, worker-gate, kvm-cert).
 *    A fresh merge-gate demand does not hold them, so they are never starved behind coding workers. They may not
 *    eat the merge gate's reservation either: under a fresh demand a node admits a static check only when its
 *    headroom still fits the billed merge-gate need after the check lands. A `gateDisabled` node reserves nothing:
 *    no merge gate can land there (pool-headroom `priorityRefusal` passes no demand for it).
 *  - `worker`: everything else. A fresh merge-gate demand holds it (`priorityHold` -> `gate_priority` wait).
 *
 * Physical I/O invariant (gate classes): a node whose `/proc/pressure/io` `some avg10` is at or above
 * psi-burst-gate IO_PSI_HOT_AVG10_PERCENT refuses another gate (`gates_saturated`, cause `io_pressure`). This is the
 * same threshold that paces local test bursts. Gates are the disk-heavy population (tsc, node --test, docker), so this
 * invariant replaces the count cap's disk-thrash protection. An unknown avg10 (no PSI) never refuses. Workers keep the
 * IO ceiling that pool-headroom folds into `effectiveFreeRatio`.
 *
 * Telemetry (`placementTelemetry`, emitted by pool-scheduler `pickWithLeases`):
 * `pool_placement.static_check_concurrent_with_gate` (a static check placed beside a live merge-gate lease) and
 * `pool_placement.gates_saturated` (nodes refused by this module for one pick).
 */

import type { GateDemand } from './pool-gate-demand.mts'
import { IO_PSI_HOT_AVG10_PERCENT } from './psi-burst-gate.mts'

export type WorkloadClass = 'merge-gate' | 'static-check' | 'worker'

/** Reservation order: a lower rank reserves capacity ahead of every higher rank. */
export const WORKLOAD_CLASS_RANK: Readonly<Record<WorkloadClass, number>> = Object.freeze({
  'merge-gate': 0,
  'static-check': 1,
  worker: 2,
})

/** The class of one job kind. `gateJob` is pool-headroom GATE_JOB_KINDS membership (billedProfile `gateJob`). */
export function workloadClassOf(kind: unknown, gateJob: boolean): WorkloadClass {
  if (kind === 'merge-gate' || kind === 'merge-train-check') return 'merge-gate'
  return gateJob ? 'static-check' : 'worker'
}

/**
 * The fresh merge-gate demand that holds a job of `workloadClass` (null = admitted to node selection). Only
 * classes ranked below `static-check` are held. A lightweight job is never held.
 */
export function priorityHold({
  workloadClass,
  gateDemand,
  lightweight,
}: {
  readonly workloadClass: WorkloadClass
  readonly gateDemand: GateDemand | null
  readonly lightweight: boolean
}): GateDemand | null {
  if (!gateDemand || lightweight) return null
  return WORKLOAD_CLASS_RANK[workloadClass] > WORKLOAD_CLASS_RANK['static-check']
    ? gateDemand
    : null
}

export type ReservationNeed = { readonly cores: number; readonly ramGb: number }
/** One node as admission sees it: live IO stall share plus pool-headroom free cores / RAM after in-flight jobs. */
export type NodeAdmissionView = {
  readonly ioSomeAvg10: number | null
  readonly freeCores: number
  readonly freeRamGb: number
}
export type PriorityRefusal =
  | {
      readonly reason: 'gates_saturated'
      readonly cause: 'io_pressure'
      readonly ioSomeAvg10: number
      readonly ioHotAvg10: number
    }
  | {
      readonly reason: 'gates_saturated'
      readonly cause: 'merge_gate_reservation'
      readonly freeCores: number
      readonly freeRamGb: number
      readonly reserveCores: number
      readonly reserveRamGb: number
    }
export type PriorityAdmission =
  | { readonly verdict: 'admit' }
  | ({ readonly verdict: 'refuse' } & PriorityRefusal)

/**
 * Node-level priority admission for one job of `workloadClass` that needs `need` on the node. `mergeGateReserve`
 * is the billed merge-gate need on the same node, reserved ahead of a static check while `gateDemand` is fresh.
 */
export function admitByPriorityReservation({
  workloadClass,
  gateDemand,
  view,
  need,
  mergeGateReserve,
}: {
  readonly workloadClass: WorkloadClass
  readonly gateDemand: GateDemand | null
  readonly view: NodeAdmissionView
  readonly need: ReservationNeed
  readonly mergeGateReserve: ReservationNeed
}): PriorityAdmission {
  switch (workloadClass) {
    case 'worker':
      return { verdict: 'admit' }
    case 'merge-gate':
    case 'static-check': {
      const io = view.ioSomeAvg10
      if (io !== null && io >= IO_PSI_HOT_AVG10_PERCENT) {
        const hot = IO_PSI_HOT_AVG10_PERCENT
        return {
          verdict: 'refuse',
          reason: 'gates_saturated',
          cause: 'io_pressure',
          ioSomeAvg10: io,
          ioHotAvg10: hot,
        }
      }
      if (workloadClass === 'merge-gate' || !gateDemand) return { verdict: 'admit' }
      const fits =
        view.freeCores - need.cores >= mergeGateReserve.cores &&
        view.freeRamGb - need.ramGb >= mergeGateReserve.ramGb
      if (fits) return { verdict: 'admit' }
      return {
        verdict: 'refuse',
        reason: 'gates_saturated',
        cause: 'merge_gate_reservation',
        freeCores: view.freeCores,
        freeRamGb: view.freeRamGb,
        reserveCores: mergeGateReserve.cores,
        reserveRamGb: mergeGateReserve.ramGb,
      }
    }
    default:
      return assertNever(workloadClass)
  }
}

function assertNever(value: never): never {
  throw new Error(`pool-admission-order: unknown workload class ${JSON.stringify(value)}`)
}

type LeaseLike = { readonly node?: unknown; readonly jobKind?: unknown }
type DecisionLike = {
  readonly action?: unknown
  readonly node?: unknown
  readonly rejected?: readonly { readonly reason?: unknown }[]
}
export type PlacementTelemetry = {
  readonly staticCheckConcurrentWithGate: number
  readonly gatesSaturated: number
}

/** Per-pick counters: a static check placed beside a live merge-gate lease, and the `gates_saturated` refusals. */
export function placementTelemetry(
  decision: DecisionLike,
  workloadClass: WorkloadClass,
  leases: readonly LeaseLike[],
): PlacementTelemetry {
  const placed = decision.action === 'place'
  const beside = leases.some(l => l.node === decision.node && l.jobKind === 'merge-gate')
  return {
    staticCheckConcurrentWithGate: placed && workloadClass === 'static-check' && beside ? 1 : 0,
    gatesSaturated: (decision.rejected ?? []).filter(r => r.reason === 'gates_saturated').length,
  }
}

/** The `POOL_PLACEMENT` stderr line carrying both counters for one gate-class pick. */
export function formatPlacementTelemetry(
  job: string,
  workloadClass: WorkloadClass,
  t: PlacementTelemetry,
): string {
  return (
    `POOL_PLACEMENT job=${job} class=${workloadClass}` +
    ` pool_placement.static_check_concurrent_with_gate=${t.staticCheckConcurrentWithGate}` +
    ` pool_placement.gates_saturated=${t.gatesSaturated}`
  )
}
