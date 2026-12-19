/**
 * pool-gate-reserve-demand (DEVEX-FRICTION-FIX b): the live merge-gate core reservation (pool-gate-core-reserve) is
 * enforced only while a merge gate is actually waiting for capacity, never held idle.
 *
 * Before: every live merge-gate lease reserved its cores (`withGateCoreReserve` top-up) and refused whole nodes to
 * `yieldsGateNodes` kinds (`gateBusyRefusal`), whether or not another gate needed them. With the train otherwise empty,
 * `pre-enqueue-check` picks sat in `gate_cores_reserved` waits until their wait deadline expired (19x in 48h) and their
 * branches reached the merge batch untested.
 *
 * Now (PREENQUEUE-GATE-RESERVE a), only a `yieldsGateNodes` kind (pool-profiles: `pre-enqueue-check`, the short
 * advisory check) may borrow the reservation, and only when no merge gate is waiting. Its pool-scheduler
 * `pickWithLeases` pick keeps the merge-gate fold (the reservation) when `GateReserveDemand.kind === 'reserve'`:
 *  - `gate_demand`: the placement ledger's fresh gate demand (pool-gate-demand: a tracked merge-gate pick waited), or
 *  - `train_queued`: the merge-train queue holds >= 1 `queued` ticket (the next merged-tree gate it will lease), or
 *  - `queue_unreadable`: the queue file is missing or cannot be read or parsed (fail closed to the reserving
 *    behavior: an unknown train is never read as an empty one).
 * Otherwise (`idle`) the pick sees every node's merge-gate fold zeroed (pool-scheduler-priority `withoutGateCoreFold`,
 * the P0 view): the running gate's live and decayed launch load still counts as load, only the idle hold is dropped.
 * Every other lower class (`coding-worker` and the rest) keeps the reservation whatever the train holds: a long-lived
 * worker parked on a gate node would still be there when the next gate lands. Merge-gate picks never see the
 * reservation either way (pool-gate-core-reserve `respectsGateCores`); a `merge_checks_first` node (kovo-worker-3)
 * refuses a pre-enqueue check by role before any headroom is read (pool-profiles `partitionByNodeRole`).
 */

import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { resolveMergeTrainQueueDir } from './kovo-state-dir.mts'
import type { WorkloadClass } from './pool-admission-order.mts'
import { respectsGateCores } from './pool-gate-core-reserve.mts'
import type { GateDemand } from './pool-gate-demand.mts'
import { withoutGateCoreFold } from './pool-scheduler-priority.mts'

/** The merge-train queue file name inside resolveMergeTrainQueueDir (merge-train-queue.mjs `queuePath`). */
const QUEUE_FILE = 'merge-train-queue.json'

/** What one read of the merge-train queue says about waiting gates. */
type TrainQueueView =
  | { readonly kind: 'read'; readonly queued: number }
  | { readonly kind: 'unreadable'; readonly error: string }

/** Whether a pick must keep the live merge-gate core reservation. */
type GateReserveDemand =
  | { readonly kind: 'reserve'; readonly why: 'gate_demand' | 'train_queued' | 'queue_unreadable' }
  | { readonly kind: 'idle' }

/** Count the `queued` tickets of the merge-train queue under `env`'s queue dir (a missing file is `unreadable`). */
function readTrainQueue(env: Readonly<Record<string, string | undefined>>): TrainQueueView {
  const file = join(resolveMergeTrainQueueDir(env), QUEUE_FILE)
  try {
    const data: unknown = JSON.parse(readFileSync(file, 'utf8'))
    const entries = (data as { entries?: unknown } | null)?.entries
    if (!Array.isArray(entries)) return { kind: 'unreadable', error: 'no entries array' }
    const queued = entries.filter(e => (e as { state?: unknown } | null)?.state === 'queued').length
    return { kind: 'read', queued }
  } catch (err) {
    return { kind: 'unreadable', error: err instanceof Error ? err.message : String(err) }
  }
}

/** The pure reserve rule over the ledger's fresh gate demand and one train-queue view. */
function gateReserveDemand(
  gateDemand: GateDemand | null,
  train: TrainQueueView,
): GateReserveDemand {
  if (gateDemand) return { kind: 'reserve', why: 'gate_demand' }
  switch (train.kind) {
    case 'unreadable':
      return { kind: 'reserve', why: 'queue_unreadable' }
    case 'read':
      return train.queued > 0 ? { kind: 'reserve', why: 'train_queued' } : { kind: 'idle' }
    default:
      return assertNever(train)
  }
}

function assertNever(value: never): never {
  throw new TypeError(`pool-gate-reserve-demand: unknown train view ${JSON.stringify(value)}`)
}

type GateFold = { readonly gateCoresLeased?: number; readonly gateCoresLaunch?: number }

/** The in-flight view a lower-class pick sees under `demand`: unchanged on `reserve`, gate fold zeroed on `idle`. */
function inflightForGateDemand<T extends GateFold>(
  inflightByNode: Readonly<Record<string, T>>,
  demand: GateReserveDemand,
): Readonly<Record<string, T>> {
  switch (demand.kind) {
    case 'reserve':
      return inflightByNode
    case 'idle':
      return withoutGateCoreFold(inflightByNode)
    default:
      return assertNever(demand)
  }
}

/** Live merge-gate cores folded across all nodes (0: there is no reservation to keep or drop). */
function leasedGateCores(inflightByNode: Readonly<Record<string, GateFold>>): number {
  let sum = 0
  for (const v of Object.values(inflightByNode ?? {})) {
    const n = Number(v?.gateCoresLeased)
    if (Number.isFinite(n) && n > 0) sum += n
  }
  return sum
}

/** The `POOL_GATE_CORE_RESERVE_IDLE` stderr line of a pick that dropped an idle live-gate reservation, else null. */
function formatGateReserveIdle(
  job: string,
  demand: GateReserveDemand,
  leasedCores: number,
): string | null {
  if (demand.kind !== 'idle' || leasedCores <= 0) return null
  return `POOL_GATE_CORE_RESERVE_IDLE job=${job} gate_cores_leased=${Math.round(leasedCores * 100) / 100} reason=no_gate_waiting`
}

/** Whether a pick may borrow an idle live-gate reservation: a lower-class `yieldsGateNodes` kind only. */
function borrowsIdleGateCores(workloadClass: WorkloadClass, yieldsGateNodes: boolean): boolean {
  return yieldsGateNodes && respectsGateCores(workloadClass)
}

/**
 * The in-flight view one pool-scheduler `pickWithLeases` pick of `workloadClass` selects against, plus its
 * `POOL_GATE_CORE_RESERVE_IDLE` telemetry line. `yieldsGateNodes` is the job profile's flag (pool-profiles): every
 * other kind gets `inflightByNode` back unchanged. The queue is read only when the reservation matters (a borrowing
 * pick beside >= 1 live merge-gate lease); `env` resolves the merge-train queue dir (kovo-state-dir).
 */
export function gateReserveInflight<T extends GateFold>(
  inflightByNode: Readonly<Record<string, T>>,
  o: {
    readonly job: string
    readonly workloadClass: WorkloadClass
    readonly yieldsGateNodes: boolean
    readonly gateDemand: GateDemand | null
    readonly env: Readonly<Record<string, string | undefined>>
  },
): { readonly inflight: Readonly<Record<string, T>>; readonly line: string | null } {
  const leased = leasedGateCores(inflightByNode)
  if (!borrowsIdleGateCores(o.workloadClass, o.yieldsGateNodes) || leased === 0)
    return { inflight: inflightByNode, line: null }
  const demand = gateReserveDemand(o.gateDemand, readTrainQueue(o.env))
  return {
    inflight: inflightForGateDemand(inflightByNode, demand),
    line: formatGateReserveIdle(o.job, demand, leased),
  }
}
