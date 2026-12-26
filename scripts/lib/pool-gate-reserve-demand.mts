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
 *  - `train_queued`: a claimable ticket (`queued`, or `in_flight` under a dead claimant: the next claim reclaims it)
 *    could claim a gate now: fewer than `TRAIN_PIPELINE_DEPTH` live claim groups are in flight (the head and its one
 *    speculative candidate, merge-train-pipeline-depth.mts), or the ticket is an emergency critical one (the critical
 *    lane claims it beside a busy pipeline, merge-train-critical-scope.mts `inCriticalScope`), or
 *  - `slots_unknown`: claimable tickets wait while a live `in_flight` ticket carries no `claimedAt` to group it by
 *    (fail closed: a claim group that cannot be counted is never read as a busy slot), or
 *  - `queue_unreadable`: the queue file is missing or cannot be read or parsed (fail closed to the reserving
 *    behavior: an unknown train is never read as an empty one).
 * Otherwise (`idle`: `no_gate_waiting`, nothing claimable; `train_waits_pool_busy`, a gate runs on a busy pool, so the
 * train itself holds its next batch back (merge-train-pool-busy.mts); `train_slots_busy`, every pipeline slot holds a live claim
 * group, so the claimable tickets wait for a train slot, not for node cores) the pick sees every node's merge-gate
 * fold zeroed (pool-scheduler-priority `withoutGateCoreFold`, the P0 view): the running gate's live and decayed launch
 * load still counts as load, only the idle hold is dropped. Each borrowing pick logs which branch it took:
 * `POOL_GATE_CORE_RESERVE_IDLE ... reason=<why>` or `POOL_GATE_CORE_RESERVE_KEEP ... why=<why>`.
 * Every other lower class (`coding-worker` and the rest) keeps the reservation whatever the train holds: a long-lived
 * worker parked on a gate node would still be there when the next gate lands. Merge-gate picks never see the
 * reservation either way (pool-gate-core-reserve `respectsGateCores`); a `merge_checks_first` node (kovo-worker-3)
 * refuses a pre-enqueue check by role before any headroom is read (pool-profiles `partitionByNodeRole`).
 */

import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { ownerAlive, parseBootIdentity } from './boot-safe-lock.mts'
import { resolveMergeTrainQueueDir } from './kovo-state-dir.mts'
import { inCriticalScope } from './merge-train-critical-scope.mts'
import { TRAIN_PIPELINE_DEPTH } from './merge-train-pipeline-depth.mts'
import { enteringBusy, gatePoolFreeShare, type ProbedGateNode } from './merge-train-pool-busy.mts'
import type { WorkloadClass } from './pool-admission-order.mts'
import { respectsGateCores } from './pool-gate-core-reserve.mts'
import type { GateDemand } from './pool-gate-demand.mts'
import { withoutGateCoreFold } from './pool-scheduler-priority.mts'

/** The merge-train queue file name inside resolveMergeTrainQueueDir (merge-train-queue.mjs `queuePath`). */
const QUEUE_FILE = 'merge-train-queue.json'

/** The live claim groups in flight: counted, or not countable (a live claim without a `claimedAt`). */
type TrainSlots =
  | { readonly kind: 'counted'; readonly liveGroups: number }
  | { readonly kind: 'unknown'; readonly branch: string }

/** What one read of the merge-train queue says about tickets that could claim a gate. */
type TrainQueueView =
  | {
      readonly kind: 'read'
      /** `queued` tickets plus `in_flight` tickets of a dead claimant (merge-train-queue.mjs `claimable`). */
      readonly claimable: number
      /** Claimable emergency critical tickets: the critical lane claims one beside a running head. */
      readonly emergency: number
      readonly slots: TrainSlots
    }
  | { readonly kind: 'unreadable'; readonly error: string }

/** Whether a pick must keep the live merge-gate core reservation. */
type GateReserveDemand =
  | {
      readonly kind: 'reserve'
      readonly why: 'gate_demand' | 'train_queued' | 'slots_unknown' | 'queue_unreadable'
    }
  | {
      readonly kind: 'idle'
      readonly why: 'no_gate_waiting' | 'train_slots_busy' | 'train_waits_pool_busy'
    }

type QueueEntry = {
  readonly branch?: unknown
  readonly state?: unknown
  readonly claimedBy?: unknown
  readonly claimOwner?: unknown
  readonly claimedAt?: unknown
  readonly priority?: unknown
  readonly laneAdmission?: unknown
}

/** The queue's boot-safe claim probe (merge-train-queue.mjs `pidAliveIn`, merge-train-stall-watchdog `claimerAlive`). */
const claimAlive = (e: QueueEntry): boolean =>
  ownerAlive(e.claimedBy, parseBootIdentity(e.claimOwner))

/** Fold queue entries into a train view: claimable tickets and the live claim groups (claimant + `claimedAt`). */
function trainView(entries: readonly QueueEntry[]): TrainQueueView {
  const claimable: QueueEntry[] = []
  const groups = new Set<string>()
  let ungrouped: string | null = null
  for (const e of entries) {
    if (e?.state === 'queued') claimable.push(e)
    if (e?.state !== 'in_flight') continue
    if (!claimAlive(e)) claimable.push(e)
    else if (typeof e.claimedAt === 'string' && e.claimedAt)
      groups.add(`${e.claimedBy}@${e.claimedAt}`)
    else ungrouped ??= String(e.branch)
  }
  return {
    kind: 'read',
    claimable: claimable.length,
    emergency: claimable.filter(e => inCriticalScope(e, 'emergency')).length,
    slots:
      ungrouped === null
        ? { kind: 'counted', liveGroups: groups.size }
        : { kind: 'unknown', branch: ungrouped },
  }
}

/** Read the merge-train queue under `env`'s queue dir (a missing file is `unreadable`). */
function readTrainQueue(env: Readonly<Record<string, string | undefined>>): TrainQueueView {
  const file = join(resolveMergeTrainQueueDir(env), QUEUE_FILE)
  try {
    const data: unknown = JSON.parse(readFileSync(file, 'utf8'))
    const entries = (data as { entries?: unknown } | null)?.entries
    if (!Array.isArray(entries)) return { kind: 'unreadable', error: 'no entries array' }
    return trainView(entries as QueueEntry[])
  } catch (err) {
    return { kind: 'unreadable', error: err instanceof Error ? err.message : String(err) }
  }
}

/** Could a claimable ticket of `train` claim a gate now? (`claimable > 0`; see the module doc.) */
function claimsNow(
  train: Extract<TrainQueueView, { kind: 'read' }>,
  poolBusy: () => boolean,
): GateReserveDemand {
  if (train.emergency > 0) return { kind: 'reserve', why: 'train_queued' }
  switch (train.slots.kind) {
    case 'unknown':
      return { kind: 'reserve', why: 'slots_unknown' }
    case 'counted':
      if (train.slots.liveGroups > 0 && poolBusy())
        return { kind: 'idle', why: 'train_waits_pool_busy' }
      return train.slots.liveGroups < TRAIN_PIPELINE_DEPTH
        ? { kind: 'reserve', why: 'train_queued' }
        : { kind: 'idle', why: 'train_slots_busy' }
    default:
      return assertNever(train.slots)
  }
}

/** The pure reserve rule over the ledger's fresh gate demand and one train-queue view. */
function gateReserveDemand(
  gateDemand: GateDemand | null,
  train: TrainQueueView,
  poolBusy: () => boolean,
): GateReserveDemand {
  if (gateDemand) return { kind: 'reserve', why: 'gate_demand' }
  switch (train.kind) {
    case 'unreadable':
      return { kind: 'reserve', why: 'queue_unreadable' }
    case 'read':
      return train.claimable > 0
        ? claimsNow(train, poolBusy)
        : { kind: 'idle', why: 'no_gate_waiting' }
    default:
      return assertNever(train)
  }
}

function assertNever(value: never): never {
  throw new TypeError(`pool-gate-reserve-demand: unknown variant ${JSON.stringify(value)}`)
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

/**
 * The stderr line of a borrowing pick beside a live-gate reservation (`leasedCores` > 0, else null):
 * `POOL_GATE_CORE_RESERVE_IDLE ... reason=<why>` when it dropped the idle hold, `POOL_GATE_CORE_RESERVE_KEEP ...
 * why=<why>` when it kept it.
 */
function formatGateReserveDemand(
  job: string,
  demand: GateReserveDemand,
  leasedCores: number,
): string | null {
  if (leasedCores <= 0) return null
  const leased = `job=${job} gate_cores_leased=${Math.round(leasedCores * 100) / 100}`
  switch (demand.kind) {
    case 'idle':
      return `POOL_GATE_CORE_RESERVE_IDLE ${leased} reason=${demand.why}`
    case 'reserve':
      return `POOL_GATE_CORE_RESERVE_KEEP ${leased} why=${demand.why}`
    default:
      return assertNever(demand)
  }
}

/** Whether a pick may borrow an idle live-gate reservation: a lower-class `yieldsGateNodes` kind only. */
function borrowsIdleGateCores(workloadClass: WorkloadClass, yieldsGateNodes: boolean): boolean {
  return yieldsGateNodes && respectsGateCores(workloadClass)
}

/**
 * The in-flight view one pool-scheduler `pickWithLeases` pick of `workloadClass` selects against, plus its
 * `POOL_GATE_CORE_RESERVE_IDLE` / `_KEEP` telemetry line. `yieldsGateNodes` is the job profile's flag (pool-profiles): every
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
    /** Every probed pool node: a busy pool holds the train's next batch back while a gate runs. */
    readonly nodes: readonly ProbedGateNode[]
    readonly env: Readonly<Record<string, string | undefined>>
  },
): { readonly inflight: Readonly<Record<string, T>>; readonly line: string | null } {
  const leased = leasedGateCores(inflightByNode)
  if (!borrowsIdleGateCores(o.workloadClass, o.yieldsGateNodes) || leased === 0)
    return { inflight: inflightByNode, line: null }
  const demand = gateReserveDemand(o.gateDemand, readTrainQueue(o.env), () =>
    enteringBusy(gatePoolFreeShare(o.nodes)),
  )
  return {
    inflight: inflightForGateDemand(inflightByNode, demand),
    line: formatGateReserveDemand(o.job, demand, leased),
  }
}
