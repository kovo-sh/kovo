/**
 * C93 M1 (SE-C93-08): per-worker broker identity of a coding-swarm run. Every concurrent swarm worker used to send as
 * the ONE run-session assignment, so all of them shared one non-run-scoped jar budget (`MAX_JARS_PER_ASSIGNMENT`) and
 * one quiesce-barrier worker bucket. Now:
 *
 *   - `withWorkerIdentity` hands each pool worker a thin runtime view whose `broker.send` / `runProofScript` /
 *     `runExploreScript` carry its host-stamped caller (`swarm_worker`, with the child's own abort signal); nothing
 *     is copied, the run-wide `persona_base` jar stays run-scoped in `resolveJarKey`.
 *   - `roundCancelOf` composes that child signal with the run's into each proof round's cancellation.
 *   - `workerAssignmentIdOf` is the ONE mint of a caller's broker assignment: `${sessionAssignmentId}::w:${workerId}`
 *     for a swarm worker, the session assignment itself for the run session (Root, floor, non-swarm callers).
 *   - `createRoundLeaseAttribution` opens each proof round's quiesce lease under its caller's assignment and resolves
 *     every hop that re-enters the lease (HTTP, `kovo.ws`, `kovo.browser`) to that same barrier worker.
 *   - Host-isolation M3: `createTenantLanePool` pairs the roster's configured tenants into disjoint lanes; each running
 *     worker's caller holds one (`WorkerTenantLane`) on every Round 0 explore / auto-matrix hop and Round 1-2 proof
 *     round it starts, its brief names it (`workerLaneBriefLine`), and the seam send counts each hop's `laneHopOf`.
 */
import type {
  KernelExploreInput,
  ProofScriptInput,
  RefusedWriteSink,
  RuntimeRoundCaller,
  WorkerTenantLane,
} from '../../core/ports/kovo-scan-runtime.ts'
import { assertNever } from './seam-contracts.ts'
import type { ProveHopQuiesce } from '../../verify/coding-prove/prove-round-quiesce.ts'
import type { V9QuiesceHold, V9WsQuiesce } from '../live-egress.ts'
import type { MinimalSwarmRuntime } from './worker-loop.ts'

/** The broker assignment (jar budget + quiesce worker) a caller sends as under the seam's session assignment. */
export function workerAssignmentIdOf(
  sessionAssignmentId: string,
  caller: RuntimeRoundCaller | undefined,
): string {
  if (caller === undefined) return sessionAssignmentId
  switch (caller.kind) {
    case 'run_session':
    case 'host_probe':
    case 'root_agent':
      return sessionAssignmentId
    case 'swarm_worker':
      return `${sessionAssignmentId}::w:${caller.workerId}`
    case 'post_worker_adjudicator':
      return `${sessionAssignmentId}::adjudicator:${caller.leadId}`
    default:
      return assertNever(caller, 'RuntimeRoundCaller')
  }
}

/** The worker id a round's caller ran as: a pool worker's own id, else the run session's (`sessionWorkerId`). */
export function callerWorkerIdOf(
  caller: RuntimeRoundCaller | undefined,
  sessionWorkerId: string,
): string {
  if (caller === undefined) return sessionWorkerId
  switch (caller.kind) {
    case 'run_session':
    case 'host_probe':
      return sessionWorkerId
    case 'swarm_worker':
    case 'root_agent':
      return caller.workerId
    case 'post_worker_adjudicator':
      return `adjudicator:${caller.leadId}`
    default:
      return assertNever(caller, 'RuntimeRoundCaller')
  }
}

/**
 * A proof round's cancellation: the run's own signal, composed with a swarm worker's own (`AbortSignal.any`), so the
 * Root's `stop_worker` aborts that child's active round while siblings and the run keep going. `null`: unbounded run.
 */
export function roundCancelOf(
  runSignal: AbortSignal | null,
  caller: RuntimeRoundCaller | undefined,
): AbortSignal | null {
  if (caller === undefined) return runSignal
  switch (caller.kind) {
    case 'run_session':
    case 'host_probe':
    case 'root_agent':
      return runSignal
    case 'swarm_worker':
    case 'post_worker_adjudicator':
      return runSignal === null ? caller.signal : AbortSignal.any([runSignal, caller.signal])
    default:
      return assertNever(caller, 'RuntimeRoundCaller')
  }
}

/**
 * One pool worker's runtime view: identical ports, every send / round it starts stamped with its caller, whose
 * `signal` is the child's composed `AbortSignal.any([runSignal, childController.signal])` and whose `refusedWrites`
 * records each shared-explore write refusal as an open board obligation.
 */
export function withWorkerIdentity(
  rt: MinimalSwarmRuntime,
  workerId: string,
  signal: AbortSignal,
  lane: WorkerTenantLane,
  refusedWrites: RefusedWriteSink,
): MinimalSwarmRuntime {
  const caller: RuntimeRoundCaller = Object.freeze({
    kind: 'swarm_worker',
    workerId,
    signal,
    lane,
    refusedWrites,
  })
  return stampCaller(rt, caller)
}

/**
 * W5-5: the Root session's runtime view: every send / round it starts is stamped `root_agent` (the run-session
 * assignment and run signal, no lane), so a shared-explore write refusal lands on the board as an open obligation
 * through `refusedWrites` instead of dying in the Root's script.
 */
export function withRootIdentity(
  rt: MinimalSwarmRuntime,
  workerId: string,
  refusedWrites: RefusedWriteSink,
): MinimalSwarmRuntime {
  return stampCaller(rt, Object.freeze({ kind: 'root_agent', workerId, refusedWrites }))
}

/** `rt` with `caller` stamped on every broker send, proof round and explore round (ports otherwise identical). */
function stampCaller(rt: MinimalSwarmRuntime, caller: RuntimeRoundCaller): MinimalSwarmRuntime {
  const { broker, kernel } = rt
  return {
    ...rt,
    broker: { ...broker, send: (persona, req) => broker.send(persona, { ...req, caller }) },
    kernel: {
      ...kernel,
      runProofScript: (input: ProofScriptInput) => kernel.runProofScript({ ...input, caller }),
      runExploreScript: (input: KernelExploreInput) =>
        kernel.runExploreScript({ ...input, caller }),
    },
  }
}

/** The run's disjoint tenant lanes: a running worker holds at most one; a settled worker's lane is free again. */
export interface TenantLanePool {
  /** The lowest-index free pair, else `shared_fallback` (never refused, never queued). */
  acquire(): WorkerTenantLane
  /** Return a settled worker's lane (a `shared_fallback` holds nothing). */
  release(lane: WorkerTenantLane): void
}

/**
 * Pair the roster's distinct authenticated tenants (sorted) into `floor(n / 2)` disjoint lanes: (t0, t1), (t2, t3), ...
 * An odd last tenant stays in no lane. The lane count is the operator's configured roster, never a worker-count cap.
 * Lanes partition only when there are >= 2 of them: a lone pair separates no two workers, it would only hand the whole
 * roster to the first worker and `lanes_exhausted` to every sibling, so every worker then shares it (`no_tenant_pair`).
 */
export function createTenantLanePool(
  personas: readonly { readonly authenticated: boolean; readonly tenant: string | null }[],
): TenantLanePool {
  const tenants = [
    ...new Set(personas.flatMap(p => (p.authenticated && p.tenant !== null ? [p.tenant] : []))),
  ].sort()
  const laneCount = Math.floor(tenants.length / 2)
  const held = new Set<number>()
  return {
    acquire() {
      if (laneCount < 2) return { kind: 'shared_fallback', reason: 'no_tenant_pair' }
      for (let laneIndex = 0; laneIndex < laneCount; laneIndex++) {
        if (held.has(laneIndex)) continue
        held.add(laneIndex)
        const pair: readonly [string, string] = [
          tenants[2 * laneIndex]!,
          tenants[2 * laneIndex + 1]!,
        ]
        return Object.freeze({ kind: 'tenant_pair', laneIndex, laneCount, tenants: pair })
      }
      return { kind: 'shared_fallback', reason: 'lanes_exhausted' }
    },
    release(lane) {
      switch (lane.kind) {
        case 'tenant_pair':
          held.delete(lane.laneIndex)
          return
        case 'shared_fallback':
          return
        default:
          return assertNever(lane, 'WorkerTenantLane')
      }
    },
  }
}

/**
 * The ONE lane line a worker's spawn brief carries (the brief re-opens every checkpoint reset, so it survives them);
 * `null` when the roster has no two disjoint pairs (the brief stays exactly as before). The system prompt never names
 * a lane: every worker keeps the byte-identical static head + `Run facts` roster.
 */
export function workerLaneBriefLine(lane: WorkerTenantLane): string | null {
  switch (lane.kind) {
    case 'tenant_pair':
      return `Your lane: ${lane.tenants[0]}/${lane.tenants[1]}`
    case 'shared_fallback':
      return lane.reason === 'lanes_exhausted'
        ? 'Your lane: shared_fallback (every tenant pair is held by a running sibling)'
        : null
    default:
      return assertNever(lane, 'WorkerTenantLane')
  }
}

/** How one hop's persona tenant relates to its caller's lane (the seam send counts it as `lane.hop.<kind>`). */
export type LaneHopKind =
  | 'in_lane'
  | 'foreign_tenant'
  | 'untenanted'
  | 'shared_fallback'
  | 'unlaned'

export function laneHopOf(
  caller: RuntimeRoundCaller | undefined,
  personaTenant: string | null,
): LaneHopKind {
  if (caller === undefined) return 'unlaned'
  switch (caller.kind) {
    case 'run_session':
    case 'host_probe':
    case 'root_agent':
    case 'post_worker_adjudicator':
      return 'unlaned'
    case 'swarm_worker':
      break
    default:
      return assertNever(caller, 'RuntimeRoundCaller')
  }
  const { lane } = caller
  switch (lane.kind) {
    case 'shared_fallback':
      return 'shared_fallback'
    case 'tenant_pair':
      if (personaTenant === null) return 'untenanted'
      return lane.tenants.includes(personaTenant) ? 'in_lane' : 'foreign_tenant'
    default:
      return assertNever(lane, 'WorkerTenantLane')
  }
}

/** The seam's live round-lease attribution: lease token -> the barrier worker it was opened under. */
export interface RoundLeaseAttribution {
  /** Open a lease (`open`) under `caller`'s worker-scoped assignment; the granted token is attributed to it. */
  acquire(
    caller: RuntimeRoundCaller,
    open: (assignmentId: string) => Promise<string>,
  ): Promise<string>
  /** The broker hold a hop presenting `leaseToken` re-enters: the worker that opened it. */
  holdOf(leaseToken: string): V9QuiesceHold
  /** Round end: the token's attribution is dropped with its lease (so bounded by live leases). */
  forget(leaseToken: string): void
}

export function createRoundLeaseAttribution(
  sessionAssignmentId: string,
  bump: (name: string) => void,
): RoundLeaseAttribution {
  const workers = new Map<string, string>()
  return {
    async acquire(caller, open) {
      const assignmentId = workerAssignmentIdOf(sessionAssignmentId, caller)
      const leaseToken = await open(assignmentId)
      workers.set(leaseToken, assignmentId)
      return leaseToken
    },
    holdOf(leaseToken) {
      const workerId = workers.get(leaseToken)
      if (workerId !== undefined) return { workerId, leaseToken }
      // A token this seam never granted (or already released): the barrier refuses it under any worker.
      bump('kernel.round_lease_unattributed')
      return { workerId: sessionAssignmentId, leaseToken }
    },
    forget(leaseToken) {
      workers.delete(leaseToken)
    },
  }
}

/**
 * A round broker entry's admission on the run broker (`kovo.ws` / `kovo.browser`): a proof hop's `round_lease` token
 * rides the worker that opened it (the barrier refuses a token presented under another worker), exactly as the round
 * `send` forwards an HTTP hop's lease. An unbound round custody exposes an `unavailable` quiesce port, so no round lease
 * can exist without `leases`.
 */
export function roundHopAdmission(
  quiesce: ProveHopQuiesce,
  leases: RoundLeaseAttribution | null,
  api: string,
): V9WsQuiesce {
  switch (quiesce.kind) {
    case 'hop_lease':
      return quiesce
    case 'round_lease':
      if (leases === null) throw new Error(`${api}: a round lease without the seam round broker`)
      return { kind: 'round_lease', hold: leases.holdOf(quiesce.leaseToken) }
    default:
      return assertNever(quiesce, 'ProveHopQuiesce')
  }
}
