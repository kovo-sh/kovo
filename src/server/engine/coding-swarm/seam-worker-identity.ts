/**
 * C93 M1 (SE-C93-08): per-worker broker identity of a coding-swarm run. Every concurrent swarm worker used to send as
 * the ONE run-session assignment, so all of them shared one non-run-scoped jar budget (`MAX_JARS_PER_ASSIGNMENT`) and
 * one quiesce-barrier worker bucket. Now:
 *
 *   - `withWorkerIdentity` hands each pool worker a thin runtime view whose `broker.send` / `runProofScript` /
 *     `runExploreScript` carry its host-stamped caller (`swarm_worker`, with the child's own abort signal); nothing
 *     is copied, the run-wide `persona_base` jar stays run-scoped in `resolveJarKey`.
 *   - `roundCancelOf` composes that child signal with the run's into each proof round's cancellation.
 *   - `workerAssignmentIdOf` answers a caller's broker assignment (`core/ids/broker-assignment.ts`): the agent's own for
 *     a swarm worker, the session's for the run session (Root, floor, non-swarm callers).
 *   - `createRoundLeaseAttribution` opens each proof round's quiesce lease under its caller's assignment and resolves
 *     every hop that re-enters the lease (HTTP, `kovo.ws`, `kovo.browser`) to that same barrier worker.
 */
import type {
  ExploreScriptInput,
  ProofScriptInput,
  RefusedWriteSink,
  RuntimeRoundCaller,
} from '../../core/ports/kovo-scan-runtime.ts'
import {
  agentAssignment,
  type BrokerAssignmentId,
  runSessionAssignment,
} from '../../core/ids/broker-assignment.ts'
import type { NoOriginTurn } from '../../boundary/transport/origin-quiesce-barrier.ts'
import { isOk, type Result } from '../../core/fx/result.ts'
import { assertNever } from './seam-contracts.ts'
import type { ProveHopQuiesce } from '../../verify/coding-prove/prove-round-quiesce.ts'
import type { V9QuiesceHold, V9WsQuiesce } from '../live-egress.ts'
import type { MinimalSwarmRuntime } from './worker-loop.ts'

/** The broker assignment (jar budget + quiesce worker) a caller sends as under the seam's session assignment. */
export function workerAssignmentIdOf(
  sessionAssignmentId: string,
  caller: RuntimeRoundCaller | undefined,
): BrokerAssignmentId {
  if (caller === undefined) return runSessionAssignment(sessionAssignmentId)
  switch (caller.kind) {
    case 'run_session':
    case 'root_agent':
      return runSessionAssignment(sessionAssignmentId)
    case 'swarm_worker':
      return agentAssignment(sessionAssignmentId, caller.workerId)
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
      return sessionWorkerId
    case 'swarm_worker':
    case 'root_agent':
      return caller.workerId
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
    case 'root_agent':
      return runSignal
    case 'swarm_worker':
      return runSignal === null ? caller.signal : AbortSignal.any([runSignal, caller.signal])
    default:
      return assertNever(caller, 'RuntimeRoundCaller')
  }
}

/**
 * One pool worker's runtime view: identical ports, every send / round it starts stamped with its caller, whose
 * `signal` is the child's composed `AbortSignal.any([runSignal, childController.signal])`, whose `sessionEnd` aborts
 * once its session ended (however it ended) and whose `refusedWrites`
 * records each shared-explore write refusal as an open board obligation.
 */
export function withWorkerIdentity(
  rt: MinimalSwarmRuntime,
  workerId: string,
  signal: AbortSignal,
  sessionEnd: AbortSignal,
  refusedWrites: RefusedWriteSink,
): MinimalSwarmRuntime {
  const caller: RuntimeRoundCaller = Object.freeze({
    kind: 'swarm_worker',
    workerId,
    signal,
    sessionEnd,
    refusedWrites,
  })
  return stampCaller(rt, caller)
}

/**
 * W5-5: the Root session's runtime view: every send / round it starts is stamped `root_agent` (the run-session
 * assignment and run signal), so a shared-explore write refusal lands on the board as an open obligation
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
      runExploreScript: (input: ExploreScriptInput) =>
        kernel.runExploreScript({ ...input, caller }),
    },
  }
}

/** The seam's live round-lease attribution: lease token -> the barrier worker it was opened under. */
export interface RoundLeaseAttribution {
  /** Open a lease (`open`) under `caller`'s worker-scoped assignment; a granted token is attributed to it. */
  acquire(
    caller: RuntimeRoundCaller,
    open: (assignmentId: BrokerAssignmentId) => Promise<Result<string, NoOriginTurn>>,
  ): Promise<Result<string, NoOriginTurn>>
  /** The broker hold a hop presenting `leaseToken` re-enters: the worker that opened it. */
  holdOf(leaseToken: string): V9QuiesceHold
  /** Round end: the token's attribution is dropped with its lease (so bounded by live leases). */
  forget(leaseToken: string): void
}

export function createRoundLeaseAttribution(
  sessionAssignmentId: string,
  bump: (name: string) => void,
): RoundLeaseAttribution {
  const assignments = new Map<string, BrokerAssignmentId>()
  return {
    async acquire(caller, open) {
      const assignmentId = workerAssignmentIdOf(sessionAssignmentId, caller)
      const answer = await open(assignmentId)
      if (isOk(answer)) assignments.set(answer.value, assignmentId)
      return answer
    },
    holdOf(leaseToken) {
      const assignmentId = assignments.get(leaseToken)
      if (assignmentId !== undefined) return { assignmentId, leaseToken }
      // A token this seam never granted (or already released): the barrier refuses it under any worker.
      bump('kernel.round_lease_unattributed')
      return { assignmentId: runSessionAssignment(sessionAssignmentId), leaseToken }
    },
    forget(leaseToken) {
      assignments.delete(leaseToken)
    },
  }
}

/**
 * A round broker entry's admission on the run broker (`kovo.ws` / `user.newPage`): a proof hop's `round_lease` token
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
