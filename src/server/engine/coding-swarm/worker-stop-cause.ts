// @closed-union
/**
 * Why a sub-worker stopped, as the board's `stopped` lifecycle event carries it. Whatever the cause, the leads it still
 * claimed reopen, for any session to take.
 */
import { assertNever } from './seam-contracts.ts'
import type { MinimalWorkerStopReason } from './worker-loop.ts'

/** Who asked for one worker's stop: the Root's `stop_worker`, or the host when an attempt sibling proved its lead. */
export type RequestedStopKind = 'stopped_by_root' | 'sibling_confirmed'

/** A stop asked of one worker: the reason its own signal aborts with, so every reader names the same asker. */
export class WorkerStopRequest extends Error {
  readonly kind: RequestedStopKind
  readonly why: string
  constructor(kind: RequestedStopKind, why: string) {
    super(`${kind}: ${why}`)
    this.kind = kind
    this.why = why
  }
}

export type WorkerStopCause =
  | { readonly kind: 'session_ended'; readonly status: 'finished' | 'empty_response' }
  | { readonly kind: RequestedStopKind }
  | { readonly kind: 'run_stopped'; readonly status: 'budget' | 'aborted' }
  | { readonly kind: 'infra_outage'; readonly status: 'provider_outage' | 'isolated_sandbox' }
  | { readonly kind: 'worker_error'; readonly status: 'unexpected' | 'failed' | 'launch_failed' }

/** A stopped worker's raw status; `failed_isolated`: it retired alone, on an outage or its own unexpected throw. */
type StoppedWorkerStatus =
  | MinimalWorkerStopReason
  | RequestedStopKind
  | 'failed_isolated'
  | 'failed'
  | 'launch_failed'

export type SwarmWorkerStatus = 'running' | StoppedWorkerStatus

/** The one status word of a cause: report rows, board lines and `worker.stop.*` counters. */
export function workerStatusOf(cause: WorkerStopCause): StoppedWorkerStatus {
  switch (cause.kind) {
    case 'session_ended':
    case 'run_stopped':
      return cause.status
    case 'stopped_by_root':
    case 'sibling_confirmed':
      return cause.kind
    case 'infra_outage':
      return 'failed_isolated'
    case 'worker_error':
      return cause.status === 'unexpected' ? 'failed_isolated' : cause.status
    default:
      return assertNever(cause, 'WorkerStopCause')
  }
}

/** A session that ended without a throw; `aborted` names who aborted it. */
export function sessionStopCause(
  reason: MinimalWorkerStopReason,
  aborted: () => WorkerStopCause,
): WorkerStopCause {
  switch (reason) {
    case 'finished':
    case 'empty_response':
      return { kind: 'session_ended', status: reason }
    case 'budget':
      return { kind: 'run_stopped', status: reason }
    case 'aborted':
      return aborted()
    default:
      return assertNever(reason, 'MinimalWorkerStopReason')
  }
}

/** The report summary of a child stopped on request: who asked and why, then whatever the child left. */
export function requestedStopSummary({ kind, why }: WorkerStopRequest, summary: string): string {
  const head = `${kind} (reason: ${why})`
  return summary === '' ? head : `${head}\n${summary}`
}
