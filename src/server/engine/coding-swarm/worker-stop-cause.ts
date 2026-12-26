// @closed-union
/**
 * Why a sub-worker stopped, as the board's `stopped` lifecycle event carries it. The lead lifecycle reads the cause: a
 * Prover lost to its infrastructure (`infra_outage`) never judged its lead, so that lead waits for one more Prover; a
 * Prover that threw on its own (`worker_error`) may throw on the same lead every time, so it is never started again.
 */
import { assertNever } from './seam-contracts.ts'
import type { MinimalWorkerStopReason } from './worker-loop.ts'

export type WorkerStopCause =
  | { readonly kind: 'session_ended'; readonly status: 'finished' | 'empty_response' }
  | { readonly kind: 'stopped_by_root' }
  | { readonly kind: 'run_stopped'; readonly status: 'budget' | 'aborted' }
  | { readonly kind: 'infra_outage'; readonly status: 'provider_outage' | 'isolated_sandbox' }
  | { readonly kind: 'worker_error'; readonly status: 'unexpected' | 'failed' | 'launch_failed' }

/** A stopped worker's raw status; `failed_isolated`: it retired alone, on an outage or its own unexpected throw. */
type StoppedWorkerStatus =
  | MinimalWorkerStopReason
  | 'stopped_by_root'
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
      return 'stopped_by_root'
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

/** The report summary of a Root-stopped child: the Root's reason, then whatever the child left. */
export function stoppedByRootSummary(reason: string, summary: string): string {
  const head = `stopped_by_root (reason: ${reason})`
  return summary === '' ? head : `${head}\n${summary}`
}
