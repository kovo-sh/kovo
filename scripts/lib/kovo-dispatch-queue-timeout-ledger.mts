/**
 * QUEUE_WAIT_TIMEOUT ledger (infra-c073c781d6): a dispatch whose `--after-branch` / `--wait-leases` park, or a DAG
 * node whose `afterBranches` / `exclusive` wait, fails closed with exit 75 (timeout, missing-branch deadlock, failed
 * producer) never spawns a worker, so it leaves no owner, no merge-queue ticket and no job-done row. Only the
 * coord-backlog drainer re-queued it; a hand dispatch vanished. Every such non-aborted failed wait appends ONE
 * `queue_wait_timeout` row to the dispatch-rejection ledger (via the dispatcher's `rejected` recorder), which
 * `merge-queue-daemon.mjs --status` already reports under `silent_failures` (`dispatch_rejections(24h)`).
 */

export const QUEUE_WAIT_TIMEOUT_REASON = 'queue_wait_timeout'

/** The waiter result fields this ledger reads (QueueWaitResult / failFastQueueWaiter's NodeQueueResult). */
type WaitOutcome =
  | { readonly ok: true }
  | {
      readonly ok: false
      readonly reason: string
      readonly waitedSec: number
      readonly pending: string
    }

/** The job a ledger row names: a dispatch job, an appended DAG node's job, or a jobless node's id. */
export interface QueueWaitJob {
  readonly stream: string
  readonly promptFile?: string
}

/** Appends one ledger row naming `jobs` (never empty: every failed wait names whose wait it was). */
export type RecordQueueWaitFailure = (
  jobs: readonly [QueueWaitJob, ...QueueWaitJob[]],
  message: string,
) => void

interface DagNodeView {
  readonly id: string
  readonly job?: QueueWaitJob
}

type NodeQueueWait<R> = (
  branches: readonly string[],
  at: { id: string; signal: AbortSignal },
) => Promise<R>
type NodeExclusiveWait<R, N> = (node: N, signal: AbortSignal) => Promise<R>

/** The runDagDispatch host waiters this wraps in place (both are wired by kovo-dispatch.mjs before the run). */
export interface WaitingHost<Q, E, N> {
  queueWait: NodeQueueWait<Q>
  exclusiveWait: NodeExclusiveWait<E, N>
}

const failureMessage = (gate: string, id: string, q: WaitOutcome): string | null => {
  if (q.ok || q.reason === 'aborted') return null // an abort is the operator's own SIGTERM/SIGINT, never silent
  return `${gate} node=${id} reason=${q.reason} waited=${q.waitedSec}s pending=${q.pending}`
}

/** One ledger row for a failed dispatch-wide park (exit 75): `--after-branch` / `--wait-leases` before any worker. */
export function recordDispatchParkFailure(
  jobs: readonly [QueueWaitJob, ...QueueWaitJob[]],
  afterBranches: readonly string[],
  exit: number,
  record: RecordQueueWaitFailure,
): void {
  const waits = afterBranches.length ? afterBranches.join(',') : '-'
  record(jobs, `dispatch-queue-wait exit=${exit} after_branches=${waits}`)
}

/**
 * Wrap the DAG's per-node waiters so every failed, non-aborted wait (`queue-wait-*` / `exclusive-wait-*`, exit 75)
 * records the node's own job (an `--append`ed node joins the live `dag`, never the dispatcher's argv jobs) or, for a
 * jobless (`cmd`) node, its id; the waiter's result is returned unchanged.
 */
export function ledgerNodeWaitFailures<
  Q extends WaitOutcome,
  E extends WaitOutcome,
  N extends DagNodeView,
>(host: WaitingHost<Q, E, N>, dag: readonly DagNodeView[], record: RecordQueueWaitFailure): void {
  const jobsOf = (id: string): [QueueWaitJob] => [dag.find(n => n.id === id)?.job ?? { stream: id }]
  const settle = <R extends WaitOutcome>(gate: string, id: string, q: R): R => {
    const message = failureMessage(gate, id, q)
    if (message !== null) record(jobsOf(id), message)
    return q
  }
  const { queueWait, exclusiveWait } = host
  host.queueWait = async (branches, at) =>
    settle('queue-wait', at.id, await queueWait(branches, at))
  host.exclusiveWait = async (node, signal) =>
    settle('exclusive-wait', node.id, await exclusiveWait(node, signal))
}
