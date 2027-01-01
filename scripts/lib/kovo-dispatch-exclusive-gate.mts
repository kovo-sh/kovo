/**
 * The gate of one leased `--dag` node: an exclusive node takes its claim (kovo-dispatch-queue-claim.mts) before it starts,
 * any other leased node only waits for the claims of others. The waiting itself is in kovo-dispatch-lease-queue.mts.
 */
import { ownerAlive } from './boot-safe-lock.mts'
import {
  claimDeps,
  QUEUE_WAIT_TIMEOUT_EXIT_CODE,
  type QueueCtx,
  type QueueOpts,
  type QueueWaitResult,
  waitForQueuePreconditions,
  waitWith,
} from './kovo-dispatch-lease-queue.mts'
import { queueClaimBlocker } from './kovo-dispatch-queue-claim.mts'

/** The DAG node shape the exclusive waiter reads. */
export interface ExclusiveWaitNode {
  readonly id: string
  readonly lease?: readonly string[]
  readonly exclusive?: boolean
  readonly job?: { readonly stream: string }
}

/**
 * Per-node exclusive gate (runDagDispatch `host.exclusiveWait`), run just before a leased job node starts. An
 * `exclusive` node parks until no other run's active non-exclusive node overlaps its lease and no colliding claim is
 * live, then publishes its per-node claim (`release` = the node has ended). A non-exclusive leased node
 * only checks, silently unless blocked, that no live exclusive claim overlaps it.
 */
export function nodeExclusiveWaiter(opts: QueueOpts, ctx: QueueCtx) {
  const base = waitWith(opts, ctx)
  const registeredAt = new Date().toISOString()
  return async (node: ExclusiveWaitNode, signal: AbortSignal): Promise<QueueWaitResult> => {
    const lease = node.lease ?? []
    const exclusive = node.exclusive === true
    const streams = node.job ? [node.job.stream] : []
    const reservation = { streams, files: lease, exclusive, key: node.id }
    if (!exclusive) {
      const deps = await claimDeps(base.env, process.pid, ownerAlive)
      if (queueClaimBlocker(ctx.stateDir, reservation, deps) === null)
        return { ok: true, waitedSec: 0, release: () => {} }
    }
    return waitForQueuePreconditions({
      ...base,
      registeredAt,
      afterBranches: [],
      waitLeases: exclusive,
      requestedFiles: lease,
      exclusive,
      claim: exclusive ? { kind: 'publish', reservation } : { kind: 'check', reservation },
      nodeId: node.id,
      signal,
    })
  }
}

/**
 * Run `run` for a DAG node under its exclusive gate: unleased / cmd nodes run as-is; an exclusive node on a host
 * without the waiter fails closed (`exclusive-wait-unwired`); a failed wait is `refused`
 * (`abortExit` when aborted, QUEUE_WAIT_TIMEOUT_EXIT_CODE on timeout). `run` is everything the node does, its retries too:
 * the claim is released when it settles.
 */
export async function withNodeExclusiveGate<R>(
  node: ExclusiveWaitNode,
  gate: {
    wait: ReturnType<typeof nodeExclusiveWaiter> | undefined
    signal: AbortSignal
    abortExit: number
  },
  run: () => Promise<R>,
): Promise<R | { refused: { exit: number; detail: string } }> {
  if (!node.job || !node.lease?.length) return run()
  if (!gate.wait) {
    // fail closed for an exclusive node; a waiter-less host (unit-test runDag hosts) runs only soft-hint nodes
    return node.exclusive ? { refused: { exit: 1, detail: 'exclusive-wait-unwired' } } : run()
  }
  const q = await gate.wait(node, gate.signal)
  if (!q.ok) {
    const exit = q.reason === 'aborted' ? gate.abortExit : QUEUE_WAIT_TIMEOUT_EXIT_CODE
    return { refused: { exit, detail: `exclusive-wait-${q.reason}` } }
  }
  try {
    return await run()
  } finally {
    q.release()
  }
}
