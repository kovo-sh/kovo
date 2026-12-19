/**
 * Moved-head requeue binding. A moved-head requeue (merge-train-requeue-moved-head.mts: the orphan sweep backstop and
 * the `--target-branch` completion) decides on an unlocked queue snapshot that a failed ticket may take its branch's
 * moved head. An operator `drop` / held decision can land between that snapshot and the enqueue, so the decision is
 * re-checked where it is final: `enqueueBranch` verifies the binding under the queue lock and refuses unchanged
 * unless the ticket is still the exact failed, not operator-parked generation the requeue read (`failedSha`). A
 * DROPPED / HELD_DECISION / superseded / landed / re-enqueued ticket is therefore never revived by a moved head.
 */
import { OPERATOR_PARKED_STATUSES } from './merge-status.mts'

/** The failed ticket generation one moved-head requeue replaces. */
export interface MovedHeadBinding {
  readonly branch: string
  readonly failedSha: string
}

/** The ticket fields the check reads (merge-train-queue entries). */
export interface MovedHeadTicket {
  readonly sha?: unknown
  readonly state?: unknown
  readonly status?: unknown
}

/** A failed ticket a moved head may re-arm: not operator-parked (DROPPED / HELD_DECISION: the drop ledger). */
export const movedHeadRequeueable = (e: MovedHeadTicket): boolean =>
  e.state === 'failed' && !OPERATOR_PARKED_STATUSES.includes(String(e.status))

/** Why a bound moved-head enqueue over `cur` is refused (null = allowed); read under the queue lock. */
export function movedHeadEnqueueRefusal(
  cur: MovedHeadTicket | undefined,
  binding: MovedHeadBinding,
): string | null {
  if (!cur) return `moved-head requeue: ticket ${binding.branch} is gone`
  if (cur.sha === binding.failedSha && movedHeadRequeueable(cur)) return null
  return (
    `moved-head requeue of ${binding.branch} read failed@${binding.failedSha.slice(0, 12)}; ` +
    `the ticket is now ${String(cur.state)}/${String(cur.status)}@${String(cur.sha).slice(0, 12)}`
  )
}
