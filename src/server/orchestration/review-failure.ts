/** Why a post-loop review could not finish, read off the typed error the host caught (never off its text). */
import type { ReviewFailureKind } from '../observability/post-loop-review.ts'
import type { V9TerminationReason } from '../engine/live-bootstrap.ts'
import { RunLimitError, runLimitErrorOf } from '../engine/run-limit-error.ts'
import { isRunRefusal } from '../core/budgets/turn-gate.ts'
import { BudgetExceededError, ProviderFailureError } from '../runtime/llm/provider.ts'

/** The review pass's one registered wall ran out. */
export class ReviewWallExhaustedError extends Error {
  override readonly name = 'ReviewWallExhaustedError'
  constructor() {
    super('Post-loop review wall budget exhausted')
  }
}

export function reviewFailureOf(error: unknown): ReviewFailureKind {
  if (error instanceof BudgetExceededError) return 'failed_budget'
  if (error instanceof ReviewWallExhaustedError) return 'failed_timeout'
  if (error instanceof RunLimitError)
    return error.code === 'run_duration_limit' ? 'failed_timeout' : 'interrupted'
  if (error instanceof ProviderFailureError)
    return error.kind === 'request_size_limit' ? 'failed_request_size' : 'failed_model'
  if (isRunRefusal(error) && error instanceof Error && error.cause !== undefined)
    return reviewFailureOf(error.cause)
  return 'failed_host'
}

/** A refused turn says only that the run refused it: gives `error` the limit behind it as its cause, message untouched. */
export function withRefusalCause(error: unknown, limit: V9TerminationReason): unknown {
  if (isRunRefusal(error) && error instanceof Error && limit !== 'completed')
    error.cause ??= runLimitErrorOf(limit)
  return error
}
