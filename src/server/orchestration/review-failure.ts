/** Why a post-loop review could not finish, read off the typed error the host caught (never off its text). */
import type { ReviewFailureKind } from '../observability/post-loop-review.ts'
import type { V9TerminationReason } from '../engine/live-bootstrap.ts'
import { RunLimitError, runLimitErrorOf } from '../engine/run-limit-error.ts'
import { isRunRefusal, TurnOverBudgetError } from '../core/budgets/turn-gate.ts'
import { BudgetExceededError, ProviderFailureError } from '../runtime/llm/provider.ts'
import {
  REVIEW_UNPAID_END,
  REVIEW_WALL_END,
  type ReviewLimitEnd,
} from '../verify/policy-corroboration/host-review-fault.ts'

/** The review pass's one registered wall ran out. */
export class ReviewWallExhaustedError extends Error {
  override readonly name = 'ReviewWallExhaustedError'
  constructor() {
    super('Post-loop review wall budget exhausted')
  }
}

const isDurationLimit = (error: unknown): boolean =>
  error instanceof RunLimitError && error.code === 'run_duration_limit'

/** Whether the pass's wall ended the step that threw `error`: a spent budget, an abort and every real fault are not it. */
export function isWallExhaustedError(error: unknown): boolean {
  if (error instanceof ReviewWallExhaustedError || isDurationLimit(error)) return true
  return isRunRefusal(error) && error instanceof Error && isDurationLimit(error.cause)
}

/** `step`, ending `wall_exhausted` or `not_paid` instead of throwing when that limit is what stopped it. */
export async function orLimitEnd<T>(step: () => Promise<T>): Promise<T | ReviewLimitEnd> {
  try {
    return await step()
  } catch (error) {
    if (isWallExhaustedError(error)) return REVIEW_WALL_END
    if (error instanceof TurnOverBudgetError) return REVIEW_UNPAID_END
    throw error
  }
}

export function reviewFailureOf(error: unknown): ReviewFailureKind {
  if (error instanceof BudgetExceededError || error instanceof TurnOverBudgetError)
    return 'failed_budget'
  if (error instanceof ReviewWallExhaustedError) return 'failed_timeout'
  if (error instanceof RunLimitError)
    return error.code === 'run_duration_limit' ? 'failed_timeout' : 'interrupted'
  if (error instanceof ProviderFailureError)
    return error.kind === 'request_size_limit' ? 'failed_request_size' : 'failed_model'
  if (isRunRefusal(error) && error instanceof Error && error.cause !== undefined)
    return reviewFailureOf(error.cause)
  return 'failed_host'
}

/**
 * A refused turn says only that the run refused it: gives `error` the limit behind it as its cause, message untouched. One
 * that no longer fits the budget names its own limit, whatever else has ended by then.
 */
export function withRefusalCause(error: unknown, limit: V9TerminationReason): unknown {
  if (error instanceof TurnOverBudgetError) return error
  if (isRunRefusal(error) && error instanceof Error && limit !== 'completed')
    error.cause ??= runLimitErrorOf(limit)
  return error
}
