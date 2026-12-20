/**
 * Typed run-limit refusals thrown by an egress hop's `assertRunLimit` (`live-egress.ts`). Each carries a closed
 * structural `code`, so `transportReasonCodeOf` (`verify/coding-prove/prove-transport-error.ts`) reports WHY a send
 * never reached the wire (`run_duration_limit` / `run_budget_limit` / `run_aborted`) instead of erasing it to a
 * generic `transport_error`. The budget refusal stays a `BudgetExceededError` (every budget catch still matches it).
 */
import { assertNever } from '../../shared/run-status.ts'
import { BudgetExceededError } from '../runtime/llm/provider.ts'
import type { V9TerminationReason } from './live-bootstrap.ts'

export type RunLimitCode = 'run_duration_limit' | 'run_budget_limit' | 'run_aborted'

/** The run's wall-clock deadline passed (`run_duration_limit`) or its signal aborted (`run_aborted`). */
export class RunLimitError extends Error {
  readonly code: Exclude<RunLimitCode, 'run_budget_limit'>
  constructor(code: Exclude<RunLimitCode, 'run_budget_limit'>, message: string) {
    super(message)
    this.name = 'RunLimitError'
    this.code = code
  }
}

/** The run's spend or request budget is exhausted (still a `BudgetExceededError`). */
export class RunBudgetLimitError extends BudgetExceededError {
  readonly code = 'run_budget_limit' as const
}

/** The typed refusal for a run that is no longer `completed` (i.e. still running). */
export function runLimitErrorOf(
  reason: Exclude<V9TerminationReason, 'completed'>,
): RunLimitError | RunBudgetLimitError {
  switch (reason) {
    case 'budget_exhausted':
      return new RunBudgetLimitError('Run spend or request budget exceeded.')
    case 'timed_out':
      return new RunLimitError('run_duration_limit', 'Run duration limit reached.')
    case 'aborted':
      return new RunLimitError('run_aborted', 'Run aborted.')
    default:
      return assertNever(reason)
  }
}
