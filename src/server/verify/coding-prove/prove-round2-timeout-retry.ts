/**
 * Round-2 transient-timeout retry (`layer: verify`): when a proof's Round 1 already confirmed and its Round 2 ended on
 * a transient execution timeout (the kernel never judged it), the round runner replays Round 2 ONCE in a fresh
 * isolated round on a doubled per-round budget. The retry's own kernel verdict is Round 2's, so the strict two-round
 * rule is untouched: a finding still needs both rounds to confirm on their own wire. A kernel rejection, clean-twin
 * veto, script error or cancelled run is never retried.
 */
import { ORIGIN_QUIESCE_HOLD_MAX_MS } from '../../run-safety-budgets.ts'
import { assertNever } from '../../run-status.ts'
import type { RoundExecutionResult } from './prove-round-state.ts'

/**
 * The run's wall-clock horizon a prove host's rounds read: `bounded` carries a LIVE deadline read (a stall-credited
 * horizon's deadline moves); `unbounded` hosts (retest trial labs) are bounded only by their round timeout and the
 * caller's cancellation signal.
 */
export type ProveRunHorizon =
  | { readonly kind: 'bounded'; readonly deadlineMs: () => number }
  | { readonly kind: 'unbounded'; readonly reason: string }

/** The transient execution timeouts a Round 2 may be retried on (the kernel never saw a settlement exchange). */
export type Round2TransientTimeout = 'sandbox_timeout' | 'settlement_phase_ended'

/** The transient timeout a rejected round ended on, else `null` (a kernel verdict, a script error, a cancellation). */
export function round2TransientTimeoutOf(r: RoundExecutionResult): Round2TransientTimeout | null {
  if (r.confirmed || r.errorClass !== 'sandbox_timeout') return null
  switch (r.reasonCode) {
    case 'sandbox_timeout':
    case 'settlement_phase_ended':
      return r.reasonCode
    default:
      return null
  }
}

/** The retry's per-round budget, or why none remains (`no_budget`: the run's deadline already passed). */
export type Round2RetryBudget =
  | {
      readonly kind: 'retry'
      readonly timeoutMs: number
      readonly boundBy: 'doubled' | 'hold_ceiling' | 'run_deadline'
    }
  | { readonly kind: 'no_budget'; readonly remainingRunMs: number }

/**
 * `2 x timeoutMs`, clamped to the registered exclusive-hold ceiling (`ORIGIN_QUIESCE_HOLD_MAX_MS`, never below the
 * round's own original budget) and then to the run's remaining wall clock, so a retry never outlives the run.
 */
export function round2RetryBudgetOf(
  timeoutMs: number,
  horizon: ProveRunHorizon,
  nowMs: number,
): Round2RetryBudget {
  const ceiling = Math.max(timeoutMs, ORIGIN_QUIESCE_HOLD_MAX_MS)
  const doubled = Math.min(2 * timeoutMs, ceiling)
  const boundBy = doubled < 2 * timeoutMs ? 'hold_ceiling' : 'doubled'
  switch (horizon.kind) {
    case 'unbounded':
      return { kind: 'retry', timeoutMs: doubled, boundBy }
    case 'bounded': {
      const remainingRunMs = Math.floor(horizon.deadlineMs() - nowMs)
      if (!(remainingRunMs > 0)) return { kind: 'no_budget', remainingRunMs }
      return remainingRunMs < doubled
        ? { kind: 'retry', timeoutMs: remainingRunMs, boundBy: 'run_deadline' }
        : { kind: 'retry', timeoutMs: doubled, boundBy }
    }
    default:
      return assertNever(horizon, 'ProveRunHorizon')
  }
}

/** The host note a fail-closed Round 2 carries when Round 1 confirmed but Round 2 only ever timed out. */
export const ROUND2_TIMEOUT_AFTER_ROUND1_NOTE = 'round2_timeout_after_round1_confirmed'

/** The note's detail: Round 1's confirmed oracle / route and how Round 2 ended (never a kernel rejection). */
export function round2TimeoutNoteDetailOf(
  oracle: string,
  r1: RoundExecutionResult,
  timeouts: readonly Round2TransientTimeout[],
  retry: RoundExecutionResult | null,
): string {
  const route = r1.pathTemplate ?? '(route unresolved)'
  const ended = retry === null ? 'no retry budget remained' : `retry ended ${retry.reasonCode}`
  return (
    `Round 1 confirmed ${oracle} on ${route}; Round 2 hit a transient timeout (${timeouts.join(', ')}), ` +
    `not a kernel rejection; ${ended}. A finding needs both rounds to confirm: re-run with a larger timeoutMs ` +
    'or a faster script.'
  )
}
