/**
 * Round-2 transient-timeout retry (`layer: verify`): when a proof's Round 1 already confirmed and its Round 2 ended on
 * a transient execution timeout (the kernel never judged it), the round runner replays Round 2 ONCE in a fresh
 * isolated round on a `min(ORIGIN_QUIESCE_HOLD_MAX_MS, remainingRunMs)` budget. The retry's own kernel verdict is
 * Round 2's, so the strict two-round rule is untouched: a finding still needs both rounds to confirm on their own wire.
 * A kernel rejection, clean-twin veto, script error or cancelled run (incl. a settlement phase the run's cancellation
 * ended) is never retried.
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

/**
 * The transient timeout a rejected round ended on, else `null` (a kernel verdict, a script error, a cancellation:
 * a `settlement_phase_ended` whose typed gap says the run's cancellation ended the phase is never transient).
 */
export function round2TransientTimeoutOf(r: RoundExecutionResult): Round2TransientTimeout | null {
  const end =
    r.facts?.kind === 'control_or_budget_gap' && r.facts.gap.gap === 'settlement_phase_ended'
      ? r.facts.gap.end
      : null
  if (r.confirmed || r.errorClass !== 'sandbox_timeout') return null
  switch (r.reasonCode) {
    case 'sandbox_timeout':
      return r.reasonCode
    case 'settlement_phase_ended':
      return end === 'deadline' || end === 'hold_lost' ? r.reasonCode : null
    default:
      return null
  }
}

/** The retry's per-round budget, or why none remains (`no_budget`: the run's deadline already passed). */
export type Round2RetryBudget =
  | {
      readonly kind: 'retry'
      readonly timeoutMs: number
      readonly boundBy: 'hold_ceiling' | 'run_deadline'
    }
  | { readonly kind: 'no_budget'; readonly remainingRunMs: number }

/**
 * `Math.min(ORIGIN_QUIESCE_HOLD_MAX_MS, remainingRunMs)`: the registered exclusive-hold ceiling, clamped to the run's
 * remaining wall clock, so a retry never outlives its hold or the run (`unbounded`: the hold ceiling alone).
 */
export function round2RetryBudgetOf(horizon: ProveRunHorizon, nowMs: number): Round2RetryBudget {
  switch (horizon.kind) {
    case 'unbounded':
      return { kind: 'retry', timeoutMs: ORIGIN_QUIESCE_HOLD_MAX_MS, boundBy: 'hold_ceiling' }
    case 'bounded': {
      const remainingRunMs = Math.floor(horizon.deadlineMs() - nowMs)
      if (!(remainingRunMs > 0)) return { kind: 'no_budget', remainingRunMs }
      return remainingRunMs < ORIGIN_QUIESCE_HOLD_MAX_MS
        ? { kind: 'retry', timeoutMs: remainingRunMs, boundBy: 'run_deadline' }
        : { kind: 'retry', timeoutMs: ORIGIN_QUIESCE_HOLD_MAX_MS, boundBy: 'hold_ceiling' }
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
