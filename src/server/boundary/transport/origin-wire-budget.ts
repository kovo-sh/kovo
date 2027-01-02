/**
 * The operator's wire-dial budget on one origin: how much it allows, and why a dial was refused before it left.
 * With no configured budget an origin has no dial cap; the broker's rate, concurrency and timeout limits still pace it.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { CircuitRecovery } from './broker-errors.ts'

/**
 * Why a dial was refused pre-wire: `budget_exhausted` (the origin's fixed budget is spent, or the run tracks no more
 * origins), `budget_refilling` (the bucket is empty but refills), `run_cap` (the run-wide ceiling is spent) or
 * `origin_quarantined` (a timeout cooldown that half-opens).
 */
export type OriginBudgetDenialReason =
  | 'budget_exhausted'
  | 'budget_refilling'
  | 'run_cap'
  | 'origin_quarantined'

/** Whether waiting can ever admit the refused dial. */
export function denialRecoveryOf(reason: OriginBudgetDenialReason): CircuitRecovery {
  switch (reason) {
    case 'budget_exhausted':
    case 'run_cap':
      return 'terminal'
    case 'budget_refilling':
    case 'origin_quarantined':
      return 'transient'
    default:
      return assertNever(reason, 'OriginBudgetDenialReason')
  }
}

/** Per-origin bucket capacity: unbounded when unset; a configured budget that is not positive is refused, never ignored. */
export function wireBurstCapacity(configured: number | undefined): number {
  if (configured === undefined) return Number.POSITIVE_INFINITY
  if (!(configured > 0))
    throw new RangeError(`wireBurstRequests must be a positive number, got ${configured}`)
  return Math.floor(configured)
}
