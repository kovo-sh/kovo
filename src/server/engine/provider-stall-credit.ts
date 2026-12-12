/**
 * Host-attested provider-stall deadline credit of a live run: ONE ledger per run, owned by its stall-credited
 * `RunTimeHorizon` (`coding-swarm/seam-contracts.ts`), so the turn driver and the run-limit checks read one clock.
 *
 * A provider attempt that fails on `stall` / `stall_timeout` / `429` / `5xx` and hands the turn to another hop produced
 * zero accepted output: its wall clock is a provider outage, not the run's work. The ledger credits that discarded wait
 * back onto the driver's effective deadline (`baseDeadlineMs + totalCreditedMs`), bounded by the registered
 * `MAX_PROVIDER_STALL_CREDIT_MS` ceiling (clamped to `maxDurationMs`).
 *
 * Parallel hunters stall on the same outage concurrently, so the credit is the wall-clock UNION of discarded attempt
 * intervals (an O(1) watermark: an interval only contributes the part past the latest credited end), never their sum.
 * A run whose providers never stall credits exactly 0 ms.
 *
 * Clamp-inner (Council #56 M4a): the credited deadline never passes the run's operator wall-clock stop `hardStopMs`
 * (the instant an outer abort timer — e.g. the arena cell's `--timeout-sec` stop — may cut the run): the effective
 * deadline is clamped to `hardStopMs - wrapReserveMs` (the `computeV9DeadlineMs` wrap reserve), so the engine's
 * `RunStopGate` trips `deadline` and drains inside the reserve instead of being cut as `upstream_aborted`.
 * Credit withheld by the clamp is reported (`clampedMs`), never silently dropped.
 */
import { resolveProviderStallCreditCeilingMs } from '../run-safety-budgets.ts'
import type { ProviderCircuitFailureKind } from './provider-circuit-breaker.ts'

/** Turn counter key (summed into the run's LLM counter sink): credited provider-stall milliseconds. */
export const PROVIDER_STALL_CREDIT_COUNTER = 'llm.provider_stall_credit_ms'

export interface DiscardedProviderAttempt {
  readonly failureKind: ProviderCircuitFailureKind
  readonly status: number | null
  readonly startedAtMs: number
  readonly endedAtMs: number
}

/** The run's operator wall-clock stop and the wrap reserve the engine keeps inside it (both epoch / duration ms). */
export interface RunHardStop {
  readonly hardStopMs: number
  readonly wrapReserveMs: number
}

/** The latest inner (engine) deadline a hard stop admits: `hardStopMs - wrapReserveMs`. */
export const innerDeadlineCeilingMs = (stop: RunHardStop): number =>
  stop.hardStopMs - stop.wrapReserveMs

export interface ProviderStallCreditGrant {
  /** Wall clock the attempt was discarded after (`endedAtMs - startedAtMs`). */
  readonly discardedAttemptMs: number
  /** Milliseconds this attempt added to the effective deadline (union-deduplicated, ceiling-clamped). */
  readonly creditedMs: number
  readonly totalCreditedMs: number
  readonly ceilingMs: number
  readonly ceilingReached: boolean
  /** Milliseconds of this attempt's credit withheld because they would pass `hardStopMs - wrapReserveMs`. */
  readonly clampedMs: number
  readonly hardStopMs: number
  readonly effectiveDeadlineMs: number
}

export interface ProviderStallCreditLedger {
  /** The run deadline the driver enforces: base + credited provider stalls, clamped inside the hard stop. */
  effectiveDeadlineMs(): number
  /** Credit one discarded attempt; `null` when its failure kind is not a provider outage (auth, quota, overflow, ...). */
  credit(attempt: DiscardedProviderAttempt): ProviderStallCreditGrant | null
}

const isServerOutage = (status: number | null): boolean =>
  status !== null && status >= 500 && status <= 599

function isProviderOutage(kind: ProviderCircuitFailureKind, status: number | null): boolean {
  switch (kind) {
    case 'stall':
    case 'stall_timeout':
    case 'rate_limited':
      return true
    case 'server':
      return isServerOutage(status)
    case 'quota':
    case 'auth':
    case 'stream_drop':
    case 'context_overflow':
    case 'other':
      return false
    default: {
      const unreachable: never = kind
      throw new Error(`unhandled provider failure kind: ${String(unreachable)}`)
    }
  }
}

export function createProviderStallCreditLedger(input: {
  readonly baseDeadlineMs: number
  readonly maxDurationMs: number | undefined
  readonly hardStop: RunHardStop
}): ProviderStallCreditLedger {
  const ceilingMs = resolveProviderStallCreditCeilingMs(input.maxDurationMs)
  const innerCeilingMs = innerDeadlineCeilingMs(input.hardStop)
  let totalCreditedMs = 0
  let coveredUntilMs = Number.NEGATIVE_INFINITY
  const effectiveDeadlineMs = (): number =>
    Math.min(input.baseDeadlineMs + totalCreditedMs, innerCeilingMs)
  return {
    effectiveDeadlineMs,
    credit: attempt => {
      if (!isProviderOutage(attempt.failureKind, attempt.status)) return null
      const discardedAttemptMs = Math.max(0, Math.floor(attempt.endedAtMs - attempt.startedAtMs))
      const uncovered = Math.max(
        0,
        Math.floor(attempt.endedAtMs - Math.max(attempt.startedAtMs, coveredUntilMs)),
      )
      coveredUntilMs = Math.max(coveredUntilMs, attempt.endedAtMs)
      const admissibleMs = Math.min(uncovered, ceilingMs - totalCreditedMs)
      const headroomMs = Math.max(0, innerCeilingMs - (input.baseDeadlineMs + totalCreditedMs))
      const creditedMs = Math.min(admissibleMs, headroomMs)
      totalCreditedMs += creditedMs
      return {
        discardedAttemptMs,
        creditedMs,
        totalCreditedMs,
        ceilingMs,
        ceilingReached: totalCreditedMs >= ceilingMs,
        clampedMs: admissibleMs - creditedMs,
        hardStopMs: input.hardStop.hardStopMs,
        effectiveDeadlineMs: effectiveDeadlineMs(),
      }
    },
  }
}
