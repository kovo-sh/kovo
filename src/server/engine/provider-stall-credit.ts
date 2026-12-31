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
 * The ledger never clamps against a wall clock it does not own: the base deadline already sits one wrap reserve inside
 * `startedAt + maxDurationMs`, so clamping there would withhold every credit. Only the owner of an outer abort timer
 * (the arena cell's `--timeout-sec` stop, `armedCellConfig`) clamps the ENGINE's deadline inside its `RunHardStop`.
 */
import { resolveProviderStallCreditCeilingMs } from '../run-safety-budgets.ts'
import type { ProviderCircuitFailureKind } from '../runtime/llm/provider-circuit.ts'

/** Turn counter key (summed into the run's LLM counter sink): credited provider-stall milliseconds. */
export const PROVIDER_STALL_CREDIT_COUNTER = 'llm.provider_stall_credit_ms'

export interface DiscardedProviderAttempt {
  readonly failureKind: ProviderCircuitFailureKind
  readonly status: number | null
  readonly startedAtMs: number
  readonly endedAtMs: number
}

/** An outer abort timer's wall-clock stop and the wrap reserve the engine keeps inside it (epoch / duration ms). */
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
  readonly effectiveDeadlineMs: number
}

export interface ProviderStallCreditLedger {
  /** The run deadline the driver enforces: the base deadline plus every credited provider stall. */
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
    case 'request_rejected':
    case 'request_size_limit':
    case 'no_allowed_host':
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
}): ProviderStallCreditLedger {
  const ceilingMs = resolveProviderStallCreditCeilingMs(input.maxDurationMs)
  let totalCreditedMs = 0
  let coveredUntilMs = Number.NEGATIVE_INFINITY
  return {
    effectiveDeadlineMs: () => input.baseDeadlineMs + totalCreditedMs,
    credit: attempt => {
      if (!isProviderOutage(attempt.failureKind, attempt.status)) return null
      const discardedAttemptMs = Math.max(0, Math.floor(attempt.endedAtMs - attempt.startedAtMs))
      const uncovered = Math.max(
        0,
        Math.floor(attempt.endedAtMs - Math.max(attempt.startedAtMs, coveredUntilMs)),
      )
      coveredUntilMs = Math.max(coveredUntilMs, attempt.endedAtMs)
      const creditedMs = Math.min(uncovered, ceilingMs - totalCreditedMs)
      totalCreditedMs += creditedMs
      return {
        discardedAttemptMs,
        creditedMs,
        totalCreditedMs,
        ceilingMs,
        ceilingReached: totalCreditedMs >= ceilingMs,
        effectiveDeadlineMs: input.baseDeadlineMs + totalCreditedMs,
      }
    },
  }
}
