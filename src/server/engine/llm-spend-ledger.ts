// Fail-closed LLM spend accounting for the v9 live turn driver.
//
// `storage.recordLlmSpend` is the durable spend meter the run budget check (`checkBudgetExceeded`) reads. A failed write
// (SQLITE_BUSY, disk full, corrupt page) must never let the run keep spending past `budgetUsd` on an under-counted row:
// the unpersisted delta stays in an in-memory backlog, every failure surfaces as a structured trace counter, the backlog
// is re-folded into the next write (so a recovered DB converges to the true total), and the run-limit checks add the
// backlog to the persisted spend before deciding whether another call may start.
import { BudgetExceededError } from '../runtime/llm/provider.ts'
import type { Store } from '../store.ts'

/** Live-trace counter: an LLM spend write the run store refused (spend held in the in-memory backlog). */
export const LLM_SPEND_PERSIST_FAILED_COUNTER = 'llm.spend.persist_failed'

export interface LlmSpendDelta {
  readonly usd: number
  readonly tokens: number
  readonly turns: number
}

/** Structured, secret-free detail of one refused spend write (error class / driver code only, never the message). */
export type LlmSpendPersistFailure = {
  readonly errorName: string
  readonly errorCode: string | null
  readonly failedUsd: number
  readonly unpersistedUsd: number
  readonly unpersistedTokens: number
  readonly unpersistedTurns: number
}

type TerminationReason = 'completed' | 'budget_exhausted' | 'timed_out' | 'aborted'

/** The run-limit seam of a turn driver; `guardRunLimits` returns the same pair with the backlog folded in. */
export interface RunLimitGuards {
  readonly checkRunLimit: () => TerminationReason | null
  readonly assertRunLimit: () => void
}

export interface LlmSpendLedger {
  /** Persist `delta` (plus any backlog); on a store failure keep it in the backlog and report the failure. */
  record(delta: LlmSpendDelta): void
  /** True iff persisted run spend + the unpersisted backlog has reached the run's USD ceiling. */
  overBudget(): boolean
  /** Wrap `checkRunLimit` / `assertRunLimit` so the backlog latches `budget_exhausted` (and throws on assert). */
  guardRunLimits(
    base: RunLimitGuards & { readonly metrics: { terminationReason: TerminationReason } },
  ): RunLimitGuards
}

function describeError(err: unknown): { errorName: string; errorCode: string | null } {
  const errorName = err instanceof Error ? err.name : typeof err
  const code = err && typeof err === 'object' ? (err as { code?: unknown }).code : undefined
  return {
    errorName,
    errorCode: typeof code === 'string' || typeof code === 'number' ? String(code) : null,
  }
}

export function createLlmSpendLedger(
  storage: Pick<Store, 'recordLlmSpend' | 'run'>,
  runId: string,
  onPersistFailure: (failure: LlmSpendPersistFailure) => void,
): LlmSpendLedger {
  let backlog: LlmSpendDelta = { usd: 0, tokens: 0, turns: 0 }
  const overBudget = (): boolean => {
    if (backlog.usd <= 0) return false
    const run = storage.run(runId)
    return run.spentUsd + backlog.usd >= run.budgetUsd
  }
  return {
    record(delta) {
      const pending: LlmSpendDelta = {
        usd: backlog.usd + Math.max(0, delta.usd),
        tokens: backlog.tokens + Math.max(0, delta.tokens),
        turns: backlog.turns + Math.max(0, delta.turns),
      }
      try {
        storage.recordLlmSpend(runId, pending)
        backlog = { usd: 0, tokens: 0, turns: 0 }
      } catch (err) {
        backlog = pending
        onPersistFailure({
          ...describeError(err),
          failedUsd: Math.max(0, delta.usd),
          unpersistedUsd: pending.usd,
          unpersistedTokens: pending.tokens,
          unpersistedTurns: pending.turns,
        })
      }
    },
    overBudget,
    guardRunLimits({ checkRunLimit, assertRunLimit, metrics }) {
      return {
        checkRunLimit: () => {
          const reason = checkRunLimit()
          if (reason !== null || !overBudget()) return reason
          return (metrics.terminationReason = 'budget_exhausted')
        },
        assertRunLimit: () => {
          assertRunLimit()
          if (!overBudget()) return
          metrics.terminationReason = 'budget_exhausted'
          throw new BudgetExceededError(
            'Run spend budget exceeded (including LLM spend the run store has not persisted).',
          )
        },
      }
    },
  }
}
