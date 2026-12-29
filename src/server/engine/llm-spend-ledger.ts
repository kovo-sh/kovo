// The one money meter of a run: no model call starts unless the most it can cost still fits the budget.
//
// The run row holds two sums: `spentUsd` (charged) and `reservedUsd` (set aside). A reservation is one conditional
// UPDATE, so `spentUsd + reservedUsd` never passes `budgetUsd`, however many calls start at once. `reservedUsd` covers the
// calls under way and what an ended call may still be charged for: a call that was cut off, or that a dead process left
// behind, keeps its money set aside. A restart therefore needs no repair step.
//
// Only this process knows which reservations are still under way, so it alone decides between waiting for one to settle
// and refusing. A settlement the store refuses (SQLITE_BUSY, disk full) stays in a backlog that the next write folds in;
// its hold is still on the row meanwhile, so the budget stays safe.
import type {
  LlmCallHold,
  LlmCallRates,
  LlmCharge,
  LlmReservation,
  LlmSpendMeter,
} from '../core/ports/llm-spend.ts'
import { LlmCallOverBudgetError } from '../runtime/llm/provider.ts'
import { assertNever } from '../../shared/run-status.ts'
import type { Store } from '../store.ts'

/** Live-trace counter: an LLM spend write the run store refused (its hold stays set aside until a write lands). */
export const LLM_SPEND_PERSIST_FAILED_COUNTER = 'llm.spend.persist_failed'

/** Structured, secret-free detail of one refused spend write (error class / driver code only, never the message). */
export type LlmSpendPersistFailure = {
  readonly errorName: string
  readonly errorCode: string | null
  readonly unpersistedUsd: number
}

export interface RunSpendMeterOptions {
  /** Turns one charged call adds to the run's turn count (a worker turn: 1; a judge or patch call: 0). */
  readonly turnsPerCall: 0 | 1
  readonly onPersistFailure?: (failure: LlmSpendPersistFailure) => void
}

type SpendWrite = Required<NonNullable<Parameters<Store['recordLlmSpend']>[1]>>

/** What the meters of one run share in this process. */
interface RunHolds {
  underWayUsd: number
  underWay: number
  readonly waiting: Set<() => void>
  backlog: SpendWrite
  readonly listedRates: Map<string, Promise<LlmCallRates | null>>
}

const NOTHING: SpendWrite = { usd: 0, tokens: 0, turns: 0, releaseUsd: 0 }

/** The holds of every run with a model call in this process. */
class RunHoldsRegistry {
  private readonly byRun = new Map<string, RunHolds>()

  of(runId: string): RunHolds {
    const known = this.byRun.get(runId)
    if (known) return known
    const holds: RunHolds = {
      underWayUsd: 0,
      underWay: 0,
      waiting: new Set(),
      backlog: NOTHING,
      listedRates: new Map(),
    }
    this.byRun.set(runId, holds)
    return holds
  }

  dispose(runId: string): void {
    this.byRun.delete(runId)
  }
}

const runHolds = new RunHoldsRegistry()

/** Drop what this process remembers of a run's calls (registered as a run disposer by the composition root). */
export function disposeRunSpendHolds(runId: string): void {
  runHolds.dispose(runId)
}

function describeError(err: unknown): { errorName: string; errorCode: string | null } {
  const errorName = err instanceof Error ? err.name : typeof err
  const code = err && typeof err === 'object' ? (err as { code?: unknown }).code : undefined
  return {
    errorName,
    errorCode: typeof code === 'string' || typeof code === 'number' ? String(code) : null,
  }
}

/** Resolves when any call of the run settled; rejects with the signal's reason when it aborts first. */
function nextSettlement(holds: RunHolds, signal: AbortSignal | undefined): Promise<void> {
  return new Promise((resolve, reject) => {
    const done = (): void => {
      holds.waiting.delete(done)
      signal?.removeEventListener('abort', aborted)
      resolve()
    }
    const aborted = (): void => {
      holds.waiting.delete(done)
      reject(signal?.reason)
    }
    if (signal?.aborted) return aborted()
    holds.waiting.add(done)
    signal?.addEventListener('abort', aborted, { once: true })
  })
}

const overBudget = (maxUsd: number, at: LlmReservation & { kind: 'over_budget' }): Error =>
  new LlmCallOverBudgetError(
    `The next model call may cost up to $${maxUsd.toFixed(4)}, and the run has ` +
      `$${Math.max(0, at.budgetUsd - at.spentUsd - at.reservedUsd).toFixed(4)} left.`,
  )

/** The run's meter for one kind of caller; every meter of a run shares the run row and the calls under way. */
export function runSpendMeter(
  storage: Pick<Store, 'recordLlmSpend' | 'reserveLlmSpend'>,
  runId: string,
  { turnsPerCall, onPersistFailure }: RunSpendMeterOptions,
): LlmSpendMeter {
  const holds = runHolds.of(runId)

  const write = (delta: SpendWrite): void => {
    const { backlog } = holds
    const pending: SpendWrite = {
      usd: backlog.usd + delta.usd,
      tokens: backlog.tokens + delta.tokens,
      turns: backlog.turns + delta.turns,
      releaseUsd: backlog.releaseUsd + delta.releaseUsd,
    }
    try {
      storage.recordLlmSpend(runId, pending)
      holds.backlog = NOTHING
    } catch (err) {
      holds.backlog = pending
      onPersistFailure?.({ ...describeError(err), unpersistedUsd: pending.usd })
    }
  }

  /** Every change of what is left wakes the waiting calls; each one asks the store again. */
  const wake = (): void => {
    for (const waiter of [...holds.waiting]) waiter()
  }

  const holdOf = (reservedUsd: number): LlmCallHold => {
    let heldUsd = reservedUsd
    let state: 'held' | 'sent' | 'settled' = 'held'
    holds.underWay += 1
    holds.underWayUsd += heldUsd
    const settle = (charge: LlmCharge): void => {
      if (state === 'settled') return
      state = 'settled'
      holds.underWay -= 1
      holds.underWayUsd = holds.underWay === 0 ? 0 : holds.underWayUsd - heldUsd
      switch (charge.kind) {
        case 'not_charged':
          write({ ...NOTHING, releaseUsd: heldUsd })
          break
        case 'known':
        case 'unknown': {
          const usd = Math.max(0, charge.usd)
          const releaseUsd = charge.kind === 'known' ? heldUsd : Math.min(heldUsd, usd)
          write({ usd, tokens: Math.max(0, charge.tokens), turns: turnsPerCall, releaseUsd })
          break
        }
        default:
          assertNever(charge, 'LlmCharge')
      }
      wake()
    }
    return {
      resize(maxUsd) {
        const growUsd = maxUsd - heldUsd
        if (state !== 'held' && state !== 'sent') return
        if (growUsd > 0) {
          const answer = storage.reserveLlmSpend(runId, growUsd)
          if (answer.kind === 'over_budget') throw overBudget(maxUsd, answer)
        } else if (growUsd < 0) write({ ...NOTHING, releaseUsd: -growUsd })
        heldUsd = maxUsd
        holds.underWayUsd += growUsd
        if (growUsd < 0) wake()
      },
      sent() {
        if (state === 'held') state = 'sent'
      },
      settle,
      release() {
        if (state === 'held') settle({ kind: 'not_charged' })
      },
    }
  }

  return {
    listedRates: holds.listedRates,
    async reserve(maxUsd, signal) {
      for (;;) {
        signal?.throwIfAborted()
        const answer = storage.reserveLlmSpend(runId, maxUsd)
        if (answer.kind === 'reserved') return holdOf(maxUsd)
        // Not even everything under way coming back for free would make room: this call never fits.
        const settledUsd = answer.spentUsd + answer.reservedUsd - holds.underWayUsd
        if (holds.underWay === 0 || settledUsd + maxUsd > answer.budgetUsd)
          throw overBudget(maxUsd, answer)
        await nextSettlement(holds, signal)
      }
    },
  }
}
