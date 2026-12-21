/**
 * `stop_worker` active-settlement grace of ONE sub-worker (`SwarmWorkerPool`).
 *
 * A `kovo-run --prove` round (a non-dry-run `runProofScript`) is the child's exclusive settlement round: it holds the
 * origin's round lease and its outcome is the coverage fact the Root's stop decision is usually based on. Aborting the
 * child's signal mid-round cancels that round and discards its wire evidence. So a Root `stop_worker` that lands while
 * a round is in flight is deferred: the child's abort fires the moment its last active round settles (before the
 * child starts another turn), and never later than the run's live deadline read at the stop. The deadline already sits
 * one drain reserve inside the outer hard stop (`computeV9DeadlineMs`), so the grace can never overrun `hardStopMs`;
 * the run's own abort (deadline timer, operator stop, failure) still cancels the child at once through
 * `AbortSignal.any([runSignal, childSignal])`. No deadline (`null`) or none left: the stop aborts immediately.
 */
import type { MinimalSwarmRuntime } from './worker-loop.ts'

interface PendingStop {
  readonly abort: () => void
  readonly timer: ReturnType<typeof setTimeout>
}

export class WorkerSettlementGrace {
  private active = 0
  private pending: PendingStop | null = null
  private readonly counter: (name: string, delta?: number) => void

  constructor(counter: (name: string, delta?: number) => void) {
    this.counter = counter
  }

  /** `rt` whose every non-dry-run prove round is tracked as an active settlement round (results untouched). */
  wrap(rt: MinimalSwarmRuntime): MinimalSwarmRuntime {
    const prove = rt.kernel.runProofScript
    const kernel: MinimalSwarmRuntime['kernel'] = {
      ...rt.kernel,
      runProofScript: async input => {
        if (input.dryRun === true) return prove.call(rt.kernel, input) // static preflight, not a round
        this.active += 1
        try {
          return await prove.call(rt.kernel, input)
        } finally {
          this.active -= 1
          if (this.active === 0) this.fire('worker.stop_grace_round_settled')
        }
      },
    }
    return { ...rt, kernel }
  }

  /** The Root's stop: `abort` now when idle (or no wall budget remains), else once the active round settles. */
  requestStop(abort: () => void, deadlineMs: number | null, nowMs: number): void {
    const graceMs = deadlineMs === null ? 0 : deadlineMs - nowMs
    if (this.active === 0 || graceMs <= 0) {
      if (this.active > 0) this.counter('worker.stop_grace_no_wall_budget')
      abort()
      return
    }
    this.counter('worker.stop_deferred_active_settlement')
    const timer = setTimeout(() => this.fire('worker.stop_grace_deadline_expired'), graceMs)
    this.pending = { abort, timer }
  }

  /** Run-scoped disposal: the settled (or abandoned) child never keeps a grace timer alive. */
  dispose(): void {
    if (this.pending !== null) clearTimeout(this.pending.timer)
    this.pending = null
  }

  private fire(counterName: string): void {
    const pending = this.pending
    if (pending === null) return
    this.dispose()
    this.counter(counterName)
    pending.abort()
  }
}
