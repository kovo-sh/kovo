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
 * `AbortSignal.any([runSignal, childSignal])`. A run with no deadline (`null`) has no wall bound to protect: the stop
 * waits for the round, which its own timeout bounds. Only a deadline already reached aborts immediately.
 */
import type { HostRuntime, HostTimer } from '../../core/fx/host-runtime.ts'
import type { MinimalSwarmRuntime } from './worker-loop.ts'

interface PendingStop {
  readonly abort: () => void
  /** The deadline timer; `null` on a run without a deadline (the round's own timeout bounds the wait). */
  readonly timer: HostTimer | null
}

export class WorkerSettlementGrace {
  private active = 0
  private pending: PendingStop | null = null
  private readonly counter: (name: string, delta?: number) => void
  private readonly runtime: HostRuntime

  constructor(counter: (name: string, delta?: number) => void, runtime: HostRuntime) {
    this.counter = counter
    this.runtime = runtime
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

  /** The Root's stop: `abort` now when idle (or the deadline is reached), else once the active round settles. */
  requestStop(abort: () => void, deadlineMs: number | null): void {
    const graceMs = deadlineMs === null ? null : deadlineMs - this.runtime.wallNow()
    if (this.active === 0 || (graceMs !== null && graceMs <= 0)) {
      if (this.active > 0) this.counter('worker.stop_grace_no_wall_budget')
      abort()
      return
    }
    this.counter('worker.stop_deferred_active_settlement')
    const timer =
      graceMs === null
        ? null
        : this.runtime.schedule(
            graceMs,
            () => this.fire('worker.stop_grace_deadline_expired'),
            'ref',
          )
    this.pending = { abort, timer }
  }

  /** Run-scoped disposal: the settled (or abandoned) child never keeps a grace timer alive. */
  dispose(): void {
    this.pending?.timer?.dispose()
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
