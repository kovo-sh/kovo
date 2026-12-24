/**
 * The bounded drain window of one `RunContext`, carried on its `RunAbortError`. Work that deliberately outlives the run
 * signal (the `deadline_stop` post-loop review, `run-session-close.ts`) takes a hold with its own registered budget. The
 * drain either waits for the holders within that budget or cuts them at its own timeout (`DrainHolderPolicy`); then it
 * waits one more timeout for the teardown behind them, before the run's resources are disposed.
 */
export class RunDrainWindow {
  readonly #holds = new Map<(reason: Error) => void, number>()
  #waiters: Array<() => void> = []
  #expired: Error | null = null

  /**
   * Hold the window for at most `budgetMs` of the drain; `onExpired` is called once it ran out (at once when it already
   * has). Returns the release of the hold.
   */
  hold(onExpired: (reason: Error) => void, budgetMs: number): () => void {
    if (this.#expired !== null) {
      onExpired(this.#expired)
      return () => undefined
    }
    this.#holds.set(onExpired, budgetMs)
    return () => {
      this.#holds.delete(onExpired)
      this.#wakeWhenReleased()
    }
  }

  /** The longest budget among the current holds (`null`: nothing holds the window). */
  heldBudgetMs(): number | null {
    return this.#holds.size === 0 ? null : Math.max(...this.#holds.values())
  }

  /** Resolves once nothing holds the window any more (released or expired). */
  whenReleased(): Promise<void> {
    return new Promise(resolve => {
      this.#waiters.push(resolve)
      this.#wakeWhenReleased()
    })
  }

  /** End the window: abort every holder, and every later one at once. */
  expire(reason: Error): void {
    this.#expired ??= reason
    const holds = [...this.#holds.keys()]
    this.#holds.clear()
    for (const onExpired of holds) onExpired(reason)
    this.#wakeWhenReleased()
  }

  #wakeWhenReleased(): void {
    if (this.#holds.size > 0) return
    const waiters = this.#waiters
    this.#waiters = []
    for (const wake of waiters) wake()
  }
}
