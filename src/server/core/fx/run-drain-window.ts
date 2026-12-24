/**
 * The bounded drain window of one `RunContext`, carried on its `RunAbortError`. Work that deliberately outlives the run
 * signal (the `deadline_stop` post-loop review, `run-session-close.ts`) takes a hold: when the window runs out the drain
 * aborts every holder, then waits one more window for the teardown behind them, before the run's resources are disposed.
 */
export class RunDrainWindow {
  readonly #holds = new Set<(reason: Error) => void>()
  #expired: Error | null = null

  /** Call `onExpired` once the window ran out (at once when it already has). Returns the release of the hold. */
  hold(onExpired: (reason: Error) => void): () => void {
    if (this.#expired !== null) {
      onExpired(this.#expired)
      return () => undefined
    }
    this.#holds.add(onExpired)
    return () => {
      this.#holds.delete(onExpired)
    }
  }

  /** End the window: abort every holder. `true` when any was still held, so its teardown is worth waiting for. */
  expire(reason: Error): boolean {
    this.#expired ??= reason
    const holds = [...this.#holds]
    this.#holds.clear()
    for (const onExpired of holds) onExpired(reason)
    return holds.length > 0
  }
}
