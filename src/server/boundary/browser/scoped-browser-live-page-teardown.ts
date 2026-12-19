/**
 * The ordered teardown of one live persona page lease ({@link openIsolatedLivePage}): seal the C-8 witness while the
 * page is still open, then abort the lease's in-flight hops, drop its per-lease host state, close Chromium's context
 * and the loopback proxy, release the arm's jar and resolve `closed`. Every step after the seal runs even when the
 * seal or the state flush throws (the error still propagates to the closer); the seal itself is bounded by its own
 * deadline (`LIVE_PAGE_SEAL_DEADLINE_MS`), so a wedged page never strands the context, proxy or jar.
 */

/** The lease's teardown steps, in order (each required: a lease with nothing to release passes a no-op). */
export interface LivePageTeardownSteps {
  /** Seal the lease's execution witness while its page is still open. */
  readonly seal: () => Promise<void>
  /** Abort the lease's lifetime signal (every in-flight hop of the page). */
  readonly abortLifetime: () => void
  /** Drop the lease's per-lease host state (wire placeholder vault, WebSocket frame ledger flush). */
  readonly flushState: () => void
  /** Close the hardened context (absent before it opened); a close failure never blocks the remaining steps. */
  readonly closeContext: () => Promise<void>
  /** Close the per-lease loopback proxy; a close failure never blocks the remaining steps. */
  readonly closeProxy: () => Promise<void>
  /** Release the arm's own broker jar, after the context is gone (a round jar is the round's: a no-op). */
  readonly releaseJar: () => void
  /** Resolve the lease's `closed` promise. */
  readonly markClosed: () => void
}

/** Run the lease teardown once, guaranteeing every step after the seal runs. */
export async function tearDownLivePage(steps: LivePageTeardownSteps): Promise<void> {
  try {
    await steps.seal()
  } finally {
    steps.abortLifetime()
    try {
      steps.flushState()
    } finally {
      await steps.closeContext().catch(() => undefined)
      await steps.closeProxy().catch(() => undefined)
      try {
        steps.releaseJar()
      } finally {
        steps.markClosed()
      }
    }
  }
}
