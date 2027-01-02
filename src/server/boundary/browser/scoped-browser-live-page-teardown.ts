/**
 * The ordered teardown of one live persona page lease ({@link openIsolatedLivePage}): seal the C-8 witness while the
 * page is still open, let its subframes' reads in flight finish, then abort the lease's other in-flight hops, drop its per-lease host state, close Chromium's context
 * and the loopback proxy, release the arm's jar and resolve `closed`. Every step after the seal runs even when the
 * seal or the state flush throws (the error still propagates to the closer); the seal itself is bounded by its own
 * deadline (`LIVE_PAGE_SEAL_DEADLINE_MS`) and each close step by `BROWSER_TEARDOWN_STEP_DEADLINE_MS`
 * ({@link disposeBounded}), so a wedged page never strands the context, proxy or jar.
 */
import { disposeBounded } from './browser-resource-custody.ts'

/** The lease's teardown steps, in order (each required: a lease with nothing to release passes a no-op). */
export interface LivePageTeardownSteps {
  /** Seal the lease's execution witness while its page is still open. */
  readonly seal: () => Promise<void>
  /**
   * Wait for the subframe reads in flight, so each is recorded, and for the answers to what the page changed at the lab's Firestore; one
   * still pending at the step's ceiling is aborted.
   */
  readonly settleReads: () => Promise<void>
  /** Abort the lease's lifetime signal (every in-flight hop of the page). */
  readonly abortLifetime: () => void
  /** Drop the lease's per-lease host state (WebSocket frame ledger flush). */
  readonly flushState: () => void
  /** Close the hardened context (absent before it opened); a failed or wedged close never blocks the remaining steps. */
  readonly closeContext: () => Promise<void>
  /** Close the per-lease loopback proxy (absent before it opened); a failed or wedged close never blocks the rest. */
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
    await disposeBounded('live page subframe reads', steps.settleReads)
    steps.abortLifetime()
    try {
      steps.flushState()
    } finally {
      await disposeBounded('live page context', steps.closeContext)
      await disposeBounded('live page loopback proxy', steps.closeProxy)
      try {
        steps.releaseJar()
      } finally {
        steps.markClosed()
      }
    }
  }
}
