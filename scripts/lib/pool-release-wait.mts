/**
 * The wait of a saturated run-batch pool pass: re-run placement on the next lease release ANY process journals, with a
 * timed re-check behind it. In-process: one `stat` of the pool-events journal per RELEASE_CHECK_MS, no child, and no
 * SSH probe round until something was freed.
 */
import {
  RELEASE_CHECK_MS,
  releaseCursor,
  type ReleaseMark,
  wallClock,
} from './post-job-release-wake.mts'
import { jittered } from './path-wake.mts'

/** The re-check behind a release wake, in poll intervals (a node can also free up without any lease release). */
const RECHECK_POLLS = 4

/** The journal position to wait from: take it BEFORE the probe, so a release that lands during it still wakes. */
export const poolReleaseMark = (env: Record<string, string | undefined>): ReleaseMark =>
  wallClock.mark(env)

/**
 * Milliseconds to the timed re-check. `releaseEnds`: a lease release is what ends this wait; anything else (a priority
 * yield, a ledger error, a running offline / spill deadline) and a disabled journal keep the plain poll interval.
 */
export const recheckMs = (since: ReleaseMark, pollMs: number, releaseEnds: boolean): number =>
  releaseEnds && since.path !== null ? jittered(pollMs * RECHECK_POLLS) : pollMs

/** Call `wake` once, on the first release after `since` or after `ms`; returns the cancel. */
export function onReleaseOrAfter(since: ReleaseMark, ms: number, wake: () => void): () => void {
  let watcher: NodeJS.Timeout | undefined
  const cancel = () => {
    clearTimeout(timer)
    clearInterval(watcher)
  }
  const fire = () => {
    cancel()
    wake()
  }
  const timer = setTimeout(fire, ms)
  if (since.path !== null) {
    const cursor = releaseCursor(since.path, since.offset)
    watcher = setInterval(() => {
      if (cursor.look().releasedAt !== null) fire()
    }, RELEASE_CHECK_MS)
  }
  return cancel
}
