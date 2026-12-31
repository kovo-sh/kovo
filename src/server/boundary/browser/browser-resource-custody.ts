/**
 * Abort-safe browser resource custody: the one acquisition and teardown primitive for every Chromium browser, context
 * and page, loopback proxy and origin server the browser boundary opens under an abort signal
 * (`scripts/static-invariants/no-raw-browser-acquire.mts` bans a raw `await` of one anywhere else in the boundary).
 *
 * The rule (register-close-before-await): an owner attaches its abort teardown BEFORE its first acquisition `await`,
 * keys that teardown on "the resource exists" (never on one `closed` flag set before the resource exists), and opens
 * every resource through {@link acquireUnderSignal}. An abort that lands mid-`await` runs the owner's teardown over the
 * resources that already exist; the late-arriving one is disposed here and never handed back. A resource that arrives
 * under a live signal is adopted into the owner's teardown synchronously, in the same microtask its signal was found
 * live, so there is no window in which a resource is neither adopted nor disposed. Every disposal settles within the
 * registered {@link BROWSER_TEARDOWN_STEP_DEADLINE_MS} ceiling ({@link disposeBounded}).
 */
import { assertNever } from '../../../shared/run-status.ts'
import { BROWSER_TEARDOWN_STEP_DEADLINE_MS } from '../../run-safety-budgets.ts'

/** How one bounded teardown step ended. */
type TeardownStepOutcome =
  | { readonly kind: 'settled' }
  | { readonly kind: 'failed'; readonly error: unknown }
  | { readonly kind: 'timed_out' }

/** One browser resource acquisition under an owner's abort signal (every member required). */
export interface SignalAcquisition<T> {
  /** Open the resource (one Chromium / proxy / server call). */
  readonly acquire: () => Promise<T>
  /** Publish the resource to the owner's teardown (a plain assignment that never throws); runs synchronously, only while
   * the signal is still live. */
  readonly adopt: (resource: T) => void
  /** Release the resource; runs (bounded) only when it arrived after the signal aborted. */
  readonly dispose: (resource: T) => Promise<void>
}

/**
 * Acquire one browser resource under `signal`: an already-aborted signal opens nothing; a resource that arrives after
 * the signal aborted is disposed (bounded) and the call rejects with the abort reason; otherwise the resource is adopted
 * into the owner's teardown before this returns. An `acquire` failure propagates unchanged (nothing to release).
 */
export async function acquireUnderSignal<T>(
  signal: AbortSignal,
  acquisition: SignalAcquisition<T>,
): Promise<T> {
  signal.throwIfAborted()
  const resource = await acquisition.acquire()
  if (signal.aborted) {
    await disposeBounded('late browser resource', () => acquisition.dispose(resource))
    signal.throwIfAborted()
  }
  acquisition.adopt(resource)
  return resource
}

/**
 * Run one browser teardown step within {@link BROWSER_TEARDOWN_STEP_DEADLINE_MS}. Never rejects, never silent: a failed
 * step warns `KOVO_BROWSER_TEARDOWN_FAILED`, a step still pending at the ceiling is abandoned with a
 * `KOVO_BROWSER_TEARDOWN_TIMEOUT` warning, and the owner's teardown proceeds to its next step either way. Returns how the
 * step ended.
 */
export async function disposeBounded(
  what: string,
  step: () => Promise<void>,
): Promise<TeardownStepOutcome['kind']> {
  let timer: ReturnType<typeof setTimeout> | undefined
  const deadline = new Promise<TeardownStepOutcome>(resolve => {
    timer = setTimeout(() => resolve({ kind: 'timed_out' }), BROWSER_TEARDOWN_STEP_DEADLINE_MS)
    timer.unref()
  })
  let settling: Promise<void>
  try {
    settling = step()
  } catch (error) {
    settling = Promise.reject(error)
  }
  // Both arms are handled here, so a step that rejects after the ceiling never surfaces as an unhandled rejection.
  const settled = settling.then(
    (): TeardownStepOutcome => ({ kind: 'settled' }),
    (error: unknown): TeardownStepOutcome => ({ kind: 'failed', error }),
  )
  const outcome = await Promise.race([settled, deadline]).finally(() => clearTimeout(timer))
  switch (outcome.kind) {
    case 'settled':
      return outcome.kind
    case 'failed':
      process.emitWarning(`${what} teardown failed: ${String(outcome.error)}`, {
        code: 'KOVO_BROWSER_TEARDOWN_FAILED',
      })
      return outcome.kind
    case 'timed_out':
      process.emitWarning(
        `${what} teardown did not settle within ${BROWSER_TEARDOWN_STEP_DEADLINE_MS}ms; abandoned`,
        { code: 'KOVO_BROWSER_TEARDOWN_TIMEOUT' },
      )
      return outcome.kind
    default:
      return assertNever(outcome)
  }
}
