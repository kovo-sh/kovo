/**
 * `HostRuntime` — the ONE clock and timer source of a run (`RunGraph.runtime`, `RequestBroker.runtime`).
 *
 * Reading time from one source and arming timers on another loses work: a wall-clock jump moves a `Date.now()` deadline
 * its `setTimeout` never sees, and an injected clock cannot wake a real timer. Every wait that compares a clock with a
 * timer therefore takes both from here.
 *
 *   - `monotonicNow()` measures elapsed time and deadlines; it never jumps.
 *   - `wallNow()` is epoch time for stamps, declared `Retry-After` resets and durable records only.
 *
 * Every armed timer is returned as a disposable handle, so a wait that settles early leaves nothing on the event loop.
 */

/** `ref` keeps the process alive until the timer fires; `unref` never does (ceilings and deadlines). */
export type HostTimerLiveness = 'ref' | 'unref'

export interface HostTimer {
  /** Idempotent; a disposed timer never fires. */
  dispose(): void
}

/** An armed deadline: `signal` aborts with a `TimeoutError` once it passes; `dispose` releases the timer unfired. */
export interface HostDeadline {
  readonly signal: AbortSignal
  dispose(): void
}

export interface HostRuntime {
  /** Monotonic milliseconds (the `performance.now()` timebase). */
  monotonicNow(): number
  /** Epoch milliseconds. */
  wallNow(): number
  schedule(ms: number, fire: () => void, liveness: HostTimerLiveness): HostTimer
  /** Resolves after `ms`; rejects with the signal's reason (and releases its timer) once `signal` aborts. */
  sleep(ms: number, signal: AbortSignal): Promise<void>
  deadline(ms: number): HostDeadline
}

type HostClock = Pick<HostRuntime, 'monotonicNow' | 'wallNow' | 'schedule'>

/** A runtime over one clock + timer source: `sleep` and `deadline` are derived, so they can never leave its timebase. */
export function hostRuntimeOver(clock: HostClock): HostRuntime {
  return {
    monotonicNow: () => clock.monotonicNow(),
    wallNow: () => clock.wallNow(),
    schedule: (ms, fire, liveness) => clock.schedule(ms, fire, liveness),
    sleep: (ms, signal) =>
      new Promise<void>((resolve, reject) => {
        if (signal.aborted) return reject(signal.reason)
        const onAbort = (): void => {
          timer.dispose()
          reject(signal.reason)
        }
        const wake = (): void => {
          signal.removeEventListener('abort', onAbort)
          resolve()
        }
        const timer = clock.schedule(ms, wake, 'ref')
        signal.addEventListener('abort', onAbort, { once: true })
      }),
    deadline: ms => {
      const controller = new AbortController()
      const expire = (): void =>
        controller.abort(
          new DOMException('The operation was aborted due to timeout', 'TimeoutError'),
        )
      const timer = clock.schedule(ms, expire, 'unref')
      return { signal: controller.signal, dispose: () => timer.dispose() }
    },
  }
}

/** The process runtime. Its clocks and timers are read from the globals at call time. */
export const liveHostRuntime: HostRuntime = Object.freeze(
  hostRuntimeOver({
    monotonicNow: () => performance.now(),
    wallNow: () => Date.now(),
    schedule: (ms, fire, liveness) => {
      const timer = setTimeout(fire, ms)
      if (liveness === 'unref') timer.unref()
      return { dispose: () => clearTimeout(timer) }
    },
  }),
)
