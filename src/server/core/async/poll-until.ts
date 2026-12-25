/**
 * The one bounded polling primitive: read, test, wait, repeat until the read satisfies `done`, the deadline passes or
 * the signal aborts. The value is always the LAST read, so a caller never loses what was observed when a wait is cut.
 */

/** The clock a poll runs on. Tests inject a fake one; production uses {@link SYSTEM_POLL_CLOCK}. */
export interface PollClock {
  readonly now: () => number
  /** Resolves (never rejects) after `ms`, or as soon as `signal` aborts. */
  readonly sleep: (ms: number, signal: AbortSignal) => Promise<void>
}

export interface PollOutcome<T> {
  readonly kind: 'satisfied' | 'expired' | 'aborted'
  readonly value: T
}

/** Wait `ms`, or until `signal` aborts (whichever comes first; an abort resolves, it never throws). */
export function abortableDelay(ms: number, signal: AbortSignal): Promise<void> {
  if (ms <= 0 || signal.aborted) return Promise.resolve()
  return new Promise<void>(resolve => {
    const done = (): void => {
      clearTimeout(timer)
      signal.removeEventListener('abort', done)
      resolve()
    }
    const timer = setTimeout(done, ms)
    signal.addEventListener('abort', done, { once: true })
  })
}

export const SYSTEM_POLL_CLOCK: PollClock = Object.freeze({
  now: () => Date.now(),
  sleep: abortableDelay,
})

/** Poll `read` every `intervalMs` (see the module doc). It always reads at least once, even past the deadline. */
export async function pollUntil<T>(poll: {
  readonly read: () => T
  readonly done: (value: T) => boolean
  readonly intervalMs: number
  readonly deadlineMs: number
  readonly signal: AbortSignal
  readonly clock: PollClock
}): Promise<PollOutcome<T>> {
  const { clock, signal } = poll
  for (;;) {
    const value = poll.read()
    if (poll.done(value)) return { kind: 'satisfied', value }
    if (signal.aborted) return { kind: 'aborted', value }
    const remainingMs = poll.deadlineMs - clock.now()
    if (remainingMs <= 0) return { kind: 'expired', value }
    await clock.sleep(Math.min(poll.intervalMs, remainingMs), signal)
  }
}
