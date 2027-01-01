/**
 * merge-train-queue-wait (PRESSURE-FRESH-STATS a): the dispatch backpressure signal is the LIVE wait of the oldest
 * ticket still waiting in the merge-train queue, never a lagging window over tickets that already landed.
 *
 * A queued ticket waits since its latest enqueue (max of `enqueuedAt` and every `requeues[].at`, merge-train-e2l.mts
 * `latestEnqueueMs`). Only `queued` tickets ahead of the asking run that wait for the train count (an operator hold waits
 * on purpose; a ticket whose own check is being run again waits for that check; an in-flight one is already being gated). There is no count cap: 15 queued tickets that all entered the queue
 * minutes ago admit, one ticket waiting past the target parks.
 *
 *   - `drained`: no such ticket ahead: always admits, however slow past landings were.
 *   - `waiting`: over target iff the oldest one has waited more than PRESSURE_QUEUED_WAIT_TARGET_MS (20 min).
 *
 * The pressure clears the moment that ticket is claimed (`in_flight`) or lands: no historical window lags behind it.
 */

/** Queue-wait target: park a new non-exempt run only while some ticket has waited for the train longer. */
export const PRESSURE_QUEUED_WAIT_TARGET_MS = 20 * 60_000

export type QueueWaiting = {
  readonly kind: 'waiting'
  /** Queued tickets ahead of the asking run that wait for the train. */
  readonly queued: number
  readonly oldestWaitMin: number
  /** Informational: tickets being gated right now (never a parking trigger). */
  readonly inFlight: number
}

export type Prediction = { readonly kind: 'drained'; readonly inFlight: number } | QueueWaiting

export type Pressure =
  | { readonly kind: 'under'; readonly prediction: Prediction }
  | { readonly kind: 'over'; readonly prediction: QueueWaiting }

export interface QueueWaitFacts {
  /** Latest-enqueue ms of each queued ticket ahead of the asking run that waits for the train. */
  readonly queuedSinceMs: readonly number[]
  readonly inFlight: number
  readonly nowMs: number
}

const round1 = (n: number): number => Math.round(n * 10) / 10

export function predict(f: QueueWaitFacts): Prediction {
  if (f.queuedSinceMs.length === 0) return { kind: 'drained', inFlight: f.inFlight }
  const oldestMs = Math.min(...f.queuedSinceMs)
  return {
    kind: 'waiting',
    queued: f.queuedSinceMs.length,
    oldestWaitMin: round1(Math.max(0, f.nowMs - oldestMs) / 60_000), // a future stamp (clock skew) waited 0
    inFlight: f.inFlight,
  }
}

/** Over target: some ticket has waited for the train longer than PRESSURE_QUEUED_WAIT_TARGET_MS. */
export function assess(p: Prediction): Pressure {
  switch (p.kind) {
    case 'drained':
      return { kind: 'under', prediction: p }
    case 'waiting':
      return p.oldestWaitMin * 60_000 > PRESSURE_QUEUED_WAIT_TARGET_MS
        ? { kind: 'over', prediction: p }
        : { kind: 'under', prediction: p }
    default:
      return assertNever(p)
  }
}

function assertNever(x: never): never {
  throw new Error(`unexpected queue-wait prediction ${JSON.stringify(x)}`)
}
