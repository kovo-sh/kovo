/**
 * Live worker-session transcript poller (framework-free so it is unit-testable).
 *
 * The run SSE stream re-renders the inspector every few hundred milliseconds and a live
 * worker's `turnsUsed` can advance faster than a durable-transcript read completes. The
 * poller therefore never cancels an in-flight read for the same worker:
 *   - at most one read is in flight, and at most one follow-up read is queued (the newest
 *     request replaces an older queued one);
 *   - a completed read lands unless a newer completed read (by requested `turnsUsed`) is
 *     already shown;
 *   - a failed read keeps the last good transcript and flags `error`;
 *   - switching workers drops the previous worker's transcript and ignores its late result.
 */

export interface WorkerSessionPollKey {
  workerId: string
  turnsUsed: number
  status: string
}

/** `updatedAt`: when `data` was last read successfully. A failed refresh keeps the previous `data`. */
export interface WorkerSessionPollState<D> {
  data?: D
  loading: boolean
  error?: boolean
  updatedAt?: number
}

export interface WorkerSessionPoller {
  /** Ask for a fresh read of `key`; `force` re-reads even when `key` matches the last request (retry). */
  request(key: WorkerSessionPollKey, force?: boolean): void
  dispose(): void
}

const sameKey = (a: WorkerSessionPollKey | undefined, b: WorkerSessionPollKey) =>
  !!a && a.workerId === b.workerId && a.turnsUsed === b.turnsUsed && a.status === b.status

export function createWorkerSessionPoller<D>(
  read: (workerId: string) => Promise<D>,
  onState: (state: WorkerSessionPollState<D>) => void,
  now: () => number = Date.now,
): WorkerSessionPoller {
  let state: WorkerSessionPollState<D> = { loading: true }
  let workerId: string | undefined
  /** `turnsUsed` the shown `data` was requested at. */
  let shownTurns = -1
  let lastRequested: WorkerSessionPollKey | undefined
  let inFlight: WorkerSessionPollKey | undefined
  let queued: WorkerSessionPollKey | undefined
  let disposed = false

  const emit = (next: WorkerSessionPollState<D>) => {
    state = next
    onState(state)
  }

  const start = (key: WorkerSessionPollKey) => {
    inFlight = key
    if (!state.loading) emit({ ...state, loading: true })
    read(key.workerId).then(
      data =>
        settle(key, () => {
          if (key.turnsUsed < shownTurns) return
          shownTurns = key.turnsUsed
          emit({ data, loading: false, updatedAt: now() })
        }),
      // Never discard a loaded trace on a failed poll: keep it and flag the refresh error inline.
      () =>
        settle(key, () =>
          emit({ data: state.data, updatedAt: state.updatedAt, loading: false, error: true }),
        ),
    )
  }

  const settle = (key: WorkerSessionPollKey, apply: () => void) => {
    if (disposed || inFlight !== key) return
    inFlight = undefined
    if (key.workerId === workerId) apply()
    const next = queued
    queued = undefined
    if (next) start(next)
    else if (state.loading) emit({ ...state, loading: false })
  }

  return {
    request(key, force = false) {
      if (disposed) return
      if (!force && sameKey(lastRequested, key)) return
      lastRequested = key
      if (key.workerId !== workerId) {
        workerId = key.workerId
        shownTurns = -1
        queued = undefined
        // The previous worker's in-flight read is ignored when it lands (`settle` checks workerId).
        inFlight = undefined
        emit({ loading: true })
        start(key)
        return
      }
      if (inFlight) queued = key
      else start(key)
    },
    dispose() {
      disposed = true
      queued = undefined
      inFlight = undefined
    },
  }
}
