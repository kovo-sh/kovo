/**
 * Bounded exponential backoff shared by client-side reconnect/poll loops (run SSE stream,
 * GitHub Device Flow polling). Delay doubles per attempt and is capped at `maxMs`, so a
 * long outage keeps retrying at a steady ceiling instead of giving up or hammering the server.
 */
export interface BackoffPolicy {
  readonly baseMs: number
  readonly maxMs: number
}

/** Exponent ceiling so `2 ** attempt` never overflows; `maxMs` caps the delay long before this. */
const MAX_BACKOFF_EXPONENT = 30

export function backoffDelayMs(attempt: number, policy: BackoffPolicy): number {
  const exponent = Math.min(MAX_BACKOFF_EXPONENT, Math.max(0, Math.floor(attempt)))
  return Math.min(policy.maxMs, policy.baseMs * 2 ** exponent)
}

export interface TimerPort {
  setTimeout(fn: () => void, ms: number): ReturnType<typeof setTimeout>
  clearTimeout(handle: ReturnType<typeof setTimeout>): void
}

export const GLOBAL_TIMERS: TimerPort = {
  setTimeout: (fn, ms) => setTimeout(fn, ms),
  clearTimeout: handle => clearTimeout(handle),
}

export interface ReconnectScheduler {
  /** Arm one reconnect after the next backoff delay; returns the delay, or `null` when already armed/disposed. */
  schedule(): number | null
  /** Call after a successful (re)connect so the next outage starts from `baseMs` again. */
  reset(): void
  /** Clear any pending timer; later `schedule()` calls are ignored. Call from effect cleanup. */
  dispose(): void
  attempts(): number
}

export function createReconnectScheduler(opts: {
  policy: BackoffPolicy
  timers: TimerPort
  onReconnect: () => void
}): ReconnectScheduler {
  let attempt = 0
  let timer: ReturnType<typeof setTimeout> | undefined
  let disposed = false
  return {
    schedule() {
      if (disposed || timer !== undefined) return null
      const delay = backoffDelayMs(attempt, opts.policy)
      attempt += 1
      timer = opts.timers.setTimeout(() => {
        timer = undefined
        if (!disposed) opts.onReconnect()
      }, delay)
      return delay
    },
    reset() {
      attempt = 0
    },
    dispose() {
      disposed = true
      if (timer !== undefined) opts.timers.clearTimeout(timer)
      timer = undefined
    },
    attempts: () => attempt,
  }
}

/** Run-page SSE stream: 1s, 2s, 4s … capped at 30s between fresh `EventSource` attempts. */
export const SSE_RECONNECT_BACKOFF: BackoffPolicy = { baseMs: 1_000, maxMs: 30_000 }

/** GitHub Device Flow polling after a transient failure (network, 5xx, 429): 2s … capped at 60s. */
export const DEVICE_FLOW_POLL_BACKOFF: BackoffPolicy = { baseMs: 2_000, maxMs: 60_000 }
