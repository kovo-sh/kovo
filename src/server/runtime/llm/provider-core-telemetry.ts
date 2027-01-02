/**
 * Host-side evidence of one provider attempt: how long the process's own event loop was blocked while it was in flight.
 * A `fetch failed` that overlaps a long block is the host's silence, not the provider's.
 */
import { monitorEventLoopDelay } from 'node:perf_hooks'

const RESOLUTION_MS = 20
const NS_PER_MS = 1e6

/** One attempt's monitor. `maxMs` stays readable after `stop`. */
export interface EventLoopDelayMonitor {
  /**
   * Longest delay seen so far, or `null` before the first sample. A block that began before the monitor's first tick, or
   * that the attempt settled on without returning to the event loop, is not sampled.
   */
  readonly maxMs: () => number | null
  /** Idempotent. */
  readonly stop: () => void
}

export function startEventLoopDelayMonitor(): EventLoopDelayMonitor {
  const histogram = monitorEventLoopDelay({ resolution: RESOLUTION_MS })
  histogram.enable()
  return {
    // Each sample is the whole gap between two ticks: an idle loop reads as the resolution, not as 0.
    maxMs: () =>
      histogram.count === 0
        ? null
        : Math.max(0, Math.round(histogram.max / NS_PER_MS - RESOLUTION_MS)),
    stop: () => void histogram.disable(),
  }
}
