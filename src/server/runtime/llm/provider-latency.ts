/** Latency statistics of the provider circuit's rolling served-turn samples (`layer: runtime`, pure). */
import { PROVIDER_RECENT_LATENCY_SAMPLES } from '../../core/budgets/run-safety-budgets-llm.ts'

/** Nearest-rank p99 of latency samples (`null` when none were observed). */
export function latencyP99(samples: readonly number[]): number | null {
  if (!samples.length) return null
  const sorted = [...samples].sort((a, b) => a - b)
  return sorted[Math.max(0, Math.ceil(sorted.length * 0.99) - 1)] ?? null
}

/** Median of latency samples (`null` when none were observed). */
function latencyMedian(samples: readonly number[]): number | null {
  if (!samples.length) return null
  const sorted = [...samples].sort((a, b) => a - b)
  const mid = sorted.length >> 1
  return sorted.length % 2 ? sorted[mid]! : (sorted[mid - 1]! + sorted[mid]!) / 2
}

/** Median of the newest `windowSize` samples (newest last), so a mid-run slowdown shows within a few turns. */
export function recentLatencyMedian(
  samples: readonly number[],
  windowSize: number = PROVIDER_RECENT_LATENCY_SAMPLES,
): number | null {
  return latencyMedian(samples.slice(-windowSize))
}

/** Why a session should leave a measured fallback for its higher-priority lead. */
export type FallbackLatencyVerdict =
  | {
      readonly reason: 'slow_fallback'
      readonly pinnedMedianMs: number
      readonly leadMedianMs: number
    }
  | {
      readonly reason: 'unmeasured_lead'
      readonly pinnedMedianMs: number
      readonly leadMedianMs: null
    }

/** Compare recent medians; `null` keeps the fallback (it is unmeasured, or less than `ratio` times slower). */
export function compareFallbackLatency(
  fallbackSamples: readonly number[],
  leadSamples: readonly number[],
  ratio: number,
): FallbackLatencyVerdict | null {
  const pinnedMedianMs = recentLatencyMedian(fallbackSamples)
  if (pinnedMedianMs === null) return null
  const leadMedianMs = recentLatencyMedian(leadSamples)
  if (leadMedianMs === null) return { reason: 'unmeasured_lead', pinnedMedianMs, leadMedianMs }
  // Two 0 ms medians are equally fast, whatever the ratio.
  const slow = pinnedMedianMs > leadMedianMs && pinnedMedianMs >= ratio * leadMedianMs
  return slow ? { reason: 'slow_fallback', pinnedMedianMs, leadMedianMs } : null
}
