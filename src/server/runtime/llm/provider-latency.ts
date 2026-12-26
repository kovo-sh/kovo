/** Latency statistics of the provider circuit's rolling served-turn samples (`layer: runtime`, pure). */

/** Nearest-rank p99 of latency samples (`null` when none were observed). */
export function latencyP99(samples: readonly number[]): number | null {
  if (!samples.length) return null
  const sorted = [...samples].sort((a, b) => a - b)
  return sorted[Math.max(0, Math.ceil(sorted.length * 0.99) - 1)] ?? null
}

/** Median of latency samples (`null` when none were observed). */
export function latencyMedian(samples: readonly number[]): number | null {
  if (!samples.length) return null
  const sorted = [...samples].sort((a, b) => a - b)
  const mid = sorted.length >> 1
  return sorted.length % 2 ? sorted[mid]! : (sorted[mid - 1]! + sorted[mid]!) / 2
}
