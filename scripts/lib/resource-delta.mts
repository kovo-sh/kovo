/**
 * Baseline-relative active-resource accounting, shared by the leak-detector preload and the warm fast-test driver.
 * A raw `process.getActiveResourcesInfo()` count is never a leak verdict (stdio, IPC and runner handles are always
 * present): callers snapshot a baseline first and judge only what this returns.
 */

/** Resource names present in `now` beyond their count in `before` (multiset difference, in `now` order). */
export function resourceDelta(before: readonly string[], now: readonly string[]): string[] {
  const remaining = [...before]
  const delta: string[] = []
  for (const name of now) {
    const idx = remaining.indexOf(name)
    if (idx >= 0) remaining.splice(idx, 1)
    else delta.push(name)
  }
  return delta
}
