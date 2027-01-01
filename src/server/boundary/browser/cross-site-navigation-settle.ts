/**
 * How long one script navigation on a Mode 2 page may wait for response bodies (`layer: boundary`). The script's own
 * `timeout` runs from the call and covers every wait around the navigation; `drainMs` bounds each wait on its own, so a
 * slow navigation without a `timeout` still gets its new document's bodies read. As in Playwright, `0` is no timeout.
 */
export function navigationSettleWindow(
  timeout: number | undefined,
  drainMs: number,
): () => AbortSignal {
  const until =
    timeout !== undefined && timeout > 0 ? performance.now() + timeout : Number.POSITIVE_INFINITY
  return () => {
    const left = Math.min(drainMs, until - performance.now())
    return AbortSignal.timeout(Math.max(0, Math.ceil(left)))
  }
}
