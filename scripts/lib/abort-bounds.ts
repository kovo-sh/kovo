/**
 * Abort-bounded awaits shared by in-process experiment micro-runs (`scripts/experiment-smoke.ts`).
 */

/**
 * Settles with `p`, or rejects with the abort reason as soon as `signal` aborts. Promise.race subscribes to `p`,
 * so a late rejection of an abandoned engine promise is handled (never an unhandledRejection in-process).
 */
export function untilAborted<T>(p: Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) return Promise.reject(signal.reason)
  let onAbort: (() => void) | undefined
  const aborted = new Promise<never>((_, reject) => {
    onAbort = () => reject(signal.reason)
    signal.addEventListener('abort', onAbort, { once: true })
  })
  return Promise.race([p, aborted]).finally(() => signal.removeEventListener('abort', onAbort!))
}

/**
 * Bounded wait for an aborted micro-run's `finally` (runtime dispose + temp surface cleanup); the bound reuses the
 * caller's first-contact window. Resolves `true` once `work` settles (its abort rejection is expected), else `false`.
 */
export async function settleAfterAbort(work: Promise<unknown>, boundMs: number): Promise<boolean> {
  let timer: ReturnType<typeof setTimeout> | undefined
  const bound = new Promise<false>(r => {
    timer = setTimeout(() => r(false), boundMs)
  })
  const settled = work.then(
    () => true as const,
    () => true as const,
  )
  try {
    return await Promise.race([settled, bound])
  } finally {
    clearTimeout(timer)
  }
}
