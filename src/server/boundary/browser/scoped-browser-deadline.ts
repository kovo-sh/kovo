/**
 * Shared deadline race for pooled-browser page calls: a crashed or wedged renderer can leave `page.evaluate` /
 * `page.title` / blank navigation pending forever, so every post-`goto` page call settles no later than its deadline.
 */

/** Settle with `promise`, or reject with the deadline's abort reason as soon as `deadline` aborts. */
export function raceDeadline<T>(
  promise: Promise<T>,
  deadline: AbortSignal | undefined,
): Promise<T> {
  if (!deadline) return promise
  if (deadline.aborted) {
    // The losing page call may still reject later; observe it so it never surfaces as an unhandled rejection.
    promise.catch(() => undefined)
    return Promise.reject(deadlineReason(deadline))
  }
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => {
      promise.catch(() => undefined)
      reject(deadlineReason(deadline))
    }
    deadline.addEventListener('abort', onAbort, { once: true })
    promise.then(
      value => {
        deadline.removeEventListener('abort', onAbort)
        resolve(value)
      },
      (err: unknown) => {
        deadline.removeEventListener('abort', onAbort)
        reject(err)
      },
    )
  })
}

function deadlineReason(deadline: AbortSignal): unknown {
  return deadline.reason ?? new Error('Pooled browser page call exceeded its visit deadline.')
}
