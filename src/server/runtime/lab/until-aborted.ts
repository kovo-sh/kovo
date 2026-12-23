/** The one "stop waiting, keep the shared work running" race of the lab runtime (`layer: runtime`). */

/** `promise`, or `signal`'s reason as soon as the caller aborts (the shared work itself keeps running). */
export function untilAborted<T>(promise: Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) {
    // The caller never observes `promise`: its own later failure is not an unhandled rejection.
    promise.catch(() => undefined)
    return Promise.reject(signal.reason as unknown)
  }
  return new Promise<T>((resolve, reject) => {
    const onAbort = (): void => reject(signal.reason as unknown)
    signal.addEventListener('abort', onAbort, { once: true })
    promise.then(
      value => {
        signal.removeEventListener('abort', onAbort)
        resolve(value)
      },
      (error: unknown) => {
        signal.removeEventListener('abort', onAbort)
        reject(error as Error)
      },
    )
  })
}
