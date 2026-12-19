/**
 * Ref-counted single-flight waiters: the ONE shared abort ref-counting primitive for host single-flights (persona
 * refresh flights, HTTP/2 session dials).
 *
 * A flight runs its task on its own {@link AbortController}, never on any caller's signal. Each caller attaches as a
 * waiter with its own cancellation signal: a waiter whose signal fires detaches alone and rejects with its own abort
 * reason, while the flight keeps running for the remaining waiters. Only the LAST waiter detaching (while the policy
 * still allows aborting) aborts the flight's controller with that waiter's reason.
 */

/** A shared in-flight task and the controller its task runs on. */
export interface RefCountedFlight<T> {
  /** The task itself (settles when the task completes), independent of any waiter. */
  readonly promise: Promise<T>
  readonly controller: AbortController
  /** Live attached waiters; mutated only by {@link attachRefCountedWaiter}. */
  waiters: number
}

/** How a flight family maps waiter cancellation onto the shared task. */
export interface RefCountedWaiterPolicy {
  /** Whether the flight may still be aborted when its last waiter detaches (false once past a commit point). */
  canAbort(): boolean
  /** The rejection a detaching waiter receives for its own aborted signal. */
  abortReason(signal: AbortSignal): unknown
}

/**
 * Settle with `promise`, or reject early with `signal`'s reason. `onDetach` runs once on that early rejection and may
 * return a teardown to await first (the flight it aborted), so an aborting caller regains control only after cleanup.
 */
export function untilSettledOrDetached<T>(
  promise: Promise<T>,
  signal: AbortSignal | undefined,
  onDetach: () => Promise<unknown> | undefined,
  abortReason: (signal: AbortSignal) => unknown,
): Promise<T> {
  if (!signal) return promise
  return new Promise<T>((resolve, reject) => {
    const detach = () => {
      const teardown = onDetach()
      const fail = () => reject(abortReason(signal))
      if (teardown) void teardown.then(fail, fail)
      else fail()
    }
    signal.addEventListener('abort', detach, { once: true })
    promise.then(
      value => {
        signal.removeEventListener('abort', detach)
        resolve(value)
      },
      (err: unknown) => {
        signal.removeEventListener('abort', detach)
        reject(err)
      },
    )
  })
}

/**
 * Attach one ref-counted waiter to `flight`. The caller must reject an already-aborted `signal` before attaching (an
 * aborted signal never fires `abort` again). The last waiter detaching aborts the flight when `policy.canAbort()`.
 */
export function attachRefCountedWaiter<T>(
  flight: RefCountedFlight<unknown>,
  signal: AbortSignal | undefined,
  policy: RefCountedWaiterPolicy,
): Promise<T> {
  flight.waiters += 1
  let attached = true
  const release = (): boolean => {
    if (!attached) return false
    attached = false
    flight.waiters -= 1
    return flight.waiters === 0 && policy.canAbort() && !flight.controller.signal.aborted
  }
  const detach = (): Promise<unknown> | undefined => {
    if (!release() || !signal) return undefined
    flight.controller.abort(signal.reason)
    return flight.promise
  }
  const result = untilSettledOrDetached(
    flight.promise as Promise<T>,
    signal,
    detach,
    policy.abortReason,
  )
  void flight.promise.then(release, release)
  return result
}
