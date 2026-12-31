/**
 * Abort ownership of shared lab work (`layer: runtime`): the one "stop waiting, keep the shared work running" race, and
 * the one single-flight over it, so no caller's abort ever cancels work another caller still waits on. Beside them,
 * {@link settledWithin}: a teardown's bounded wait for work it cannot abort.
 */

import { untilAborted } from '../../core/async/until-aborted.ts'

export { untilAborted }

/** Whether `work` settled (fulfilled or rejected) within `graceMs`; it is only waited for, never cancelled. */
export async function settledWithin(
  work: Promise<unknown>,
  graceMs: number,
): Promise<'settled' | 'expired'> {
  const settled = work.then(
    () => 'settled' as const,
    () => 'settled' as const,
  )
  const grace = Promise.withResolvers<'expired'>()
  const timer = setTimeout(() => grace.resolve('expired'), graceMs)
  try {
    return await Promise.race([settled, grace.promise])
  } finally {
    clearTimeout(timer)
  }
}

/** One run of shared work: its result, the abort of its own signal, and the callers still waiting on it. */
interface SharedRun<T> {
  readonly work: Promise<T>
  readonly abort: AbortController
  waiters: number
  succeeded: boolean
}

/**
 * Single-flight `start` under its own signal: each caller's abort ends only its own wait, and the work is aborted once
 * its last waiter leaves. A success `isFinal` accepts is kept for every later caller; any other success answers the
 * callers waiting on it only, and a failed or abandoned run is not kept either (the next caller starts afresh).
 */
export function sharedWork<T>(
  start: (signal: AbortSignal) => Promise<T>,
  isFinal: (value: T) => boolean = () => true,
): (signal: AbortSignal) => Promise<T> {
  let current: SharedRun<T> | null = null
  const launch = (): SharedRun<T> => {
    const abort = new AbortController()
    const run: SharedRun<T> = { work: start(abort.signal), abort, waiters: 0, succeeded: false }
    run.work.then(
      value => {
        run.succeeded = true
        if (!isFinal(value)) forget(run)
      },
      () => forget(run),
    )
    return run
  }
  const forget = (run: SharedRun<T>): void => {
    if (current === run) current = null
  }
  return async signal => {
    signal.throwIfAborted()
    const run = (current ??= launch())
    run.waiters += 1
    try {
      return await untilAborted(run.work, signal)
    } catch (err) {
      if (run.waiters === 1 && !run.succeeded) {
        forget(run)
        run.abort.abort(err)
      }
      throw err
    } finally {
      run.waiters -= 1
    }
  }
}
