/**
 * A write the caller goes on without: the store refused it (busy past its retries, disk full, closed, run deleted), so the
 * caller gets a named failure and the log says what was lost. A programming mistake keeps throwing.
 */
import { err, ok, type Result } from './result.ts'

/** The error below its wrappers: a query wrapper's own message repeats the row's values. */
function rootCause(error: unknown): unknown {
  let root = error
  while (root instanceof Error && root.cause instanceof Error) root = root.cause
  return root
}

/** Log that the write of `subject` did not reach the store. */
export function warnNotStored(failure: string, subject: string, cause: unknown): void {
  const root = rootCause(cause)
  const error = root instanceof Error ? `${root.name}: ${root.message}` : typeof root
  console.warn(JSON.stringify({ type: failure, subject, error }))
}

export function tryStore<E extends string>(
  failure: E,
  subject: string,
  write: () => unknown,
): Result<void, E> {
  try {
    write()
    return ok(undefined)
  } catch (cause) {
    const root = rootCause(cause)
    if (root instanceof TypeError || root instanceof ReferenceError) throw cause
    warnNotStored(failure, subject, cause)
    return err(failure)
  }
}

interface RunEventPort {
  event(
    runId: string | null,
    kind: string,
    message: string,
    detail: Record<string, unknown>,
  ): unknown
}

/** Store one run event. The store counts each one it refuses (`Store.unstoredEvents`), and the coverage report says so. */
export function tryRecordEvent(
  storage: RunEventPort,
  ...[runId, kind, message, detail]: Parameters<RunEventPort['event']>
): Result<void, 'event_not_stored'> {
  return tryStore('event_not_stored', kind, () => storage.event(runId, kind, message, detail))
}
