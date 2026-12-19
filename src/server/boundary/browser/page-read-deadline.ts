/**
 * One page read raced against an abort signal (a wedged Playwright `page.evaluate` / `page.content()` never settles,
 * and neither honors an `AbortSignal`). The read's own promise is mapped to a never-rejecting outcome before the race,
 * so an abandoned read can never surface as an unhandled rejection; the abort listener is removed once either side
 * wins, so nothing outlives the race.
 */
import { assertNever } from '../../../shared/run-status.ts'

/** How a deadline-bounded page read ended. */
export type DeadlineRead<T> =
  | { readonly kind: 'read'; readonly value: T }
  | { readonly kind: 'failed'; readonly error: unknown }
  | { readonly kind: 'aborted' }

const ABORTED: DeadlineRead<never> = Object.freeze({ kind: 'aborted' })

/** Run `read` unless `signal` already aborted, and settle on whichever comes first: the read or the abort. */
export async function readBeforeAbort<T>(
  read: () => Promise<T>,
  signal: AbortSignal,
): Promise<DeadlineRead<T>> {
  if (signal.aborted) return ABORTED
  const outcome = Promise.resolve()
    .then(read)
    .then(
      (value): DeadlineRead<T> => ({ kind: 'read', value }),
      (error: unknown): DeadlineRead<T> => ({ kind: 'failed', error }),
    )
  let onAbort: () => void = () => undefined
  const aborted = new Promise<DeadlineRead<T>>(resolve => {
    onAbort = () => resolve(ABORTED)
    signal.addEventListener('abort', onAbort, { once: true })
  })
  try {
    return await Promise.race([outcome, aborted])
  } finally {
    signal.removeEventListener('abort', onAbort)
  }
}

/** The warning text of a read that never produced a value (the read's own error, or the abort). */
export function unreadReasonOf(outcome: Exclude<DeadlineRead<unknown>, { kind: 'read' }>): string {
  switch (outcome.kind) {
    case 'failed':
      return outcome.error instanceof Error ? outcome.error.message : String(outcome.error)
    case 'aborted':
      return 'aborted before the read settled'
    default:
      return assertNever(outcome, 'DeadlineRead')
  }
}
