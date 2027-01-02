/**
 * The body of a non-2xx provider reply. A socket reset or timeout while reading it is a fact of its own, never an empty
 * body: an empty 400 is a fatal request rejection, while an unread one may have carried `context_length_exceeded`.
 */
import {
  classifyUntypedProviderError,
  failureFromKind,
  KOVO_PROVIDER_FAILURE_MESSAGES,
  type FailureContext,
  type ProviderFailureError,
} from './provider-core-errors.ts'

export type ProviderErrorBody =
  | { readonly kind: 'read'; readonly text: string }
  | { readonly kind: 'unreadable'; readonly cause: Error }

export async function readProviderErrorBody(response: Response): Promise<ProviderErrorBody> {
  try {
    return { kind: 'read', text: await response.text() }
  } catch (error) {
    return {
      kind: 'unreadable',
      cause: error instanceof Error ? error : new Error(String(error)),
    }
  }
}

/**
 * The retryable failure of an error reply whose unread body decides what the status means (400: prompt overflow or
 * schema rejection; 429: quota or rate limit), or `null` when the status alone types it. A 429 keeps its status and
 * `Retry-After`, so the profile is still throttled; a 400 carries none, since a typed 400 is fatal to the turn.
 */
export function unreadableErrorBodyFailure(
  status: number,
  cause: Error,
  ctx: Omit<FailureContext, 'cause'>,
): ProviderFailureError | null {
  if (status !== 400 && status !== 429) return null
  const context: FailureContext = { ...ctx, cause }
  const kind = classifyUntypedProviderError(cause, cause.message, context)?.kind ?? 'stream_drop'
  return failureFromKind(
    kind,
    KOVO_PROVIDER_FAILURE_MESSAGES.streamDropped,
    context,
    status === 429
      ? { status, ...(ctx.retryAfterMs !== undefined ? { retryAfterMs: ctx.retryAfterMs } : {}) }
      : {},
  )
}
