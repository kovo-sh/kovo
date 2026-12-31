/** `classifyProviderFailure`: the single classifier of what went wrong with one provider attempt. */
import { knownRefusal } from '../../../domain.ts'
import { EgressDeniedError } from '../../boundary/egress/gateway.ts'
import { assertNever } from '../../run-status.ts'
import {
  BudgetExceededError,
  ProviderFailureError,
  ProviderRequestMutationError,
  QuotaExhaustedError,
  classifyUntypedProviderError,
  failureFromHttpStatus,
  withProviderFailureContext,
  type FailureContext,
} from './provider-core-errors.ts'
import { StreamFault } from './provider-stream-inbound.ts'

/**
 * The failure behind an HTTP status whose meaning a provider Kovo knows by name documents, in words that name it.
 * `null`: the status means what it means everywhere.
 */
export function knownProviderFailure(
  endpoint: string,
  status: number,
): ProviderFailureError | null {
  const refusal = knownRefusal(endpoint, status)
  if (refusal === null) return null
  const { means, says } = refusal
  switch (means) {
    case 'refused_key':
      return new ProviderFailureError(says, { kind: 'auth', status })
    case 'no_money':
      return new QuotaExhaustedError(says)
    case 'no_model':
      return new ProviderFailureError(says, {
        kind: 'server',
        status,
        retryable: false,
        hard: true,
      })
    case 'not_in_region':
      return new ProviderFailureError(says, { kind: 'no_allowed_host', status })
    default:
      return assertNever(means, 'KnownRefusal')
  }
}

/**
 * Single authoritative provider failure classifier across `makeFetch`, `providerPool`,
 * `exec-dispatch`, `exec-worker-runner`, and `approval-judge`.
 */
export function classifyProviderFailure(
  error: unknown,
  opts: {
    status?: number
    retryAfterMs?: number
    emitted?: boolean
    profileId?: string
    body?: string
  } = {},
): ProviderFailureError | null {
  const emitted = Boolean(opts.emitted)
  const profileId = opts.profileId
  if (error instanceof ProviderFailureError) {
    return withProviderFailureContext(error, {
      ...(opts.emitted !== undefined ? { emitted: opts.emitted } : {}),
      ...(profileId !== undefined ? { profileId } : {}),
    })
  }
  if (
    error &&
    typeof error === 'object' &&
    'providerFailure' in error &&
    (error as { providerFailure?: unknown }).providerFailure instanceof ProviderFailureError
  ) {
    return withProviderFailureContext(
      (error as { providerFailure: ProviderFailureError }).providerFailure,
      {
        ...(opts.emitted !== undefined ? { emitted: opts.emitted } : {}),
        ...(profileId !== undefined ? { profileId } : {}),
      },
    )
  }
  if (
    error instanceof BudgetExceededError ||
    error instanceof EgressDeniedError ||
    error instanceof ProviderRequestMutationError ||
    error instanceof StreamFault
  ) {
    return null
  }

  const rawMessage = error instanceof Error ? error.message : typeof error === 'string' ? error : ''
  const msg = rawMessage.trim()
  const status = opts.status
  const retryAfterMs = opts.retryAfterMs
  const cause = error instanceof Error ? error : undefined

  const ctx: FailureContext = { emitted, profileId, cause, retryAfterMs }
  if (status !== undefined) return failureFromHttpStatus(status, opts.body, msg, ctx)
  return classifyUntypedProviderError(error, msg, ctx)
}
