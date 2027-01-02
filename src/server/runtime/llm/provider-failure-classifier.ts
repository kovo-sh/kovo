/** `classifyProviderFailure`: the single classifier of what went wrong with one provider attempt. */
import { knownRefusal } from '../../../domain.ts'
import { EgressDeniedError, type EgressDenyCode } from '../../boundary/egress/gateway.ts'
import { assertNever } from '../../run-status.ts'
import {
  BudgetExceededError,
  ProviderFailureError,
  classifyUntypedProviderError,
  failureFromHttpStatus,
  failureFromKind,
  withProviderFailureContext,
  type FailureContext,
} from './provider-core-errors.ts'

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
      return new ProviderFailureError(says, { kind: 'quota', status: 402 })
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
 * The provider's part in a refusal of our own gateway. Only a name lookup that failed has one: nobody reached the provider,
 * as with a connection it refused. Every other code is our policy's own no (`null`), and so is a host without an address.
 */
function failureOfRefusal(
  code: EgressDenyCode,
  reason: string,
  ctx: FailureContext,
): ProviderFailureError | null {
  switch (code) {
    case 'dns_failed':
      return failureFromKind('server', reason, ctx)
    case 'invalid_url':
    case 'scheme_blocked':
    case 'userinfo_blocked':
    case 'host_denied':
    case 'scope_denied':
    case 'dns_empty':
    case 'metadata_blocked':
    case 'private_ip_blocked':
    case 'public_ip_blocked':
    case 'loopback_blocked':
    case 'lab_not_running':
    case 'redirect_blocked':
    case 'redirect_limit':
    case 'response_too_large':
    case 'proxy_connect_denied':
    case 'proxy_auth_required':
    case 'kill_switch_active':
    case 'tunnel_lifetime_exceeded':
      return null
    default:
      return assertNever(code, 'EgressDenyCode')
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
  if (error instanceof BudgetExceededError) return null

  const rawMessage = error instanceof Error ? error.message : typeof error === 'string' ? error : ''
  const msg = rawMessage.trim()
  const status = opts.status
  const retryAfterMs = opts.retryAfterMs
  const cause = error instanceof Error ? error : undefined

  const ctx: FailureContext = {
    emitted,
    ...(profileId !== undefined ? { profileId } : {}),
    ...(cause !== undefined ? { cause } : {}),
    ...(retryAfterMs !== undefined ? { retryAfterMs } : {}),
  }
  if (error instanceof EgressDeniedError) return failureOfRefusal(error.code, msg, ctx)
  if (status !== undefined) return failureFromHttpStatus(status, opts.body, msg, ctx)
  return classifyUntypedProviderError(error, msg, ctx)
}
