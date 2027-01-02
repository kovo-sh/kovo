/**
 * Why a credential request has no answer Kovo can use, when the reason is outside Kovo's code. What is none of these (a bug, a
 * tripped kill switch, an abort of the caller) is thrown on.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { err, ok, type Result } from '../../core/fx/result.ts'
import { ContentDecodeError } from '../egress/gateway-headers.ts'
import { EgressDeniedError, type EgressDenyCode } from '../egress/gateway-types.ts'
import { wireFailureOf } from '../egress/wire-stream.ts'
import { PersonaAuthError } from './persona-auth-types.ts'

/** The lookup of the host failed, or no connection came to stand: nothing was sent. */
export type NotConnected = { readonly kind: 'not_connected'; readonly message: string }
/** Kovo's own policy did not let the request out. */
export type RefusedByPolicy = { readonly kind: 'refused_by_policy'; readonly message: string }
/** The request was sent, or perhaps sent, and no whole answer came. */
type CutOff = { readonly kind: 'cut_off'; readonly message: string }
/** Somebody answered, with what Kovo cannot read: no HTTP, an odd status, a broken or unknown coding, or too much. */
type UnreadableAnswer = { readonly kind: 'unreadable_answer'; readonly message: string }

export type CredentialUnanswered = NotConnected | CutOff | RefusedByPolicy | UnreadableAnswer

type UnansweredKind = CredentialUnanswered['kind']

/** What a refusal of the egress gateway says of the request; null: Kovo itself stopped it, which is no answer to anybody. */
function kindOfDenial(code: EgressDenyCode): UnansweredKind | null {
  switch (code) {
    case 'dns_failed':
    case 'dns_empty':
    case 'lab_not_running':
      return 'not_connected'
    case 'invalid_url':
    case 'scheme_blocked':
    case 'userinfo_blocked':
    case 'host_denied':
    case 'scope_denied':
    case 'metadata_blocked':
    case 'private_ip_blocked':
    case 'public_ip_blocked':
    case 'loopback_blocked':
    case 'redirect_blocked':
    case 'redirect_limit':
    case 'proxy_connect_denied':
    case 'proxy_auth_required':
      return 'refused_by_policy'
    case 'response_too_large':
      return 'unreadable_answer'
    case 'tunnel_lifetime_exceeded':
      return 'cut_off'
    case 'kill_switch_active':
      return null
    default:
      return assertNever(code)
  }
}

/** What the gateway noted on the error where it happened. */
function kindOfStamp(error: Error): UnansweredKind | null {
  const stamp = wireFailureOf(error)
  switch (stamp) {
    case 'tls_failed':
      return 'not_connected'
    case 'connect_timeout':
    case 'headers_timeout':
    case 'body_timeout':
    case 'body_cut':
      return 'cut_off'
    case 'unreadable_body':
    case 'unusable_status':
      return 'unreadable_answer'
    case 'deadline_abort':
    case 'h2_unavailable':
    case 'h2_stream_closed_before_headers':
    case null:
      return null
    default:
      return assertNever(stamp)
  }
}

/** The network error that Node (or `fetch`, in its `cause`) states by its code. */
function kindOfNetworkError(error: unknown): UnansweredKind | null {
  if (!(error instanceof Error)) return null
  // Node tried every address of the host, and none took the connection.
  if (error instanceof AggregateError) return kindOfNetworkError(error.errors[0])
  const { code, syscall } = error as NodeJS.ErrnoException
  // The HTTP parser of Node, and the one of its `fetch`.
  if (code?.startsWith('HPE_') || error.name === 'HTTPParserError') return 'unreadable_answer'
  switch (code) {
    case 'ECONNREFUSED':
    case 'ENOTFOUND':
    case 'EAI_AGAIN':
    case 'UND_ERR_CONNECT_TIMEOUT':
      return 'not_connected'
    case 'EHOSTUNREACH':
    case 'ENETUNREACH':
    case 'ETIMEDOUT':
      return syscall === 'connect' ? 'not_connected' : 'cut_off'
    case 'ECONNRESET':
    case 'ECONNABORTED':
    case 'EPIPE':
    case 'UND_ERR_SOCKET':
    case 'UND_ERR_HEADERS_TIMEOUT':
    case 'UND_ERR_BODY_TIMEOUT':
      return 'cut_off'
    default:
      return error.name === 'TimeoutError' ? 'cut_off' : kindOfNetworkError(error.cause)
  }
}

function kindOf(error: Error): UnansweredKind | null {
  if (error instanceof EgressDeniedError) return kindOfDenial(error.code)
  // A sign-in inside a lab fork: its egress refuses what the fork does not serve.
  if (error instanceof PersonaAuthError)
    return error.code === 'ORIGIN_REFUSED' ? 'refused_by_policy' : null
  if (error instanceof ContentDecodeError) return 'unreadable_answer'
  return kindOfStamp(error) ?? kindOfNetworkError(error)
}

/** `error` as the failure it is; anything else is thrown on. The caller has looked for a stopped run before. */
export function unansweredOf(error: unknown): CredentialUnanswered {
  const kind = error instanceof Error ? kindOf(error) : null
  if (kind === null) throw error
  const { message } = error as Error
  // Node gives the error of several refused addresses no message.
  return { kind, message: message || String((error as NodeJS.ErrnoException).code) }
}

/** The body of an answer whose headers came. What ends it on the network has cut it off, whatever its code. */
export async function readAnswer<T>(
  read: () => Promise<T>,
): Promise<Result<T, CredentialUnanswered>> {
  try {
    return ok(await read())
  } catch (error) {
    const failure = unansweredOf(error)
    return err(failure.kind === 'not_connected' ? { ...failure, kind: 'cut_off' } : failure)
  }
}

/** For a sign-in that has no page to name a failure with yet: the error its caller reads. */
export function credentialTargetError(why: NotConnected | RefusedByPolicy): PersonaAuthError {
  switch (why.kind) {
    case 'not_connected':
      return new PersonaAuthError('AUTH_FAILED', why.message)
    case 'refused_by_policy':
      return new PersonaAuthError('ORIGIN_REFUSED', why.message)
    default:
      return assertNever(why)
  }
}
