/**
 * The error answers a browser sign-in got to what it typed: every captured `xhr` / `fetch` exchange whose request
 * body carried a value the driver typed (identifier, password or one-time code, by exact slot equality, the same
 * value flow as `observed-sign-in-operation.ts`) and whose response was an HTTP error from the app's own origins or a
 * registered identity provider. Each is reported with the responder, `origin + pathname`, the status and the
 * provider's own error code(s) and message, read from the standard JSON error envelopes (OAuth 2.0 RFC 6749 §5.2
 * `error` / `error_description`, RFC 9457 problem details `title` / `detail`, `errors[]` arrays, `{ error: {…} }`
 * objects and flat `{ code, message }`). Never a header, cookie, query or typed value: every vault secret is redacted
 * out of the provider's words before they leave this module.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { ownAnswerReason, type OwnAnswerReason } from '../egress/gateway-headers.ts'
import type { CapturedExchange } from './credential-provenance.ts'
import { asRawCallerHeaders } from '../../core/http/header-planes.ts'
import { requestBodySlots } from './observed-sign-in-operation.ts'
import { carriesTypedSecret, readSignInRequest } from './sign-in-write-surface.ts'
import { sanitizedOriginPath } from './session-liveness-refusal.ts'

/** Who answered: one of the persona's own app origins, or a registered lab sign-in identity provider. */
export type SignInResponder = 'app' | 'identity_provider'

/** An error answer of the app or its identity provider, or one Kovo's own proxy made because neither gave any. */
export type SignInErrorResponse = SignInResponderError | SignInUnansweredRequest

interface SignInResponderError {
  readonly responder: SignInResponder
  readonly method: string
  /** `origin + pathname` of the request; null when it was not an http(s) URL. */
  readonly url: string | null
  readonly status: number
  /** The provider's error identifiers (envelope `code` / `kind` / `error` / `reason`), in body order, distinct. */
  readonly codes: readonly string[]
  /** The provider's human-readable error message; null when the body carries none (or is not JSON). */
  readonly message: string | null
}

/** Kovo's egress proxy got no answer to the request and wrote its own error page: nothing was refused. */
export interface SignInUnansweredRequest {
  readonly responder: 'kovo_proxy'
  /** Whose answer it waited for. */
  readonly askedOf: SignInResponder
  readonly method: string
  /** `origin + pathname` of the request; null when it was not an http(s) URL. */
  readonly url: string | null
  /** The status of the proxy's own page. */
  readonly status: number
  readonly why: OwnAnswerReason
}

/** The request the sign-in stopped on when it got no answer at all: its last error answer is Kovo's own proxy's. */
export function unansweredSignInRequest(
  answers: readonly SignInErrorResponse[],
): SignInUnansweredRequest | null {
  const last = answers.at(-1)
  return last?.responder === 'kovo_proxy' ? last : null
}

/** Why a sign-in failed whose request got no answer: never a refusal of the credentials. */
export function unansweredSignInMessage(request: SignInUnansweredRequest): string {
  const who = request.askedOf === 'app' ? 'The app' : "The app's identity provider"
  const what = `${request.method} ${request.url ?? 'request'}`
  switch (request.why) {
    case 'time_limit':
      return `${who} did not answer ${what} within Kovo's own time limit.`
    case 'connection_refused':
      return `${who} refused the connection for ${what}.`
    case 'connection_reset':
      return `${who} closed the connection before it answered ${what}.`
    case 'failed':
      return `Kovo got no answer from ${who.replace('The', 'the')} to ${what}.`
    default:
      return assertNever(request.why)
  }
}

/**
 * Whether the app or its identity provider answered a request that carried one of `secrets`, the password or code Kovo typed.
 * Only then can an account have been refused: a form that sent nothing, or an answer of Kovo's own proxy, refused nobody.
 */
export async function answeredTypedSecret(
  exchanges: readonly CapturedExchange[],
  account: string,
  secrets: readonly string[],
): Promise<boolean> {
  for (const exchange of exchanges) {
    const { status, requestBody, requestHeaders } = exchange
    const url = URL.parse(exchange.url)
    if (url === null || status === undefined) continue
    if (ownAnswerReason(exchange.url, exchange.responseHeaders) !== null) continue
    const headers = asRawCallerHeaders(requestHeaders)
    const bytes = requestBody.kind === 'text' ? Buffer.from(requestBody.text) : null
    const request = await readSignInRequest({
      ...{ id: exchange.url, method: exchange.method, url, headers },
      ...{ destination: 'exact', target: 'subresource' },
      body: bytes === null ? { kind: 'none' } : { kind: 'bytes', bytes },
      declaredHeaders: { operator: asRawCallerHeaders({}), lab: [] },
    })
    if (secrets.some(typed => carriesTypedSecret(request, { typed, account }))) return true
  }
  return false
}

/** Identifier keys of a JSON error object (and of its direct child objects, e.g. `meta` / `extensions`). */
const CODE_KEYS = ['code', 'kind', 'error', 'reason'] as const
/** Message keys of a JSON error object, most descriptive first. */
const MESSAGE_KEYS = ['long_message', 'error_description', 'detail', 'message', 'title'] as const

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

/** The error object of a JSON error body: the first of `errors[]`, a nested `error` object, else the body itself. */
function errorObject(body: unknown): Record<string, unknown> | null {
  if (!isRecord(body)) return null
  const errors = body.errors
  if (Array.isArray(errors) && isRecord(errors[0])) return errors[0]
  return isRecord(body.error) ? body.error : body
}

export function parseJson(text: string | undefined): unknown {
  const trimmed = text?.trimStart() ?? ''
  if (trimmed[0] !== '{' && trimmed[0] !== '[') return undefined
  try {
    return JSON.parse(trimmed)
  } catch {
    return undefined // a truncated or malformed error body: the status alone is still reported
  }
}

function identifiersOf(record: Record<string, unknown>): string[] {
  return CODE_KEYS.flatMap(key => {
    const value = record[key]
    return typeof value === 'string' && value
      ? [value]
      : typeof value === 'number' && Number.isInteger(value)
        ? [String(value)]
        : []
  })
}

export function providerWords(body: unknown): { codes: string[]; message: string | null } {
  const error = errorObject(body)
  if (error === null) return { codes: [], message: null }
  const nested = Object.values(error).filter(isRecord)
  const codes = [...new Set([...identifiersOf(error), ...nested.flatMap(identifiersOf)])]
  const message = MESSAGE_KEYS.map(key => error[key]).find(
    (value): value is string => typeof value === 'string' && value.length > 0,
  )
  return { codes, message: message ?? null }
}

/** The app's or provider's words with every one of `secrets` redacted. */
export function withoutSecrets(text: string, secrets: readonly string[]): string {
  return secrets
    .filter(secret => secret.length > 0)
    .reduce((out, secret) => out.replaceAll(secret, '[redacted]'), text)
}

/**
 * The HTTP error answers (status >= 400) to requests that carried a typed sign-in value, in wire order. `responderOf`
 * names the app or identity-provider owner of a request origin, or null for any other origin (never reported).
 */
export function signInErrorResponses(input: {
  readonly exchanges: readonly CapturedExchange[]
  readonly typed: readonly string[]
  readonly responderOf: (origin: string) => SignInResponder | null
  readonly secrets: readonly string[]
}): SignInErrorResponse[] {
  const typed = new Set(input.typed.filter(value => value.length > 0))
  const redact = (text: string): string => withoutSecrets(text, input.secrets)
  const out: SignInErrorResponse[] = []
  for (const exchange of input.exchanges) {
    if (exchange.status === undefined || exchange.status < 400) continue
    if (!URL.canParse(exchange.url)) continue
    const responder = input.responderOf(new URL(exchange.url).origin)
    if (responder === null) continue
    if (!requestBodySlots(exchange).some(([, value]) => typed.has(value))) continue
    const { method, status } = exchange
    const asked = { method, url: sanitizedOriginPath(exchange.url), status }
    const why = ownAnswerReason(exchange.url, exchange.responseHeaders)
    if (why !== null) {
      out.push({ responder: 'kovo_proxy', askedOf: responder, ...asked, why })
      continue
    }
    const words = providerWords(parseJson(exchange.responseBody))
    out.push({
      responder,
      ...asked,
      codes: words.codes.map(redact),
      message: words.message === null ? null : redact(words.message),
    })
  }
  return out
}
