/**
 * The error answers a browser sign-in got to what it typed: every captured `xhr` / `fetch` exchange whose request
 * body carried a value the driver typed (identifier, password or one-time code, by exact slot equality, the same
 * value flow as `observed-sign-in-operation.ts`) and whose response was an HTTP error from the app's own origins or a
 * registered identity provider. Each is reported with the responder, `origin + pathname`, the status and the
 * provider's own error code(s) and message: the fields of the published JSON error forms by name (`providerWords`), and in
 * any other JSON answer its own short texts, whatever their names (`answerWords`). Never a header, cookie, query or typed
 * value: every vault secret and typed value is redacted out of the provider's words before they leave this module.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { ownAnswerReason, type OwnAnswerReason } from '../egress/gateway-headers.ts'
import type { CapturedExchange } from './credential-provenance.ts'
import { bearerCredentialValue, cookieCredentialValue, isTokenLike } from './credential-values.ts'
import { asRawCallerHeaders } from '../../core/http/header-planes.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { SettledExchanges } from './observed-custody-manifest.ts'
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
export function unansweredSignInMessage(
  request: Pick<SignInUnansweredRequest, 'askedOf' | 'method' | 'url' | 'why'>,
): string {
  const who = request.askedOf === 'app' ? 'The app' : "The app's identity provider"
  const what = `${request.method} ${request.url ?? 'request'}`
  switch (request.why) {
    case 'time_limit':
      return `${who} did not answer ${what} within Kovo's own time limit.`
    case 'connection_refused':
      return `${who} refused the connection for ${what}.`
    case 'connection_reset':
      return `${who} closed the connection before it answered ${what}.`
    case 'unreadable_answer':
      return `${who}'s answer to ${what} was not readable as HTTP.`
    case 'failed':
      return `Kovo got no answer from ${who.replace('The', 'the')} to ${what}.`
    default:
      return assertNever(request.why)
  }
}

/**
 * What became of the password or code Kovo typed, as far as the wire shows it. Only `secret_answered` can be a refusal of the
 * account that Kovo knows of, and only after `nothing_sent` is it known that nobody refused it.
 */
export type TypedSecretAnswer =
  /** The app or its identity provider answered a request that carried the secret as Kovo typed it. */
  | { readonly kind: 'secret_answered' }
  /**
   * One of them answered a request sent since then that may have carried it: a page may send only a digest of the password, or
   * prove that it knows it (SRP), and not every body can be read. `request`: null when Kovo could not read which one.
   */
  | {
      readonly kind: 'unseen'
      readonly request: {
        readonly responder: SignInResponder
        readonly method: string
        readonly url: string | null
        readonly status: number
      } | null
    }
  | { readonly kind: 'nothing_sent' }

/** Whether an answered request sent something Kovo cannot rule out to be made of the secret. */
function mayCarrySecret(exchange: CapturedExchange): boolean {
  const { method, url, status, resourceType, requestBody, requestHeaders } = exchange
  const carries =
    requestBody.kind !== 'empty' ||
    URL.parse(url)?.search !== '' ||
    headerCI(requestHeaders, 'authorization') !== ''
  if (!isReplaySafeReadMethod(method)) return carries
  // A page reads a lot beside its sign-in: only a refused call or page may be one, never a missing file.
  switch (resourceType) {
    case undefined:
    case 'document':
    case 'xhr':
    case 'fetch':
      return carries && (status ?? 0) >= 400
    default:
      return false
  }
}

/**
 * What the app and its identity provider answered to the password or code in `secrets`: a form that sent nothing, or an answer
 * of Kovo's own proxy, refused nobody. `sinceTyped`: the exchanges since the last value was typed.
 */
export async function typedSecretAnswer(input: {
  readonly exchanges: readonly CapturedExchange[]
  readonly sinceTyped: SettledExchanges['sinceTyped']
  readonly account: string
  readonly secrets: readonly string[]
  readonly responderOf: (origin: string) => SignInResponder | null
}): Promise<TypedSecretAnswer> {
  const { exchanges, sinceTyped, account, secrets, responderOf } = input
  const answered = ({ url, status, responseHeaders }: CapturedExchange): boolean =>
    URL.canParse(url) && status !== undefined && ownAnswerReason(url, responseHeaders) === null
  for (const exchange of exchanges.filter(answered)) {
    const { requestBody } = exchange
    const request = await readSignInRequest({
      ...{ id: exchange.url, method: exchange.method, url: new URL(exchange.url) },
      headers: asRawCallerHeaders(exchange.requestHeaders),
      ...{ destination: 'exact', target: 'subresource' },
      // A body that was not read says nothing here, and counts as one that may have carried it below.
      body:
        requestBody.kind === 'text'
          ? { kind: 'bytes', bytes: Buffer.from(requestBody.text) }
          : { kind: requestBody.kind === 'empty' ? 'none' : 'opaque_stream' },
      declaredHeaders: { operator: asRawCallerHeaders({}), lab: [] },
    })
    if (secrets.some(typed => carriesTypedSecret(request, { typed, account })))
      return { kind: 'secret_answered' }
  }
  if (secrets.length === 0) return { kind: 'nothing_sent' }
  const unseen = sinceTyped.exchanges
    .filter(exchange => answered(exchange) && mayCarrySecret(exchange))
    .flatMap(({ method, url, status = 0 }) => {
      const responder = responderOf(new URL(url).origin)
      return responder === null
        ? []
        : [{ responder, method, url: sanitizedOriginPath(url), status }]
    })
  const request = unseen.findLast(({ status }) => status >= 400) ?? unseen.at(-1)
  if (request !== undefined) return { kind: 'unseen', request }
  return sinceTyped.whole ? { kind: 'nothing_sent' } : { kind: 'unseen', request: null }
}

/** The error identifier: `code` of JSON-RPC 2.0 §5.1 and JSON:API, `error` of RFC 6749 §5.2. */
const CODE_KEYS = ['code', 'error'] as const
/**
 * Where the error text is, most descriptive first: `error_description` of RFC 6749 §5.2, `detail` and `title` of
 * RFC 9457 §3.1, `message` of JSON-RPC 2.0 §5.1 and GraphQL. The one vendor name is Clerk's `long_message`: its `message` is
 * only a heading ("Action blocked"), and what to fix stands here.
 */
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

/** The codes and message of a JSON error body, from the named fields alone. */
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

/** The texts of `record`, also those in a list, without the ones a named field already gave. */
function unnamedTexts(record: Record<string, unknown>, named: readonly string[]): string[] {
  return Object.entries(record)
    .filter(([key, value]) => typeof value !== 'string' || !named.includes(key))
    .flatMap(([, value]) => value)
    .filter((value): value is string => typeof value === 'string')
}

/** An error identifier such as `invalid_credentials`: joined words, so no token, id, date, path or address. */
// @syntactic-regex: lexer `isWordCode` — two or more words of ASCII letters joined by an underscore or a hyphen
const isWordCode = (text: string): boolean => /^[A-Za-z]+(?:[_-][A-Za-z]+)+$/.test(text)

/** One line of several words, none of them a token: neither a stack trace, a page nor a credential. */
function isSentence(text: string): boolean {
  const words = text.trim().split(' ')
  if (words.length < 2 || text.includes('\n') || text.trimStart().startsWith('<')) return false
  return words.every(word => {
    const value = bearerCredentialValue(word) ?? cookieCredentialValue(word)
    return value === null || !isTokenLike(value)
  })
}

/**
 * The words of an error answer for a reader, not yet redacted. Beside the named fields, an answer gives its own short
 * texts, whatever their names: the word codes, and for want of a named message its sentences (of its direct child objects
 * when it has none itself).
 */
function answerWords(body: unknown): { codes: string[]; messages: string[] } {
  const { codes, message } = providerWords(body)
  const error = errorObject(body)
  if (error === null) return { codes, messages: [] }
  const own = unnamedTexts(error, [...CODE_KEYS, ...MESSAGE_KEYS])
  const inner = Object.values(error)
    .filter(isRecord)
    .flatMap(child => unnamedTexts(child, CODE_KEYS))
  const sentences = [own, inner]
    .map(texts => texts.filter(isSentence))
    .find(some => some.length > 0)
  return {
    codes: [...new Set([...codes, ...[...own, ...inner].filter(isWordCode)])],
    messages: message === null ? (sentences ?? []) : [message],
  }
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
  // A text that is nothing but a hidden value says nothing.
  const redact = (texts: readonly string[], hidden: readonly string[]): string[] =>
    texts
      .filter(text => !typed.has(text))
      .map(text => withoutSecrets(text, hidden))
      .filter(text => text !== '[redacted]')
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
    const { codes, messages } = answerWords(parseJson(exchange.responseBody))
    const message = redact(messages, [...input.secrets, ...typed]).join('; ') || null
    // Only a whole code can be a typed value: the username `user` stands in `user_not_found` by chance.
    out.push({ responder, ...asked, codes: redact(codes, input.secrets), message })
  }
  return out
}
