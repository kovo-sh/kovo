/**
 * The error answers a browser sign-in got to what it typed: every captured `xhr` / `fetch` exchange whose request
 * body carried a value the driver typed (identifier, password or one-time code, by exact slot equality, the same
 * value flow as `observed-sign-in-operation.ts`) and whose response was an HTTP error from the app's own origins or a
 * registered identity provider. Each is reported with the responder, `origin + pathname`, the status and the
 * provider's own error code(s) and message: the fields of the published JSON error forms by name (`providerWords`), and in
 * any other JSON answer its own short texts, whatever their names (`appWords`). Never a header, cookie or query, and no
 * secret or typed value: `hideValues` takes them out of every text that comes from the app.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { ownAnswerReason } from '../egress/gateway-headers.ts'
import { comparableAddress } from './account-address.ts'
import type { CapturedExchange } from './credential-provenance.ts'
import { bearerCredentialValue, cookieCredentialValue, isTokenLike } from './credential-values.ts'
import { asRawCallerHeaders } from '../../core/http/header-planes.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { SettledExchanges } from './observed-custody-manifest.ts'
import { requestBodySlots, type SignInOperationResult } from './observed-sign-in-operation.ts'
import type {
  SignInErrorResponse,
  SignInResponder,
  SignInResponderError,
  SignInUnansweredRequest,
  TypedSecretAnswer,
} from './sign-in-seen.ts'
import {
  carriesTypedSecret,
  readSignInRequest,
  type SignInRequest,
} from './sign-in-write-surface.ts'
import { searchSecrets } from '../egress/secret-search.ts'
import { sanitizedOriginPath } from './session-liveness-refusal.ts'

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

/** Whether somebody but Kovo's own proxy answered. */
export const isAnswered = ({
  url,
  status,
  responseHeaders,
}: Pick<CapturedExchange, 'url' | 'status' | 'responseHeaders'>): boolean =>
  URL.canParse(url) && status !== undefined && ownAnswerReason(url, responseHeaders) === null

/** What a captured request carried. A body that was not read says nothing. */
export const requestOf = ({
  method,
  url,
  requestHeaders,
  requestBody,
}: CapturedExchange): Promise<SignInRequest> =>
  readSignInRequest({
    ...{ id: url, method, url: new URL(url), destination: 'exact', target: 'subresource' },
    ...{ sentBy: 'unknown', headers: asRawCallerHeaders(requestHeaders) },
    body:
      requestBody.kind === 'text'
        ? { kind: 'bytes', bytes: Buffer.from(requestBody.text) }
        : { kind: requestBody.kind === 'empty' ? 'none' : 'opaque_stream' },
    declaredHeaders: { operator: asRawCallerHeaders({}), lab: [] },
  })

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
  for (const exchange of exchanges.filter(isAnswered)) {
    // A body that was not read counts as one that may have carried it below.
    const request = await requestOf(exchange)
    if (secrets.some(typed => carriesTypedSecret(request, { typed, account })))
      return { kind: 'secret_answered' }
  }
  if (secrets.length === 0) return { kind: 'nothing_sent' }
  const { everywhere } = hiddenValues(secrets, [account])
  const unseen = sinceTyped.exchanges
    .filter(exchange => isAnswered(exchange) && mayCarrySecret(exchange))
    .flatMap(({ method, url, status = 0 }) => {
      const responder = responderOf(new URL(url).origin)
      return responder === null
        ? []
        : [{ responder, method, url: shownAddress(url, everywhere), status }]
    })
  const request = unseen.findLast(({ status }) => status >= 400) ?? unseen.at(-1)
  if (request !== undefined) return { kind: 'unseen', request }
  return sinceTyped.whole ? { kind: 'nothing_sent' } : { kind: 'unseen', request: null }
}

/** Whether the last answered request that carried one of `secrets` carried the name of `account` too. */
export async function secretWentWithAccount(
  exchanges: readonly CapturedExchange[],
  secrets: readonly string[],
  account: string,
): Promise<boolean> {
  for (const exchange of exchanges.filter(isAnswered).toReversed()) {
    const request = await requestOf(exchange)
    if (!secrets.some(typed => carriesTypedSecret(request, { typed, account }))) continue
    return [...request.carried].map(comparableAddress).includes(comparableAddress(account))
  }
  return false
}

/** What no text of a sign-in may show. */
export interface HiddenValues {
  /** Secrets, and typed values such as an address or a mailed code: hidden wherever they stand. */
  readonly everywhere: readonly string[]
  /** A typed name such as `user` also stands in other words (`user_not_found`) by chance: hidden as a word of its own. */
  readonly asWords: readonly string[]
}

// @syntactic-regex: lexer `isName` — letters, underscores and hyphens alone
const isName = (value: string): boolean => /^[\p{L}_-]+$/u.test(value)

/** What to hide of a sign-in that held `secrets` and typed `typed`. */
export function hiddenValues(secrets: readonly string[], typed: readonly string[]): HiddenValues {
  const plain = typed.filter(value => value !== '' && !secrets.includes(value))
  const everywhere = [...secrets, ...plain.filter(value => !isName(value))]
    .filter(value => value !== '')
    // An app may repeat an address in lower case, or in a path.
    .flatMap(value => [value, encodeURIComponent(value.toWellFormed())])
    .concat(plain.filter(value => !isName(value)).map(value => value.toLowerCase()))
  // The longest first: a value inside another one must not leave the rest of it behind.
  const longest = [...new Set(everywhere)].sort((a, b) => b.length - a.length)
  return { everywhere: longest, asWords: plain.filter(isName) }
}

/** Of an answer to a request that carried nothing of a sign-in; whoever shows it redacts the session's own secrets. */
export const NOTHING_TYPED: HiddenValues = { everywhere: [], asWords: [] }

/** `text` without the hidden values: the one place that decides what of an app's text is shown. */
export function hideValues(
  text: string,
  everywhere: HiddenValues['everywhere'],
  asWords: HiddenValues['asWords'],
): string {
  const hidden = '[redacted]'
  const out = everywhere
    .filter(value => value !== '')
    .reduce((said, value) => said.replaceAll(value, hidden), text)
  if (asWords.length === 0) return out
  const names = new Set(asWords.map(name => name.toLowerCase()))
  // @syntactic-regex: lexer `hideValues` — a run of letters, digits, underscores and hyphens is one word
  return out.replace(/[\p{L}\p{N}_-]+/gu, word => (names.has(word.toLowerCase()) ? hidden : word))
}

/** `origin + pathname` of `raw` without the hidden values; null when it is no http(s) URL. */
export function shownAddress(raw: string, everywhere: HiddenValues['everywhere']): string | null {
  const address = sanitizedOriginPath(raw)
  if (address === null) return null
  const { origin } = new URL(raw)
  return origin + shownPath(address.slice(origin.length), everywhere)
}

/** `path` without the hidden values. One that still holds a value, written with escapes, is not shown at all. */
export function shownPath(path: string, everywhere: HiddenValues['everywhere']): string {
  const shown = hideValues(path, everywhere, [])
  const left = searchSecrets('', new Map(), { kind: 'texts', texts: [shown] }, everywhere)
  return left === 'clean' ? shown : '/[redacted]'
}

/** Tell the log which request signed the account in, or why none is known, and by what the sign-in was proven. */
export function logDerivedSignIn(
  signIn: SignInOperationResult,
  about: { readonly persona: string; readonly provedBy: string } & Pick<HiddenValues, 'everywhere'>,
): void {
  const { persona, provedBy, everywhere } = about
  const said =
    signIn.kind === 'ok'
      ? { target: { ...signIn.target, path: shownPath(signIn.target.path, everywhere) } }
      : { refused: signIn.reason }
  console.info(
    JSON.stringify({ type: 'auth.sign_in_operation.derived', persona, provedBy, ...said }),
  )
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

function parseJson(text: string | undefined): unknown {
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
function providerWords(body: unknown): { codes: string[]; message: string | null } {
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

/** What an error answer says to a reader, on one line each and without hidden values. */
export interface AppWords {
  readonly codes: string[]
  readonly message: string | null
}

/**
 * The words of an error answer. Beside the named fields, a JSON answer gives its own short texts, whatever their names: the
 * word codes, and for want of a named message its sentences (of its direct child objects when it has none itself).
 */
export function appWords(text: string | undefined, hidden: HiddenValues): AppWords {
  // A text that is nothing but a hidden value says nothing.
  const shown = (texts: readonly string[]): string[] =>
    texts
      .map(said => hideValues(said, hidden.everywhere, hidden.asWords))
      // It reaches a terminal: no control character of the app's does.
      // @syntactic-regex: wire-grammar Unicode General_Category Cc and White_Space — folded to one space
      .map(said => said.replace(/[\s\p{Cc}]+/gu, ' ').trim())
      .filter(said => said !== '' && said !== '[redacted]')
  const body = parseJson(text)
  const { codes, message } = providerWords(body)
  const error = errorObject(body)
  if (error === null) return { codes: [], message: null }
  const own = unnamedTexts(error, [...CODE_KEYS, ...MESSAGE_KEYS])
  const inner = Object.values(error)
    .filter(isRecord)
    .flatMap(child => unnamedTexts(child, CODE_KEYS))
  const sentences = [own, inner]
    .map(texts => texts.filter(isSentence))
    .find(some => some.length > 0)
  return {
    codes: shown([...new Set([...codes, ...[...own, ...inner].filter(isWordCode)])]),
    message: shown(message === null ? (sentences ?? []) : [message]).join('; ') || null,
  }
}

/** What an error answer said, as a quote after `lead`; '' when it said nothing. */
export function quotedWords(
  lead: string,
  { codes, message }: Pick<SignInResponderError, 'codes' | 'message'>,
): string {
  const said = [codes.join(', '), message ?? ''].filter(words => words !== '')
  return said.length === 0 ? '' : `${lead}"${said.join(': ')}"`
}

/** An answer of `responder` as Kovo shows it. Only an error answer has words. */
export function answerShown(
  exchange: CapturedExchange,
  responder: SignInResponder,
  hidden: HiddenValues,
): SignInErrorResponse {
  const { method, status = 0 } = exchange
  const asked = { method, url: shownAddress(exchange.url, hidden.everywhere), status }
  const why = ownAnswerReason(exchange.url, exchange.responseHeaders)
  if (why !== null) return { responder: 'kovo_proxy', askedOf: responder, ...asked, why }
  const words = appWords(status < 400 ? undefined : exchange.responseBody, hidden)
  return { responder, ...asked, ...words }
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
  const hidden = hiddenValues(input.secrets, input.typed)
  const out: SignInErrorResponse[] = []
  for (const exchange of input.exchanges) {
    if (exchange.status === undefined || exchange.status < 400) continue
    if (!URL.canParse(exchange.url)) continue
    const responder = input.responderOf(new URL(exchange.url).origin)
    if (responder === null) continue
    if (!requestBodySlots(exchange).some(([, value]) => typed.has(value))) continue
    out.push(answerShown(exchange, responder, hidden))
  }
  return out
}
