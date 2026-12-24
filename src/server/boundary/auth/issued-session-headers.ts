/**
 * Candidate session headers a sign-in handed out, found by value flow alone (no header-name list): a request header the
 * signed-in page sends to the app is a candidate when its value was issued by the response to the sign-in itself (a
 * response header, or a JSON leaf of the body) and no signed-out request carried it. Value flow cannot tell a session
 * token from a project id the sign-in also returned, and neither can a name or the look of a value, so nothing is judged
 * here: a candidate is no credential until the app's own answers prove it (`issued-session-header-proof.ts`).
 *
 * `Cookie` and `Authorization: Bearer` keep their own custody paths (the jar, `session-wire-truth.ts`), a value issued
 * by `Set-Cookie` alone is the jar's, and RFC / Fetch request framing (`isRfcShapingHeader`) is no app's credential. A
 * tenant or role selector is a candidate like any other name; if one were ever proven, the kernel's never-credential
 * deny-set (`NON_CREDENTIAL_SHAPING_HEADERS`) still reads it as request shaping.
 */
import {
  bearerToken68,
  credentialBareForms,
  credentialRemainder,
} from '../../core/http/auth-credentials.ts'
import { isRfcShapingHeader } from '../../core/http/credential-headers.ts'
import { hasFieldValueCtl, isHttpToken } from '../../core/http/field-syntax.ts'
import { isHttp2xxStatus } from '../../core/http/next-flight.ts'
import {
  parseWireJsonText,
  readSpelledLeaf,
  spelledJsonReading,
} from '../../core/json/wire-json.ts'
import { decodeCanonicalText } from './auth-credential-codec.ts'
import type { CapturedExchange } from './credential-provenance.ts'
import { requestBodySlots } from './observed-sign-in-operation.ts'

/** One origin's unproven candidates and where to prove them. */
export interface SessionHeaderCandidates {
  /** The last value the page sent per header name. */
  readonly headers: ReadonlyMap<string, string>
  /** URLs of the signed-in `GET`s that carried a candidate and were answered `2xx`, in page order. */
  readonly witnesses: readonly string[]
}

const headerKey = (name: string, value: string): string => `${name.toLowerCase()}\0${value}`

/** Where a JSON value sits: `container[key]`, and where that container sits itself. */
export interface JsonPlace {
  readonly container: Readonly<Record<string, unknown>> | readonly unknown[]
  readonly key: string
  readonly parent: JsonPlace | null
}

export interface JsonLeaf {
  readonly value: string
  /** Null for a document that is one bare scalar. */
  readonly place: JsonPlace | null
}

/**
 * The string and number leaves of a JSON body as they crossed the wire; none when it is not one unambiguous JSON
 * document (the response headers are then the only issue sites). Iterative: a target controls the nesting.
 */
export function jsonLeaves(body: string | undefined): JsonLeaf[] {
  const document = body === undefined ? null : parseWireJsonText(body)
  if (document?.kind !== 'unique') return []
  const out: JsonLeaf[] = []
  const open: Array<{ value: unknown; place: JsonPlace | null }> = [
    { value: spelledJsonReading(document), place: null },
  ]
  for (let next = open.pop(); next !== undefined; next = open.pop()) {
    const { value, place } = next
    const leaf = typeof value === 'string' ? readSpelledLeaf(value) : null
    if (leaf !== null) out.push({ value: leaf.spelling.trim(), place })
    else if (value !== null && typeof value === 'object') {
      const container = value as JsonPlace['container']
      for (const [key, nested] of Object.entries(container))
        open.push({ value: nested, place: { container, key, parent: place } })
    }
  }
  return out
}

/**
 * Add every response header value and scalar JSON body leaf of a sign-in response to `issued`, each also without its auth
 * scheme: an app that answers `"Bearer abc"` may read `abc` from a header of its own.
 */
function recordIssued(issued: Set<string>, exchange: CapturedExchange): void {
  const issue = (value: string): void => {
    issued.add(value)
    const remainder = credentialRemainder(value)
    if (remainder !== null) issued.add(remainder)
  }
  for (const [name, raw] of Object.entries(exchange.responseHeaders)) {
    if (name.toLowerCase() === 'set-cookie') continue
    for (const value of typeof raw === 'string' ? raw.split('\n') : raw) issue(value.trim())
  }
  for (const { value } of jsonLeaves(exchange.responseBody)) issue(value)
}

/** What RFC 7617 packs into one `token68`: the user-id before the first `:` and the password after it; or nothing. */
function packedPair(value: string): readonly [userId: string, password: string] | null {
  const packed = credentialRemainder(value) ?? value
  const text = decodeCanonicalText(packed, 'base64') ?? decodeCanonicalText(packed, 'base64url')
  if (text === null) return null
  const colon = text.indexOf(':')
  return colon < 0 ? null : [text.slice(0, colon), text.slice(colon + 1)]
}

/**
 * Every value `value` may stand for on the wire: itself, what follows an auth scheme (RFC 9110 §11.4), and what a
 * `Basic` pair packs (RFC 7617), whatever the scheme or the header. They are only ever compared for equality with a
 * value an answer gave, so a form that is no such thing matches nothing.
 */
export function carriedForms(value: string): string[] {
  return [value, ...credentialBareForms(value), ...(packedPair(value) ?? [])].filter(Boolean)
}

/** The same without the user-id beside a packed secret: it says whose the pair is, and an answer may well name them. */
export function secretForms(value: string): string[] {
  const [userId = '', password = ''] = packedPair(value) ?? []
  return [value, ...credentialBareForms(value), password || userId].filter(Boolean)
}

/** A request header that may carry a session credential this module owns (see the module doc for the exclusions). */
function isCandidate(name: string, value: string): boolean {
  if (!isHttpToken(name) || value === '' || hasFieldValueCtl(value)) return false
  if (name === 'cookie' || name === 'proxy-authorization') return false
  if (name === 'authorization') return bearerToken68(value) === null
  return !isRfcShapingHeader(name)
}

/** The headers of one signed-in request whose values the sign-in issued. */
function sessionHeadersOf(
  exchange: CapturedExchange,
  issued: ReadonlySet<string>,
  signedOut: ReadonlySet<string>,
  typed: ReadonlySet<string>,
): Array<[string, string]> {
  const out: Array<[string, string]> = []
  for (const [rawName, rawValue] of Object.entries(exchange.requestHeaders)) {
    const name = rawName.toLowerCase()
    const value = rawValue.trim()
    if (!isCandidate(name, value) || signedOut.has(headerKey(name, value))) continue
    // `Token abc`, `Basic <user:abc>`: the server issued a part of it, in whatever header the page sends it. What Kovo
    // typed is no such part: an answer that repeats the account name does not make the typed pair a session.
    const parts = carriedForms(value).filter(form => form !== value && !typed.has(form))
    if (![value, ...parts].some(form => issued.has(form))) continue
    out.push([name === 'authorization' ? 'Authorization' : name, value])
  }
  return out
}

/**
 * Per request origin, the candidate session headers the signed-in page sent there. `typed` are the
 * values Kovo entered into the sign-in form: the response to a request that carries one is the sign-in's, and every
 * request before the first of them is signed out. Empty when no captured request carries one (nothing is guessed).
 */
export function issuedSessionHeaders(input: {
  readonly exchanges: readonly CapturedExchange[]
  readonly typed: readonly string[]
  /** The app's own origins and its registered identity providers: only they issue a session. */
  readonly issuesSessions: (origin: string) => boolean
  /** Origins the persona's credentials may go to. */
  readonly receivesCredentials: (origin: string) => boolean
}): Map<string, SessionHeaderCandidates> {
  const typed = new Set(input.typed.filter(value => value.length > 0))
  const issued = new Set<string>()
  const signedOut = new Set<string>()
  const byOrigin = new Map<string, SessionHeaderCandidates>()
  let signInSent = false
  for (const exchange of input.exchanges) {
    if (!URL.canParse(exchange.url)) continue
    const { origin } = new URL(exchange.url)
    const isSignIn = requestBodySlots(exchange).some(([, value]) => typed.has(value))
    if (!signInSent) {
      for (const [name, value] of Object.entries(exchange.requestHeaders))
        signedOut.add(headerKey(name, value.trim()))
    }
    if (isSignIn) {
      signInSent = true
      if ((exchange.status ?? 0) < 400 && input.issuesSessions(origin))
        recordIssued(issued, exchange)
    } else if (signInSent && input.receivesCredentials(origin)) {
      const headers = sessionHeadersOf(exchange, issued, signedOut, typed)
      if (headers.length === 0) continue
      const seen = byOrigin.get(origin)
      const isWitness =
        exchange.method.toUpperCase() === 'GET' && isHttp2xxStatus(exchange.status ?? null)
      byOrigin.set(origin, {
        headers: new Map([...(seen?.headers ?? []), ...headers]),
        witnesses: [...(seen?.witnesses ?? []), ...(isWitness ? [exchange.url] : [])],
      })
    }
  }
  return byOrigin
}
