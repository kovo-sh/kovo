/**
 * Candidate session headers a sign-in handed out, found by value flow alone (no header-name list): a request header the
 * signed-in page sends to the app is a candidate when its value was issued earlier by the response to the sign-in or to
 * any request after it (a response header, or a JSON leaf of the body: an app may trade its sign-in for a session in a
 * second request) and the page had not sent that header before anything issued its value. Value flow cannot tell a session
 * token from a project id an answer also returned, and neither can a name or the look of a value, so nothing is judged
 * here: a candidate is no credential until the app's own answers prove it (`issued-session-header-proof.ts`).
 *
 * `Cookie` and `Authorization: Bearer` keep their own custody paths (the jar, `session-wire-truth.ts`), a value issued
 * by `Set-Cookie` alone is the jar's, and RFC / Fetch request framing (`isRfcShapingHeader`) is no app's credential. A
 * tenant or role selector is a candidate like any other name; if one were ever proven, the kernel's never-credential
 * deny-set (`NON_CREDENTIAL_SHAPING_HEADERS`) still reads it as request shaping.
 */
import { credentialBareForms, credentialRemainder } from '../../core/http/auth-credentials.ts'
import { isRfcShapingHeader } from '../../core/http/credential-headers.ts'
import { hasFieldValueCtl, isHttpToken } from '../../core/http/field-syntax.ts'
import { isHttp2xxStatus } from '../../core/http/next-flight.ts'
import {
  parseWireJsonText,
  readSpelledLeaf,
  spelledJsonReading,
} from '../../core/json/wire-json.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { bearerOf, decodeCanonicalText } from './auth-credential-codec.ts'
import type { CapturedExchange } from './credential-provenance.ts'
import { requestBodySlots } from './observed-sign-in-operation.ts'

/** What tells the signed-in requests of a capture from the ones before them. */
export type SignInBoundary =
  /** The values Kovo entered into the sign-in form: the first request that carries one starts the sign-in. */
  | { readonly kind: 'typed_credentials'; readonly typed: readonly string[] }
  /** A person signed in by hand and Kovo typed nothing: any answer may have issued the session. */
  | { readonly kind: 'interactive_capture' }

/** The values Kovo typed; none in a capture by hand. */
function typedValues(signIn: SignInBoundary): readonly string[] {
  switch (signIn.kind) {
    case 'typed_credentials':
      return signIn.typed
    case 'interactive_capture':
      return []
    default:
      return assertNever(signIn)
  }
}

/** One origin's unproven candidates and where to prove them. */
export interface SessionHeaderCandidates {
  /** The last value the page sent per header name. */
  readonly headers: ReadonlyMap<string, string>
  /** URLs of the signed-in `GET`s that carried a candidate and were answered `2xx`, in page order. */
  readonly witnesses: readonly string[]
  /** Whether the sign-in's own answer issued one of them; else only later answers did, as they do a workspace id. */
  readonly issuedBySignIn: boolean
  /** URLs of the origin's own `GET`s whose answer gave one of the values: replayed, they tell who may read it. */
  readonly issuers: ReadonlySet<string>
}

const headerKey = (name: string, value: string): string => `${name.toLowerCase()}\0${value}`

/**
 * The string and number leaves of a JSON body as they crossed the wire; none when it is not one unambiguous JSON
 * document (the response headers are then the only issue sites). Iterative: a target controls the nesting.
 */
export function jsonLeaves(body: string | undefined): string[] {
  const document = body === undefined ? null : parseWireJsonText(body)
  if (document?.kind !== 'unique') return []
  const out: string[] = []
  const open: unknown[] = [spelledJsonReading(document)]
  while (open.length > 0) {
    const value = open.pop()
    const leaf = typeof value === 'string' ? readSpelledLeaf(value) : null
    if (leaf !== null) out.push(leaf.spelling.trim())
    else if (value !== null && typeof value === 'object')
      for (const nested of Object.values(value)) open.push(nested)
  }
  return out
}

/** A credential value whole, and without its auth scheme when it has one: the forms that hold all of its secret. */
const wholeForms = (value: string): string[] => {
  const remainder = credentialRemainder(value)
  return remainder === null ? [value] : [value, remainder]
}

/**
 * Every response header value and scalar JSON body leaf of an answer, each also without its auth scheme: an app that
 * answers `"Bearer abc"` may read `abc` from a header of its own.
 */
function issuedValues(
  answer: Pick<CapturedExchange, 'responseHeaders' | 'responseBody'>,
): Set<string> {
  const issued = new Set<string>()
  const issue = (value: string): void => {
    for (const form of wholeForms(value)) issued.add(form)
  }
  for (const [name, raw] of Object.entries(answer.responseHeaders)) {
    if (name.toLowerCase() === 'set-cookie') continue
    for (const value of typeof raw === 'string' ? raw.split('\n') : raw) issue(value.trim())
  }
  for (const value of jsonLeaves(answer.responseBody)) issue(value)
  return issued
}

/** The names of `headers` whose whole value an answer gave (a part of one, as an account name is, says nothing). */
export function headersGivenBy(
  answer: Pick<CapturedExchange, 'responseHeaders' | 'responseBody'>,
  headers: ReadonlyMap<string, string>,
): ReadonlySet<string> {
  const issued = issuedValues(answer)
  return new Set(
    [...headers].flatMap(([name, value]) =>
      wholeForms(value).some(form => issued.has(form)) ? [name] : [],
    ),
  )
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

/** A request header that may carry a session credential this module owns (see the module doc for the exclusions). */
function isCandidate(name: string, value: string): boolean {
  if (!isHttpToken(name) || value === '' || hasFieldValueCtl(value)) return false
  // `Proxy-*` is between the browser and Kovo's own egress proxy; the app never sees it.
  if (name === 'cookie' || name.startsWith('proxy-')) return false
  if (name === 'authorization') return bearerOf(value) === null
  return !isRfcShapingHeader(name)
}

/** The headers of one signed-in request whose values an earlier answer issued. */
function sessionHeadersOf(
  exchange: CapturedExchange,
  issued: Pick<ReadonlySet<string>, 'has'>,
  pageOwn: ReadonlySet<string>,
  typed: ReadonlySet<string>,
): Array<[string, string]> {
  const out: Array<[string, string]> = []
  for (const [rawName, rawValue] of Object.entries(exchange.requestHeaders)) {
    const name = rawName.toLowerCase()
    const value = rawValue.trim()
    if (!isCandidate(name, value) || pageOwn.has(headerKey(name, value))) continue
    // `Token abc`, `Basic <user:abc>`: the server issued a part of it, in whatever header the page sends it. What Kovo
    // typed is no such part: an answer that repeats the account name does not make the typed pair a session.
    const parts = carriedForms(value).filter(form => form !== value && !typed.has(form))
    if (![value, ...parts].some(form => issued.has(form))) continue
    out.push([name === 'authorization' ? 'Authorization' : name, value])
  }
  return out
}

/**
 * Per request origin, the candidate session headers the signed-in page sent there. With typed credentials every request
 * before the sign-in is signed out, and no candidate exists when no captured request carries one (nothing is guessed). A
 * capture by hand has no such moment: each value counts from the answer that issued it. Either way a request is read
 * before its own answer is recorded, so an app that echoes a header issues nothing by it.
 */
export function issuedSessionHeaders(input: {
  readonly exchanges: readonly CapturedExchange[]
  readonly signIn: SignInBoundary
  /** The app's own origins and its registered identity providers: only they issue a session. */
  readonly issuesSessions: (origin: string) => boolean
  /** Origins the persona's credentials may go to. */
  readonly receivesCredentials: (origin: string) => boolean
}): Map<string, SessionHeaderCandidates> {
  const typed = new Set(typedValues(input.signIn).filter(value => value.length > 0))
  /** Every value an answer gave, with the URLs of the `GET`s that gave it. */
  const issued = new Map<string, Set<string>>()
  const signInIssued = new Set<string>()
  /** Header lines the page sent signed out, or before any answer gave their value: its own, whoever repeats them. */
  const pageOwn = new Set<string>()
  const byOrigin = new Map<string, SessionHeaderCandidates>()
  let signInSent = input.signIn.kind === 'interactive_capture'
  for (const exchange of input.exchanges) {
    const isGet = exchange.method.toUpperCase() === 'GET'
    if (!URL.canParse(exchange.url)) continue
    const { origin } = new URL(exchange.url)
    const isSignIn = requestBodySlots(exchange).some(([, value]) => typed.has(value))
    if (signInSent && !isSignIn && input.receivesCredentials(origin)) {
      const headers = sessionHeadersOf(exchange, issued, pageOwn, typed)
      if (headers.length > 0) {
        const seen = byOrigin.get(origin)
        const isWitness = isGet && isHttp2xxStatus(exchange.status ?? null)
        const givenAt = headers
          .flatMap(([, value]) => wholeForms(value))
          .flatMap(form => [...(issued.get(form) ?? [])])
          .filter(url => new URL(url).origin === origin)
        byOrigin.set(origin, {
          headers: new Map([...(seen?.headers ?? []), ...headers]),
          witnesses: [...(seen?.witnesses ?? []), ...(isWitness ? [exchange.url] : [])],
          issuedBySignIn:
            seen?.issuedBySignIn === true ||
            sessionHeadersOf(exchange, signInIssued, pageOwn, typed).length > 0,
          issuers: new Set([...(seen?.issuers ?? []), ...givenAt]),
        })
      }
    }
    for (const [name, raw] of Object.entries(exchange.requestHeaders)) {
      const value = raw.trim()
      if (!carriedForms(value).some(form => issued.has(form))) pageOwn.add(headerKey(name, value))
    }
    signInSent ||= isSignIn
    if (signInSent && (exchange.status ?? 0) < 400 && input.issuesSessions(origin)) {
      for (const value of issuedValues(exchange)) {
        const urls = issued.get(value) ?? new Set<string>()
        issued.set(value, isGet ? urls.add(exchange.url) : urls)
        if (isSignIn) signInIssued.add(value)
      }
    }
  }
  return byOrigin
}
