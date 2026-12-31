/**
 * CORS as plain Chromium applies it, for requests Playwright intercepts (`layer: boundary`). Interception alone would
 * lift the same-origin policy: Playwright adds a permissive `Access-Control-Allow-Origin` / `-Credentials` pair to a
 * fulfilled cross-origin response that has none, and answers every CORS preflight itself, so neither the app nor the
 * host sees one. This module undoes both:
 *
 *  - {@link corsFulfillHeaders}: the page's copy of an answer whose app named no reader names one nobody is, so Chromium
 *    itself refuses the read (and still serves a `no-cors` load, which needs no permission);
 *  - {@link admitCrossOriginSend}: a request that needs a preflight is sent only once the app itself permitted it.
 *
 * Rules: WHATWG Fetch §3.2 (CORS protocol) and §4.8 (CORS-preflight fetch), as Chromium implements them (it lets a
 * `*` in `Access-Control-Allow-Headers` cover `Authorization`).
 */
import { brandAcrossModuleCopies } from '../../core/js/module-copy-brand.ts'
import { headerCI, type HeaderBag } from '../../core/http/header-read.ts'
import { requireCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { resolveIsolatedSessionKey } from '../auth/broker-session-keys.ts'
import { custodyHeaderMap } from '../custody/vault-bundle.ts'
import { buildPersonaHeader } from '../custody/vault-credential-files.ts'
import type { ResolvedPersona } from '../custody/vault-types.ts'
import type { Grant } from '../transport/broker.ts'
import type { DefinedBrokerScope } from './wire-tap.ts'

/** The members of an intercepted request CORS is decided on. */
export interface CorsRequestFacts {
  method(): string
  headers(): Record<string, string>
  resourceType(): string
}

/** Names no origin a page can have. Never `null`: that is the `Origin` of a sandboxed frame, and would permit it. */
const NO_PERMITTED_ORIGIN = 'https://kovo-cors-absent.invalid'

/** The request's `Origin` when it is not `url`'s own (`null` for an opaque origin included); `''` when it is no such request. */
function foreignOriginOf(request: Pick<CorsRequestFacts, 'headers'>, url: URL): string {
  const origin = headerCI(request.headers(), 'origin')
  return origin === url.origin ? '' : origin
}

/**
 * The headers to fulfill `request` with. Only this copy ever carries {@link NO_PERMITTED_ORIGIN}: the recorded exchange
 * keeps exactly what the app sent.
 */
export function corsFulfillHeaders(
  request: Pick<CorsRequestFacts, 'headers'>,
  url: URL,
  headers: NonNullable<HeaderBag>,
): NonNullable<HeaderBag> {
  const answered = Object.keys(headers).some(k => k.toLowerCase() === 'access-control-allow-origin')
  if (answered || foreignOriginOf(request, url) === '') return headers
  return { ...headers, 'access-control-allow-origin': NO_PERMITTED_ORIGIN }
}

/** The app did not permit a cross-origin request in its preflight answer: Chromium never sends it. */
export class CorsPreflightRefused extends Error {
  static {
    brandAcrossModuleCopies(this, 'CorsPreflightRefused')
  }

  constructor(why: string) {
    super(`cors_preflight_refused: the app did not permit this cross-origin request (${why})`)
    this.name = 'CorsPreflightRefused'
  }
}

/** Fetch "CORS-safelisted method": never needs a preflight, nor a mention in `Access-Control-Allow-Methods`. */
const isSafelistedMethod = (method: string): boolean =>
  method === 'GET' || method === 'HEAD' || method === 'POST'

/**
 * Request headers that never cause a preflight, whatever their value: the ones only the browser sets (Fetch "forbidden
 * request-header", and `User-Agent`, which Chromium keeps its own value of) and the client hints Chromium safelists.
 */
// @syntactic-regex: wire-grammar WHATWG Fetch §2.2.2 forbidden request-header and safelisted client-hint field names
const NEVER_PREFLIGHTED: ReadonlySet<string> = new Set([
  ...['accept-charset', 'accept-encoding', 'access-control-request-headers'],
  ...['access-control-request-method', 'connection', 'content-length', 'cookie', 'cookie2', 'date'],
  ...['dnt', 'expect', 'host', 'keep-alive', 'origin', 'referer', 'set-cookie', 'te', 'trailer'],
  ...['transfer-encoding', 'upgrade', 'via', 'user-agent'],
  ...['device-memory', 'downlink', 'dpr', 'ect', 'rtt', 'save-data', 'viewport-width', 'width'],
])

/** Fetch "CORS-safelisted request-header": the longest value, in bytes. */
const SAFELISTED_VALUE_MAX_BYTES = 128
// @syntactic-regex: wire-grammar WHATWG Fetch §2.2.2 "CORS-unsafe request-header byte"
const holdsUnsafeByte = (value: string) => /[\x00-\x08\x0a-\x1f"():<>?@[\\\]{}\x7f]/.test(value)
// @syntactic-regex: wire-grammar WHATWG Fetch §2.2.2 `accept-language` / `content-language` safelisted bytes
const isLanguageValue = (value: string) => /^[0-9A-Za-z *,\-.;=]*$/.test(value)
// @syntactic-regex: wire-grammar WHATWG Fetch §2.2.2 "simple range header value"
const simpleRangeOf = (value: string) => /^bytes=([0-9]+)-([0-9]*)$/.exec(value)

function isSafelistedContentType(value: string): boolean {
  const essence = (value.split(';')[0] ?? '').trim().toLowerCase()
  return (
    !holdsUnsafeByte(value) &&
    (essence === 'application/x-www-form-urlencoded' ||
      essence === 'multipart/form-data' ||
      essence === 'text/plain')
  )
}

function isSafelistedHeader(name: string, value: string): boolean {
  if (NEVER_PREFLIGHTED.has(name) || name.startsWith('sec-') || name.startsWith('proxy-'))
    return true
  if (Buffer.byteLength(value) > SAFELISTED_VALUE_MAX_BYTES) return false
  switch (name) {
    case 'accept':
      return !holdsUnsafeByte(value)
    case 'accept-language':
    case 'content-language':
      return isLanguageValue(value)
    case 'content-type':
      return isSafelistedContentType(value)
    case 'range': {
      const range = simpleRangeOf(value)
      return range !== null && (range[2] === '' || Number(range[1]) <= Number(range[2]))
    }
    default:
      return false
  }
}

/** Requests Chromium makes on its own behalf, in no CORS mode or without a preflight, whatever headers it gives them. */
function neverPreflights(resourceType: string, headers: HeaderBag): boolean {
  return (
    resourceType === 'document' ||
    resourceType === 'eventsource' ||
    resourceType === 'cspviolationreport' ||
    // `<a ping>`; `navigator.sendBeacon` shares its type, never this header, and does preflight.
    (resourceType === 'ping' && headerCI(headers, 'ping-to') !== '')
  )
}

/** What a preflight asks the app to permit. */
interface CorsPreflight {
  readonly origin: string
  readonly method: string
  /** Lower-cased and sorted, as Chromium lists them. */
  readonly headerNames: readonly string[]
}

function preflightOf(request: CorsRequestFacts, url: URL): CorsPreflight | null {
  const headers = request.headers()
  const origin = foreignOriginOf(request, url)
  if (origin === '' || neverPreflights(request.resourceType(), headers)) return null
  const headerNames = Object.entries(headers)
    .map(([name, value]) => [name.toLowerCase(), value] as const)
    .filter(([name, value]) => !isSafelistedHeader(name, value))
    .map(([name]) => name)
    .sort()
  // As Chromium reports it: methods are compared case-sensitively, and it leaves a page's `patch` in lower case.
  const method = request.method()
  if (isSafelistedMethod(method) && headerNames.length === 0) return null
  return { origin, method, headerNames }
}

/** The app's answer to a preflight. */
interface PreflightAnswer {
  readonly status: number
  readonly respHeaders: HeaderBag
}

const listOf = (value: string): string[] =>
  value
    .split(',')
    .map(item => item.trim())
    .filter(item => item !== '')

/** Why `answer` does not permit `asked` for a request with (or without) credentials; `null` when it does. */
function refusalOf(asked: CorsPreflight, answer: PreflightAnswer, credentials: boolean) {
  const { status, respHeaders } = answer
  if (status < 200 || status > 299) return `OPTIONS answered ${status}`
  const allowed = headerCI(respHeaders, 'access-control-allow-origin')
  if (allowed !== asked.origin && (credentials || allowed !== '*'))
    return allowed === '' ? 'no Access-Control-Allow-Origin' : 'another Access-Control-Allow-Origin'
  if (credentials && headerCI(respHeaders, 'access-control-allow-credentials') !== 'true')
    return 'no Access-Control-Allow-Credentials: true'
  const methods = listOf(headerCI(respHeaders, 'access-control-allow-methods'))
  const anyMethod = !credentials && methods.includes('*')
  if (!isSafelistedMethod(asked.method) && !anyMethod && !methods.includes(asked.method))
    return `${asked.method} not in Access-Control-Allow-Methods`
  const names = listOf(headerCI(respHeaders, 'access-control-allow-headers').toLowerCase())
  if (!credentials && names.includes('*')) return null
  const missing = asked.headerNames.find(name => !names.includes(name))
  return missing === undefined ? null : `${missing} not in Access-Control-Allow-Headers`
}

/**
 * What the app lets a cross-origin request carry: `as_issued` (it needs no preflight, or its preflight permits
 * credentials), or `no_ambient_credentials` (its preflight permits it only without cookies).
 */
export type CrossOriginSend = 'as_issued' | 'no_ambient_credentials'

/**
 * Resolves once `request` may be sent, after asking the app through `sendPreflight` when Chromium would; throws
 * {@link CorsPreflightRefused} when it may not. `credentials`: the host knows the page asked for credentials. Chromium
 * does not say so, except by the cookies it attached; without either, a request the app permits only without
 * credentials is sent without them, the one form in which Chromium could send it.
 */
export async function admitCrossOriginSend(
  request: CorsRequestFacts,
  url: URL,
  credentials: boolean,
  sendPreflight: (headers: Record<string, string>) => Promise<PreflightAnswer>,
): Promise<CrossOriginSend> {
  const asked = preflightOf(request, url)
  if (asked === null) return 'as_issued'
  const answer = await sendPreflight({
    accept: '*/*',
    origin: asked.origin,
    'access-control-request-method': asked.method,
    ...(asked.headerNames.length > 0
      ? { 'access-control-request-headers': asked.headerNames.join(',') }
      : {}),
  })
  const withCredentials = refusalOf(asked, answer, true)
  if (withCredentials === null) return 'as_issued'
  if (credentials || headerCI(request.headers(), 'cookie') !== '')
    throw new CorsPreflightRefused(withCredentials)
  const without = refusalOf(asked, answer, false)
  if (without !== null) throw new CorsPreflightRefused(without)
  return 'no_ambient_credentials'
}

/** `scope` with no session jar to read or write: a preflight's, and a request's sent without ambient credentials. */
export function jarlessScope(scope: DefinedBrokerScope): DefinedBrokerScope {
  const { runId, assignmentId, traceId, sessionGroupRole, forkDial } = scope
  return {
    ...(runId !== undefined ? { runId } : {}),
    ...(assignmentId !== undefined ? { assignmentId } : {}),
    ...(traceId !== undefined ? { traceId } : {}),
    ...(sessionGroupRole !== undefined ? { sessionGroupRole } : {}),
    ...(forkDial !== undefined ? { forkDial } : {}),
    jarIsolation: 'isolated',
  }
}

/** Whom a hop speaks for, and the grant and scope it is sent under. */
interface SpeakingHop {
  readonly persona: string | undefined
  readonly grant: Grant
  readonly scope: DefinedBrokerScope
}

/**
 * `persona` as it signs a request that carries no cookie: without its session's cookies and an extra `Cookie` header.
 * A view: a session renewed meanwhile is read through it, and a rotated credential is written to the persona itself.
 */
function cookielessPersona(persona: ResolvedPersona): ResolvedPersona {
  return new Proxy(persona, {
    get: (held, key) => {
      const { session, extraHeaders } = held
      if (key === 'session' && session?.bundle)
        return { ...session, bundle: { ...session.bundle, cookies: [] } }
      if (key !== 'extraHeaders' || extraHeaders === undefined) return Reflect.get(held, key)
      const kept = Object.entries(extraHeaders).filter(([name]) => name.toLowerCase() !== 'cookie')
      return custodyHeaderMap(Object.fromEntries(kept))
    },
  })
}

/**
 * `hop` as the app permits it with `no_ambient_credentials`: no jar, no stored cookie. It still speaks for its persona by
 * a header credential, which needs no credentials mode, only the app's permission: a bearer or header persona's always,
 * a signed-in persona's where the page set `Authorization` itself. Else it speaks for nobody, and so it does where the
 * host cannot send that credential apart from the cookies.
 */
export function cookielessHop(
  request: Pick<CorsRequestFacts, 'headers'>,
  url: URL,
  hop: SpeakingHop,
): SpeakingHop {
  const { persona, grant } = hop
  const scope = jarlessScope(hop.scope)
  const nobody = { persona: undefined, grant, scope }
  const held = grant.personas?.get(persona ?? '')
  if (persona === undefined || held === undefined) return nobody
  const signedIn = held.authKind === 'login'
  if (signedIn && headerCI(request.headers(), 'authorization') === '') return nobody
  // The page rides a login of its own, keyed as its jar is: without the jar the broker would send another login.
  if (signedIn && resolveIsolatedSessionKey(hop.scope, { personaHandle: persona }) !== null)
    return nobody
  const origin = requireCanonicalOrigin(url.origin)
  if (headerCI(buildPersonaHeader(held, origin), 'cookie') === '') return { persona, grant, scope }
  const cookieless = cookielessPersona(held)
  const left = buildPersonaHeader(cookieless, origin)
  // In a lab fork the broker sends the whole credential the fork was cloned with.
  if (left === null || headerCI(left, 'cookie') !== '' || scope.forkDial !== undefined)
    return nobody
  if (signedIn && headerCI(left, 'authorization') === '') return nobody
  const personas = new Map(grant.personas).set(persona, cookieless)
  return { persona, grant: { ...grant, personas }, scope }
}
