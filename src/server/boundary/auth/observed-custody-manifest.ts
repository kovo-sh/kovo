/**
 * `ObservedCustodyManifest`: what the operator's own login capture proved about credential custody.
 *
 * - `refreshTuples`: the exact `(origin, method, path)` endpoints whose responses minted a credential the app
 *   then sent (traced by `traceCredentialProvenance`). Capturing them is the operator approval: the unattended
 *   refresher may replay exactly these mutations, and their origins are the login's credential-minting IdP
 *   origins — no hosted-IdP domain suffix list and no framework token-path table.
 * - `expRefresh`: a proactive refresh point derived from the observed JWT credentials' own `iat`/`exp` claims.
 *
 * Decisions emit `auth.custody_manifest.enforced` / `auth.exp_refresh.scheduled` (origins, methods, paths, and
 * times only — never credential values).
 */
import { CREDENTIAL_PROVENANCE_BUDGET } from '../../core/budgets/run-safety-budgets-auth.ts'
import {
  attestPrincipalValue,
  freezeObservedAuthCustodyFacts,
  isAuthCarrierNamespace,
  matchAuthWireSink,
  type AuthCustodyRoute,
  type AuthWireRequest,
  type ObservedAuthCustodyFacts,
} from '../../core/http/auth-custody-facts.ts'
import { canonicalMethod, isBodilessReadMethod } from '../../core/http/method-semantics.ts'
import { staticPageUrlOf, storedCookiesOf } from '../../core/http/guest-entry-page.ts'
import type { LosslessHeaderList } from '../../core/http/header-planes.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { setCookieLines } from '../../core/http/html-wire-codec.ts'
import {
  advertisedSessionEndRoutes,
  sameSessionRoute,
  sessionEndWireOf,
} from '../../core/http/session-end-wire.ts'
import { normalizeScopeOrigin } from '../../core/scope/policy.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { credentialShape, traceCredentialProvenance } from './credential-provenance.ts'
import type {
  CapturedExchange,
  CapturedRequestBody,
  CredentialProvenance,
} from './credential-provenance.ts'
import { cookieCodec, decodeJwtClaims } from './auth-credential-codec.ts'
import type {
  CustodyTuple,
  ExpRefreshPoint,
  GuestEntryRoute,
  ObservedCustodyManifest,
} from '../custody/vault-types.ts'
import { reportCustodyFailure } from '../browser/browser-custody-failure.ts'

export type { ObservedCustodyManifest } from '../custody/vault-types.ts'

export interface ExpRefreshSchedule extends ExpRefreshPoint {
  /** Delay from the scheduling instant to `refreshAtMs` (0 = refresh now). */
  readonly intervalMs: number
}

export type CustodyEvent =
  | {
      readonly type: 'auth.custody_manifest.enforced'
      readonly origin: string
      readonly method: string
      readonly path: string
      readonly allowed: boolean
      /** Why the tuple is admitted; null for a refused request. */
      readonly source: RefreshTupleSource['kind'] | null
    }
  | {
      readonly type: 'auth.exp_refresh.scheduled'
      readonly expiresAtMs: number
      readonly refreshAtMs: number
      readonly intervalMs: number
    }

export type CustodyEventSink = (event: CustodyEvent) => void

/** Who vouches for an endpoint the unattended refresher may write to. */
export type RefreshTupleSource =
  | { readonly kind: 'observed_minter' }
  | { readonly kind: 'operator_declared' }

export interface AdmittedRefreshTuple extends Readonly<CustodyTuple> {
  readonly source: RefreshTupleSource
}

/** Process-lifetime decision counters behind the default sink (fixed-size scalars, never per-run state). */
export interface CustodyTelemetryCounts {
  /** `auth.custody_manifest.enforced` decisions (allowed + denied). */
  readonly custodyManifestEnforced: number
  readonly custodyManifestDenied: number
  /** `auth.exp_refresh.scheduled` decisions. */
  readonly expRefreshScheduled: number
}

const custodyCounts = {
  custodyManifestEnforced: 0,
  custodyManifestDenied: 0,
  expRefreshScheduled: 0,
}

/** Snapshot of the default sink's counters (read by `PersonaAuthManager.custodyTelemetry()`). */
export function custodyTelemetrySnapshot(): CustodyTelemetryCounts {
  return { ...custodyCounts }
}

/** Default sink: counts each decision and writes one structured JSON line (secret-free by construction). */
const logCustodyEvent: CustodyEventSink = event => {
  switch (event.type) {
    case 'auth.custody_manifest.enforced':
      custodyCounts.custodyManifestEnforced += 1
      if (!event.allowed) custodyCounts.custodyManifestDenied += 1
      break
    case 'auth.exp_refresh.scheduled':
      custodyCounts.expRefreshScheduled += 1
      break
    default:
      assertNever(event, 'Unhandled custody event')
  }
  console.info(JSON.stringify(event))
}

/**
 * Proactive refresh point as a fraction of the credential's own observed lifetime (`iat` -> `exp`): the session
 * rotates while a quarter of its lifetime remains, whatever the issuer's lifetime is.
 */
const EXP_REFRESH_LIFETIME_FRACTION = 0.75

/** The `<credentials>` part of `<scheme> <credentials>`, else the whole value. */
function credentialPart(value: string): string {
  const trimmed = value.trim()
  const space = trimmed.indexOf(' ')
  return space > 0 ? trimmed.slice(space + 1).trim() : trimmed
}

/**
 * Earliest-expiring JWT credential among `credentials` (raw header values) that is still live at `nowMs`, and
 * its refresh point. `null` when no live JWT with a numeric `exp` was sent.
 */
export function deriveExpRefreshSchedule(
  credentials: Iterable<string>,
  nowMs: number,
  onEvent: CustodyEventSink = logCustodyEvent,
): ExpRefreshSchedule | null {
  let best: { issuedAtMs: number; expiresAtMs: number } | null = null
  for (const raw of credentials) {
    const value = credentialPart(raw)
    if (credentialShape(value) !== 'jwt') continue
    const claims = decodeJwtClaims(value)
    const exp = claims?.exp
    if (typeof exp !== 'number' || !Number.isFinite(exp)) continue
    const expiresAtMs = Math.floor(exp * 1000)
    if (expiresAtMs <= nowMs || (best && best.expiresAtMs <= expiresAtMs)) continue
    const iat = claims?.iat
    const iatMs = typeof iat === 'number' && Number.isFinite(iat) ? Math.floor(iat * 1000) : null
    best = { issuedAtMs: iatMs !== null && iatMs < expiresAtMs ? iatMs : nowMs, expiresAtMs }
  }
  if (!best) return null
  const lifetimeMs = best.expiresAtMs - best.issuedAtMs
  const refreshAtMs = Math.max(
    nowMs,
    Math.floor(best.issuedAtMs + lifetimeMs * EXP_REFRESH_LIFETIME_FRACTION),
  )
  const schedule = { ...best, refreshAtMs, intervalMs: refreshAtMs - nowMs }
  onEvent({
    type: 'auth.exp_refresh.scheduled',
    expiresAtMs: schedule.expiresAtMs,
    refreshAtMs: schedule.refreshAtMs,
    intervalMs: schedule.intervalMs,
  })
  return schedule
}

/** Build the manifest from one login capture's exchanges (response-arrival order). */
export function captureCustodyManifest(params: {
  readonly exchanges: readonly CapturedExchange[]
  /** The recorder dropped exchanges or bodies over `CREDENTIAL_PROVENANCE_BUDGET`. */
  readonly truncated?: boolean | undefined
  readonly nowMs?: number | undefined
  readonly onEvent?: CustodyEventSink | undefined
}): ObservedCustodyManifest {
  const nowMs = params.nowMs ?? Date.now()
  const trace = traceCredentialProvenance(params.exchanges)
  const tuples = new Map<string, CustodyTuple>()
  for (const { minter } of trace.links) {
    const origin = normalizeScopeOrigin(minter.origin)
    if (!origin) continue
    const tuple = { origin, method: minter.method, path: minter.path }
    tuples.set(JSON.stringify([tuple.origin, tuple.method, tuple.path]), tuple)
  }
  const sent = params.exchanges.flatMap(exchange =>
    Object.entries(exchange.requestHeaders).flatMap(([name, value]) =>
      name.toLowerCase() === 'cookie'
        ? value.split(';').map(pair => pair.slice(pair.indexOf('=') + 1))
        : [value],
    ),
  )
  const schedule = deriveExpRefreshSchedule(sent, nowMs, params.onEvent)
  const refreshTuples = [...tuples.values()]
  const authCookies = new Set(
    trace.links.flatMap(({ sink }) => (sink.kind === 'cookie' ? [sink.cookieName] : [])),
  )
  const loginEntryRoutes = loginEntryRoutesOf(params.exchanges, refreshTuples)
  const loginRoutes = [...refreshTuples, ...loginEntryRoutes]
  const redirectTargets = redirectTargetsOf(params.exchanges)
  const guestEntryRoutes = guestEntryRoutesOf(params.exchanges, refreshTuples, nowMs)
  const sessionCookieNames = sessionCookieNamesOf(params.exchanges, trace.links)
  return {
    v: 1,
    capturedAt: nowMs,
    refreshTuples,
    loginEntryRoutes,
    sessionEndRoutes: sessionEndRoutesOf(params.exchanges, authCookies, loginRoutes, nowMs),
    ...(redirectTargets.length > 0 ? { redirectTargets } : {}),
    ...(guestEntryRoutes.length > 0 ? { guestEntryRoutes } : {}),
    ...(sessionCookieNames.length > 0 ? { sessionCookieNames } : {}),
    ...(schedule
      ? {
          expRefresh: {
            issuedAtMs: schedule.issuedAtMs,
            expiresAtMs: schedule.expiresAtMs,
            refreshAtMs: schedule.refreshAtMs,
          },
        }
      : {}),
    truncated: Boolean(params.truncated) || trace.truncated,
  }
}

/**
 * The traced cookies that a write handed out and the app then sent. A page read hands a guest its cookies (anti-forgery,
 * statistics), and a value the write itself already carried is only set again: neither is a session.
 */
function sessionCookieNamesOf(
  exchanges: readonly CapturedExchange[],
  links: readonly CredentialProvenance[],
): string[] {
  const names = links.flatMap(({ minter, sink, value }) => {
    if (sink.kind !== 'cookie' || isBodilessReadMethod(minter.method)) return []
    const sent = headerCI(exchanges[minter.exchangeIndex]!.requestHeaders, 'cookie')
    const carried = cookieCodec.parseCookieHeader(sent, minter.origin)
    return carried.some(c => c.name === sink.cookieName && c.value === value)
      ? []
      : [sink.cookieName]
  })
  return [...new Set(names)]
}

const routeKey = (route: CustodyTuple): string =>
  JSON.stringify([route.origin, route.method, route.path])

/** A captured exchange's HTTP(S) URL and its origin-normalized `(origin, method, path)` route. */
function capturedRoute(exchange: CapturedExchange): { url: URL; route: CustodyTuple } | null {
  const url = URL.parse(exchange.url)
  if (url === null || (url.protocol !== 'http:' && url.protocol !== 'https:')) return null
  const origin = normalizeScopeOrigin(url.origin) ?? url.origin
  return { url, route: { origin, method: canonicalMethod(exchange.method), path: url.pathname } }
}

/** A captured response's header plane as one value per field (multi-valued fields comma-joined, RFC 9110 §5.3). */
function responseHeaderBag(exchange: CapturedExchange): Record<string, string> {
  return Object.fromEntries(
    Object.entries(exchange.responseHeaders).map(([name, value]) => [
      name,
      typeof value === 'string' ? value : value.join(', '),
    ]),
  )
}

/** The method a client follows a redirect with (Fetch §4.4 step 12, RFC 9110 §15.4: only `307` / `308` keep every method). */
function followedMethodOf(status: number, method: string): string {
  const becomesGet =
    status === 303 ? method !== 'HEAD' : (status === 301 || status === 302) && method === 'POST'
  return becomesGet ? 'GET' : method
}

/** Where the capture's `3xx` answers pointed on the origin that gave them: path alone, never the query or fragment. */
function redirectTargetsOf(exchanges: readonly CapturedExchange[]): CustodyTuple[] {
  const targets = new Map<string, CustodyTuple>()
  for (const exchange of exchanges) {
    const status = exchange.status ?? 0
    const at = capturedRoute(exchange)
    const location = firstHeaderValue(exchange.responseHeaders, 'location')
    if (at === null || !location || status < 300 || status > 399) continue
    const to = URL.parse(location, at.url)
    if (to === null || to.origin !== at.url.origin) continue
    const { origin, method } = at.route
    const target = { origin, method: followedMethodOf(status, method), path: to.pathname }
    targets.set(routeKey(target), target)
  }
  return [...targets.values()]
}

/**
 * Login form entry pages: the `Referer` of a request to a captured minter, when the capture holds that page as a
 * `GET` answered `2xx` `text/html` (the document whose form or script issued the sign-in request).
 */
function loginEntryRoutesOf(
  exchanges: readonly CapturedExchange[],
  minters: readonly CustodyTuple[],
): CustodyTuple[] {
  const documents = new Set<string>()
  for (const exchange of exchanges) {
    const at = capturedRoute(exchange)
    const status = exchange.status ?? 0
    const mediaType = headerCI(responseHeaderBag(exchange), 'content-type').split(';')[0]
    if (at === null || at.route.method !== 'GET' || status < 200 || status >= 300) continue
    if (mediaType?.trim().toLowerCase() === 'text/html') documents.add(routeKey(at.route))
  }
  const entries = new Map<string, CustodyTuple>()
  for (const exchange of exchanges) {
    const at = capturedRoute(exchange)
    if (at === null || !minters.some(minter => routeKey(minter) === routeKey(at.route))) continue
    const referer = capturedRoute({
      ...exchange,
      method: 'GET',
      url: headerCI(exchange.requestHeaders, 'referer'),
    })
    if (referer !== null && documents.has(routeKey(referer.route)))
      entries.set(routeKey(referer.route), referer.route)
  }
  return [...entries.values()]
}

/**
 * The static pages that stored a cookie before the capture sent its sign-in (the first write to a captured minter). A
 * sign-in that wrote to none (a provider's `GET` callback) marks no such point: every page counts then, which is safe,
 * since the host only ever opens these pages signed out.
 */
function guestEntryRoutesOf(
  exchanges: readonly CapturedExchange[],
  minters: readonly CustodyTuple[],
  nowMs: number,
): GuestEntryRoute[] {
  const minterKeys = new Set(minters.map(routeKey))
  const signInAt = exchanges.findIndex(exchange => {
    const at = capturedRoute(exchange)
    return (
      at !== null && !isBodilessReadMethod(at.route.method) && minterKeys.has(routeKey(at.route))
    )
  })
  const entries = new Map<string, GuestEntryRoute>()
  for (const exchange of signInAt < 0 ? exchanges : exchanges.slice(0, signInAt)) {
    const at = capturedRoute(exchange)
    if (at === null || at.route.method !== 'GET' || at.url.search !== '') continue
    if (staticPageUrlOf(at.url) === null) continue
    const stored = storedCookiesOf(responseHeaderBag(exchange), at.url, nowMs).map(c => c.domain)
    if (stored.length === 0) continue
    const key = routeKey(at.route)
    const cookieDomains = [...new Set([...(entries.get(key)?.cookieDomains ?? []), ...stored])]
    entries.set(key, { ...at.route, cookieDomains })
  }
  return [...entries.values()]
}

/** Cookies the response deleted (RFC 6265 §5.3) among `carried` auth cookies, unless it re-set them fresh (rotation). */
function deletesCarriedAuthCookie(
  exchange: CapturedExchange,
  url: URL,
  carried: ReadonlySet<string>,
  nowMs: number,
): boolean {
  const deleted = new Set<string>()
  const fresh = new Set<string>()
  const lines = Object.entries(exchange.responseHeaders)
    .filter(([name]) => name.toLowerCase() === 'set-cookie')
    .flatMap(([, value]) => (typeof value === 'string' ? [value] : value).flatMap(setCookieLines))
  for (const line of lines) {
    const parsed = cookieCodec.parseSetCookie(line, url, nowMs)
    if (!parsed || !carried.has(parsed.name)) continue
    ;(parsed.expired || parsed.value === '' ? deleted : fresh).add(parsed.name)
  }
  return [...deleted].some(name => !fresh.has(name))
}

/**
 * Routes the capture's wire attested to end a session (`session-end-wire.ts`): a response deleting an auth-lifecycle
 * cookie (`authCookies`, the traced credential cookies) the request carried, or clearing cookies via
 * `Clear-Site-Data` under one; and every endpoint authorization-server metadata advertised. A login route (minter or
 * entry page) clearing a stale cookie before sign-in is login lifecycle, never a session end.
 */
function sessionEndRoutesOf(
  exchanges: readonly CapturedExchange[],
  authCookies: ReadonlySet<string>,
  loginRoutes: readonly CustodyTuple[],
  nowMs: number,
): CustodyTuple[] {
  const routes = new Map<string, CustodyTuple>()
  const add = (route: CustodyTuple) => {
    if (!loginRoutes.some(login => sameSessionRoute(login, route)))
      routes.set(routeKey(route), route)
  }
  for (const exchange of exchanges) {
    const at = capturedRoute(exchange)
    if (at === null) continue
    if (exchange.responseBody !== undefined)
      for (const advertised of advertisedSessionEndRoutes(exchange.responseBody)) add(advertised)
    const sent = cookieCodec.parseCookieHeader(
      headerCI(exchange.requestHeaders, 'cookie'),
      at.url.origin,
    )
    const carried = new Set(sent.flatMap(c => (authCookies.has(c.name) ? [c.name] : [])))
    if (carried.size === 0) continue
    const deleted = deletesCarriedAuthCookie(exchange, at.url, carried, nowMs)
    if (sessionEndWireOf(responseHeaderBag(exchange), deleted) !== null) add(at.route)
  }
  return [...routes.values()]
}

/** Origins whose responses minted a credential the app sent during login (the observed IdP/auth origins). */
export function credentialMintingOrigins(
  manifest: ObservedCustodyManifest | undefined,
): ReadonlySet<string> {
  return new Set((manifest?.refreshTuples ?? []).map(tuple => tuple.origin))
}

/** First value of a response header (case-insensitive; multi-valued headers keep their first entry). */
function firstHeaderValue(
  headers: Readonly<Record<string, string | readonly string[]>>,
  name: string,
): string | undefined {
  const value = Object.entries(headers).find(([key]) => key.toLowerCase() === name)?.[1]
  return typeof value === 'string' ? value : value?.[0]
}

/** The captured request as wire-grammar input; a body the recorder did not keep stays `null` (no form grammar). */
function authWireRequestOf(exchange: CapturedExchange): AuthWireRequest {
  const { method, url, requestHeaders, requestBody } = exchange
  const contentType = headerCI(requestHeaders, 'content-type')
  const body = requestBody.kind === 'text' ? { contentType, text: requestBody.text } : null
  return { method, url, body }
}

/** The request went to an IdP: an RFC 6749 authorization request or a SAML `SAMLRequest` (not the SP-bound reply). */
function isIdpBoundRequest(request: AuthWireRequest): boolean {
  const sink = matchAuthWireSink(request)
  return (
    sink?.kind === 'oauth2_authorization_request' ||
    (sink?.kind === 'saml2_message' && sink.message === 'request')
  )
}

/**
 * Frozen, secret-free `ObservedAuthCustodyFacts` from vault custody (the saved minting tuples and session cookie names) and one
 * login capture's exchanges: credential minters (verified login targets), the carriers their credentials rode in,
 * salted digests of JWT `sub` principals, IdP origins proved by RFC 6749 / SAML wire grammar on a request or a 3xx
 * redirect target, and bodiless reads that answered 2xx with no credential carrier. Nothing is defaulted: an empty
 * capture yields empty facts, never a conventional login path.
 */
export function deriveObservedAuthCustodyFacts(params: {
  readonly manifest: ObservedCustodyManifest | null
  readonly exchanges: readonly CapturedExchange[]
}): ObservedAuthCustodyFacts {
  const trace = traceCredentialProvenance(params.exchanges)
  const verifiedLoginTargets: AuthCustodyRoute[] = [...(params.manifest?.refreshTuples ?? [])]
  const namespaces = new Set(
    (params.manifest?.sessionCookieNames ?? [])
      .map(name => `cookie:${name}`)
      .filter(isAuthCarrierNamespace),
  )
  const principals = new Set<string>()
  for (const { minter, sink, shape, value } of trace.links) {
    const origin = normalizeScopeOrigin(minter.origin)
    if (origin) verifiedLoginTargets.push({ origin, method: minter.method, path: minter.path })
    const namespace =
      sink.kind === 'cookie'
        ? `cookie:${sink.cookieName}`
        : `header:${sink.headerName.toLowerCase()}`
    if (isAuthCarrierNamespace(namespace)) namespaces.add(namespace)
    const sub = shape === 'jwt' ? decodeJwtClaims(credentialPart(value))?.sub : undefined
    if (typeof sub === 'string' && sub !== '') principals.add(attestPrincipalValue(sub))
  }
  // RFC 9110 `Authorization` / RFC 6265 `Cookie` always carry credentials; observed header sinks add to them.
  const observedCarrierHeaders = new Set<string>()
  for (const namespace of namespaces) {
    if (namespace.startsWith('header:'))
      observedCarrierHeaders.add(namespace.slice('header:'.length))
  }
  const isCarrierHeader = (lower: string): boolean =>
    lower === 'cookie' || lower === 'authorization' || observedCarrierHeaders.has(lower)
  const idpOrigins = new Set<string>()
  const publicRoutes: AuthCustodyRoute[] = []
  for (const exchange of params.exchanges) {
    if (!URL.canParse(exchange.url)) continue
    const url = new URL(exchange.url)
    if (url.protocol !== 'http:' && url.protocol !== 'https:') continue
    if (isIdpBoundRequest(authWireRequestOf(exchange))) idpOrigins.add(url.origin)
    const status = exchange.status ?? 0
    const location = firstHeaderValue(exchange.responseHeaders, 'location')
    if (status >= 300 && status < 400 && location && URL.canParse(location, url)) {
      const target = new URL(location, url)
      if (isIdpBoundRequest({ method: 'GET', url: target.href, body: null }))
        idpOrigins.add(target.origin)
    }
    const credentialed = Object.keys(exchange.requestHeaders).some(name =>
      isCarrierHeader(name.toLowerCase()),
    )
    if (status >= 200 && status < 300 && !credentialed && isBodilessReadMethod(exchange.method)) {
      publicRoutes.push({
        origin: url.origin,
        method: canonicalMethod(exchange.method),
        path: url.pathname,
      })
    }
  }
  return freezeObservedAuthCustodyFacts({
    verifiedLoginTargets,
    idpOrigins: [...idpOrigins],
    attestedPrincipalValues: [...principals],
    authLifecycleNamespaces: [...namespaces],
    publicRoutes,
  })
}

/**
 * The writes an unattended refresh may send: every `(origin, method, path)` the operator's login capture proved to mint
 * a consumed credential, and a `POST` to exactly the `refreshUrl` the operator declared. Neither admits nothing.
 */
export function admittedRefreshTuples(
  manifest: ObservedCustodyManifest | undefined,
  declaredRefreshUrl: string | undefined,
): AdmittedRefreshTuple[] {
  const observed = (manifest?.refreshTuples ?? []).map((tuple): AdmittedRefreshTuple => ({
    ...tuple,
    source: { kind: 'observed_minter' },
  }))
  const url = declaredRefreshUrl === undefined ? null : URL.parse(declaredRefreshUrl)
  const origin = url === null ? null : normalizeScopeOrigin(url.origin)
  if (url === null || origin === null) return observed
  const source = { kind: 'operator_declared' } as const
  return [...observed, { origin, method: 'POST', path: url.pathname, source }]
}

/** Exact-tuple check of one unattended refresh mutation against {@link admittedRefreshTuples}. */
export function isRefreshRequestAllowed(
  tuples: readonly AdmittedRefreshTuple[],
  request: { readonly method: string; readonly url: URL },
  onEvent: CustodyEventSink = logCustodyEvent,
): boolean {
  const origin = normalizeScopeOrigin(request.url.origin) ?? request.url.origin
  const method = (request.method || 'GET').toUpperCase()
  const path = request.url.pathname
  const admitted = tuples.find(
    tuple => tuple.origin === origin && tuple.method === method && tuple.path === path,
  )
  const allowed = admitted !== undefined
  const source = admitted?.source.kind ?? null
  onEvent({ type: 'auth.custody_manifest.enforced', origin, method, path, allowed, source })
  return allowed
}

interface PlaywrightResponseShape {
  url(): string
  status(): number
  request(): {
    method(): string
    resourceType?(): string
    postData?(): string | null
    headers(): Record<string, string>
    allHeaders?(): Promise<Record<string, string>>
  }
  headers(): Record<string, string>
  allHeaders?(): Promise<Record<string, string>>
  text?(): Promise<string>
}

/**
 * Only script-initiated API responses (`xhr` / `fetch`) can hand a credential to app code, so only their bodies
 * are read (`text/event-stream` included: an event stream can deliver a credential too). A body still streaming at
 * the settle deadline is abandoned and the capture reports `truncated`, so no response blocks capture completion.
 */
function readsBody(resourceType: string | undefined, status: number): boolean {
  if (resourceType !== undefined && resourceType !== 'xhr' && resourceType !== 'fetch') return false
  return status < 300 || status >= 400
}

/**
 * The body of one request. `postData()` is `null` both for a request without one and for one the browser does not show (a
 * file, a stream), so only the request's own framing (a read method, or a declared length of zero) says it was empty.
 */
function capturedRequestBody(
  request: ReturnType<PlaywrightResponseShape['request']>,
  headers: Readonly<Record<string, string>>,
): CapturedRequestBody {
  const text = request.postData?.() ?? null
  if (text !== null && text.length > CREDENTIAL_PROVENANCE_BUDGET.maxResponseBodyChars)
    return { kind: 'unobserved', why: 'over_budget' }
  if (text) return { kind: 'text', text }
  const declared = headerCI(headers, 'content-length')
  const isEmpty = declared === '' ? isBodilessReadMethod(request.method()) : Number(declared) === 0
  return text === '' || isEmpty ? { kind: 'empty' } : { kind: 'unobserved', why: 'unread' }
}

function isResponseShape(value: unknown): value is PlaywrightResponseShape {
  const rec = value as Partial<PlaywrightResponseShape> | null
  return (
    typeof rec === 'object' &&
    rec !== null &&
    typeof rec.url === 'function' &&
    typeof rec.status === 'function' &&
    typeof rec.request === 'function' &&
    typeof rec.headers === 'function'
  )
}

/** Resolution of a read still open when `settle()`'s deadline fires. */
const SETTLE_CUTOFF: unique symbol = Symbol('custody-settle-cutoff')

/** What a capture recorded, in the order the answers began. */
export interface SettledExchanges {
  readonly exchanges: CapturedExchange[]
  readonly truncated: boolean
  /** The answers that began after the last typed value (all of them when none was); not `whole` when one was not recorded. */
  readonly sinceTyped: { readonly exchanges: readonly CapturedExchange[]; readonly whole: boolean }
  /** The answers that began before the network first changed under the browser; all of them when it never did. */
  readonly beforeNetworkChange: readonly CapturedExchange[]
  /** The answers that began after the network last changed under the browser; none when it never did. */
  readonly sinceNetworkChange: readonly CapturedExchange[]
}

/**
 * Per-capture exchange recorder for Playwright `page.on('response')`. Order is fixed at the synchronous
 * `response` event; header/body reads resolve in `settle()`. Bounded by `CREDENTIAL_PROVENANCE_BUDGET`: reads
 * still open `settleDeadlineMs` after `settle()` starts (a never-ending stream body) are abandoned and the
 * capture reports `truncated` instead of holding capture completion open until the page closes.
 */
export function createCustodyExchangeRecorder(): {
  onResponse: (value: unknown) => void
  /**
   * A request the host refused: it has headers and no answer. Its body is never kept, and one that repeats only header
   * lines already recorded for its origin is no news: a page that retries for as long as it is open takes no more room.
   */
  onRefused: (
    request: { readonly method: string; readonly url: string },
    headers: LosslessHeaderList,
  ) => void
  /** What is answered from here on may be the answer to a value just typed. */
  onTyped: () => void
  /** What is answered from here on owes nothing to the request that a change of the network cost. */
  onNetworkChange: () => void
  settle: () => Promise<SettledExchanges>
} {
  const pending: Array<Promise<CapturedExchange | null>> = []
  const refusedLines = new Set<string>()
  let truncated = false
  let typedAt = 0
  let networkChangedAt: { readonly first: number; readonly last: number } | null = null
  /** The recorder was full before an answer that came after the last typed value. */
  let missedSinceTyped = false
  let cutOff: () => void = () => {}
  const cutoff = new Promise<typeof SETTLE_CUTOFF>(resolve => {
    cutOff = () => resolve(SETTLE_CUTOFF)
  })
  const untilCutoff = <T>(value: T | Promise<T>) => Promise.race([Promise.resolve(value), cutoff])
  const read = async (response: PlaywrightResponseShape): Promise<CapturedExchange | null> => {
    const request = response.request()
    const requestHeaders = await untilCutoff(request.allHeaders?.())
    const responseHeaders = await untilCutoff(response.allHeaders?.())
    if (requestHeaders === SETTLE_CUTOFF || responseHeaders === SETTLE_CUTOFF) {
      truncated = true
      return null
    }
    const resolvedResponseHeaders = responseHeaders ?? response.headers()
    const status = response.status()
    const resourceType = request.resourceType?.()
    // A closed-page body read has no text; the headers above remain evidence.
    const text = readsBody(resourceType, status)
      ? await untilCutoff(
          Promise.resolve(response.text?.()).catch(reportCustodyFailure('response_body')),
        )
      : undefined
    if (text === SETTLE_CUTOFF) truncated = true
    else if (text !== undefined && text.length > CREDENTIAL_PROVENANCE_BUDGET.maxResponseBodyChars)
      truncated = true
    const responseBody =
      typeof text === 'string' && text.length <= CREDENTIAL_PROVENANCE_BUDGET.maxResponseBodyChars
        ? text
        : undefined
    // The request body is what carried the sign-in secret (`observed-sign-in-operation.ts`); same budget as a response.
    const sentHeaders = requestHeaders ?? request.headers()
    const requestBody = capturedRequestBody(request, sentHeaders)
    if (requestBody.kind === 'unobserved' && requestBody.why === 'over_budget') truncated = true
    return {
      method: request.method(),
      url: response.url(),
      resourceType,
      requestHeaders: sentHeaders,
      status,
      responseHeaders: resolvedResponseHeaders,
      responseBody,
      requestBody,
    }
  }
  const hasRoom = (): boolean => {
    if (pending.length < CREDENTIAL_PROVENANCE_BUDGET.maxExchanges) return true
    truncated = true
    missedSinceTyped = true
    return false
  }
  return {
    onTyped() {
      typedAt = pending.length
      missedSinceTyped = false
    },
    onNetworkChange() {
      const last = pending.length
      networkChangedAt = { first: networkChangedAt?.first ?? last, last }
    },
    onRefused({ method, url }, headers) {
      const origin = URL.parse(url)?.origin ?? url
      const news = headers
        .map(([name, value]) => JSON.stringify([origin, name.toLowerCase(), value]))
        .filter(line => !refusedLines.has(line))
      if (news.length === 0 || !hasRoom()) return
      for (const line of news) refusedLines.add(line)
      const requestHeaders = Object.fromEntries(headers)
      pending.push(
        Promise.resolve({
          ...{ method, url, requestHeaders, status: undefined, responseHeaders: {} },
          requestBody: { kind: 'unobserved', why: 'unread' },
        }),
      )
    },
    onResponse(value) {
      if (!isResponseShape(value) || !hasRoom()) return
      // A page torn down mid-read yields no exchange: the manifest reports it as `truncated`.
      pending.push(
        read(value).catch(() => {
          truncated = true
          return null
        }),
      )
    },
    async settle() {
      const deadline = setTimeout(cutOff, CREDENTIAL_PROVENANCE_BUDGET.settleDeadlineMs)
      try {
        const settled = await Promise.all(pending)
        const read = (entries: readonly (CapturedExchange | null)[]) =>
          entries.filter((entry): entry is CapturedExchange => entry !== null)
        const last = settled.slice(typedAt)
        return {
          ...{ exchanges: read(settled), truncated },
          sinceTyped: { exchanges: read(last), whole: !missedSinceTyped && !last.includes(null) },
          beforeNetworkChange: read(settled.slice(0, networkChangedAt?.first)),
          sinceNetworkChange:
            networkChangedAt === null ? [] : read(settled.slice(networkChangedAt.last)),
        }
      } finally {
        clearTimeout(deadline)
      }
    },
  }
}
