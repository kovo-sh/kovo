/**
 * Request-broker jar capture stage: a response's `Set-Cookie` writes and CSRF carriers (double-submit cookie, response
 * header, HTML / JSON body) land in the session jar, plus the C99 M5 app-JS-learned double-submit classifier: the jar
 * learns which cookie the app's OWN page JS echoes onto a request header (browser-originated requests only, never a
 * broker / agent replay) and an `HttpOnly` cookie is never a header token (app JS cannot read it).
 *
 * Split out of `broker-exchange-stages.ts`; `BrokerExchangeProjectionBase` is the only caller.
 */
import type { NamedSecret } from '../../redact.ts'
import type { SecondOrderStore } from './canary-broker.ts'
import { sessionScopeOf } from '../../core/auth/principal-binding.ts'
import { BROKER_SESSION_JAR_CUSTODY_BUDGETS } from '../../core/budgets/run-safety-budgets-transport.ts'
import { cookiePathMatches } from '../../core/http/cookie-scope.ts'
import type { CustodyCookie } from '../custody/persona-session-snapshot.ts'
import { recordedDomainOf } from '../custody/session-snapshot-codec.ts'
import { cookieExpired, jarredCookieAdmits } from './broker-hop-cookies.ts'
import { CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import {
  CSRF_RESPONSE_HEADER_NAMES,
  type CsrfFormFieldToken,
  csrfCookieNameRegex,
  extractCsrfFromBody,
  extractFormActionCsrf,
} from '../../core/http/csrf-extract.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import {
  type JarCookieEntry,
  normalizeCookiePath,
  parseSetCookieHeaderEntries,
  type SessionJar,
  type StoredCsrfToken,
} from './broker-jar.ts'
import type { JarVaultWrite } from './broker-jar-types.ts'
import { formActionCsrfKey } from './broker-jar-csrf.ts'
import type { BrowserRequestInitiator, RawHttpResponse } from './broker-types.ts'
import {
  allSetCookiesToleratedForJar,
  bumpJarIncarnation,
  type PrincipalLineageRegistry,
  writeJarCookies,
} from './broker-jar-incarnation.ts'

/** Redaction-binding options of one capture (the jar layer's `CsrfBindOpts`). */
export interface JarCaptureOpts {
  storage?: SecondOrderStore | undefined
  wasMutating: boolean
  retiredSecrets: NamedSecret[]
  transientSecrets: NamedSecret[]
}

/** A CSRF slot write before the jar stamps `updatedAt` / `generation` / `pairStamp`. */
export type JarCsrfWrite = Omit<StoredCsrfToken, 'updatedAt' | 'generation' | 'pairStamp'> & {
  readonly formField?: CsrfFormFieldToken
}

/** The broker jar layer's secret-slot + CSRF-slot writers this stage drives (all required). */
export interface JarCaptureHost {
  /** DJ-RCP S2: the incarnation registry every captured `Set-Cookie` write re-stamps the jar from. */
  readonly lineage: PrincipalLineageRegistry
  readonly decodeToken: (raw: string) => string
  readonly releaseSlot: (jar: SessionJar, slotId: string, retired: NamedSecret[]) => void
  readonly bindSlot: (
    jar: SessionJar,
    slotId: string,
    label: string,
    value: string,
    opts: JarCaptureOpts,
  ) => boolean
  /** Prune expired cookies, then evict past the jar ceiling (with telemetry), before a write of cookie `key`. */
  readonly makeCookieRoom: (jar: SessionJar, key: string, opts: JarCaptureOpts) => void
  readonly writeCsrf: (
    jar: SessionJar,
    mapKey: string,
    token: JarCsrfWrite,
    opts: JarCaptureOpts,
    rawValue?: string,
  ) => StoredCsrfToken | null
}

/** CSRF map key of `url`: origin + its RFC 6265 default cookie path. */
const csrfMapKeyOf = (url: URL): string =>
  `${url.origin}\0${normalizeCookiePath(undefined, url.pathname)}`
const echoKeyOf = (origin: string, cookieName: string): string => `${origin}\0${cookieName}`
const runOf = (jar: SessionJar): string | null => (jar.runId === 'default' ? null : jar.runId)

/** The response's raw `Set-Cookie` lines (absent = none). */
export function setCookieLinesOf(response: Pick<RawHttpResponse, 'headers'>): readonly string[] {
  const raw = response.headers['set-cookie']
  return raw === undefined ? [] : Array.isArray(raw) ? raw : [raw]
}

/** The cookie values of a response no jar absorbs, for this exchange's own redaction (a jar would have registered them). */
export function discardedCookieSecrets(
  response: Pick<RawHttpResponse, 'headers'>,
  url: URL,
): readonly NamedSecret[] {
  return parseSetCookieHeaderEntries(response.headers, url).flatMap(({ action, entry }) =>
    action === 'delete' || entry.cookie.value.length < 4
      ? []
      : [{ placeholder: `[redacted:discarded:${entry.cookie.name}]`, value: entry.cookie.value }],
  )
}

/**
 * Remember a slot the server cleared, so a page open on this jar drops it too. Bounded like the jar's own cookies: past
 * the ceiling the oldest slot is forgotten (an open page then keeps observing that one stale cookie) and reported.
 */
function noteClearedSlot(
  jar: SessionJar,
  { key, cookie }: JarCookieEntry,
  vaultWrite: JarVaultWrite,
  opts: JarCaptureOpts,
) {
  const slot = { name: cookie.name, domain: recordedDomainOf(cookie), path: cookie.path }
  jar.cleared.delete(key)
  jar.cleared.set(key, { slot, vaultWrite })
  const [oldest] = jar.cleared.keys()
  if (jar.cleared.size <= BROKER_SESSION_JAR_CUSTODY_BUDGETS.maxEntriesPerJar || !oldest) return
  jar.cleared.delete(oldest)
  opts.storage?.event(
    runOf(jar),
    'broker.session_jar.cleared_slot_evicted',
    'Session jar cleared-cookie record reached its ceiling.',
    { maxEntriesPerJar: BROKER_SESSION_JAR_CUSTODY_BUDGETS.maxEntriesPerJar },
  )
}

const vaultValueOf = (write: JarVaultWrite): string | null =>
  write.kind === 'none' ? null : write.vaultValue

/**
 * Settle a response's `Set-Cookie` writes and CSRF carriers into `jar` (retired / transient values land in `opts`). A
 * `frozen_jar` session (`roundReadbackJarSessionKey`) absorbs nothing: its sends keep presenting their first-use
 * snapshot however the server rotates its cookies. Every absorbed write moves the jar incarnation unless the whole
 * response is an `allSetCookiesToleratedForJar` re-issue; a cut raw `Set-Cookie` line (unparsed) moves it too (DJ-RCP S2).
 * `vaultWriteOf`: what a write does to the vault cookie of its name (`vaultWritesOf`).
 */
export function captureJarCookiesAndCsrf(
  host: JarCaptureHost,
  jar: SessionJar,
  url: URL,
  response: RawHttpResponse,
  body: { readonly mediaType: string; readonly text: string },
  vaultCookiesAtRequest: ReadonlyMap<string, string> | undefined,
  vaultWriteOf: (cookie: CustodyCookie) => JarVaultWrite,
  opts: JarCaptureOpts,
): void {
  if (sessionScopeOf(jar.session)?.kind === 'frozen_jar') return
  if (response.setCookieLineTruncated === true) bumpJarIncarnation(host.lineage, jar.runId, jar)
  // One decision over the PRE-capture jar, shared with the hop settle's `principalEpoch` bump (never disagree).
  const tolerated = allSetCookiesToleratedForJar({
    status: response.status,
    jar,
    setCookieLines: setCookieLinesOf(response),
    url: url.href,
    responseSetCookieHeaderTruncated: response.setCookieLineTruncated === true,
  })
  const csrfMapKey = csrfMapKeyOf(url)
  for (const item of parseSetCookieHeaderEntries(response.headers, url)) {
    const cookieSlot = `cookie:${item.entry.key}`
    if (item.action === 'delete') {
      host.releaseSlot(jar, cookieSlot, opts.retiredSecrets)
      writeJarCookies(host.lineage, jar, [{ kind: 'delete', key: item.entry.key }], 'bump')
      noteClearedSlot(jar, item.entry, vaultWriteOf(item.entry.cookie), opts)
      continue
    }
    const existing = jar.cookies.get(item.entry.key)
    host.makeCookieRoom(jar, item.entry.key, opts)
    // Register/replace secret BEFORE persisting cookie so a redaction-cap overflow fails closed.
    const label = `jar:${jar.session}:${item.entry.cookie.name}`
    if (!host.bindSlot(jar, cookieSlot, label, item.entry.cookie.value, opts)) continue
    item.entry.writeCount = (existing?.writeCount ?? 0) + 1
    item.entry.rotatedFromResponse = true
    const { value } = item.entry.cookie
    const vaultWrite = vaultWriteOf(item.entry.cookie)
    const repeated = existing?.cookie.value === value ? existing : null
    // The same value again is the same cookie: whose it is does not change.
    item.entry.vaultWrite =
      repeated !== null && vaultValueOf(repeated.vaultWrite) === vaultValueOf(vaultWrite)
        ? repeated.vaultWrite
        : vaultWrite
    if (repeated !== null) item.entry.heldSince = repeated.heldSince
    else if (vaultValueOf(vaultWrite) === value) item.entry.heldSince = null
    const write = { kind: 'set', key: item.entry.key, entry: item.entry } as const
    writeJarCookies(host.lineage, jar, [write], tolerated ? 'tolerated_rotation' : 'bump')
    const token = doubleSubmitTokenOf(jar, url, item.entry.cookie, host.decodeToken)
    if (token) host.writeCsrf(jar, csrfMapKey, token, opts)
  }

  // A persona's run-scoped baseline jar binds on its plain reads to keep the cookie plane (above) its later writes
  // present. With no cookie session riding `url` (no jar cookie, no vault cookie), a response-header / body
  // anti-forgery token binds to no session that jar holds: it stays raw, unredacted response evidence the caller copies
  // onto its own write. Session-labelled round jars (and every cookie-session jar) keep harvesting it.
  const ridesUrl = (c: JarCookieEntry) =>
    jarredCookieAdmits(c, url) && cookiePathMatches(url.pathname, c.cookie.path)
  const cookieSession =
    (vaultCookiesAtRequest?.size ?? 0) > 0 || [...jar.cookies.values()].some(ridesUrl)
  if (jar.csrfWorkers !== null && !cookieSession) return

  // Response-header CSRF sources (double-submit / Next.js / XSRF variants).
  for (const headerName of CSRF_RESPONSE_HEADER_NAMES) {
    const raw = response.headers[headerName]
    const value = Array.isArray(raw) ? raw[0] : raw
    if (!value || !value.trim()) continue
    const token = { value: host.decodeToken(value.trim()), detectedName: headerName }
    host.writeCsrf(jar, csrfMapKey, { ...token, sourceKind: 'header' }, opts)
    break
  }

  const bodyCsrf = extractCsrfFromBody(body.mediaType, body.text)
  if (!bodyCsrf) return
  // Each `<form>`'s own field also lands under the path that form submits to (page-level custody stays the fallback).
  if (bodyCsrf.formField)
    for (const { actionPath, ...field } of extractFormActionCsrf(body.mediaType, body.text, url))
      host.writeCsrf(
        jar,
        formActionCsrfKey(url, actionPath),
        { ...field, sourceKind: 'hidden_input' },
        opts,
      )
  const decoded = { ...bodyCsrf, value: host.decodeToken(bodyCsrf.value) }
  host.writeCsrf(jar, csrfMapKey, decoded, opts, bodyCsrf.value)
  if (bodyCsrf.sourceKind === 'json')
    opts.storage?.event(runOf(jar), 'broker.csrf.json_canonical', 'JSON anti-forgery key bound.', {
      origin: url.origin,
      key: bodyCsrf.detectedName,
    })
}

/**
 * The double-submit token a freshly written jar cookie carries: never an `HttpOnly` cookie (app JS cannot read it, so
 * it is a server-side secret such as an Auth.js `token|hash` pair, never a header value); a cookie the app's JS was
 * seen echoing rides under that learned header name; else the residual name bootstrap (`csrfCookieNameRegex`).
 */
function doubleSubmitTokenOf(
  jar: SessionJar,
  url: URL,
  cookie: CustodyCookie,
  decode: (raw: string) => string,
): JarCsrfWrite | null {
  if (!cookie.value || cookie.httpOnly) return null
  const echoed = jar.browserEchoedCsrfValues.get(echoKeyOf(url.origin, cookie.name))
  if (echoed) return { value: decode(cookie.value), sourceKind: 'header', detectedName: echoed }
  if (!csrfCookieNameRegex.test(cookie.name)) return null
  return { value: decode(cookie.value), sourceKind: 'cookie', detectedName: cookie.name }
}

/** One outbound request as the app-JS echo learner sees it. */
export interface BrowserEchoHop {
  readonly jar: SessionJar
  readonly url: URL
  readonly method: string
  /** Host-attested app-JS origin of the request (`undefined` = broker / agent / proof replay: never learned from). */
  readonly initiator: BrowserRequestInitiator | undefined
  readonly crossOrigin: boolean
  /** Request headers exactly as the page sent them. */
  readonly callerHeaders: HeaderBag
}

// @syntactic-regex: rfc RFC 9110 §9.2.1 safe methods — they carry no CSRF echo.
const SAFE_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS'])

/**
 * C99 M5: learn the app's double-submit cookie from a browser-originated app-JS request. A request header whose value
 * equals exactly ONE live, non-`HttpOnly` jar cookie riding this origin is the app reading `document.cookie` and
 * echoing it; that cookie -> header pair is recorded in `jar.browserEchoedCsrfValues` and the current value is stored
 * as header custody, so later broker replays echo it the same way. Credential headers and ambiguous (multi-cookie)
 * matches are never learned. Returns the number of NEWLY learned pairs.
 */
export function learnBrowserEchoedCsrf(
  host: JarCaptureHost,
  hop: BrowserEchoHop,
  opts: JarCaptureOpts,
): number {
  const { jar, url } = hop
  if (!hop.initiator || hop.crossOrigin || SAFE_METHODS.has(hop.method.toUpperCase())) return 0
  const now = Date.now()
  const readable = [...jar.cookies.values()]
    .filter(entry => jarredCookieAdmits(entry, url))
    .map(({ cookie }) => cookie)
    .filter(
      c =>
        !c.httpOnly && c.value && cookiePathMatches(url.pathname, c.path) && !cookieExpired(c, now),
    )
  let learned = 0
  for (const [name, raw] of Object.entries(hop.callerHeaders ?? {})) {
    const header = name.trim().toLowerCase()
    const value = typeof raw === 'string' ? raw.trim() : ''
    if (!value || CREDENTIAL_HEADERS.has(header)) continue
    const hits = readable.filter(c => c.value === value || host.decodeToken(c.value) === value)
    const cookie = hits.length === 1 ? hits[0] : undefined
    if (!cookie) continue
    const token = { value: host.decodeToken(cookie.value), detectedName: header }
    host.writeCsrf(jar, csrfMapKeyOf(url), { ...token, sourceKind: 'header' }, opts)
    const key = echoKeyOf(url.origin, cookie.name)
    if (jar.browserEchoedCsrfValues.get(key) === header) continue
    jar.browserEchoedCsrfValues.set(key, header)
    opts.storage?.event(runOf(jar), 'broker.csrf.browser_echo_learned', 'App JS echoes a cookie.', {
      ...{ origin: url.origin, cookieName: cookie.name, headerName: header },
      resourceType: hop.initiator.resourceType,
    })
    learned += 1
  }
  return learned
}

/**
 * C14: sync a CSRF token observed off the broker wire (browser DOM / XHR header) into `jar` for `url` (a page URL
 * scopes it to that path prefix). Returns the stamped generation, or `null` when the value is empty.
 */
export function syncObservedJarCsrf(
  host: JarCaptureHost,
  jar: SessionJar,
  url: URL,
  token: string,
  source: StoredCsrfToken['sourceKind'],
): number | null {
  const value = host.decodeToken(token.trim())
  if (!value) return null
  const opts: JarCaptureOpts = { wasMutating: false, retiredSecrets: [], transientSecrets: [] }
  const write: JarCsrfWrite = { value, sourceKind: source, detectedName: `observed_${source}` }
  return host.writeCsrf(jar, csrfMapKeyOf(url), write, opts)?.generation ?? null
}
