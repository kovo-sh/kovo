/**
 * Request-broker jar capture stage: a response's `Set-Cookie` writes and CSRF carriers (double-submit cookie, response
 * header, HTML / JSON body) land in the session jar, plus the C99 M5 app-JS-learned double-submit classifier: the jar
 * learns which cookie the app's OWN page JS echoes onto a request header (browser-originated requests only, never a
 * broker / agent replay) and an `HttpOnly` cookie is never a header token (app JS cannot read it).
 *
 * Split out of `broker-exchange-stages.ts`; `BrokerExchangeStagesBase` is the only caller.
 */
import type { NamedSecret } from '../../redact.ts'
import type { SecondOrderStore } from './canary-broker.ts'
import { sessionScopeOf } from '../../core/auth/principal-binding.ts'
import { cookiePathMatches, storedCookieHostAdmits } from '../../core/http/cookie-scope.ts'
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
import { formActionCsrfKey } from './broker-jar-form-csrf.ts'
import type { BrowserRequestInitiator, RawHttpResponse } from './broker-types.ts'
import {
  allSetCookiesToleratedForJar,
  bumpJarIncarnation,
  type JarCookieWrite,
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
  readonly maxCookiesPerJar: number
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

/**
 * Settle a response's `Set-Cookie` writes and CSRF carriers into `jar` (retired / transient values land in `opts`). A
 * `frozen_jar` session (`roundReadbackJarSessionKey`) absorbs nothing: its sends keep presenting their first-use
 * snapshot however the server rotates its cookies. Every absorbed write moves the jar incarnation unless the whole
 * response is an `allSetCookiesToleratedForJar` re-issue; a cut raw `Set-Cookie` line (unparsed) moves it too (DJ-RCP S2).
 */
export function captureJarCookiesAndCsrf(
  host: JarCaptureHost,
  jar: SessionJar,
  url: URL,
  response: RawHttpResponse,
  body: { readonly mediaType: string; readonly text: string },
  vaultCookiesAtRequest: ReadonlyMap<string, string> | undefined,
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
  const maxCookies = Math.max(1, Math.min(host.maxCookiesPerJar, 64))
  const csrfMapKey = csrfMapKeyOf(url)
  for (const item of parseSetCookieHeaderEntries(response.headers, url)) {
    const cookieSlot = `cookie:${item.entry.key}`
    if (item.action === 'delete') {
      host.releaseSlot(jar, cookieSlot, opts.retiredSecrets)
      writeJarCookies(host.lineage, jar, [{ kind: 'delete', key: item.entry.key }], 'bump')
      continue
    }
    const existing = jar.cookies.get(item.entry.key)
    if (!existing && jar.cookies.size >= maxCookies) {
      const evicted: JarCookieWrite[] = []
      for (const oldest of [...jar.cookies.keys()].slice(0, jar.cookies.size - maxCookies + 1)) {
        host.releaseSlot(jar, `cookie:${oldest}`, opts.retiredSecrets)
        evicted.push({ kind: 'delete', key: oldest })
      }
      writeJarCookies(host.lineage, jar, evicted, 'bump')
    }
    // Register/replace secret BEFORE persisting cookie so a redaction-cap overflow fails closed.
    const label = `jar:${jar.session}:${item.entry.name}`
    if (!host.bindSlot(jar, cookieSlot, label, item.entry.value, opts)) continue
    item.entry.writeCount = (existing?.writeCount ?? 0) + 1
    item.entry.rotatedFromResponse = true
    item.entry.vaultValueAtWrite = vaultCookiesAtRequest?.get(item.entry.name)
    const write = { kind: 'set', key: item.entry.key, entry: item.entry } as const
    writeJarCookies(host.lineage, jar, [write], tolerated ? 'tolerated_rotation' : 'bump')
    const token = doubleSubmitTokenOf(jar, url, item.entry, host.decodeToken)
    if (token) host.writeCsrf(jar, csrfMapKey, token, opts)
  }

  // A persona's run-scoped baseline jar binds on its plain reads to keep the cookie plane (above) its later writes
  // present. With no cookie session riding `url` (no jar cookie, no vault cookie), a response-header / body
  // anti-forgery token binds to no session that jar holds: it stays raw, unredacted response evidence the caller copies
  // onto its own write. Session-labelled round jars (and every cookie-session jar) keep harvesting it.
  const ridesUrl = (c: JarCookieEntry) =>
    storedCookieHostAdmits(c, url) && cookiePathMatches(url.pathname, c.path)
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
        formActionCsrfKey(url.origin, actionPath),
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
  entry: JarCookieEntry,
  decode: (raw: string) => string,
): JarCsrfWrite | null {
  if (!entry.value || entry.httpOnly) return null
  const echoed = jar.browserEchoedCsrfValues.get(echoKeyOf(url.origin, entry.name))
  if (echoed) return { value: decode(entry.value), sourceKind: 'header', detectedName: echoed }
  if (!csrfCookieNameRegex.test(entry.name)) return null
  return { value: decode(entry.value), sourceKind: 'cookie', detectedName: entry.name }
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
  const readable = [...jar.cookies.values()].filter(
    c =>
      !c.httpOnly &&
      c.value &&
      storedCookieHostAdmits(c, url) &&
      cookiePathMatches(url.pathname, c.path) &&
      !(c.expiresAt !== undefined && c.expiresAt <= now),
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
