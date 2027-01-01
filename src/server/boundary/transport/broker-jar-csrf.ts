/**
 * CSRF custody layer of the broker session jar: RFC-6265 cookie matching, per-worker CSRF sub-map handles,
 * `(origin, pathPrefix)` keyed token lookup, and the session-pair stamp that binds a synchronizer token to the jar
 * cookies it was harvested under (so a token is never replayed beside a session cookie that rotated after it).
 *
 * Split out of `broker-jar.ts`; `BrokerJarBase` is the only stateful caller.
 */
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { createHash } from 'node:crypto'
import type { CsrfBind } from '../../../replay-spec.ts'
import type { JarCookieEntry, SessionJar, StoredCsrfToken } from './broker-jar.ts'
import type { BrokerMultipartPart, StagedOutboundHeaders } from './broker-types.ts'
import type { CsrfWireCarrier, CsrfWireCarriers } from './broker-csrf-wire-binding.ts'
import { mirrorOutgoingCsrfCookie, stampWireCsrfBinding } from './broker-csrf-wire-stamp.ts'
import type { WireCsrfBinding } from '../../core/ports/kernel-host-ports.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { csrfCookieNameRegex, csrfRequestHeaderOf } from '../../core/http/csrf-extract.ts'
import { reencodeMultipartBody } from './broker-helpers.ts'
import {
  appendFormField,
  appendJsonMember,
  formFieldNames,
  wireBodyLike,
  wireBodyTextOf,
} from '../../protocol/request-body-encoder.ts'
import { type CsrfCarrierSlots, NO_CARRIER_SLOTS, gateCsrfEchoes } from './broker-csrf-echo-gate.ts'
import { cookieExpired, jarCookieRidesToOrigin, jarredCookieAdmits } from './broker-hop-cookies.ts'
import { decodeCookieValue } from '../identity/cookie-ablation.ts'
import { cookiePathMatches } from '../../core/http/cookie-scope.ts'
import {
  type CsrfCarrierPresentation,
  csrfCarrierSecretEntries,
  csrfTokenDigest,
} from './broker-csrf-attestation.ts'

/** The session state of a jar a CSRF token pairs with. */
type CsrfPairJar = Pick<SessionJar, 'cookies' | 'vaultRefreshedAt'>

/**
 * Session half of a CSRF pair: digest of every live jar cookie that domain-matches `url` (path-independent, so a token
 * keyed at `/app` and a submit to `/app/items` compare the same session), plus the jar's last vault refresh: a session
 * cookie held in the vault rides beside the jar's, so its replacement moves the pair too. Equal stamps = the token was
 * harvested under exactly the session the jar would replay now.
 */
export function jarSessionPairStamp(jar: CsrfPairJar, url: URL, now = Date.now()): string {
  const lines: string[] = [`vault\0${jar.vaultRefreshedAt ?? 0}`]
  for (const c of jar.cookies.values()) {
    if (!jarredCookieAdmits(c, url) || cookieExpired(c.cookie, now)) continue
    lines.push(`${c.key}\0${c.cookie.value}`)
  }
  return createHash('sha256').update(lines.sort().join('\n')).digest('hex')
}

/** Origin URL of a CSRF map key (`origin\0pathPrefix[\0form_field | \0generic_meta | \0form_action]`), or `null` when the key is not origin-shaped. */
export function csrfKeyOriginUrl(mapKey: string): URL | null {
  const origin = mapKey.split('\0', 1)[0] ?? ''
  return URL.canParse(origin) ? new URL(origin) : null
}

/** Stamp `token` with the session pair of `jar` for its map key's origin (unstamped when the key has no origin). */
export function stampCsrfPair(jar: CsrfPairJar, mapKey: string, token: StoredCsrfToken): void {
  const url = csrfKeyOriginUrl(mapKey)
  if (url) token.pairStamp = jarSessionPairStamp(jar, url)
  else delete token.pairStamp
}

/**
 * Re-stamp every token `jar`'s own CSRF map gained after `sinceGeneration`: one response capture interleaves Set-Cookie
 * and CSRF writes (a CSRF cookie can land before the session cookie of the same response), so the pair is settled once
 * the whole capture has landed.
 */
export function restampCsrfPairsSince(jar: SessionJar, sinceGeneration: number): void {
  for (const [key, token] of jar.csrfTokens)
    if ((token.generation ?? 0) > sinceGeneration) stampCsrfPair(jar, key, token)
}

/**
 * One worker's handle on a run-scoped baseline jar: cookies, secret slots and identity are the shared jar's; CSRF
 * writes land in the worker's own sub-map (created on first use) and freshness fields write through to the shared jar.
 */
export function workerCsrfHandle(base: SessionJar, worker: string): SessionJar {
  const workers = base.csrfWorkers
  if (!workers) return base
  const own = workers.get(worker) ?? new Map<string, StoredCsrfToken>()
  workers.set(worker, own)
  const handle: SessionJar = Object.create(base, {
    csrfTokens: { value: own, enumerable: true },
    csrfWorker: { value: worker, enumerable: true },
    lastUsedAt: { get: () => base.lastUsedAt, set: (v: number) => void (base.lastUsedAt = v) },
    scopeRevision: {
      get: () => base.scopeRevision,
      set: (v: number) => void (base.scopeRevision = v),
    },
    vaultRefreshedAt: {
      get: () => base.vaultRefreshedAt,
      set: (v: number) => void (base.vaultRefreshedAt = v),
    },
  })
  return handle
}

/** Secret-slot key of a CSRF map key: per-worker sub-map tokens get worker-scoped slots. */
export function csrfSlotKey(worker: string | null, mapKey: string): string {
  return worker === null ? mapKey : `${worker}\0${mapKey}`
}

/** Every CSRF map of a (shared) jar with its worker: the jar's own map, then each worker sub-map. */
export function csrfMapsOf(jar: SessionJar): Array<[string | null, Map<string, StoredCsrfToken>]> {
  return [[jar.csrfWorker, jar.csrfTokens], ...(jar.csrfWorkers?.entries() ?? [])]
}

/**
 * Every CSRF token of `jar` (each worker sub-map included) a replaced session leaves stale. A double-submit token, whose
 * value a live jar cookie still carries, pairs with that cookie instead of the session and is not listed.
 */
export function sessionBoundCsrfTokens(jar: SessionJar): Array<[string | null, string]> {
  const now = Date.now()
  const mirrored = new Set(
    [...jar.cookies.values()]
      .filter(c => !cookieExpired(c.cookie, now))
      .flatMap(({ cookie: { value } }) => [value, decodeCookieValue(value)]),
  )
  return csrfMapsOf(jar).flatMap(([worker, tokens]) =>
    [...tokens].flatMap(([key, t]): Array<[string | null, string]> =>
      mirrored.has(t.value) ? [] : [[worker, key]],
    ),
  )
}

/** True when any CSRF map of `jar` (every worker sub-map included) holds a token for `origin`. */
export function jarHoldsOriginCsrf(jar: SessionJar, origin: CanonicalOrigin): boolean {
  return csrfMapsOf(jar).some(([, map]) => [...map.keys()].some(k => k.startsWith(`${origin}\0`)))
}

/** Path prefixes used to key CSRF tokens by `(origin, pathPrefix)` with origin fallback. */
function csrfPathPrefixes(pathname: string): string[] {
  const out: string[] = []
  let cursor = pathname || '/'
  for (;;) {
    out.push(cursor)
    if (cursor === '/' || cursor === '') break
    const idx = cursor.lastIndexOf('/')
    cursor = idx <= 0 ? '/' : cursor.slice(0, idx)
  }
  return out
}

export const newerCsrf = (a: StoredCsrfToken | undefined, b: StoredCsrfToken): boolean =>
  !a || (b.generation ?? 0) > (a.generation ?? 0)

/**
 * CSRF custody slot of a jar token: `header` carriers (cookie / `<meta>` / response header / JSON) vs the hidden
 * `<input>` `form_field` a urlencoded submit echoes, so a `<meta>` token never shadows the form field's name or value.
 * A generic `<meta name="*token">` keeps its own `generic_meta` slot, so an unrelated page token never overwrites or
 * shadows a real header carrier. One more class, one `<form>`'s own field under its action path, is read by exact path only ({@link formActionCsrfOf}).
 */
export type CsrfCustody = 'header' | 'form_field' | 'generic_meta'
const CUSTODY_SUFFIX = {
  header: '',
  form_field: '\0form_field',
  generic_meta: '\0generic_meta',
} as const satisfies Record<CsrfCustody, string>

/** Map key of an `(origin, pathPrefix)` CSRF key in `custody` (header keys stay the bare `origin\0path`). */
export function csrfCustodyKey(mapKey: string, custody: CsrfCustody): string {
  return `${mapKey}${CUSTODY_SUFFIX[custody]}`
}

const FORM_ACTION_CUSTODY_SUFFIX = '\0form_action'

/** Map key of the token a form submitting to `actionPath` on `on`'s origin carries. */
export const formActionCsrfKey = (on: URL, actionPath: string): string =>
  `${on.origin}\0${actionPath}${FORM_ACTION_CUSTODY_SUFFIX}`

export const isFormActionCsrfKey = (mapKey: string): boolean =>
  mapKey.endsWith(FORM_ACTION_CUSTODY_SUFFIX)

/** `key` is `origin\0path` plus exactly `custody`'s suffix (a URL path never holds a NUL). */
const inCsrfCustody = (key: string, custody: CsrfCustody): boolean => {
  const [origin, path] = key.split('\0', 2)
  return key === csrfCustodyKey(`${origin}\0${path}`, custody)
}

/**
 * Newest accepted `(origin, pathPrefix)` token across `maps` (longest prefix first), else the newest accepted
 * same-origin token.
 */
function newestCsrfToken(
  maps: readonly Map<string, StoredCsrfToken>[],
  url: URL,
  custody: CsrfCustody,
  accept: (token: StoredCsrfToken) => boolean,
): StoredCsrfToken | undefined {
  for (const prefix of csrfPathPrefixes(url.pathname)) {
    let hit: StoredCsrfToken | undefined
    for (const map of maps) {
      const token = map.get(csrfCustodyKey(`${url.origin}\0${prefix}`, custody))
      if (token && accept(token) && newerCsrf(hit, token)) hit = token
    }
    if (hit) return hit
  }
  let latest: StoredCsrfToken | undefined
  for (const map of maps)
    for (const [key, token] of map.entries())
      if (
        key.startsWith(`${url.origin}\0`) &&
        inCsrfCustody(key, custody) &&
        accept(token) &&
        newerCsrf(latest, token)
      )
        latest = token
  return latest
}

/**
 * CSRF token for `url` in `custody`. A token paired with the jar's CURRENT session cookies wins first (own map, then a
 * run-scoped jar's freshest sibling-worker token), so a session cookie rotated by another worker never rides beside
 * this worker's stale token; with no paired token, own-map-first then sibling (Phase-0 harvests serve later workers).
 */
export function lookupCsrfCustody(
  jar: SessionJar,
  url: URL,
  custody: CsrfCustody,
): StoredCsrfToken | undefined {
  const own = [jar.csrfTokens]
  const siblings = jar.csrfWorkers
    ? [...jar.csrfWorkers].filter(([w]) => w !== jar.csrfWorker).map(([, m]) => m)
    : []
  const stamp = jarSessionPairStamp(jar, url)
  const paired = (t: StoredCsrfToken): boolean => t.pairStamp === stamp
  const any = (): boolean => true
  return (
    newestCsrfToken(own, url, custody, paired) ??
    newestCsrfToken(siblings, url, custody, paired) ??
    newestCsrfToken(own, url, custody, any) ??
    newestCsrfToken(siblings, url, custody, any)
  )
}

/**
 * Per map key, the token a read-only clone of `source` seeds: the newest token paired with `source`'s current cookies
 * (the cookies the clone copies), else the newest token; returned oldest-first so the clone keeps LRU order.
 */
export function cloneSeedCsrfTokens(
  source: SessionJar,
): Array<[string, { worker: string | null; token: StoredCsrfToken }]> {
  const stamps = new Map<string, string | null>()
  const stampOf = (key: string): string | null => {
    if (!stamps.has(key)) {
      const url = csrfKeyOriginUrl(key)
      stamps.set(key, url ? jarSessionPairStamp(source, url) : null)
    }
    return stamps.get(key) ?? null
  }
  const newest = new Map<string, { worker: string | null; token: StoredCsrfToken }>()
  for (const [worker, map] of csrfMapsOf(source))
    for (const [k, token] of map.entries()) {
      const prev = newest.get(k)?.token
      const paired = token.pairStamp !== undefined && token.pairStamp === stampOf(k)
      const prevPaired = prev?.pairStamp !== undefined && prev.pairStamp === stampOf(k)
      if (paired === prevPaired ? newerCsrf(prev, token) : paired) newest.set(k, { worker, token })
    }
  return [...newest].sort(([, a], [, b]) => (a.token.generation ?? 0) - (b.token.generation ?? 0))
}

/** Host ports of the shared carrier binder: the broker's double-submit decoder and its run secret registry. */
export interface CsrfCarrierPorts {
  readonly decodeToken: (raw: string) => string
  readonly registerSecret: (label: string, value: string) => void
}

type FormCarrier = NonNullable<ReturnType<typeof resolveFormCarrier>>
type BodyBinding = { body: string | Buffer | undefined }

/** One outbound hop as the shared H1/H2 carrier binder sees it (same fields on both transports). */
export interface CsrfCarrierHop {
  readonly jar: SessionJar | undefined
  readonly url: URL
  readonly method: string
  readonly bind: CsrfBind | undefined
  /** A cross-origin hop never carries the jar's anti-forgery tokens. */
  readonly crossOrigin: boolean
  /** Caller-supplied request headers: a proof script's deliberate CSRF header value always wins. */
  readonly callerHeaders: HeaderBag
  /** Outbound wire headers, mutated in place (CSRF header, re-encoded multipart `content-type`). */
  readonly outboundHeaders: StagedOutboundHeaders
  /** Header names the persona vault wrote onto `outboundHeaders` (static seed/login snapshots). */
  readonly vaultHeaderNames: readonly string[]
  readonly vaultCookies: ReadonlyMap<string, string>
  /** Cookies (jar + vault, name -> raw value) on this hop's outgoing `Cookie` header. */
  readonly outgoingCookies: ReadonlyMap<string, string>
  readonly body: string | Buffer | undefined
  readonly multipartParts: readonly BrokerMultipartPart[] | undefined
}

/** What the shared binder put on one hop's wire. */
export interface CsrfCarrierBinding {
  readonly body: string | Buffer | undefined
  /** Lower-cased header name the binder wrote the token into (`undefined` = no header injected). */
  readonly injectedHeaderName: string | undefined
  /** `vaultHeaderNames` minus any vault header the binder took out of vault custody. */
  readonly vaultHeaderNames: string[]
  /** Carriers this hop's binder put a persona token on (empty = none; the `csrf` wire attestation's one source). */
  readonly carriers: CsrfWireCarriers
  /** ABN R6: the pre-redaction, names-only CSRF wire binding (`null` = the binder bound nothing). */
  readonly wireBinding: WireCsrfBinding | null
}

type FormSubmitHop = Pick<CsrfCarrierHop, 'url' | 'body' | 'multipartParts' | 'callerHeaders'>

/** The request text the script wrote. A custody placeholder's hex digest survives every form / JSON encoding of it. */
function scriptTextOf(hop: FormSubmitHop): string {
  const body = Buffer.isBuffer(hop.body) ? hop.body.toString('latin1') : (hop.body ?? '')
  const parts = (hop.multipartParts ?? []).map(p => p.content ?? '')
  return [body, ...parts, ...Object.values(hop.callerHeaders ?? {})].join('\n')
}

/**
 * The per-form token `hop` submits (`undefined`: the page-level custody applies), read only from the hop's own jar:
 *   1. the one per-form token whose custody placeholder the script echoed, so a token copied out of one form and sent to
 *      a sibling object's path is that form's token, as it was when the script held the raw value;
 *   2. else the token of the form whose action is exactly this path (own worker map first), unless the session rotated
 *      since it was rendered while the page-level token (`pageField`) pairs with the current session.
 */
function formActionCsrfOf(
  jar: SessionJar,
  hop: FormSubmitHop,
  pageField: StoredCsrfToken | undefined,
): StoredCsrfToken | undefined {
  const maps = csrfMapsOf(jar).map(([, map]) => map)
  const originPrefix = `${hop.url.origin}\0`
  const held = maps.flatMap(map =>
    [...map].filter(([k]) => isFormActionCsrfKey(k) && k.startsWith(originPrefix)),
  )
  if (held.length === 0) return undefined
  const text = scriptTextOf(hop)
  if (text.includes('sha256-')) {
    const echoed = new Map(
      held.flatMap(([, t]) => (text.includes(csrfTokenDigest(t.value)) ? [[t.value, t]] : [])),
    )
    const [only] = echoed.values()
    if (only !== undefined && echoed.size === 1) return only
  }
  const key = formActionCsrfKey(hop.url, hop.url.pathname)
  const stamp = jarSessionPairStamp(jar, hop.url)
  const paired = (t: StoredCsrfToken | undefined): boolean => t?.pairStamp === stamp
  const [own, ...siblings] = maps.map(map => map.get(key))
  const newest = (tokens: readonly (StoredCsrfToken | undefined)[]): StoredCsrfToken | undefined =>
    tokens.reduce((hit, t) => (t && newerCsrf(hit, t) ? t : hit), undefined)
  const current = paired(own) ? own : newest(siblings.filter(paired))
  return current ?? (paired(pageField) ? undefined : (own ?? newest(siblings)))
}

// @syntactic-regex: rfc RFC 9110 §9.2.1 unsafe methods — a CSRF carrier rides on them.
const UNSAFE_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const headerEntry = (headers: HeaderBag, lower: string) =>
  Object.entries(headers ?? {}).find(([k]) => k.toLowerCase() === lower)

/**
 * CSRF token to bind on a same-origin hop: the configured cookie, else the jar's stored header-custody token (a hidden
 * `<input>` there yields to `formAction`, the field of the form that submits to this hop), else a double-submit cookie
 * supplied by the Persona Vault, else a generic `<meta name="*token">`.
 */
function resolveHopCsrfToken(
  jar: SessionJar,
  url: URL,
  cookieName: string | undefined,
  vaultCookies: ReadonlyMap<string, string>,
  decodeToken: (raw: string) => string,
  formAction: StoredCsrfToken | undefined,
): StoredCsrfToken | undefined {
  const now = Date.now()
  const jarCookieToken = (named: (name: string) => boolean): StoredCsrfToken | undefined => {
    for (const entry of jar.cookies.values()) {
      const { cookie } = entry
      if (
        jarredCookieAdmits(entry, url) &&
        named(cookie.name) &&
        // An `HttpOnly` cookie is unreadable to app JS: never a header token (C99 M5).
        !cookie.httpOnly &&
        cookiePathMatches(url.pathname, cookie.path) &&
        jarCookieRidesToOrigin(cookie, url) &&
        !cookieExpired(cookie, now)
      )
        return {
          value: decodeToken(cookie.value),
          sourceKind: 'cookie',
          detectedName: cookie.name,
          updatedAt: now,
        }
    }
    return undefined
  }
  if (cookieName) {
    const configured = jarCookieToken(name => name === cookieName)
    if (configured) return configured
  }
  const stored = lookupCsrfCustody(jar, url, 'header')
  // A hidden `<input>` is a form-field carrier: in header custody it only backs up a double-submit cookie riding this hop
  // (a page rendered beside the cookie overwrites the cookie's header slot; the header must echo the cookie it rides with).
  if (stored && stored.sourceKind !== 'hidden_input') return stored
  const doubleSubmit = jarCookieToken(name => csrfCookieNameRegex.test(name))
  if (doubleSubmit) return doubleSubmit
  if (formAction) return { ...formAction, value: decodeToken(formAction.value) }
  // A generic `<meta>` token newer than the stored hidden field replaces it, but never a double-submit cookie.
  const generic = lookupCsrfCustody(jar, url, 'generic_meta')
  if (stored && !(generic && newerCsrf(stored, generic))) return stored
  for (const [name, value] of vaultCookies)
    if (csrfCookieNameRegex.test(name) && value)
      return {
        value: decodeToken(value),
        sourceKind: 'vault_cookie',
        detectedName: name,
        updatedAt: now,
      }
  return generic
}

/**
 * Write the anti-forgery header. Precedence: an explicit per-request caller header (a proof script's deliberate
 * tamper/echo) > the live jar token paired with the session cookies riding the hop > a static vault header snapshot
 * captured at seed/login time. A header the vault no longer supplies drops out of vault custody.
 */
function bindCsrfHeader(
  hop: CsrfCarrierHop,
  headerName: string,
  token: StoredCsrfToken,
  vaultHeaderNames: string[],
): { injected: boolean; vaultHeaderNames: string[] } {
  const lower = headerName.toLowerCase()
  const outbound = hop.outboundHeaders
  const existingKey = Object.keys(outbound).find(k => k.toLowerCase() === lower)
  const dropped = (): string[] => vaultHeaderNames.filter(n => n !== lower)
  const caller = headerEntry(hop.callerHeaders, lower)
  if (caller) {
    // The persona vault overlay never silently clobbers a caller-chosen CSRF header value.
    if (existingKey === undefined || outbound[existingKey] === caller[1])
      return { injected: false, vaultHeaderNames }
    delete outbound[existingKey]
    outbound[caller[0]] = caller[1]
    return { injected: false, vaultHeaderNames: dropped() }
  }
  let names = vaultHeaderNames
  if (existingKey !== undefined) {
    const staticVaultSnapshot = vaultHeaderNames.includes(lower)
    const liveJarToken = token.sourceKind !== 'vault_cookie'
    if (!staticVaultSnapshot || !liveJarToken || hop.outgoingCookies.size === 0)
      return { injected: false, vaultHeaderNames }
    delete outbound[existingKey]
    names = dropped()
  }
  outbound[lower] = token.value
  return { injected: true, vaultHeaderNames: names }
}

/**
 * Form-field carrier of a urlencoded / multipart submit: the submitting form's own field, else the page-level
 * hidden-input custody token; the header token only fills a
 * field name no hidden input claims (a `<meta>` header token never renames or re-values the form field). `null` = no
 * attested name is known: the binder never invents one.
 */
function resolveFormCarrier(
  jar: SessionJar,
  url: URL,
  configuredField: string | undefined,
  headerToken: StoredCsrfToken,
  formAction: StoredCsrfToken | undefined,
): { name: string; token: StoredCsrfToken } | null {
  const field = formAction ?? lookupCsrfCustody(jar, url, 'form_field')
  const name = configuredField ?? field?.detectedName ?? headerToken.detectedName
  if (name === undefined) return null
  return { name, token: field?.detectedName === name ? field : headerToken }
}

/** JSON carrier key of a JSON submit: the configured field, else a JSON-discovered token's own key (`null` = none). */
const jsonCarrierKeyOf = (cfg: Exclude<CsrfBind, boolean>, token: StoredCsrfToken): string | null =>
  cfg.fieldName ?? (token.sourceKind === 'json' ? (token.detectedName ?? null) : null)

/** The jar holds a server-rendered form-field (hidden-input custody) token for `url`. */
const serverNamedFormField = (jar: SessionJar, url: URL): boolean =>
  lookupCsrfCustody(jar, url, 'form_field') !== undefined

/**
 * Body carrier of an unsafe submit: a urlencoded / structured multipart form field or a JSON key. A raw caller-encoded
 * multipart body is never rewritten (a real browser capture replays its own form verbatim). The carrier is spliced into
 * the staged bytes: everything the script wrote reaches the wire byte-identical.
 */
function bindCsrfBody(
  hop: CsrfCarrierHop & { readonly jar: SessionJar },
  cfg: Exclude<CsrfBind, boolean>,
  headerToken: StoredCsrfToken,
  field: FormCarrier | null,
  presented: CsrfCarrierPresentation[],
): BodyBinding {
  const { outboundHeaders, multipartParts } = hop
  const ct = headerEntry(outboundHeaders, 'content-type')?.[1]?.toLowerCase() ?? ''
  const multipartForm = ct.includes('multipart/form-data')
  const multipart = multipartForm && Boolean(multipartParts?.length)
  if (field === null && (ct.includes('application/x-www-form-urlencoded') || multipartForm))
    return { body: hop.body }
  if (field !== null && multipart) {
    const {
      name,
      token: { value },
    } = field
    presented.push({ name, value })
    const parts = multipartParts ?? []
    // A script-supplied field (even empty) stays verbatim; only an absent CSRF field is attached.
    if (parts.some(p => p.name === name)) return { body: hop.body }
    const carrier: BrokerMultipartPart = { name, contentType: 'text/plain', content: value }
    return { body: reencodeMultipartBody(hop, [...parts, carrier]) }
  }
  // Bytes that are not UTF-8 are no form / JSON text the binder can read: sent exactly as staged, unbound.
  const text = wireBodyTextOf(hop.body)
  if (text === null) return { body: hop.body }
  if (field !== null && ct.includes('application/x-www-form-urlencoded')) {
    presented.push({ name: field.name, value: field.token.value })
    if (formFieldNames(text).has(field.name)) return { body: hop.body }
    return {
      body: wireBodyLike(hop.body, appendFormField(text, field.name, field.token.value)),
    }
  }
  const name = jsonCarrierKeyOf(cfg, headerToken)
  if (ct.includes('application/json') && name !== null) {
    // An empty body becomes `{}`; a malformed or non-object JSON body is left untouched.
    const bound = appendJsonMember(text, name, headerToken.value)
    if (bound === null) return { body: hop.body }
    presented.push({ name, value: headerToken.value })
    return { body: wireBodyLike(hop.body, bound) }
  }
  return { body: hop.body }
}

/**
 * THE automatic CSRF carrier binder for every HTTP transport (per hop): same-origin only, it binds
 * the jar's (or configured cookie's / vault's) token onto the anti-forgery header, and on an unsafe submit onto the
 * form field (urlencoded AND structured multipart) or the JSON key. Every token value it
 * presents is attested under the principal's jar session before the hop reaches the wire.
 */
export function bindCsrfCarrier(hop: CsrfCarrierHop, ports: CsrfCarrierPorts): CsrfCarrierBinding {
  const { jar, bind } = hop
  const unbound = (): CsrfCarrierBinding => {
    // An unbound hop's echoed placeholders all stay literal on the wire (recorded, never stripped).
    const { literalPlaceholderCarriers } = gateCsrfEchoes(hop, NO_CARRIER_SLOTS)
    return {
      ...{ body: hop.body, injectedHeaderName: undefined },
      ...{ vaultHeaderNames: [...hop.vaultHeaderNames], carriers: [] },
      wireBinding:
        literalPlaceholderCarriers.length === 0
          ? null
          : { headerName: null, mirroredCookie: null, bodyFields: [], literalPlaceholderCarriers },
    }
  }
  if (!bind || hop.crossOrigin) return unbound()
  const cfg = bind === true ? {} : bind
  const decode = ports.decodeToken
  const formAction =
    jar && formActionCsrfOf(jar, hop, lookupCsrfCustody(jar, hop.url, 'form_field'))
  const stored =
    jar && resolveHopCsrfToken(jar, hop.url, cfg.cookieName, hop.vaultCookies, decode, formAction)
  if (!jar || !stored) return unbound()
  // A cookie-carried token presents the value of the cookie the hop actually sends (double-submit custody).
  const token = mirrorOutgoingCsrfCookie(stored, hop.outgoingCookies, ports.decodeToken)
  const presented: CsrfCarrierPresentation[] = [
    { name: token.detectedName ?? 'token', value: token.value },
  ]
  // A header-credential persona only needs the header to satisfy a passive jar session's CSRF check; never rewrite
  // its probe body (the body is the exchange's evidence) — unless a session cookie rides the hop AND the server itself
  // named a form-field carrier (a rendered `<form>` / hidden input in the jar): that session's check may read only it.
  const headerOnlyHop =
    hop.vaultCookies.size === 0 &&
    hop.vaultHeaderNames.length > 0 &&
    !(
      hop.outgoingCookies.size > 0 &&
      (formAction !== undefined || serverNamedFormField(jar, hop.url))
    )
  const bindsBody = UNSAFE_METHODS.has(hop.method) && !headerOnlyHop
  const field = resolveFormCarrier(jar, hop.url, cfg.fieldName, token, formAction)
  const headerName = (cfg.headerName ?? csrfRequestHeaderOf(token)).toLowerCase()
  const validHeader = !/[\r\n\0]/.test(headerName)
  const jsonKey = jsonCarrierKeyOf(cfg, token)
  // Same-jar echo gate: an echoed placeholder in the binder's own carrier slot carries THIS jar's carrier token;
  // every other placeholder stays literal on the wire and is recorded.
  const slots: CsrfCarrierSlots = {
    header: validHeader ? headerName : null,
    formField: bindsBody && field !== null ? { name: field.name, value: field.token.value } : null,
    jsonKey: bindsBody && jsonKey !== null ? { name: jsonKey, value: token.value } : null,
  }
  const echoed = gateCsrfEchoes(hop, slots)
  const { body: echoedBody, multipartParts, callerHeaders } = echoed
  const scriptHop = { ...hop, jar, body: echoedBody, multipartParts, callerHeaders }
  const header = validHeader
    ? bindCsrfHeader(scriptHop, headerName, token, [...hop.vaultHeaderNames])
    : { injected: false, vaultHeaderNames: [...hop.vaultHeaderNames] }
  const injectedHeaderName = header.injected ? headerName : undefined
  const contentTypeBefore = headerEntry(hop.outboundHeaders, 'content-type')?.[1] ?? ''
  const body = bindsBody
    ? bindCsrfBody(scriptHop, cfg, token, field, presented)
    : { body: echoedBody }
  for (const { label, value } of csrfCarrierSecretEntries(jar.session, presented))
    ports.registerSecret(label, value)
  // A rewritten body is a host-bound CSRF field; the script's own body never is.
  const bodyCarrier: CsrfWireCarrier | null =
    body.body === hop.body
      ? null
      : headerEntry(hop.outboundHeaders, 'content-type')?.[1]?.toLowerCase().includes('json')
        ? 'json_field'
        : 'form_field'
  return {
    body: body.body,
    injectedHeaderName,
    vaultHeaderNames: header.vaultHeaderNames,
    wireBinding: stampWireCsrfBinding({
      ...{ jar, token, outgoingCookies: hop.outgoingCookies, vaultCookies: hop.vaultCookies },
      ...{ injectedHeaderName: injectedHeaderName ?? null },
      ...{ headerValue: token.value, decodeToken: decode, carrierField: field?.name ?? null },
      before: { body: echoedBody, multipartParts, contentType: contentTypeBefore },
      after: {
        ...{
          body: body.body,
          multipartParts: body.body === echoedBody ? multipartParts : undefined,
        },
        contentType: headerEntry(hop.outboundHeaders, 'content-type')?.[1] ?? '',
      },
      literalPlaceholderCarriers: echoed.literalPlaceholderCarriers,
    }),
    carriers: [
      ...(injectedHeaderName !== undefined ? ['header' as const] : []),
      ...(bodyCarrier ? [bodyCarrier] : []),
    ],
  }
}
