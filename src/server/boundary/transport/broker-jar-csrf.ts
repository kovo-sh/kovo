/**
 * CSRF custody layer of the broker session jar: RFC-6265 cookie matching, per-worker CSRF sub-map handles,
 * `(origin, pathPrefix)` keyed token lookup, and the session-pair stamp that binds a synchronizer token to the jar
 * cookies it was harvested under (so a token is never replayed beside a session cookie that rotated after it).
 *
 * Split out of `broker-jar.ts`; `BrokerJarBase` is the only stateful caller.
 */
import { createHash } from 'node:crypto'
import type { CsrfBind } from '../../../replay-spec.ts'
import type { JarCookieEntry, SessionJar, StoredCsrfToken } from './broker-jar.ts'
import type { BrokerMultipartPart } from './broker-types.ts'
import type { CsrfWireCarrier, CsrfWireCarriers } from './broker-csrf-wire-binding.ts'
import { mirrorOutgoingCsrfCookie, stampWireCsrfBinding } from './broker-csrf-wire-stamp.ts'
import type { WireCsrfBinding } from '../../core/ports/kernel-host-ports.ts'
import { CSRF_HTML_SCAN_BUDGETS } from '../../core/budgets/run-safety-budgets-transport.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { csrfCookieNameRegex } from '../../core/http/csrf-extract.ts'
import {
  type HtmlToken,
  decodeHtmlWireCharRefs,
  htmlAttributeOf,
  htmlFormScopes,
} from '../../core/http/html-wire-codec.ts'
import { safeJsonParse } from '../../core/ports/store-primitives.ts'
import { decodeMultipartEnvelope } from '../../protocol/operation-ir.ts'
import {
  reencodeMultipartBody,
  rehydrateCsrfPlaceholders,
  stripCsrfPlaceholders,
} from './broker-csrf-placeholder-rehydrate.ts'
import { jarCookieRidesToOrigin } from '../../broker-session-isolation.ts'
import { cookiePathMatches, storedCookieHostAdmits } from '../../core/http/cookie-scope.ts'
import {
  type CsrfCarrierPresentation,
  csrfCarrierSecretEntries,
} from './broker-csrf-attestation.ts'

/**
 * Session half of a CSRF pair: digest of every live jar cookie that domain-matches `url` (path-independent, so a token
 * keyed at `/app` and a submit to `/app/items` compare the same session). Equal stamps = the token was harvested under
 * exactly the cookies the jar would replay now; a rotated session cookie changes the stamp.
 */
export function jarSessionPairStamp(
  cookies: ReadonlyMap<string, JarCookieEntry>,
  url: URL,
  now = Date.now(),
): string {
  const lines: string[] = []
  for (const c of cookies.values()) {
    if (!storedCookieHostAdmits(c, url)) continue
    if (c.expiresAt !== undefined && c.expiresAt <= now) continue
    lines.push(`${c.key}\0${c.value}`)
  }
  return createHash('sha256').update(lines.sort().join('\n')).digest('hex')
}

/** Origin URL of a CSRF map key (`origin\0pathPrefix[\0form_field]`), or `null` when the key is not origin-shaped. */
export function csrfKeyOriginUrl(mapKey: string): URL | null {
  const origin = mapKey.split('\0', 1)[0] ?? ''
  return URL.canParse(origin) ? new URL(origin) : null
}

/** Stamp `token` with the session pair of `cookies` for its map key's origin (unstamped when the key has no origin). */
export function stampCsrfPair(
  cookies: ReadonlyMap<string, JarCookieEntry>,
  mapKey: string,
  token: StoredCsrfToken,
): void {
  const url = csrfKeyOriginUrl(mapKey)
  if (url) token.pairStamp = jarSessionPairStamp(cookies, url)
  else delete token.pairStamp
}

/**
 * Re-stamp every token `jar`'s own CSRF map gained after `sinceGeneration`: one response capture interleaves Set-Cookie
 * and CSRF writes (a CSRF cookie can land before the session cookie of the same response), so the pair is settled once
 * the whole capture has landed.
 */
export function restampCsrfPairsSince(jar: SessionJar, sinceGeneration: number): void {
  for (const [key, token] of jar.csrfTokens)
    if ((token.generation ?? 0) > sinceGeneration) stampCsrfPair(jar.cookies, key, token)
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

/** True when any CSRF map of `jar` (every worker sub-map included) holds a token for `origin`. */
export function jarHoldsOriginCsrf(jar: SessionJar, origin: string): boolean {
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
 */
export type CsrfCustody = 'header' | 'form_field'
const FORM_FIELD_CUSTODY_SUFFIX = '\0form_field'

/** Map key of an `(origin, pathPrefix)` CSRF key in `custody` (header keys stay the bare `origin\0path`). */
export function csrfCustodyKey(mapKey: string, custody: CsrfCustody): string {
  return custody === 'header' ? mapKey : `${mapKey}${FORM_FIELD_CUSTODY_SUFFIX}`
}

const inCsrfCustody = (key: string, custody: CsrfCustody): boolean =>
  key.endsWith(FORM_FIELD_CUSTODY_SUFFIX) === (custody === 'form_field')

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
  const stamp = jarSessionPairStamp(jar.cookies, url)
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
      stamps.set(key, url ? jarSessionPairStamp(source.cookies, url) : null)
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

/** One hidden `<input>` a rendered POST `<form>` submits (entity-decoded value, exactly what a browser echoes). */
export interface FormHiddenInput {
  readonly name: string
  readonly value: string
}

/**
 * Same-`<form>` hidden-input custody of a form-field CSRF token: every hidden `<input>` the SAME rendered POST `<form>`
 * carries beside the CSRF field (multi-token / single-use nonce forms), structurally scoped to that form element (no
 * field-name matching) and keyed by the form's resolved action (`origin + pathname`).
 */
export interface FormCompanionRecord {
  readonly actionKey: string
  readonly csrfFieldName: string
  /** Sibling hidden inputs, the CSRF field itself excluded, in document order. */
  readonly hidden: readonly FormHiddenInput[]
  /** Set once an unsafe submit has carried this render's tokens (a single-use nonce is then spent). */
  spent: boolean
}

/** Typed fact: an unsafe submit spent one form render's hidden tokens; re-GET the form before the next submit. */
export interface FormTokenConsumedFact {
  readonly kind: 'form_token_consumed'
  readonly action: string
  readonly csrfFieldName: string
  /** Companion fields the broker attached (names only; values are never surfaced). */
  readonly fieldNames: readonly string[]
  /** True when this render was already spent by an earlier submit (its nonces are likely stale). */
  readonly replayedSpentRender: boolean
}

/** The submit's form-token fact once the app REJECTED it (`>= 400`); an accepted submit surfaces nothing. */
export function rejectedFormSubmit(
  fact: FormTokenConsumedFact | null,
  status: number,
): (FormTokenConsumedFact & { readonly status: number }) | null {
  return fact && status >= 400 ? { ...fact, status } : null
}

/**
 * Companion records hang off the jar token OBJECT: a re-GET of the form writes a new token (fresh record), and jar
 * eviction / purge / persona disposal drops the token, so the companions die with the jar that owns them.
 */
const formCompanionsByToken = new WeakMap<
  StoredCsrfToken,
  ReadonlyMap<string, FormCompanionRecord>
>()

/** Formset scaffolding inputs (an empty-form template's `-__prefix__-` slot, `initial-` shadow values): never sent. */
const FORMSET_SCAFFOLD_FIELD_RE = /-__prefix__-|^initial-/
let formCompanionScanTruncationWarned = false

/** Form action key of a request / resolved action URL: query-free, so a submit's query string never splits custody. */
export const formActionKey = (url: URL): string => `${url.origin}${url.pathname}`

/** The character-reference-decoded, trimmed value of attribute `name` (`undefined` when absent). */
function decodedAttribute(token: HtmlToken, name: string): string | undefined {
  const raw = htmlAttributeOf(token, name)
  return raw === undefined ? undefined : decodeHtmlWireCharRefs(raw).trim()
}

/**
 * Every rendered POST `<form>` in the registered HTML scan window (WHATWG form scoping via `htmlFormScopes`): resolved
 * action key + its enabled, non-scaffold hidden inputs.
 */
function renderedPostForms(
  html: string,
  pageUrl: URL,
): Array<{ actionKey: string; hidden: FormHiddenInput[] }> {
  const { maxScanChars } = CSRF_HTML_SCAN_BUDGETS
  if (html.length > maxScanChars && !formCompanionScanTruncationWarned) {
    formCompanionScanTruncationWarned = true
    process.emitWarning(`form companion scan clipped to ${maxScanChars} of ${html.length} chars`, {
      code: 'KOVO_FORM_COMPANION_SCAN_TRUNCATED',
    })
  }
  const window = html.length > maxScanChars ? html.slice(0, maxScanChars) : html
  const forms: Array<{ actionKey: string; hidden: FormHiddenInput[] }> = []
  for (const scope of htmlFormScopes(window)) {
    if (decodedAttribute(scope.form, 'method')?.toLowerCase() !== 'post') continue
    const action = decodedAttribute(scope.form, 'action') || pageUrl.href
    const resolved = URL.canParse(action, pageUrl) ? new URL(action, pageUrl) : null
    if (!resolved || resolved.origin !== pageUrl.origin) continue
    const hidden: FormHiddenInput[] = []
    for (const input of scope.contents) {
      if (input.kind !== 'tag' || input.name !== 'input') continue
      const name = decodedAttribute(input, 'name')
      if (!name || decodedAttribute(input, 'type')?.toLowerCase() !== 'hidden') continue
      if (htmlAttributeOf(input, 'disabled') !== undefined) continue
      if (FORMSET_SCAFFOLD_FIELD_RE.test(name)) continue
      hidden.push({ name, value: decodedAttribute(input, 'value') ?? '' })
    }
    forms.push({ actionKey: formActionKey(resolved), hidden })
  }
  return forms
}

/**
 * After one response capture: bind every form-field CSRF token `jar` gained since `sinceGeneration` to the hidden
 * inputs of each rendered POST `<form>` of `pageUrl`'s HTML that carries that exact CSRF field (name + value).
 */
export function harvestFormCompanions(
  jar: SessionJar,
  sinceGeneration: number,
  pageUrl: URL,
  html: string,
  decodeToken: (raw: string) => string,
): void {
  let forms: ReturnType<typeof renderedPostForms> | undefined
  for (const [key, token] of jar.csrfTokens) {
    if ((token.generation ?? 0) <= sinceGeneration || !inCsrfCustody(key, 'form_field')) continue
    if (!key.startsWith(`${pageUrl.origin}\0`) || token.detectedName === undefined) continue
    forms ??= html ? renderedPostForms(html, pageUrl) : []
    const records = new Map<string, FormCompanionRecord>()
    for (const form of forms) {
      const field = form.hidden.find(h => h.name === token.detectedName)
      if (!field || decodeToken(field.value) !== token.value || records.has(form.actionKey))
        continue
      const hidden = form.hidden.filter(h => h.name !== token.detectedName)
      if (hidden.length === 0) continue
      records.set(form.actionKey, {
        ...{ actionKey: form.actionKey, csrfFieldName: token.detectedName, hidden },
        spent: false,
      })
    }
    if (records.size > 0) formCompanionsByToken.set(token, records)
  }
}

/**
 * The form render `url` submits to: across the jar's CSRF maps (every worker sub-map included), the form-field token
 * whose rendered `<form>` action is `url`'s path — paired with the jar's current session cookies first, then newest.
 */
export function lookupFormCompanions(
  jar: SessionJar,
  url: URL,
): { token: StoredCsrfToken; record: FormCompanionRecord } | undefined {
  const actionKey = formActionKey(url)
  const stamp = jarSessionPairStamp(jar.cookies, url)
  let best: { token: StoredCsrfToken; record: FormCompanionRecord; paired: boolean } | undefined
  for (const [, map] of csrfMapsOf(jar))
    for (const [key, token] of map) {
      if (!key.startsWith(`${url.origin}\0`) || !inCsrfCustody(key, 'form_field')) continue
      const record = formCompanionsByToken.get(token)?.get(actionKey)
      if (!record) continue
      const paired = token.pairStamp === stamp
      if (!best || (paired === best.paired ? newerCsrf(best.token, token) : paired))
        best = { token, record, paired }
    }
  return best && { token: best.token, record: best.record }
}

/**
 * Attach every companion hidden input the form body's `supplied` field names leave ABSENT (a field the script sent —
 * even empty — is its deliberate value and is never overwritten), then mark the render spent. `null` when nothing was
 * attached. Carrier-agnostic: urlencoded params and multipart parts append through `append`.
 */
export function attachFormCompanions(
  supplied: ReadonlySet<string>,
  record: FormCompanionRecord,
  append: (field: FormHiddenInput) => void,
): FormTokenConsumedFact | null {
  const attach = record.hidden.filter(h => !supplied.has(h.name))
  for (const field of attach) append(field)
  const fieldNames = [...new Set(attach.map(h => h.name))]
  if (fieldNames.length === 0) return null
  const replayedSpentRender = record.spent
  record.spent = true
  return {
    ...{
      kind: 'form_token_consumed',
      action: record.actionKey,
      csrfFieldName: record.csrfFieldName,
    },
    ...{ fieldNames, replayedSpentRender },
  }
}

/** Host ports of the shared carrier binder: the broker's double-submit decoder and its run secret registry. */
export interface CsrfCarrierPorts {
  readonly decodeToken: (raw: string) => string
  readonly registerSecret: (label: string, value: string) => void
  /** Run event sink for carrier telemetry (raw multipart splice outcome). */
  readonly emit: (kind: CsrfCarrierEvent, message: string, detail: Record<string, unknown>) => void
}

/** Carrier telemetry kinds: a raw RFC 2046 body the binder spliced, or one it refused to touch (fail closed). */
export type CsrfCarrierEvent =
  | 'broker.csrf.raw_multipart_bound'
  | 'broker.csrf.multipart_undecodable'

type FormCarrier = ReturnType<typeof resolveFormCarrier>
type BodyBinding = { body: string | Buffer | undefined; formConsumed: FormTokenConsumedFact | null }

/** A part name that cannot break out of its quoted `Content-Disposition` parameter. */
const safeDispositionName = (name: string): boolean =>
  name.length > 0 && !['"', '\r', '\n', '\0'].some(c => name.includes(c))

/**
 * C99 M5: bind the form carrier into a RAW `multipart/form-data` body (a caller-encoded envelope, e.g. a binary upload
 * sent as `bodyBase64`, so no structured `multipartParts`). The shared RFC 2046 decoder (`decodeMultipartEnvelope`)
 * reads the body as latin1 (byte-for-byte, binary-safe); absent CSRF + same-form companion parts are spliced in
 * immediately before the close delimiter, every original byte stays verbatim, and the result must re-decode to exactly
 * the original parts plus the added ones. Anything else (body-inferred boundary, no parts, unsafe name, failed
 * re-decode) leaves the body untouched and emits `broker.csrf.multipart_undecodable` — never a partial splice.
 */
function bindRawMultipart(
  hop: CsrfCarrierHop & { readonly jar: SessionJar },
  carrier: FormCarrier,
  ports: CsrfCarrierPorts,
  presented: CsrfCarrierPresentation[],
): BodyBinding {
  const contentType = headerEntry(hop.outboundHeaders, 'content-type')?.[1]
  const bytes = Buffer.isBuffer(hop.body) ? hop.body : Buffer.from(hop.body ?? '', 'utf8')
  const text = bytes.toString('latin1')
  const where = { origin: hop.url.origin, path: hop.url.pathname }
  const refuse = (reason: string): BodyBinding => {
    ports.emit('broker.csrf.multipart_undecodable', 'Raw multipart body left unbound.', {
      ...where,
      reason,
    })
    return { body: hop.body, formConsumed: null }
  }
  const env = decodeMultipartEnvelope(contentType, text)
  if (!env || env.boundarySource !== 'header' || env.parts.length === 0) return refuse('envelope')
  const supplied = new Set(env.parts.flatMap(p => (p.name === null ? [] : [p.name])))
  const added: FormHiddenInput[] = []
  if (!supplied.has(carrier.name)) added.push({ name: carrier.name, value: carrier.token.value })
  added.push(...(carrier.form?.record.hidden.filter(h => !supplied.has(h.name)) ?? []))
  presented.push({ name: carrier.name, value: carrier.token.value })
  if (added.length === 0) return { body: hop.body, formConsumed: null }
  const { eol } = env,
    marker = `--${env.boundary}`
  if (added.some(h => !safeDispositionName(h.name) || h.value.includes(marker)))
    return refuse('field')
  // The close delimiter `<eol>--boundary--` sits right before its 2-byte `--` suffix and the epilogue.
  const at = text.length - env.epilogue.length - 2 - marker.length - eol.length
  if (!text.startsWith(`${eol}${marker}--`, at)) return refuse('close_delimiter')
  const disposition = (name: string) => `Content-Disposition: form-data; name="${name}"`
  const inserted = added
    .map(h => `${eol}${marker}${eol}${disposition(h.name)}${eol}${eol}${h.value}`)
    .join('')
  const spliced = Buffer.concat([
    bytes.subarray(0, at),
    Buffer.from(inserted, 'utf8'),
    bytes.subarray(at),
  ])
  const check = decodeMultipartEnvelope(contentType, spliced.toString('latin1'))
  if (check?.parts.length !== env.parts.length + added.length) return refuse('re_decode')
  const formConsumed = carrier.form
    ? attachFormCompanions(supplied, carrier.form.record, () => undefined)
    : null
  ports.emit('broker.csrf.raw_multipart_bound', 'CSRF carrier spliced into raw multipart.', {
    ...where,
    fields: added.map(h => h.name),
  })
  return { body: Buffer.isBuffer(hop.body) ? spliced : spliced.toString('utf8'), formConsumed }
}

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
  readonly outboundHeaders: Record<string, string>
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
  /** Form companions attached to the body; surfaced only when the app rejects the submit. */
  readonly formConsumed: FormTokenConsumedFact | null
  /** Carriers this hop's binder put a persona token on (empty = none; the `csrf` wire attestation's one source). */
  readonly carriers: CsrfWireCarriers
  /** ABN R6: the pre-redaction, names-only CSRF wire binding (`null` = the binder bound nothing). */
  readonly wireBinding: WireCsrfBinding | null
}

// @syntactic-regex: form-submit-methods — RFC 9110 unsafe methods a CSRF carrier rides on.
const UNSAFE_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const headerEntry = (headers: HeaderBag, lower: string) =>
  Object.entries(headers ?? {}).find(([k]) => k.toLowerCase() === lower)

/**
 * CSRF token to bind on a same-origin hop: the configured cookie, else the jar's stored header-custody token, else a
 * double-submit cookie supplied by the Persona Vault.
 */
function resolveHopCsrfToken(
  jar: SessionJar,
  url: URL,
  cookieName: string | undefined,
  vaultCookies: ReadonlyMap<string, string>,
  decodeToken: (raw: string) => string,
): StoredCsrfToken | undefined {
  const now = Date.now()
  const jarCookieToken = (named: (name: string) => boolean): StoredCsrfToken | undefined => {
    for (const entry of jar.cookies.values())
      if (
        storedCookieHostAdmits(entry, url) &&
        named(entry.name) &&
        // An `HttpOnly` cookie is unreadable to app JS: never a header token (C99 M5).
        !entry.httpOnly &&
        cookiePathMatches(url.pathname, entry.path) &&
        jarCookieRidesToOrigin(entry, url) &&
        !(entry.expiresAt !== undefined && entry.expiresAt <= now)
      )
        return {
          value: decodeToken(entry.value),
          sourceKind: 'cookie',
          detectedName: entry.name,
          updatedAt: now,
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
  if (stored) return stored
  for (const [name, value] of vaultCookies)
    if (csrfCookieNameRegex.test(name) && value)
      return {
        value: decodeToken(value),
        sourceKind: 'vault_cookie',
        detectedName: name,
        updatedAt: now,
      }
  return undefined
}

/**
 * Request header a token rides on when the caller named none: a token DISCOVERED on a response header echoes under
 * that exact header name (whatever the app called it); a double-submit cookie follows its convention's reader
 * (`XSRF-TOKEN` -> `X-XSRF-TOKEN`, `csrftoken` -> `X-CSRFToken`); everything else -> `X-CSRF-Token`.
 */
function csrfHeaderNameOf(token: StoredCsrfToken): string {
  const detected = token.detectedName?.toLowerCase()
  if (token.sourceKind === 'header' && detected) return detected
  if (token.sourceKind !== 'cookie' && token.sourceKind !== 'vault_cookie') return 'X-CSRF-Token'
  return detected === 'xsrf-token'
    ? 'X-XSRF-TOKEN'
    : detected === 'csrftoken'
      ? 'X-CSRFToken'
      : 'X-CSRF-Token'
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
 * Form-field carrier of a urlencoded / multipart submit: the rendered POST `<form>` whose action is this hop's path
 * supplies its own CSRF field + sibling tokens; else the hidden-input custody token; the header token only fills a
 * field name no hidden input claims (a `<meta>` header token never renames or re-values the form field).
 */
function resolveFormCarrier(
  jar: SessionJar,
  url: URL,
  configuredField: string | undefined,
  headerToken: StoredCsrfToken,
): { name: string; token: StoredCsrfToken; form: ReturnType<typeof lookupFormCompanions> } {
  const form = lookupFormCompanions(jar, url)
  const field = form?.token ?? lookupCsrfCustody(jar, url, 'form_field')
  const name = configuredField ?? field?.detectedName ?? headerToken.detectedName ?? '_csrf'
  return { name, token: field?.detectedName === name ? field : headerToken, form }
}

/** The jar holds a server-rendered form-field token for `url` (its `<form>` render, else any hidden-input custody). */
const serverNamedFormField = (jar: SessionJar, url: URL): boolean =>
  lookupFormCompanions(jar, url) !== undefined ||
  lookupCsrfCustody(jar, url, 'form_field') !== undefined

/** Body carrier of an unsafe submit: urlencoded / multipart form fields (CSRF + same-form companions) or a JSON key. */
function bindCsrfBody(
  hop: CsrfCarrierHop & { readonly jar: SessionJar },
  cfg: Exclude<CsrfBind, boolean>,
  headerToken: StoredCsrfToken,
  field: FormCarrier,
  presented: CsrfCarrierPresentation[],
  ports: CsrfCarrierPorts,
): BodyBinding {
  const { outboundHeaders, multipartParts } = hop
  const ct = headerEntry(outboundHeaders, 'content-type')?.[1]?.toLowerCase() ?? ''
  const multipartForm = ct.includes('multipart/form-data')
  const multipart = multipartForm && Boolean(multipartParts?.length)
  if (multipartForm && !multipart && hop.body !== undefined && hop.body.length > 0)
    return bindRawMultipart(hop, field, ports, presented)
  if (ct.includes('application/x-www-form-urlencoded') || multipart) {
    presented.push({ name: field.name, value: field.token.value })
    const parts: BrokerMultipartPart[] = [...(multipartParts ?? [])]
    const params = new URLSearchParams(!multipart && typeof hop.body === 'string' ? hop.body : '')
    const supplied = new Set(multipart ? parts.map(p => p.name) : params.keys())
    // Script-supplied fields (even empty) stay verbatim; only an absent CSRF field / same-form sibling is attached.
    const append = ({ name, value }: FormHiddenInput): void =>
      multipart
        ? void parts.push({ name, contentType: 'text/plain', content: value })
        : params.append(name, value)
    const bindField = !supplied.has(field.name)
    if (bindField) append({ name: field.name, value: field.token.value })
    const formConsumed = field.form
      ? attachFormCompanions(supplied, field.form.record, append)
      : null
    if (!bindField && !formConsumed) return { body: hop.body, formConsumed }
    const encoded = multipart ? reencodeMultipartBody(hop, parts) : params.toString()
    return { body: encoded, formConsumed }
  }
  if (ct.includes('application/json') && (cfg.fieldName || headerToken.sourceKind === 'json')) {
    const name = cfg.fieldName ?? headerToken.detectedName ?? 'csrfToken'
    // An empty body becomes `{}`; a malformed or non-object JSON body is left untouched.
    const parsed =
      typeof hop.body === 'string' && hop.body ? safeJsonParse<unknown>(hop.body, null) : {}
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) || name in parsed)
      return { body: hop.body, formConsumed: null }
    presented.push({ name, value: headerToken.value })
    return { body: JSON.stringify({ ...parsed, [name]: headerToken.value }), formConsumed: null }
  }
  return { body: hop.body, formConsumed: null }
}

/**
 * THE automatic CSRF carrier binder for every HTTP transport (H1 per hop, H2 single hop): same-origin only, it binds
 * the jar's (or configured cookie's / vault's) token onto the anti-forgery header, and on an unsafe submit onto the
 * form field (urlencoded AND multipart, with every same-`<form>` companion token) or the JSON key. Every token value it
 * presents is attested under the principal's jar session before the hop reaches the wire.
 */
export function bindCsrfCarrier(hop: CsrfCarrierHop, ports: CsrfCarrierPorts): CsrfCarrierBinding {
  const { jar, bind } = hop
  const unbound: CsrfCarrierBinding = {
    ...{ body: hop.body, injectedHeaderName: undefined },
    ...{ vaultHeaderNames: [...hop.vaultHeaderNames], formConsumed: null, carriers: [] },
    wireBinding: null,
  }
  if (!bind || hop.crossOrigin) return unbound
  const cfg = bind === true ? {} : bind
  const decode = ports.decodeToken
  const stored = jar && resolveHopCsrfToken(jar, hop.url, cfg.cookieName, hop.vaultCookies, decode)
  // An anonymous (token-less) principal's unsafe hop strips every echoed custody placeholder off the wire.
  const anonymous = () => (UNSAFE_METHODS.has(hop.method) ? stripCsrfPlaceholders(hop) : hop.body)
  if (!jar || !stored) return { ...unbound, body: anonymous() }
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
    !(hop.outgoingCookies.size > 0 && serverNamedFormField(jar, hop.url))
  const bindsBody = UNSAFE_METHODS.has(hop.method) && !headerOnlyHop
  const field = resolveFormCarrier(jar, hop.url, cfg.fieldName, token)
  // A custody placeholder the script echoed (body field / header) carries this jar's live token on the wire; a foreign
  // one in the form carrier field of a body the binder binds carries this jar's own carrier token.
  const ownField = bindsBody ? { name: field.name, value: field.token.value } : null
  const echoed = rehydrateCsrfPlaceholders({ ...hop, jar }, ownField)
  presented.push(...echoed.presented)
  const { body: echoedBody, multipartParts, callerHeaders } = echoed
  const scriptHop = { ...hop, jar, body: echoedBody, multipartParts, callerHeaders }
  const headerName = cfg.headerName ?? csrfHeaderNameOf(token)
  const header = /[\r\n\0]/.test(headerName)
    ? { injected: false, vaultHeaderNames: unbound.vaultHeaderNames }
    : bindCsrfHeader(scriptHop, headerName, token, unbound.vaultHeaderNames)
  const injectedHeaderName = header.injected ? headerName.toLowerCase() : echoed.headerNames[0]
  const contentTypeBefore = headerEntry(hop.outboundHeaders, 'content-type')?.[1] ?? ''
  const body = bindsBody
    ? bindCsrfBody(scriptHop, cfg, token, field, presented, ports)
    : { body: echoedBody, formConsumed: null }
  for (const { label, value } of csrfCarrierSecretEntries(jar.session, presented))
    ports.registerSecret(label, value)
  // A rewritten body is a host-bound field (CSRF field and/or same-form companions); the script's own body never is.
  const bodyCarrier: CsrfWireCarrier | null =
    body.body === hop.body
      ? null
      : headerEntry(hop.outboundHeaders, 'content-type')?.[1]?.toLowerCase().includes('json')
        ? 'json_field'
        : 'form_field'
  return {
    ...{ body: body.body, formConsumed: body.formConsumed },
    injectedHeaderName,
    vaultHeaderNames: header.vaultHeaderNames,
    wireBinding: stampWireCsrfBinding({
      ...{ jar, token, outgoingCookies: hop.outgoingCookies, vaultCookies: hop.vaultCookies },
      ...{ injectedHeaderName: header.injected ? headerName.toLowerCase() : null },
      ...{ headerValue: token.value, carrierField: field.name },
      before: { body: echoedBody, multipartParts, contentType: contentTypeBefore },
      after: {
        ...{
          body: body.body,
          multipartParts: body.body === echoedBody ? multipartParts : undefined,
        },
        contentType: headerEntry(hop.outboundHeaders, 'content-type')?.[1] ?? '',
      },
    }),
    carriers: [
      ...(injectedHeaderName !== undefined ? ['header' as const] : []),
      ...(bodyCarrier ? [bodyCarrier] : []),
    ],
  }
}
