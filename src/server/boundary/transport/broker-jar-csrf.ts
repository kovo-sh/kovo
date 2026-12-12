/**
 * CSRF custody layer of the broker session jar: RFC-6265 cookie matching, per-worker CSRF sub-map handles,
 * `(origin, pathPrefix)` keyed token lookup, and the session-pair stamp that binds a synchronizer token to the jar
 * cookies it was harvested under (so a token is never replayed beside a session cookie that rotated after it).
 *
 * Split out of `broker-jar.ts`; `BrokerJarBase` is the only stateful caller.
 */
import { createHash } from 'node:crypto'
import type { JarCookieEntry, SessionJar, StoredCsrfToken } from './broker-jar.ts'
import { CSRF_HTML_SCAN_BUDGETS } from '../../core/budgets/run-safety-budgets-transport.ts'

export function cookiePathMatches(requestPath: string, cookiePath: string): boolean {
  if (cookiePath === '/') return true
  if (requestPath === cookiePath) return true
  const prefix = cookiePath.endsWith('/') ? cookiePath : `${cookiePath}/`
  return requestPath.startsWith(prefix)
}

/** RFC-6265 domain-match: host-only cookies require an exact issuing origin; Domain cookies match subdomains. */
export function cookieDomainMatches(entry: JarCookieEntry, url: URL): boolean {
  if (entry.hostOnly) return entry.origin === url.origin
  const host = url.hostname.toLowerCase()
  return host === entry.domain || host.endsWith(`.${entry.domain}`)
}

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
    if (!cookieDomainMatches(c, url)) continue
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

const FORM_OPEN_TAG_RE = /<form\b[^<>]{0,1024}>/gi
const FORM_BOUNDARY_RE = /<\/?form\b/gi
const FORM_INPUT_TAG_RE = /<input\b[^<>]{0,1024}>/gi
const QUOTED_ATTR_VALUE_RE = /"[^"]*"|'[^']*'/g
/** Formset scaffolding inputs (an empty-form template's `-__prefix__-` slot, `initial-` shadow values): never sent. */
const FORMSET_SCAFFOLD_FIELD_RE = /-__prefix__-|^initial-/
const HTML_CHAR_REF_RE = /&(?:#(\d{1,7})|#x([0-9a-f]{1,6})|(amp|quot|apos|lt|gt));/gi
const HTML_NAMED_REFS: Readonly<Record<string, string>> = {
  amp: '&',
  quot: '"',
  apos: "'",
  lt: '<',
  gt: '>',
}
let formCompanionScanTruncationWarned = false

function decodeHtmlCharRefs(raw: string): string {
  return raw.replace(HTML_CHAR_REF_RE, (whole, dec?: string, hex?: string, named?: string) => {
    if (named) return HTML_NAMED_REFS[named.toLowerCase()] ?? whole
    const code = dec ? Number.parseInt(dec, 10) : Number.parseInt(hex ?? '', 16)
    return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : whole
  })
}

/** Form action key of a request / resolved action URL: query-free, so a submit's query string never splits custody. */
export const formActionKey = (url: URL): string => `${url.origin}${url.pathname}`

type HtmlAttrReader = (tag: string, attrName: string) => string | null

/** Every rendered POST `<form>` in the registered HTML scan window: resolved action key + its hidden inputs. */
function renderedPostForms(
  html: string,
  pageUrl: URL,
  readAttr: HtmlAttrReader,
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
  for (const open of window.matchAll(FORM_OPEN_TAG_RE)) {
    const tag = open[0]
    if (readAttr(tag, 'method')?.toLowerCase() !== 'post') continue
    const action = readAttr(tag, 'action') || pageUrl.href
    const resolved = URL.canParse(decodeHtmlCharRefs(action), pageUrl)
      ? new URL(decodeHtmlCharRefs(action), pageUrl)
      : null
    if (!resolved || resolved.origin !== pageUrl.origin) continue
    const bodyStart = open.index + tag.length
    FORM_BOUNDARY_RE.lastIndex = bodyStart
    const bodyEnd = FORM_BOUNDARY_RE.exec(window)?.index ?? window.length
    const hidden: FormHiddenInput[] = []
    for (const input of window.slice(bodyStart, bodyEnd).matchAll(FORM_INPUT_TAG_RE)) {
      const inputTag = input[0]
      const name = readAttr(inputTag, 'name')
      if (!name || readAttr(inputTag, 'type')?.toLowerCase() !== 'hidden') continue
      if (/\sdisabled\b/i.test(inputTag.replace(QUOTED_ATTR_VALUE_RE, ''))) continue
      const fieldName = decodeHtmlCharRefs(name)
      if (FORMSET_SCAFFOLD_FIELD_RE.test(fieldName)) continue
      hidden.push({ name: fieldName, value: decodeHtmlCharRefs(readAttr(inputTag, 'value') ?? '') })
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
  readAttr: HtmlAttrReader,
  decodeToken: (raw: string) => string,
): void {
  let forms: ReturnType<typeof renderedPostForms> | undefined
  for (const [key, token] of jar.csrfTokens) {
    if ((token.generation ?? 0) <= sinceGeneration || !inCsrfCustody(key, 'form_field')) continue
    if (!key.startsWith(`${pageUrl.origin}\0`) || token.detectedName === undefined) continue
    forms ??= html ? renderedPostForms(html, pageUrl, readAttr) : []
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
 * Attach every companion hidden input the urlencoded `params` leave ABSENT (a field the script sent — even empty — is
 * its deliberate value and is never overwritten), then mark the render spent. `null` when nothing was attached.
 */
export function attachFormCompanions(
  params: URLSearchParams,
  record: FormCompanionRecord,
): FormTokenConsumedFact | null {
  const supplied = new Set(params.keys())
  const attach = record.hidden.filter(h => !supplied.has(h.name))
  for (const { name, value } of attach) params.append(name, value)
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

/**
 * Double-submit custody: a cookie-carried CSRF token is valid only as the value of the SAME cookie the hop sends. When
 * the hop's outgoing `Cookie` header carries that cookie with another value (the app rotated it, a persona vault
 * re-login superseded the jar copy, a sibling jar write), the binder mirrors the live outgoing value instead of the
 * stored one. Non-cookie carriers (`<meta>` / body / response header) are never rewritten: a framework may keep a
 * secret, not the token, in its CSRF-named cookie.
 */
export function mirrorOutgoingCsrfCookie(
  token: StoredCsrfToken,
  outgoingCookies: ReadonlyMap<string, string>,
  decode: (raw: string) => string,
): StoredCsrfToken {
  if (token.sourceKind !== 'cookie' && token.sourceKind !== 'vault_cookie') return token
  const raw = token.detectedName === undefined ? undefined : outgoingCookies.get(token.detectedName)
  if (!raw) return token
  const value = decode(raw)
  return value === token.value ? token : { ...token, value, updatedAt: Date.now() }
}
