/**
 * Protocol helpers behind the empirical TP-invariance transforms (`tp-invariance-transforms-empirical.mts`) and the
 * top-10 multi-transform stacks (`tp-invariance-stacks.mts`): anonymous-control selection, request-body re-encoding
 * (urlencoded form / multipart parts), id-segment shapes, declared canary tokens and HTML snippets. Every helper mutates an
 * already cloned case in place and is framework-agnostic: zero app names, zero semantic keyword matching.
 */
import type { CorpusCase, CorpusExchange, CorpusPersona } from './tp-invariance-replay.mts'
import {
  escapeHtmlText,
  fnv1a,
  headerKey,
  isDigits,
  isRecord,
  segmentsOf,
  setContentType,
  splitPq,
} from './tp-invariance-wire.mts'

const DENIAL_STATUSES: ReadonlySet<number> = new Set([401, 403])
export const READ_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD'])
export const FORM_MEDIA = 'application/x-www-form-urlencoded'
export const HTML_MEDIA = 'text/html; charset=utf-8'

function personaOf(c: CorpusCase, ex: CorpusExchange): CorpusPersona | undefined {
  return ex.persona === null ? undefined : c.personas.find(p => p.handle === ex.persona)
}

/** No principal on the wire: no persona, or a persona whose declared auth kind is `none`. */
export function isAnonExchange(c: CorpusCase, ex: CorpusExchange): boolean {
  return ex.persona === null || personaOf(c, ex)?.auth === 'none'
}

/** Denied (401 / 403) anonymous control exchanges: the negative controls the empirical denial grammars rewrite. */
export function anonDenials(c: CorpusCase): CorpusExchange[] {
  return c.exchanges.filter(
    ex => ex.arm === 'control' && DENIAL_STATUSES.has(ex.status) && isAnonExchange(c, ex),
  )
}

export { originOf } from './tp-invariance-wire.mts'

/** Replaces the response body; `media: null` drops the Content-Type (a bare body, as some stacks serve denials). */
export function setResponseBody(ex: CorpusExchange, body: string, media: string | null): void {
  ex.body = body
  if (media !== null) {
    setContentType(ex, media)
    return
  }
  const ct = headerKey(ex.responseHeaders, 'content-type')
  if (ct !== undefined) delete ex.responseHeaders[ct]
  delete ex.mediaType
}

export function setRequestHeader(ex: CorpusExchange, name: string, value: string): void {
  const rest = { ...ex.requestHeaders }
  const k = headerKey(rest, name)
  if (k !== undefined) delete rest[k]
  ex.requestHeaders = { ...rest, [name]: value }
}

export function dropRequestHeader(ex: CorpusExchange, name: string): void {
  const k = headerKey(ex.requestHeaders, name)
  if (k === undefined || ex.requestHeaders === undefined) return
  const { [k]: _dropped, ...rest } = ex.requestHeaders
  ex.requestHeaders = rest
}

const scalarText = (v: unknown): string => (typeof v === 'string' ? v : JSON.stringify(v))

/** Ordered `[name, value]` request fields of a JSON object body or a raw `a=b&c=d` form body (raw bytes kept). */
export function requestFields(body: unknown): [string, string][] | null {
  if (isRecord(body)) return Object.entries(body).map(([k, v]) => [k, scalarText(v)])
  if (typeof body !== 'string' || !body.includes('=')) return null
  return body.split('&').map(pair => {
    const i = pair.indexOf('=')
    return i < 0 ? [pair, ''] : [pair.slice(0, i), pair.slice(i + 1)]
  })
}

/** `k=v&...` urlencoded form text (keys / values from a raw form body pass through verbatim). */
export function formText(body: unknown, key: (k: string) => string = k => k): string | null {
  const fields = requestFields(body)
  if (fields === null) return null
  const raw = typeof body === 'string'
  return fields
    .map(
      ([k, v]) =>
        `${key(raw ? k : encodeURIComponent(k))}=${raw ? v : encodeURIComponent(v).replaceAll('%20', '+')}`,
    )
    .join('&')
}

/** Re-encodes a JSON object / form request body as urlencoded form text with a form Content-Type. */
export function formEncodeRequest(ex: CorpusExchange, key?: (k: string) => string): boolean {
  if (typeof ex.requestJson === 'string' && key === undefined) return false
  const text = formText(ex.requestJson, key)
  if (text === null) return false
  ex.requestJson = text
  setRequestHeader(ex, 'Content-Type', FORM_MEDIA)
  return true
}

function isUuidShape(s: string): boolean {
  if (s.length !== 36) return false
  for (const [i, ch] of [...s].entries()) {
    const dash = i === 8 || i === 13 || i === 18 || i === 23
    if (dash !== (ch === '-')) return false
    if (
      !dash &&
      !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F'))
    )
      return false
  }
  return true
}

/** A path segment shaped like a record id (decimal or canonical UUID). */
export const isIdSegment = (s: string): boolean => isDigits(s) || isUuidShape(s)

/** The last id-shaped path segment of a request target with its preceding static segments, or `null`. */
export function targetIdOf(pq: string): { before: string[]; id: string; after: string[] } | null {
  const segs = segmentsOf(splitPq(pq).path)
  for (let i = segs.length - 1; i >= 0; i--)
    if (isIdSegment(segs[i]!))
      return { before: segs.slice(0, i), id: segs[i]!, after: segs.slice(i + 1) }
  return null
}

/**
 * The scalar created-record id of `ex`'s JSON response body: its `id` member, else the ONE distinct `*Id` / `*_id` scalar
 * value some exchange of `c` addresses as the path segment directly below `ex`'s request path (the REST created child,
 * `POST /loans -> /loans/8774988`). Key order never decides: `{officeId, clientId, loanId}` names the office first, and
 * redirecting a create to its parent's id would manufacture a wire no server emits. `null` when nothing (or more than one
 * value) qualifies: the transform leaves that exchange alone.
 */
export function createdIdOf(c: CorpusCase, ex: CorpusExchange): string | null {
  if (ex.body === undefined) return null
  let v: unknown
  try {
    v = JSON.parse(ex.body) as unknown
  } catch {
    return null // a non-JSON body carries no created-id member
  }
  if (!isRecord(v)) return null
  const scalar = (x: unknown): string | null =>
    typeof x === 'number' || (typeof x === 'string' && x.length > 0) ? String(x) : null
  if ('id' in v) return scalar(v.id)
  const parent = segmentsOf(splitPq(ex.pathAndQuery).path)
  const addressed = (id: string): boolean =>
    c.exchanges.some(o => {
      const segs = segmentsOf(splitPq(o.pathAndQuery).path)
      return segs[parent.length] === id && parent.every((s, i) => segs[i] === s)
    })
  const ids = new Set(
    Object.entries(v).flatMap(([k, x]) => {
      const id = isIdKey(k) ? scalar(x) : null
      return id !== null && addressed(id) ? [id] : []
    }),
  )
  return ids.size === 1 ? [...ids][0]! : null
}

/** The id key naming convention of JSON wire formats (`id`, `fooId`, `foo_id`). */
export const isIdKey = (k: string): boolean =>
  k === 'id' || k.endsWith('_id') || (k.endsWith('Id') && k.length > 2)

/**
 * Canary tokens the case declares (a `canaryValues` list, or string leaves under `*canary` members of its oracle
 * inputs) that actually appear on the wire in some response body.
 */
export function canaryTokensOf(c: CorpusCase): string[] {
  const declared = new Set<string>(c.canaryValues ?? [])
  const walk = (v: unknown, inCanary: boolean): void => {
    if (typeof v === 'string') {
      if (inCanary && v.length >= 8) declared.add(v)
    } else if (Array.isArray(v)) v.forEach(x => walk(x, inCanary))
    else if (isRecord(v))
      for (const [k, x] of Object.entries(v))
        walk(x, inCanary || k.toLowerCase().endsWith('canary'))
  }
  walk(c.composite?.v8OracleInput?.rawInput, false)
  walk(c.proofReceipt, false)
  return [...declared].filter(tok => c.exchanges.some(ex => (ex.body ?? '').includes(tok)))
}

export const escapeAttr = (s: string): string => escapeHtmlText(s).replaceAll('"', '&quot;')

/** Inserts `snippet` before `</body>` (or appends it): the page stays a well-formed document. */
export function insertIntoBody(html: string, snippet: string): string {
  const i = html.toLowerCase().lastIndexOf('</body>')
  return i < 0 ? `${html}${snippet}` : `${html.slice(0, i)}${snippet}${html.slice(i)}`
}

export function loginPage(hidden: string): string {
  return (
    '<!doctype html><html><head><title>Log in</title></head><body><form method="post" action="/login/">' +
    `${hidden}<input type="text" name="username"><input type="password" name="password">` +
    '<button type="submit">Log in</button></form></body></html>'
  )
}

export const refreshPage = (loc: string): string =>
  `<!doctype html><html><head><meta http-equiv="refresh" content="0;url=${escapeAttr(loc)}"></head>` +
  `<body><a href="${escapeAttr(loc)}">Redirecting</a></body></html>`

/** Next unused exchange id derived from `base` (an appended hop never collides with a recorded exchange id). */
export function freshExchangeId(c: CorpusCase, base: string): string {
  const taken = new Set(c.exchanges.map(e => e.id))
  let id = base
  for (let n = 2; taken.has(id); n++) id = `${base}_${n}`
  return id
}

/** Deterministic variant picker keyed by the case id (stable across runs, spreads shapes across fixtures). */
export function variantOf(c: CorpusCase, salt: string, n: number): number {
  return fnv1a(`${salt}|${c.id}`) % n
}
