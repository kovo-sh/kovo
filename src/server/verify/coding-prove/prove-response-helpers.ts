/**
 * Polyglot script-facing `kovo.http` response helpers for `CodingProveHost` (`layer: verify`).
 *
 * One frozen, crash-proof response view over an already-scrubbed exchange: case-insensitive headers, parsed
 * `Set-Cookie` values, the raw `Location` header, `json()` through the ONE shared structured decoder
 * (`parseStructuredProveResponse`: JSON, XML, RSC Flight — the same decode the host records as `responseJson`), and
 * small HTML extractors (`input` / `meta`). Pure and read-only: nothing here touches the wire, the verdict, or custody.
 */
import { parseStructuredProveResponse } from './prove-sandbox-api.ts'

/**
 * Host-reserved response header marking a body the broker truncated at its response-size cap (hosted runtime and the
 * live seam bridge set it); surfaced to scripts as `bodyTruncated`.
 */
const PROVE_BODY_TRUNCATED_HEADER = 'x-kovo-truncated'

/** The reserved truncation header for a transport response (empty when the body arrived whole). */
export function bodyTruncatedMark(res: {
  readonly bodyTruncated?: boolean | undefined
}): Readonly<Record<string, string>> {
  return res.bodyTruncated === true ? { [PROVE_BODY_TRUNCATED_HEADER]: '1' } : {}
}

interface ProveRawResponse {
  readonly status: number
  readonly headers: Readonly<Record<string, string>> | undefined
  readonly body: string
  readonly exchangeId: string
}

export interface ProveResponseView {
  readonly status: number
  readonly ok: boolean
  /**
   * Lowercase keys; any-case property lookup host-side (`headers['Location'] === headers['location']`) plus the
   * non-enumerable fetch-style `get` / `has` / `forEach` / `entries` / `keys` / `values` reads.
   */
  readonly headers: Readonly<Record<string, string>>
  readonly body: string
  readonly text: string
  /** True when the broker cut the body at its response-size cap (content past the cap is not in `body`). */
  readonly bodyTruncated: boolean
  readonly exchangeId: string
  /** The raw `Location` header (protocol redirect headers stay readable via `header(name)`). */
  readonly location: string | null
  readonly cookies: Readonly<Record<string, string>>
  header(name: string): string | undefined
  json(): unknown
  match(re: RegExp | string, group?: number): string | null
  input(name: string | RegExp): string | null
  meta(name: string): string | null
}

/** `Set-Cookie` entries joined by `\n` or `, ` (never splitting `Expires=Mon, 01 Jan ...`). */
const SET_COOKIE_SPLIT_RE = /\r?\n|,\s*(?=[!#$%&'*+\-.^_`|~0-9A-Za-z]+=)/
const INPUT_TAG_RE = /<input\b([^>]*)>/gi
const META_TAG_RE = /<meta\b([^>]*)>/gi
const TAG_ATTR_RE = /([^\s"'<>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g
const ENTITY_RE = /&(?:#(\d+)|#x([0-9a-f]+)|(amp|lt|gt|quot|apos|#39));/gi
const NAMED_ENTITIES: Readonly<Record<string, string>> = {
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  '#39': "'",
}

function decodeEntities(text: string): string {
  return text.replace(ENTITY_RE, (whole, dec: string, hex: string, named: string) => {
    const code = dec !== undefined ? Number(dec) : hex !== undefined ? parseInt(hex, 16) : NaN
    if (Number.isFinite(code)) return code <= 0x10ffff ? String.fromCodePoint(code) : whole
    return NAMED_ENTITIES[named.toLowerCase()] ?? whole
  })
}

function normalizeHeaders(raw: ProveRawResponse['headers']): Readonly<Record<string, string>> {
  const out: Record<string, string> = Object.create(null) as Record<string, string>
  for (const [k, v] of Object.entries(raw ?? {})) {
    const key = k.toLowerCase()
    const val = String(v)
    out[key] =
      out[key] === undefined ? val : `${out[key]}${key === 'set-cookie' ? '\n' : ', '}${val}`
  }
  defineFetchHeaderMethods(out)
  const frozen = Object.freeze(out)
  return new Proxy(frozen, {
    get: (t, p) => (typeof p === 'string' ? t[p.toLowerCase()] : undefined),
    has: (t, p) =>
      typeof p === 'string' && Object.prototype.hasOwnProperty.call(t, p.toLowerCase()),
  })
}

/**
 * Fetch-`Headers`-style reads (`get` / `has` case-insensitive, `forEach(cb(value, name))`, `entries` / `keys` /
 * `values` as arrays) as NON-enumerable members, so `Object.keys` / `Object.entries` / `JSON.stringify` of the record
 * still list only header names. A header literally named like a method keeps its value (read it via `header(name)`).
 * Callbacks receive only primitives (never this host record), so no host object reaches script code through them.
 */
function defineFetchHeaderMethods(out: Record<string, string>): void {
  const lookup = (name: unknown): string | undefined =>
    typeof name === 'string' && Object.prototype.hasOwnProperty.call(out, name.toLowerCase())
      ? out[name.toLowerCase()]
      : undefined
  const pairs = (): [string, string][] => Object.entries(out)
  const methods: Record<string, (...a: never[]) => unknown> = {
    get: (name: unknown): string | null => lookup(name) ?? null,
    has: (name: unknown): boolean => lookup(name) !== undefined,
    forEach: (cb: (value: string, name: string) => unknown): void => {
      if (typeof cb !== 'function')
        throw new TypeError('headers.forEach expects a callback (value, name)')
      for (const [k, v] of pairs()) cb(v, k)
    },
    entries: pairs,
    keys: (): string[] => Object.keys(out),
    values: (): string[] => Object.values(out),
  }
  for (const [name, fn] of Object.entries(methods))
    if (!Object.prototype.hasOwnProperty.call(out, name))
      Object.defineProperty(out, name, { value: fn, enumerable: false })
}

function parseCookies(setCookie: string | undefined): Readonly<Record<string, string>> {
  const out: Record<string, string> = Object.create(null) as Record<string, string>
  for (const entry of (setCookie ?? '').split(SET_COOKIE_SPLIT_RE)) {
    const pair = entry.split(';', 1)[0] ?? ''
    const eq = pair.indexOf('=')
    if (eq <= 0) continue
    const name = pair.slice(0, eq).trim()
    const value = pair.slice(eq + 1).trim()
    if (name)
      out[name] =
        value.length >= 2 && value.startsWith('"') && value.endsWith('"')
          ? value.slice(1, -1)
          : value
  }
  return Object.freeze(out)
}

/** Attributes of every `<tag ...>` in `html` (lowercase attribute names, entity-decoded values). */
function tagAttributes(html: string, tag: 'input' | 'meta'): Record<string, string>[] {
  const out: Record<string, string>[] = []
  for (const m of html.matchAll(tag === 'input' ? INPUT_TAG_RE : META_TAG_RE)) {
    const attrs: Record<string, string> = Object.create(null) as Record<string, string>
    for (const a of (m[1] ?? '').matchAll(TAG_ATTR_RE)) {
      const name = (a[1] ?? '').toLowerCase()
      if (name && attrs[name] === undefined)
        attrs[name] = decodeEntities(a[2] ?? a[3] ?? a[4] ?? '')
    }
    out.push(attrs)
  }
  return out
}

/**
 * Run a script regex once from the start of `text` without leaking `lastIndex` state between calls (`g` / `y`
 * regexes are stateful). Script patterns are never recompiled from strings on the host.
 */
function execOnce(re: RegExp, text: string): RegExpExecArray | null {
  const saved = re.lastIndex
  re.lastIndex = 0
  try {
    return re.exec(text)
  } finally {
    re.lastIndex = saved
  }
}

const nameMatches = (want: string | RegExp, got: string | undefined): boolean =>
  got !== undefined && (typeof want === 'string' ? got === want : execOnce(want, got) !== null)

/** `match` result: a RegExp's capture `group` (whole match when it has no groups); a string is a literal needle. */
function matchBody(body: string, re: RegExp | string, group: number): string | null {
  if (typeof re === 'string') return re.length > 0 && body.includes(re) ? re : null
  const m = execOnce(re, body)
  if (!m) return null
  return m[group] ?? (m.length === 1 && group === 1 ? m[0] : null)
}

/**
 * The one script-facing `kovo.http` frame: header values get the same minted-plaintext `scrub` as the (already
 * scrubbed) body (`Location`, `Set-Cookie` reflections), then the frozen helper view.
 */
export function frameProveHttpResponse(
  rec: {
    readonly status: number
    readonly responseHeaders: Readonly<Record<string, string>> | undefined
    readonly exchangeId: string
  },
  scrubbedBody: string,
  scrub: (text: string) => string,
): ProveResponseView {
  const headers: Record<string, string> = {}
  for (const [k, v] of Object.entries(rec.responseHeaders ?? {})) headers[k] = scrub(v)
  return buildProveResponseHelpers({
    status: rec.status,
    headers,
    body: scrubbedBody,
    exchangeId: rec.exchangeId,
  })
}

/** Frozen, crash-proof script response view (never throws on malformed bodies or missing headers). */
export function buildProveResponseHelpers(raw: ProveRawResponse): ProveResponseView {
  const headers = normalizeHeaders(raw.headers)
  const header = (name: string): string | undefined =>
    typeof name === 'string' ? headers[name.toLowerCase()] : undefined
  const body = typeof raw.body === 'string' ? raw.body : ''
  return Object.freeze({
    status: raw.status,
    ok: raw.status >= 200 && raw.status < 300,
    headers,
    body,
    text: body,
    bodyTruncated: Boolean(header(PROVE_BODY_TRUNCATED_HEADER)),
    exchangeId: raw.exchangeId,
    location: header('location') ?? null,
    cookies: parseCookies(header('set-cookie')),
    header,
    json: (): unknown => parseStructuredProveResponse(body, headers),
    match: (re: RegExp | string, group = 1): string | null => matchBody(body, re, group),
    input: (name: string | RegExp): string | null =>
      tagAttributes(body, 'input').find(a => nameMatches(name, a['name']))?.['value'] ?? null,
    meta: (name: string): string | null =>
      tagAttributes(body, 'meta').find(a => a['name'] === name || a['property'] === name)?.[
        'content'
      ] ?? null,
  })
}
