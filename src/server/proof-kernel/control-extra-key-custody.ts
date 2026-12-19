/**
 * Proof Kernel — value-custody admission of a denied control's extra request key (`C71-SIGNOFF-AB-CONTROL-LEGITIMACY` a).
 *
 * A denied control that adds a query / body key the probe lacks is self-sabotaged unless every value of that key is
 * provably host- or target-custodied: the host attached it as a session-jar / persona-vault cookie on the control
 * itself, or some other exchange (not the control, not the probe, never after the control) served it — a 2xx response
 * JSON leaf or quoted markup value, a response header value, or a `Set-Cookie` value — without its own request already
 * carrying it (a reflected value is caller-chosen). The key's NAME is never read: an unattested `csrf_token` is rejected
 * like any other key, and a custodied value is admitted whatever its key is called. Custody is exact-case, and only an
 * id-grade value (the kernel's zero-import entity-id floor) can carry it: a generic `true` / `0` / `no-cache` that
 * any response serves is coincidence, not custody. Pure and synchronous.
 */
import type { WireCredentialProvenance } from '../core/ports/kernel-host-ports.ts'
import { isValidBaselineObjectId } from '../kernel/support/value-provenance.ts'
import { isVolatileTransportHeader } from '../kernel/support/request-credentials.ts'
import {
  decodedEchoText,
  exactServedLeaves,
  responseJson,
  type ServedExchange,
  type ServedReader,
} from './control-route-template.ts'

/** RFC 9110 / Fetch response framing, caching, CORS, and security-policy headers: never issued custody tokens. */
// @syntactic-regex: wire-grammar
const RESPONSE_METADATA_HEADERS: ReadonlySet<string> = new Set([
  'vary',
  'cache-control',
  'pragma',
  'expires',
  'age',
  'date',
  'last-modified',
  'etag',
  'server',
  'via',
  'connection',
  'keep-alive',
  'transfer-encoding',
  'upgrade',
  'allow',
  'accept-ranges',
  'referrer-policy',
  'strict-transport-security',
  'content-security-policy',
  'content-security-policy-report-only',
  'permissions-policy',
  'x-frame-options',
  'x-content-type-options',
  'x-xss-protection',
  'x-powered-by',
  'x-dns-prefetch-control',
  'alt-svc',
  'timing-allow-origin',
  'clear-site-data',
  'nel',
  'report-to',
  'reporting-endpoints',
  'location',
  'link',
  'retry-after',
  'server-timing',
  'www-authenticate',
  'proxy-authenticate',
  'expect-ct',
  'origin-agent-cluster',
  'document-policy',
  'feature-policy',
  'accept-ch',
  'critical-ch',
  'supports-loading-mode',
  'x-robots-tag',
  'x-permitted-cross-domain-policies',
  'x-download-options',
  'x-ua-compatible',
  'x-cache',
  'x-cache-status',
  'x-cache-hits',
  'x-served-by',
  'x-runtime',
  'cf-ray',
  'cf-cache-status',
  'x-amz-request-id',
  'x-amz-id-2',
  'x-amz-cf-id',
  'x-amzn-trace-id',
  'x-vercel-id',
  'x-vercel-cache',
  'x-cloud-trace-context',
  'x-b3-traceid',
  'x-b3-spanid',
  'x-ms-request-id',
  'x-github-request-id',
])

const isResponseMetadataHeader = (lower: string): boolean =>
  RESPONSE_METADATA_HEADERS.has(lower) ||
  isVolatileTransportHeader(lower) ||
  lower.startsWith('content-') ||
  lower.startsWith('access-control-') ||
  lower.startsWith('cross-origin-') ||
  lower.startsWith('sec-') ||
  lower.startsWith('ratelimit-') ||
  lower.startsWith('x-ratelimit-')

/** The request/response planes a custody check reads from one transcript exchange. */
export interface CustodyExchange extends ServedExchange {
  readonly timestampMs?: number
  readonly requestHeaders?: Readonly<Record<string, string>> | null
  readonly responseHeaders?: Readonly<Record<string, string>> | null
  readonly wireCredentialProvenance?: Readonly<WireCredentialProvenance> | null
}

/** `[name, value]` pairs of a `Cookie` header (`;` / `,` split); a valueless fragment gets name `''`. */
export function cookiePairs(header: string | undefined): Array<readonly [string, string]> {
  return (header ?? '')
    .split(/[;,]/)
    .map(s => s.trim())
    .filter(Boolean)
    .map(s => {
      const i = s.indexOf('=')
      return i < 0 ? (['', s] as const) : ([s.slice(0, i).trim(), s.slice(i + 1).trim()] as const)
    })
}

/**
 * Exact values one non-error response's non-metadata headers carry: non-metadata response headers on 2xx responses,
 * and `Set-Cookie` pair values on 2xx or 3xx (e.g. login redirect) responses. 4xx/5xx error responses never issue custody.
 */
function responseHeaderValues(e: CustodyExchange, is2xx: boolean, is3xx: boolean): Set<string> {
  const out = new Set<string>()
  if (!is2xx && !is3xx) return out
  for (const [k, raw] of Object.entries(e.responseHeaders ?? {})) {
    const lk = k.trim().toLowerCase()
    const text = String(raw)
    if (lk !== 'set-cookie') {
      if (is2xx && !isResponseMetadataHeader(lk)) out.add(text.trim())
      continue
    }
    for (const line of text.split('\n')) {
      for (const cookie of line.split(/,(?=\s*[^\s;,=]+=)/)) {
        const pair = cookie.split(';')[0] ?? ''
        const eq = pair.indexOf('=')
        if (eq > 0) out.add(pair.slice(eq + 1).trim())
      }
    }
  }
  out.delete('')
  return out
}

/** The host attached `value` unambiguously as a session-jar / persona-vault cookie on `control`'s own request. */
function isHostAttachedCookieValue(control: CustodyExchange, value: string): boolean {
  const wire = control.wireCredentialProvenance
  const hostNames = new Set([...(wire?.jarCookieNames ?? []), ...(wire?.vaultCookieNames ?? [])])
  if (hostNames.size === 0) return false
  const byName = new Map<string, string[]>()
  for (const [k, raw] of Object.entries(control.requestHeaders ?? {})) {
    if (k.trim().toLowerCase() !== 'cookie') continue
    for (const seg of String(raw).split(';')) {
      const s = seg.trim(),
        eq = s.indexOf('=')
      if (eq <= 0) continue
      const n = s.slice(0, eq).trim(),
        v = s.slice(eq + 1).trim()
      if (!hostNames.has(n)) continue
      byName.set(n, [...(byName.get(n) ?? []), v])
    }
  }
  return [...byName.values()].some(vals => vals.length > 0 && vals.every(v => v === value))
}

const isAsciiWs = (c: string): boolean => c === ' ' || c === '\t' || c === '\n' || c === '\r'
const isAsciiAlpha = (c: string): boolean => (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')

/** Standard WHATWG/HTML/SEO/social document metadata `<meta name="...">` tags: never target-issued custody tokens. */
// @syntactic-regex: wire-grammar
const META_METADATA_NAMES: ReadonlySet<string> = new Set([
  'application-name',
  'author',
  'bingbot',
  'color-scheme',
  'copyright',
  'creator',
  'description',
  'distribution',
  'format-detection',
  'generator',
  'google',
  'googlebot',
  'keywords',
  'language',
  'license',
  'publisher',
  'rating',
  'referrer',
  'referrer-policy',
  'revisit-after',
  'robots',
  'slurp',
  'theme-color',
  'viewport',
  'yandex',
])
const META_METADATA_PREFIXES: readonly string[] = [
  'og:',
  'twitter:',
  'fb:',
  'al:',
  'article:',
  'book:',
  'profile:',
  'music:',
  'video:',
  'dc.',
  'dcterms.',
  'apple-',
  'msapplication-',
  'mobile-web-app-',
  'google-site-verification',
  'msvalidate.',
  'yandex-verification',
  'next-',
  'turbo-',
  'turbolinks-',
]
// @syntactic-regex: wire-grammar
const RAW_HTML_TEXT_TAGS: ReadonlySet<string> = new Set([
  'script',
  'style',
  'textarea',
  'title',
  'noscript',
])

const isMetaDocumentMetadata = (metaName: string): boolean =>
  META_METADATA_NAMES.has(metaName) || META_METADATA_PREFIXES.some(p => metaName.startsWith(p))

function skipRawHtmlElement(html: string, afterTagName: number, tag: string): number {
  const openEnd = html.indexOf('>', afterTagName)
  if (openEnd < 0) return html.length
  const lower = html.toLowerCase()
  const closeNeedle = `</${tag}`
  let pos = openEnd + 1
  while ((pos = lower.indexOf(closeNeedle, pos)) >= 0) {
    const after = pos + closeNeedle.length
    if (after >= html.length || isAsciiWs(html[after]!) || html[after] === '>') {
      const closeEnd = html.indexOf('>', after)
      return closeEnd < 0 ? html.length : closeEnd + 1
    }
    pos = after
  }
  return html.length
}

function isNonHtmlResponse(headers: CustodyExchange['responseHeaders']): boolean {
  for (const [k, raw] of Object.entries(headers ?? {})) {
    if (k.trim().toLowerCase() !== 'content-type') continue
    const media = String(raw).split(';')[0]!.trim().toLowerCase()
    if (media && media !== 'text/html' && media !== 'application/xhtml+xml') return true
  }
  return false
}

/**
 * Values structurally issued by HTML markup: `<input type="hidden" value="...">` and named, non-document-metadata
 * `<meta name="..." content="...">` elements (excluding HTML comments, raw-text elements, `http-equiv`, `property`,
 * `itemprop`, and standard HTML/SEO/social metadata tags). Ordinary attributes and non-HTML responses are never custody.
 */
function markupIssuedValues(html: string): Set<string> {
  const out = new Set<string>()
  let i = 0
  while ((i = html.indexOf('<', i)) >= 0) {
    if (html.startsWith('<!--', i)) {
      const end = html.indexOf('-->', i + 4)
      if (end < 0) break
      i = end + 3
      continue
    }
    let j = i + 1
    while (j < html.length && isAsciiAlpha(html[j]!)) j += 1
    const tag = html.slice(i + 1, j).toLowerCase()
    if (
      RAW_HTML_TEXT_TAGS.has(tag) &&
      (j >= html.length || isAsciiWs(html[j]!) || html[j] === '>' || html[j] === '/')
    ) {
      i = skipRawHtmlElement(html, j, tag)
      continue
    }
    if ((tag !== 'input' && tag !== 'meta') || (j < html.length && !isAsciiWs(html[j]!))) {
      i = j
      continue
    }
    const attrs = new Map<string, string>()
    let k = j
    while (k < html.length && html[k] !== '>') {
      while (k < html.length && (isAsciiWs(html[k]!) || html[k] === '/')) k += 1
      if (k >= html.length || html[k] === '>') break
      const ns = k
      while (
        k < html.length &&
        !isAsciiWs(html[k]!) &&
        html[k] !== '=' &&
        html[k] !== '/' &&
        html[k] !== '>'
      )
        k += 1
      const name = html.slice(ns, k).toLowerCase()
      while (k < html.length && isAsciiWs(html[k]!)) k += 1
      let val = ''
      if (html[k] === '=') {
        k += 1
        while (k < html.length && isAsciiWs(html[k]!)) k += 1
        const q = html[k]
        if (q === '"' || q === "'") {
          const vs = k + 1,
            ve = html.indexOf(q, vs)
          if (ve < 0) break
          val = html.slice(vs, ve)
          k = ve + 1
        } else {
          const vs = k
          while (k < html.length && !isAsciiWs(html[k]!) && html[k] !== '>') k += 1
          val = html.slice(vs, k)
        }
      }
      if (name && !attrs.has(name)) attrs.set(name, val)
    }
    i = k + 1
    if (tag === 'input' && attrs.get('type')?.toLowerCase() === 'hidden') {
      const v = attrs.get('value')
      if (v) out.add(v)
    } else if (
      tag === 'meta' &&
      !attrs.has('http-equiv') &&
      !attrs.has('property') &&
      !attrs.has('itemprop')
    ) {
      const metaName = (attrs.get('name') ?? '').trim().toLowerCase()
      if (metaName && !isMetaDocumentMetadata(metaName)) {
        const v = attrs.get('content')
        if (v) out.add(v)
      }
    }
  }
  return out
}

/** `source` served / issued `value` exact-case (JSON leaf, hidden-input/meta markup, non-metadata header / `Set-Cookie`), unreflected. */
function sourceServedValue<E extends CustodyExchange>(
  source: E,
  value: string,
  reader: ServedReader<E>,
): boolean {
  if (decodedEchoText(source, reader).toLowerCase().includes(value.toLowerCase())) return false
  const ok2xx = reader.is2xx(source.status)
  if (responseHeaderValues(source, ok2xx, reader.isRedirect(source.status)).has(value)) return true
  if (exactServedLeaves(source, reader).has(value)) return true
  const markup =
    ok2xx && !isNonHtmlResponse(source.responseHeaders) && responseJson(source) === undefined
      ? (source.body ?? '')
      : ''
  return markup.includes(value) && markupIssuedValues(markup).has(value)
}

/** Top-level scalar values of every property matching `lowerKey` (case-insensitive), or `null` if any matching property is non-scalar. */
export function extraBodyKeyValues(body: unknown, lowerKey: string): string[] | null {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return null
  const vals: string[] = []
  for (const [k, v] of Object.entries(body as Record<string, unknown>)) {
    if (k.trim().toLowerCase() !== lowerKey) continue
    if (typeof v !== 'string' && typeof v !== 'number' && typeof v !== 'boolean') return null
    vals.push(String(v))
  }
  return vals
}

/** Every listed value of one extra control key is custodied (see the module doc); an empty list never is. */
export function isCustodiedExtraKey<E extends CustodyExchange>(
  values: readonly string[],
  control: E,
  probeId: string,
  allEntries: readonly E[],
  reader: ServedReader<E>,
): boolean {
  const ctlIdx = allEntries.findIndex(e => e.id === control.id)
  const sources = allEntries.filter((e, i) => {
    if (e.id === control.id || e.id === probeId) return false
    if (!reader.sameOrigin(e, control)) return false
    if (
      typeof e.timestampMs === 'number' &&
      Number.isFinite(e.timestampMs) &&
      typeof control.timestampMs === 'number' &&
      Number.isFinite(control.timestampMs)
    ) {
      return e.timestampMs < control.timestampMs
    }
    return ctlIdx >= 0 && i < ctlIdx
  })
  return (
    values.length > 0 &&
    values.every(
      v =>
        isValidBaselineObjectId(v) &&
        (isHostAttachedCookieValue(control, v) ||
          sources.some(s => sourceServedValue(s, v, reader))),
    )
  )
}
