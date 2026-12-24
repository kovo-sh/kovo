/**
 * Semantic-preserving wire / framework transforms for the TP-invariance + mirror-decoy fuzzer
 * (`scripts/kernel-tp-invariance-fuzzer.mts`), plus the deterministic pairwise cross-axis combiner.
 *
 * Each transform rewrites one recorded parity corpus case the way a real server / proxy / framework would legitimately
 * encode the same behavior (routing prefixes, envelopes, PRG, header casing, cookie rotation, redirect hops ...). The
 * authorization facts never change, so a confirmed TP should survive every transform (a drop is a recall papercut for the
 * FN death-map) and a rejecting clean twin must stay rejected under every transform (a confirm is a mirror-decoy FP).
 * Pure protocol / format algebra: zero app names, zero framework hardcoding, zero semantic keyword matching.
 */
import type { CorpusCase, CorpusExchange } from './tp-invariance-replay.mts'
import {
  alternateCase,
  appendQuery,
  deepMapJson,
  escapeHtmlText,
  fnv1a,
  hasLaterRead,
  headerKey,
  isDigits,
  isHtmlExchange,
  isRecord,
  isRedirect,
  isStaticSegment,
  mapJsonBodies,
  mapLocations,
  originOf,
  parseJsonBody,
  relativeRef,
  renameHeader,
  rewritePathnames,
  rewriteRequestTargets,
  segmentsOf,
  setContentType,
  setHeaderIfAbsent,
  splitPq,
  WRITE_METHODS,
} from './tp-invariance-wire.mts'
import {
  multiHopChain,
  prgRewrite,
  smallIntRemap,
  togglePort,
  upperScheme,
} from './tp-invariance-rewrites.mts'
import { EMPIRICAL_TRANSFORMS } from './tp-invariance-transforms-empirical.mts'

export const TRANSFORM_AXES = [
  'path_routing',
  'body_format',
  'redirect_headers',
  'session_status',
  'browser_frame',
  'outbound_chain',
] as const
export type TransformAxis = (typeof TRANSFORM_AXES)[number]

export interface WireTransform {
  readonly id: string
  readonly axis: TransformAxis
  /** Mutates the cloned case in place; a transform that finds nothing to rewrite leaves it unchanged (not applicable). */
  readonly rewrite: (c: CorpusCase) => void
}

const t = (axis: TransformAxis, id: string, rewrite: (c: CorpusCase) => void): WireTransform => ({
  id: `${axis}.${id}`,
  axis,
  rewrite,
})
const prefixPath = (prefix: string) => (c: CorpusCase) =>
  rewritePathnames(c, p => (p.startsWith('/') ? prefix + p : p))
const eachResponse = (f: (ex: CorpusExchange, i: number) => void) => (c: CorpusCase) =>
  c.exchanges.forEach(f)
const htmlBodies = (suffix: string) =>
  eachResponse(ex => {
    if (isHtmlExchange(ex) && ex.body) ex.body = `${ex.body}${suffix}`
  })

// ---------------------------------------------------------------- Axis 1: path & routing
const PATH: readonly WireTransform[] = [
  t('path_routing', 'locale-prefix', prefixPath('/zh-CN')),
  t('path_routing', 'api-version-prefix', prefixPath('/api/v2')),
  t('path_routing', 'extension-route', c =>
    rewritePathnames(c, p => {
      const last = segmentsOf(p).at(-1)
      return last === undefined || last.includes('.') || p.endsWith('/') ? p : `${p}.json`
    }),
  ),
  t('path_routing', 'trailing-slash-toggle', c =>
    rewritePathnames(c, p => (p.length <= 1 ? p : p.endsWith('/') ? p.slice(0, -1) : `${p}/`)),
  ),
  t('path_routing', 'query-id-placement', c =>
    rewriteRequestTargets(c, pq => {
      const { path, query } = splitPq(pq)
      const segs = segmentsOf(path)
      const last = segs.at(-1)
      if (segs.length < 2 || last === undefined || !isDigits(last)) return pq
      return appendQuery(`/${segs.slice(0, -1).join('/')}${query}`, `id=${last}`)
    }),
  ),
  t('path_routing', 'nested-parent-prefix', prefixPath('/orgs/42')),
  t('path_routing', 'mixed-case-static-segments', c =>
    rewritePathnames(c, p =>
      p
        .split('/')
        .map(s => (isStaticSegment(s) ? s[0]!.toUpperCase() + s.slice(1) : s))
        .join('/'),
    ),
  ),
  t('path_routing', 'double-slash', c =>
    rewritePathnames(c, p => {
      const i = p.indexOf('/', 1)
      return i < 0 ? p : `${p.slice(0, i)}/${p.slice(i)}`
    }),
  ),
]

// ---------------------------------------------------------------- Axis 2: body format & HTML / PRG
const OPTIONS = Array.from(
  { length: 20 },
  (_, i) => `<option value="${i + 1}">${i + 1}</option>`,
).join('')
const SIBLING_META: Readonly<Record<string, unknown>> = {
  share_count: 0,
  is_public: false,
  role: 'member',
}
/**
 * Benign sibling members on resource representations only (records carrying an `id`): stamping identical metadata onto
 * id-less acks / listing envelopes would manufacture a shared-value binding between unrelated records, which no real
 * server encoding implies (that variant confirmed the `r305-cbind2c-...-owner-slug-ancestor-fp` clean twin).
 */
const withSiblings = (v: unknown): unknown =>
  isRecord(v) && 'id' in v ? { ...SIBLING_META, ...v } : v

const BODY: readonly WireTransform[] = [
  t(
    'body_format',
    'html-table-select-csrf',
    eachResponse(ex => {
      if (ex.body === undefined || !parseJsonBody(ex.body).ok) return
      const form = `<form method="post"><input type="hidden" name="csrf_token" value="c5rf"><select name="n">${OPTIONS}</select></form>`
      ex.body = `<!doctype html><html><body>${form}<table><tr><td>${escapeHtmlText(ex.body)}</td></tr></table></body></html>`
      setContentType(ex, 'text/html; charset=utf-8')
    }),
  ),
  t('body_format', 'post-redirect-get', prgRewrite),
  t('body_format', 'paginated-envelope', c =>
    mapJsonBodies(c, v =>
      Array.isArray(v) ? { items: v, total: v.length } : isRecord(v) ? { items: [v], total: 1 } : v,
    ),
  ),
  t('body_format', 'graphql-envelope', c => mapJsonBodies(c, v => ({ data: { item: v } }))),
  t(
    'body_format',
    'xml-wrapper',
    eachResponse(ex => {
      if (ex.body === undefined || !parseJsonBody(ex.body).ok) return
      ex.body = `<?xml version="1.0" encoding="UTF-8"?><response><![CDATA[${ex.body}]]></response>`
      setContentType(ex, 'application/xml')
    }),
  ),
  t(
    'body_format',
    'escaped-ampersand',
    eachResponse(ex => {
      if (ex.body === undefined || !ex.body.includes('&')) return
      ex.body = parseJsonBody(ex.body).ok
        ? ex.body.replaceAll('&', '\\u0026')
        : ex.body.replaceAll('&', '&amp;')
    }),
  ),
  t(
    'body_format',
    'json-unicode-escaped-angles',
    eachResponse(ex => {
      if (ex.body !== undefined && parseJsonBody(ex.body).ok)
        ex.body = ex.body.replaceAll('<', '\\u003c').replaceAll('>', '\\u003e')
    }),
  ),
  t(
    'body_format',
    'pretty-printed-json',
    eachResponse(ex => {
      const parsed = parseJsonBody(ex.body)
      if (parsed.ok) ex.body = JSON.stringify(parsed.value, null, 2)
    }),
  ),
  t('body_format', 'benign-sibling-metadata', c =>
    mapJsonBodies(c, v => (Array.isArray(v) ? v.map(withSiblings) : withSiblings(v))),
  ),
  t('body_format', 'small-int-id-remap', smallIntRemap),
]

// ---------------------------------------------------------------- Axis 3: redirect & headers
const REDIRECT_VARIANT: Readonly<Record<number, number>> = {
  301: 308,
  302: 303,
  303: 302,
  307: 308,
  308: 307,
}
const authorityOf = (origin: string): string => origin.slice(origin.indexOf('//') + 2)
/**
 * `loc` minus the exchange's OWN origin (`originOf`: a cassette exchange carries its recorded origin, never the corpus
 * `REPLAY_ORIGIN`); a scheme-relative rewrite must name that same authority or it manufactures a cross-origin redirect.
 */
const stripOrigin = (loc: string, ex: CorpusExchange): string =>
  loc.startsWith(originOf(ex)) ? loc.slice(originOf(ex).length) || '/' : loc
const isPathAbsolute = (loc: string): boolean => loc.startsWith('/') && !loc.startsWith('//')

const HEADERS: readonly WireTransform[] = [
  t('redirect_headers', 'scheme-relative-location', c =>
    mapLocations(c, (loc, ex) =>
      isPathAbsolute(stripOrigin(loc, ex))
        ? `//${authorityOf(originOf(ex))}${stripOrigin(loc, ex)}`
        : loc,
    ),
  ),
  t(
    'redirect_headers',
    'mixed-case-header-names',
    eachResponse(ex => {
      for (const k of Object.keys(ex.responseHeaders))
        renameHeader(ex.responseHeaders, k, alternateCase(k))
    }),
  ),
  t('redirect_headers', 'relative-location', c =>
    mapLocations(c, (loc, ex) =>
      isPathAbsolute(stripOrigin(loc, ex))
        ? relativeRef(splitPq(ex.pathAndQuery).path, stripOrigin(loc, ex))
        : loc,
    ),
  ),
  t(
    'redirect_headers',
    'redirect-status-variant',
    eachResponse(ex => {
      if (isRedirect(ex)) ex.status = REDIRECT_VARIANT[ex.status] ?? ex.status
    }),
  ),
  t(
    'redirect_headers',
    'proxy-cache-headers',
    eachResponse(ex => {
      setHeaderIfAbsent(ex.responseHeaders, 'X-Forwarded-Host', authorityOf(originOf(ex)))
      setHeaderIfAbsent(ex.responseHeaders, 'Vary', 'Accept-Encoding')
      setHeaderIfAbsent(ex.responseHeaders, 'Cache-Control', 'private, no-store')
    }),
  ),
  t(
    'redirect_headers',
    'content-type-charset',
    eachResponse(ex => {
      const k = headerKey(ex.responseHeaders, 'content-type')
      if (k !== undefined && !ex.responseHeaders[k]!.includes(';'))
        ex.responseHeaders[k] = `${ex.responseHeaders[k]}; charset=utf-8`
    }),
  ),
  t(
    'redirect_headers',
    'duplicate-benign-headers',
    eachResponse(ex => {
      setHeaderIfAbsent(ex.responseHeaders, 'X-Content-Type-Options', 'nosniff, nosniff')
      setHeaderIfAbsent(ex.responseHeaders, 'X-Frame-Options', 'SAMEORIGIN, SAMEORIGIN')
    }),
  ),
]

// ---------------------------------------------------------------- Axis 4: session, cookie & status
function writeStatus(status: number, keepBody: boolean) {
  return (c: CorpusCase) =>
    c.exchanges.forEach((ex, i) => {
      if (
        !WRITE_METHODS.has(ex.method) ||
        (ex.status !== 200 && ex.status !== 201) ||
        !hasLaterRead(c, i)
      )
        return
      ex.status = status
      if (!keepBody) ex.body = ''
    })
}

function withPersonaWire(
  c: CorpusCase,
  f: (name: string, value: string, auth: string) => [string, string] | null,
): void {
  for (const p of c.personas) {
    const next = f(p.headerName, p.headerValue, p.auth)
    if (next !== null) [p.headerName, p.headerValue] = next
  }
}

const SESSION: readonly WireTransform[] = [
  t('session_status', 'rotating-set-cookie', c =>
    c.exchanges.forEach((ex, i) => {
      if (ex.method === 'GET')
        setHeaderIfAbsent(
          ex.responseHeaders,
          'Set-Cookie',
          `__rot=r${i}; Path=/; HttpOnly; SameSite=Lax`,
        )
    }),
  ),
  t('session_status', 'multi-cookie-header', c => {
    const byHandle = new Map(c.personas.map(p => [p.handle, p]))
    for (const ex of c.exchanges) {
      const p = ex.persona ? byHandle.get(ex.persona) : undefined
      if (!p || p.headerName.toLowerCase() !== 'cookie') continue
      // The exchange's own wire Cookie (e.g. a regenerated session) wins over the persona vault value, as on the wire.
      const own = headerKey(ex.requestHeaders, 'cookie')
      const wire = own !== undefined ? ex.requestHeaders![own]! : p.headerValue
      // Benign siblings ride on the principal's own recorded cookie line. A scrubbed custody plane (identity only in
      // the host fingerprint or the exchange's broker custody) has no line to extend: stamping a line there would invent
      // a caller-supplied credential plane, which the kernel rightly reads as one principal.
      if (wire.trim() === '' || (own === undefined && ex.wireAuthCustody)) continue
      const rest = { ...ex.requestHeaders }
      if (own !== undefined) delete rest[own]
      ex.requestHeaders = { ...rest, [own ?? p.headerName]: `csrftoken=c5rf; ${wire}; theme=dark` }
    }
  }),
  t('session_status', 'alternate-auth-header-style', c =>
    withPersonaWire(c, (name, value, auth) =>
      auth === 'cookie'
        ? null
        : [name.toLowerCase(), value.startsWith('Bearer ') ? `bearer ${value.slice(7)}` : value],
    ),
  ),
  t('session_status', 'write-202-accepted', writeStatus(202, true)),
  t('session_status', 'write-204-no-content', writeStatus(204, false)),
  t('session_status', 'probe-500-committed-readback', c =>
    c.exchanges.forEach((ex, i) => {
      if (
        ex.arm !== 'probe' ||
        !WRITE_METHODS.has(ex.method) ||
        ex.status < 200 ||
        ex.status > 299 ||
        !hasLaterRead(c, i)
      )
        return
      ex.status = 500
    }),
  ),
  t(
    'session_status',
    'csrf-request-header',
    eachResponse(ex => {
      if (ex.method !== 'GET') ex.requestHeaders = { 'X-CSRF-Token': 'c5rf', ...ex.requestHeaders }
    }),
  ),
]

// ---------------------------------------------------------------- Axis 5: browser & frame execution
const BROWSER: readonly WireTransform[] = [
  t(
    'browser_frame',
    'nonce-callback-sibling-iframe',
    htmlBodies(
      '<iframe src="/frame/child" title="child"></iframe><script nonce="n0nce">window.__cb && window.__cb()</script>',
    ),
  ),
  t('browser_frame', 'page-url-suffix', c =>
    c.exchanges.forEach(ex => {
      if (ex.method === 'GET' && isHtmlExchange(ex))
        ex.pathAndQuery = appendQuery(ex.pathAndQuery, 'ref=nav')
    }),
  ),
  t(
    'browser_frame',
    'csp-report-only-noise',
    eachResponse(ex =>
      setHeaderIfAbsent(
        ex.responseHeaders,
        'Content-Security-Policy-Report-Only',
        "default-src 'self'; report-uri /csp-report",
      ),
    ),
  ),
  t(
    'browser_frame',
    'inert-secondary-frame',
    htmlBodies('<iframe sandbox srcdoc="&lt;p&gt;inert&lt;/p&gt;"></iframe>'),
  ),
  t('browser_frame', 'mixed-case-url-host', c => {
    mapLocations(c, upperScheme)
    mapJsonBodies(c, v => deepMapJson(v, x => (typeof x === 'string' ? upperScheme(x) : x)))
  }),
]

// ---------------------------------------------------------------- Axis 6: outbound / redirect chains
const OUTBOUND: readonly WireTransform[] = [
  t('outbound_chain', 'multi-hop-302-chain', multiHopChain),
  t('outbound_chain', 'explicit-default-port', c => mapLocations(c, togglePort)),
  t(
    'outbound_chain',
    'mixed-case-location-header',
    eachResponse(ex => {
      const k = headerKey(ex.responseHeaders, 'location')
      if (k !== undefined) renameHeader(ex.responseHeaders, k, 'LOCATION')
    }),
  ),
  t('outbound_chain', 'redirect-query-carrier', c =>
    mapLocations(c, (loc, ex) => (isRedirect(ex) ? appendQuery(loc, 'via=hop') : loc)),
  ),
  t(
    'outbound_chain',
    'inert-leg-extra-headers',
    eachResponse((ex, i) => {
      if (ex.arm !== 'control') return
      setHeaderIfAbsent(ex.responseHeaders, 'Server', 'inert')
      setHeaderIfAbsent(ex.responseHeaders, 'X-Request-Id', `req-${i}`)
    }),
  ),
]

/** Every registered single transform (6 axes + the empirical `T01`-`T26` set, stable order). */
export const WIRE_TRANSFORMS: readonly WireTransform[] = [
  ...PATH,
  ...BODY,
  ...HEADERS,
  ...SESSION,
  ...BROWSER,
  ...OUTBOUND,
  ...EMPIRICAL_TRANSFORMS,
]

export { fnv1a }

export interface TransformPair {
  readonly id: string
  readonly transforms: readonly [WireTransform, WireTransform]
}

/** Every cross-axis transform pair, ranked by a stable hash of its id and truncated to `limit` (deterministic matrix). */
export function pairwiseCombos(
  transforms: readonly WireTransform[],
  limit: number,
): TransformPair[] {
  const pairs: TransformPair[] = []
  for (const [i, a] of transforms.entries())
    for (const b of transforms.slice(i + 1))
      if (a.axis !== b.axis) pairs.push({ id: `${a.id}+${b.id}`, transforms: [a, b] })
  return pairs
    .map(p => ({ p, rank: fnv1a(p.id) }))
    .sort((x, y) => x.rank - y.rank || (x.p.id < y.p.id ? -1 : 1))
    .slice(0, limit)
    .map(x => x.p)
}
