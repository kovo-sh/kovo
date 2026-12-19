/**
 * Protocol-algebra helpers shared by the TP-invariance transforms (`tp-invariance-transforms.mts`): path, header, JSON-body
 * and Location rewriting over a parity corpus case. Every helper mutates the (already cloned) case in place and is
 * framework-agnostic: pure URL / HTTP header / JSON structure manipulation, zero app vocabulary.
 */
import { REPLAY_ORIGIN, type CorpusCase, type CorpusExchange } from './tp-invariance-replay.mts'

export const WRITE_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

/** 32-bit FNV-1a: the deterministic, platform-independent ranking hash of the sampler. */
export function fnv1a(s: string): number {
  let h = 0x811c9dc5
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i)
    h = Math.imul(h, 0x01000193) >>> 0
  }
  return h >>> 0
}

export function splitPq(pq: string): { path: string; query: string } {
  const i = pq.indexOf('?')
  return i < 0 ? { path: pq, query: '' } : { path: pq.slice(0, i), query: pq.slice(i) }
}

export function appendQuery(pq: string, pair: string): string {
  return pq.includes('?') ? `${pq}&${pair}` : `${pq}?${pair}`
}

/** Case-insensitive header key lookup (the recorded name, or `undefined`). */
export function headerKey(h: Record<string, string> | undefined, name: string): string | undefined {
  if (!h) return undefined
  const want = name.toLowerCase()
  return Object.keys(h).find(k => k.toLowerCase() === want)
}

export function setHeaderIfAbsent(h: Record<string, string>, name: string, value: string): void {
  if (headerKey(h, name) === undefined) h[name] = value
}

export function renameHeader(h: Record<string, string>, from: string, to: string): void {
  const value = h[from]
  if (value === undefined || from === to) return
  delete h[from]
  h[to] = value
}

/** The origin an exchange was recorded on: a cassette exchange's own `originOverride`, else the corpus `REPLAY_ORIGIN`. */
export const originOf = (ex: CorpusExchange): string => ex.originOverride ?? REPLAY_ORIGIN

/**
 * Rewrites one URL reference (absolute same-origin, scheme-relative same-origin, or path-absolute) through `f(pathAndQuery)`;
 * same-origin is the exchange's own `origin` ({@link originOf}), so a cassette transcript keeps its redirects consistent.
 */
function rewriteUrlRef(ref: string, origin: string, f: (pq: string) => string): string {
  if (ref.startsWith(origin)) return origin + f(ref.slice(origin.length) || '/')
  const schemeRelative = `//${origin.slice(origin.indexOf('//') + 2)}`
  if (ref.startsWith(schemeRelative))
    return schemeRelative + f(ref.slice(schemeRelative.length) || '/')
  if (ref.startsWith('/') && !ref.startsWith('//')) return f(ref)
  return ref
}

/**
 * Applies `f` to every request target of the case: exchange `pathAndQuery`, composite hop target overrides, the proof
 * receipt target, and same-origin `Location` references, so a routing transform stays consistent across the transcript.
 */
export function rewriteRequestTargets(c: CorpusCase, f: (pq: string) => string): void {
  for (const ex of c.exchanges) {
    ex.pathAndQuery = f(ex.pathAndQuery)
    const loc = headerKey(ex.responseHeaders, 'location')
    if (loc !== undefined)
      ex.responseHeaders[loc] = rewriteUrlRef(ex.responseHeaders[loc]!, originOf(ex), f)
  }
  const comp = c.composite
  for (const o of [comp?.hop1TargetOverride, comp?.hop2TargetOverride])
    if (o?.pathAndQuery !== undefined) o.pathAndQuery = f(o.pathAndQuery)
  const pr = c.proofReceipt
  if (pr?.targetPathAndQuery !== undefined) pr.targetPathAndQuery = f(pr.targetPathAndQuery)
  const refs = c.routeRefs
  if (refs !== undefined) for (const k of Object.keys(refs)) refs[k] = rewriteRouteRef(refs[k]!, f)
}

/**
 * Rewrites one host-bound route reference: a `METHOD /path[#opId]` operation key or a bare `/path` pattern. Only the
 * path-absolute part is rewritten; an `#opId` suffix and the method token are kept verbatim.
 */
function rewriteRouteRef(ref: string, f: (pq: string) => string): string {
  const sp = ref.indexOf(' ')
  const head = sp < 0 ? '' : ref.slice(0, sp + 1)
  const rest = sp < 0 ? ref : ref.slice(sp + 1)
  if (!rest.startsWith('/') || rest.startsWith('//')) return ref
  const hash = rest.indexOf('#')
  const path = hash < 0 ? rest : rest.slice(0, hash)
  return head + f(path) + (hash < 0 ? '' : rest.slice(hash))
}

/** Applies `f` to the pathname of every request target, keeping the query string. */
export function rewritePathnames(c: CorpusCase, f: (path: string) => string): void {
  rewriteRequestTargets(c, pq => {
    const { path, query } = splitPq(pq)
    return f(path) + query
  })
}

export const segmentsOf = (path: string): string[] => path.split('/').filter(s => s.length > 0)

/** A segment of ASCII lowercase letters / `-` only (a static route literal, never an id or a template value). */
export function isStaticSegment(seg: string): boolean {
  if (seg.length < 2) return false
  for (const ch of seg) if (!((ch >= 'a' && ch <= 'z') || ch === '-')) return false
  return true
}

export function isDigits(s: string): boolean {
  if (s.length === 0) return false
  for (const ch of s) if (ch < '0' || ch > '9') return false
  return true
}

export function parseJsonBody(
  body: string | undefined,
): { ok: true; value: unknown } | { ok: false } {
  if (body === undefined || body.trim().length === 0) return { ok: false }
  try {
    return { ok: true, value: JSON.parse(body) as unknown }
  } catch {
    return { ok: false } // non-JSON wire body: JSON transforms do not apply
  }
}

/** Rewrites every JSON response body (`f` returns the replacement value; the body is re-serialized compactly). */
export function mapJsonBodies(c: CorpusCase, f: (v: unknown, ex: CorpusExchange) => unknown): void {
  for (const ex of c.exchanges) {
    const parsed = parseJsonBody(ex.body)
    if (parsed.ok) ex.body = JSON.stringify(f(parsed.value, ex))
  }
}

export function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}

/** Deep JSON value rewrite (`leaf` sees every scalar; containers are rebuilt with the same keys / order). */
export function deepMapJson(v: unknown, leaf: (x: unknown) => unknown): unknown {
  if (Array.isArray(v)) return v.map(x => deepMapJson(x, leaf))
  if (isRecord(v))
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, deepMapJson(x, leaf)]))
  return leaf(v)
}

export function isHtmlExchange(ex: CorpusExchange): boolean {
  const ct = headerKey(ex.responseHeaders, 'content-type')
  const media = (ct !== undefined ? ex.responseHeaders[ct]! : (ex.mediaType ?? '')).toLowerCase()
  return media.includes('html') || (ex.body ?? '').trimStart().startsWith('<')
}

export function setContentType(ex: CorpusExchange, media: string): void {
  const ct = headerKey(ex.responseHeaders, 'content-type')
  if (ct !== undefined) delete ex.responseHeaders[ct]
  ex.responseHeaders['Content-Type'] = media
  ex.mediaType = media.split(';')[0]!.trim()
}

export function escapeHtmlText(s: string): string {
  return s.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
}

/** `true` when a later exchange of the case reads (GET) with any principal: the write's committed effect is observable. */
export function hasLaterRead(c: CorpusCase, index: number): boolean {
  return c.exchanges.slice(index + 1).some(e => e.method === 'GET')
}

export function isRedirect(ex: CorpusExchange): boolean {
  return (
    ex.status >= 300 && ex.status < 400 && headerKey(ex.responseHeaders, 'location') !== undefined
  )
}

/** Rewrites every `Location` header value through `f` (only exchanges that carry one). */
export function mapLocations(c: CorpusCase, f: (loc: string, ex: CorpusExchange) => string): void {
  for (const ex of c.exchanges) {
    const k = headerKey(ex.responseHeaders, 'location')
    if (k !== undefined) ex.responseHeaders[k] = f(ex.responseHeaders[k]!, ex)
  }
}

/** Relative reference from request path `from` to path-absolute `to` (RFC 3986 dot-segment form). */
export function relativeRef(from: string, to: string): string {
  const fromDir = segmentsOf(from).slice(0, from.endsWith('/') ? undefined : -1)
  const { path, query } = splitPq(to)
  const target = segmentsOf(path)
  let common = 0
  while (
    common < fromDir.length &&
    common < target.length - 1 &&
    fromDir[common] === target[common]
  )
    common++
  const up = fromDir.length - common
  const rest = target.slice(common).join('/') + (path.endsWith('/') && target.length > 0 ? '/' : '')
  return `${up === 0 ? './' : '../'.repeat(up)}${rest}${query}`
}

/** Absolute http(s) URL split into scheme / authority / rest, or `null`. */
export function splitAbsoluteUrl(
  u: string,
): { scheme: string; host: string; port: string; rest: string } | null {
  const sep = u.indexOf('://')
  if (sep < 0) return null
  const scheme = u.slice(0, sep).toLowerCase()
  if (scheme !== 'http' && scheme !== 'https') return null
  const after = u.slice(sep + 3)
  const slash = after.search(/[/?#]/)
  const authority = slash < 0 ? after : after.slice(0, slash)
  const rest = slash < 0 ? '' : after.slice(slash)
  const colon = authority.lastIndexOf(':')
  const bracket = authority.lastIndexOf(']')
  const hasPort = colon > bracket && colon >= 0
  return {
    scheme: u.slice(0, sep),
    host: hasPort ? authority.slice(0, colon) : authority,
    port: hasPort ? authority.slice(colon + 1) : '',
    rest,
  }
}

/** Alternates letter case (`content-type` -> `CoNtEnT-TyPe`); a header name is case-insensitive on the wire. */
export function alternateCase(s: string): string {
  let out = ''
  let upper = true
  for (const ch of s) {
    const lo = ch.toLowerCase()
    if (lo === ch.toUpperCase()) {
      out += ch
      continue
    }
    out += upper ? ch.toUpperCase() : lo
    upper = !upper
  }
  return out
}
