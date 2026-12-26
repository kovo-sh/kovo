/**
 * Leaf readers of a recorded request's header plane: the RFC 9110 / Fetch / Trace Context transport allowlist, its structural
 * complement (any other header may carry a credential), and header lookup.
 */
import { RESERVED_PROTO_KEYS } from '../js/proto-keys.ts'
import { isVolatileTransportHeader } from './header-read.ts'

/**
 * RFC 9110 / Fetch transport headers, W3C Trace Context and host-set trace headers that never carry a principal (exact
 * names). The one authoritative structural allowlist: any other request header is a potential credential / bypass carrier.
 */
// @syntactic-regex: wire-grammar RFC 9110 §10.1 / §12.5 / §7.2, Fetch §3.1 `Sec-Fetch-*`, W3C Trace Context §3
export const TRANSPORT_HEADERS: ReadonlySet<string> = new Set([
  'accept',
  'accept-encoding',
  'accept-language',
  'content-type',
  'content-length',
  'user-agent',
  'host',
  'origin',
  'referer',
  'connection',
  'cache-control',
  'pragma',
  'x-requested-with',
  'sec-fetch-dest',
  'sec-fetch-mode',
  'sec-fetch-site',
  'traceparent',
  'tracestate',
  'x-kovo-trace-id',
  'x-kovo-verify-nonce',
  'x-kovo-sdk-version',
])

/**
 * The one structural credential / bypass carrier rule (`AUTH-BYPASS-STRUCTURAL-NON-TRANSPORT`, no header-name wordlist):
 * a lowercase request header name outside `TRANSPORT_HEADERS` and the volatile trace set may carry a credential or bypass.
 */
export function isNonTransportRequestHeader(lower: string): boolean {
  return !TRANSPORT_HEADERS.has(lower) && !isVolatileTransportHeader(lower)
}

export type HeaderMap = Readonly<Record<string, unknown>> | null | undefined

export const isObj = (v: unknown): v is Record<string, unknown> =>
  Boolean(v && typeof v === 'object' && !Array.isArray(v))

/** The single string value of `name` (lowercase); `ok: false` on duplicates, non-strings or prototype keys. */
export function singleHeader(
  hdrs: HeaderMap,
  name: string,
): { ok: true; value: string | null } | { ok: false } {
  if (hdrs == null) return { ok: true, value: null }
  if (!isObj(hdrs)) return { ok: false }
  let hit: string | null = null
  for (const [k, v] of Object.entries(hdrs)) {
    if (isProtoKey(k)) return { ok: false }
    if (k.trim().toLowerCase() !== name) continue
    if (typeof v !== 'string' || hit !== null) return { ok: false }
    hit = v.trim()
  }
  return { ok: true, value: hit }
}

/** Every trimmed string value of `name` (lowercase), or of every header when `name` is omitted. */
export function allHeaderStrings(hdrs: HeaderMap, name?: string): string[] {
  if (!isObj(hdrs)) return []
  const out: string[] = []
  for (const [k, v] of Object.entries(hdrs)) {
    if (name && k.trim().toLowerCase() !== name) continue
    if (typeof v === 'string') out.push(v.trim())
    else if (Array.isArray(v)) for (const el of v) if (typeof el === 'string') out.push(el.trim())
  }
  return out
}
export const isProtoKey = (k: string): boolean => RESERVED_PROTO_KEYS.has(k)
