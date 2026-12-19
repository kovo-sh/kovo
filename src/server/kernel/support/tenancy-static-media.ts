/**
 * tenancy_canary handle veto: RFC 9110 / 9111 static-subresource wire primitives (pure, zero I/O), extracted from
 * `tenancy-handle-veto.ts` beside the heuristic-freshness rule {@link isHeuristicSharedStatic}.
 */
import type { FactExchange } from '../fact-graph/types.ts'
import { credentialHeaderEntries } from './request-credentials.ts'
import { foldStatus, outcomeHttpStatus } from './typed-outcome.ts'

/** Binary media top-level types (isFileMediaResponse; isPublicStaticSubresource with any subtype). */
export const FILE_MEDIA_TOP: ReadonlySet<string> = new Set(['image', 'audio', 'video', 'font'])
const STATIC_MEDIA: ReadonlySet<string> = new Set([
  'text/javascript',
  'application/javascript',
  'application/x-javascript',
  'text/css',
  'application/wasm',
  'application/font-woff',
  'application/font-woff2',
  'application/vnd.ms-fontobject',
])
/** RFC 9110 §12.5 proactive-negotiation request headers (+ CORS `Origin`): the only `Vary` members a shared static asset may name. */
const NEGOTIATION_VARY: ReadonlySet<string> = new Set([
  'accept',
  'accept-charset',
  'accept-encoding',
  'accept-language',
  'origin',
])
export const respHdr = (f: FactExchange, n: string): string[] =>
  Object.entries(f.responseHeaders).flatMap(([k, v]) => (k.trim().toLowerCase() === n ? [v] : []))
export const hdrMembers = (f: FactExchange, n: string): string[] =>
  respHdr(f, n)
    .flatMap(v => v.split(/\r\n|[\r\n,]/))
    .map(s => s.trim().toLowerCase())
    .filter(Boolean)
/** ONE `Content-Type` naming a script / style / wasm / font / media type. */
export function servesStaticMedia(f: FactExchange): boolean {
  const ct = respHdr(f, 'content-type')
  const media =
    ct.length === 1 && !/[\r\n,]/.test(ct[0]!) ? ct[0]!.split(';', 1)[0]!.trim().toLowerCase() : ''
  const mediaParts = media.split('/')
  const [top, sub] = mediaParts.length === 2 ? mediaParts : ['', '']
  return STATIC_MEDIA.has(media) || (FILE_MEDIA_TOP.has(top ?? '') && !!sub)
}
/** Only proactive-negotiation `Vary` members. */
export const variesOnNegotiationOnly = (f: FactExchange): boolean =>
  hdrMembers(f, 'vary').every(v => NEGOTIATION_VARY.has(v))
/** One RFC 9110 §5.6.7 IMF-fixdate field line (exact round-trip), else `null`. */
function imfDate(f: FactExchange, n: string): number | null {
  const v = respHdr(f, n)
  if (v.length !== 1) return null
  const t = Date.parse(v[0]!)
  return Number.isFinite(t) && new Date(t).toUTCString() === v[0] ? t : null
}
/** Response fields whose presence leaves no heuristic shared-cache copy (explicit freshness / legacy directive) or binds state. */
const HEURISTIC_BARRED_FIELDS: readonly string[] = [
  'cache-control',
  'expires',
  'pragma',
  'set-cookie',
  'location',
  'content-location',
  'refresh',
  'authorization',
]
/**
 * TENANCY-STATIC-HEURISTIC-FRESHNESS (RFC 9111 §3 / §3.5 / §4.2.2): a heuristically fresh, shared-storable static subresource.
 * Callers pair it with a plain safe read (GET / HEAD Operation-IR read, no override, observed empty body: `isSafeRead`).
 * The request carried no `Authorization` field and no credential header but `Cookie` (§3.5 bars shared reuse only for
 * `Authorization`), and it was answered by an integer `200` (the exact wire status off the `TypedOutcome` fold; heuristically
 * cacheable, RFC 9110 §15.1) serving ONE static media type with NO `Cache-Control`, `Expires` or `Pragma` field at all, one IMF-fixdate
 * `Last-Modified` strictly before one IMF-fixdate `Date` (a positive heuristic lifetime), negotiation-only `Vary`, and no
 * `Set-Cookie`, `Location`, `Content-Location`, `Refresh` or `Authorization`. Any shared cache may store it and answer every
 * requester without reaching the origin (as `isPublicStaticSubresource` does for an explicit `public`), so the origin can
 * neither issue nor redeem a per-tenant grant through it. Any other shape (incl. any explicit `Cache-Control`, which stays
 * under `isPublicStaticSubresource`) fails closed.
 */
export function isHeuristicSharedStatic(f: FactExchange): boolean {
  const lastModified = imfDate(f, 'last-modified'),
    date = imfDate(f, 'date')
  return (
    !Object.keys(f.requestHeaders).some(k => k.trim().toLowerCase() === 'authorization') &&
    credentialHeaderEntries(f).every(([k]) => k.trim().toLowerCase() === 'cookie') &&
    outcomeHttpStatus(foldStatus(f.status)) === 200 &&
    servesStaticMedia(f) &&
    HEURISTIC_BARRED_FIELDS.every(n => respHdr(f, n).length === 0) &&
    variesOnNegotiationOnly(f) &&
    lastModified !== null &&
    date !== null &&
    lastModified < date
  )
}
