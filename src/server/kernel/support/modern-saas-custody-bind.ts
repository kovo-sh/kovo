/**
 * Helpers the signed-URL upload, XFF rate-limit, anti-abuse and CVE oracles share: verdict rejection, exchange content digests,
 * content-type reading, and clean path checks.
 */
import { cleanStr, CONTROL_OR_SPACE_RE } from './host-exchange-witness.ts'
import { createHash } from 'node:crypto'

export type ModernSaasOracleId =
  | 'sca_corroborated_cve'
  | 'signed_url_upload_policy'
  | 'xff_ratelimit_bypass'
export type ScaSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info'

export interface ModernSaasOracleVerdict {
  readonly confirmed: boolean
  readonly oracleId: ModernSaasOracleId
  readonly severity?: ScaSeverity
  readonly reason: string
  readonly rejectedBy: string | null
  readonly missingEvidence: readonly string[]
  readonly evidence: Readonly<Record<string, unknown>>
}

// @syntactic-regex: wire-grammar RFC 5234 §B.1 CTL
export const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/
// @syntactic-regex: rfc RFC 9110 §9.3 methods
export const HTTP_METHOD_RE = /^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$/i

export interface HostExchangeDigestInput {
  readonly exchangeId: string
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number | null
  readonly requestHeaders?: Readonly<Record<string, string>> | null
  readonly responseHeaders?: Readonly<Record<string, string>> | null
  readonly rawRequestBody?: string | null
  readonly rawResponseBody?: string | null
}
const WINDOWS_DRIVE_RE = /^[A-Za-z]:/
// @syntactic-regex: rfc RFC 3986 §2.1 percent-encoded separators
const PERCENT_TRAVERSAL_RE = /%(?:2e|2f|5c|3b)/i

function canonicalHeaderEntries(headers: Readonly<Record<string, string>> | null | undefined) {
  if (!headers || typeof headers !== 'object') return [] as Array<readonly [string, string]>
  return Object.entries(headers)
    .map(([k, v]) => [k.toLowerCase(), String(v)] as const)
    .sort((a, b) =>
      a[0] !== b[0] ? (a[0] < b[0] ? -1 : 1) : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0,
    )
}

export function computeHostExchangeContentDigest(input: HostExchangeDigestInput): string {
  return createHash('sha256')
    .update(
      JSON.stringify({
        exchangeId: input.exchangeId.trim(),
        origin: input.origin.trim().toLowerCase(),
        method: input.method.trim().toUpperCase(),
        pathAndQuery: input.pathAndQuery,
        status: input.status,
        requestHeaders: canonicalHeaderEntries(input.requestHeaders),
        responseHeaders: canonicalHeaderEntries(input.responseHeaders),
        rawRequestBody: input.rawRequestBody ?? '',
        rawResponseBody: input.rawResponseBody ?? '',
      }),
    )
    .digest('hex')
}

export function rejectModernSaasVerdict(
  oracleId: ModernSaasOracleId,
  rejectedBy: string,
  missingEvidence: readonly string[],
  reason: string,
  evidence: Record<string, unknown> = {},
): ModernSaasOracleVerdict {
  return Object.freeze({
    confirmed: false,
    oracleId,
    reason,
    rejectedBy,
    missingEvidence: Object.freeze([...missingEvidence]),
    evidence: Object.freeze({ ...evidence }),
  })
}

export function isSafeRepoRelativePath(raw: unknown): raw is string {
  if (typeof raw !== 'string') return false
  const p = raw.trim()
  if (
    !p ||
    p !== raw ||
    CONTROL_CHAR_RE.test(p) ||
    p.startsWith('/') ||
    p.endsWith('/') ||
    p.includes('\\') ||
    p.includes('://')
  )
    return false
  if (WINDOWS_DRIVE_RE.test(p) || PERCENT_TRAVERSAL_RE.test(p)) return false
  return p.split('/').every(s => s.length > 0 && s !== '.' && s !== '..')
}

export function normalizeCleanPath(raw: unknown, allowQuery: boolean): string | null {
  const t = cleanStr(raw)
  if (
    !t ||
    !t.startsWith('/') ||
    t.startsWith('//') ||
    CONTROL_OR_SPACE_RE.test(t) ||
    t.includes('\\') ||
    PERCENT_TRAVERSAL_RE.test(t)
  )
    return null
  const qIdx = t.indexOf('?'),
    hIdx = t.indexOf('#')
  if (!allowQuery && (qIdx >= 0 || hIdx >= 0)) return null
  const pathOnly = t.slice(0, Math.min(qIdx >= 0 ? qIdx : t.length, hIdx >= 0 ? hIdx : t.length))
  const segs = pathOnly.split('/').slice(1)
  if (pathOnly.length > 1 && segs[segs.length - 1] === '') segs.pop()
  if (segs.some(s => s === '' || s === '.' || s === '..' || s.includes(';'))) return null
  return segs.length === 0 ? '/' : `/${segs.join('/')}`
}

export function extractContentTypeMime(
  contentType: unknown,
  headers: Readonly<Record<string, string>> | null | undefined,
): string | null {
  let raw = cleanStr(contentType) || null
  if (!raw && headers && typeof headers === 'object') {
    for (const [k, v] of Object.entries(headers)) {
      if (k.toLowerCase() === 'content-type' && typeof v === 'string' && v.trim()) {
        raw = v.trim()
        break
      }
    }
  }
  return raw ? raw.split(';')[0]!.trim().toLowerCase() : null
}
