/**
 * Secret-shaped key / header patterns and the pre-redaction exchange scan that fingerprints them. Split out of
 * `broker-types.ts` (behavior-preserving), which re-exports every public symbol here.
 */
import {
  isSafeMetadataPath,
  type NamedSecret,
  scanSecretHeaders,
  scanSecrets,
  type SecretMatch,
  sha256Prefix,
} from '../../redact.ts'
import {
  BROKER_SECRET_BODY_KV_SCAN_MAX_CHARS,
  BROKER_SECRET_HEADER_VALUE_SCAN_MAX_CHARS,
} from '../../run-safety-budgets.ts'

const SAFE_SECRET_KEY_RE = /^[a-zA-Z0-9_.\-$]{1,64}$/ // @syntactic-regex: redaction `SAFE_SECRET_KEY_RE` — secret key grammar
const SIGNING_KV_KEY_RE = // @syntactic-regex: redaction `SIGNING_KV_KEY_RE` — signing-secret key names
  /(?:(?:webhook|hmac|sign(?:ing)?|mac)[_-]?(?:salt|secret|key)|private[_-]?key|delegation[_-]?key)/i
const NON_SECRET_KEY_SUFFIX_RE = // @syntactic-regex: redaction `NON_SECRET_KEY_SUFFIX_RE` — non-secret key suffixes
  /(?:public|url|uri|id|alg(?:orithm)?|len(?:gth)?|count|mode|type|header|name|format|status|enabled)$/i
const SECRET_HEADER_NAME_RE = // @syntactic-regex: redaction `SECRET_HEADER_NAME_RE` — secret header names
  /^(?:x-[a-z0-9-]*(?:delegation|signing|hmac|webhook|secret|api|service|internal)[a-z0-9-]*(?:key|secret|salt|token)|x-(?:api|delegation|signing)-key)$/i
const TEXT_KV_SECRET_RE = // @syntactic-regex: redaction `TEXT_KV_SECRET_RE` — text key / value secret pairs
  /(?:"([a-zA-Z0-9_.\-$]{1,64})"|'([a-zA-Z0-9_.\-$]{1,64})'|(?<![a-zA-Z0-9_.\-$])([a-zA-Z0-9_.\-$]{1,64}))\s*[:=]\s*(?:"([^"\\]{6,4096})"|'([^']{6,4096})'|([^\s&,;}"']{6,4096}))/g

/** Signing / secret-header key names (beyond the host credential-key grammar) whose values are secrets. */
function isSigningSecretKey(key: string): boolean {
  return (
    (SIGNING_KV_KEY_RE.test(key) || SECRET_HEADER_NAME_RE.test(key.toLowerCase())) &&
    !NON_SECRET_KEY_SUFFIX_RE.test(key)
  )
}

const isLiteralVal = (v: string): boolean =>
  // @syntactic-regex: rfc RFC 8259 §3 literal names (plus `undefined`) — never a secret value
  v === '[redacted]' || /^(?:true|false|null|undefined)$/i.test(v)

function sanitizeSecretKey(rawKey: string, secrets: readonly NamedSecret[]): string | null {
  const key = rawKey.trim()
  return SAFE_SECRET_KEY_RE.test(key) && isSafeMetadataPath(key, secrets) ? key : null
}

/**
 * Scan pre-redaction body + headers for `SecretMatch` fingerprints while preserving sanitized
 * structural key/field/header names (`body.<key>`, `header.<name>`) and never storing raw secrets.
 */
export function collectExchangeSecretMatches(
  rawBody: string,
  rawResponseHeaders: Record<string, string | string[] | undefined>,
  secrets: readonly NamedSecret[] = [],
): SecretMatch[] {
  // The scanner's JSON walk attributes credential- and signing-key leaves to their exact sanitized paths.
  const bodyMatches = scanSecrets(rawBody, { secrets, secretLeafKey: isSigningSecretKey })
  const headerMatches = scanSecretHeaders(rawResponseHeaders, { secrets })
  const needsAttr = new Set(
    bodyMatches.filter(m => !m.fieldPath || m.fieldPath === 'body').map(m => m.sha256Prefix),
  )
  const seenBodyFp = new Set(bodyMatches.map(m => m.sha256Prefix))
  const fpToPath = new Map<string, string>()
  const extraBody: SecretMatch[] = []
  const bounded = rawBody.slice(0, BROKER_SECRET_BODY_KV_SCAN_MAX_CHARS)
  // Text key-value pass: attributes body-level matches the JSON walk could not place (and non-JSON bodies), and
  // fingerprints signing keys outside the JSON walk; fingerprints the walk already holds are never re-added.
  for (const m of bounded.matchAll(TEXT_KV_SECRET_RE)) {
    const safeKey = sanitizeSecretKey(m[1] ?? m[2] ?? m[3] ?? '', secrets)
    const rawVal = m[4] ?? m[5] ?? m[6] ?? ''
    if (!safeKey || rawVal.length < 6) continue
    const fp = sha256Prefix(rawVal)
    const fieldPath = `body.${safeKey}`
    if (needsAttr.has(fp) && !fpToPath.has(fp)) fpToPath.set(fp, fieldPath)
    else if (
      !seenBodyFp.has(fp) &&
      extraBody.length < 32 &&
      isSigningSecretKey(safeKey) &&
      !isLiteralVal(rawVal)
    ) {
      seenBodyFp.add(fp)
      extraBody.push({ kind: 'key_value', sha256Prefix: fp, fieldPath, count: 1 })
    }
  }
  const enrichedBody = bodyMatches.map(m =>
    (!m.fieldPath || m.fieldPath === 'body') && fpToPath.has(m.sha256Prefix)
      ? { ...m, fieldPath: fpToPath.get(m.sha256Prefix)! }
      : m,
  )
  const seenHdrFp = new Set(headerMatches.map(m => m.sha256Prefix))
  const seenHdrNames = new Set(
    headerMatches.map(m => (m.fieldPath ?? '').replace(/^headers?\./i, '').toLowerCase()),
  )
  const extraHeaders: SecretMatch[] = []
  for (const [name, rawVal] of Object.entries(rawResponseHeaders)) {
    if (rawVal === undefined || extraHeaders.length >= 16) continue
    const lower = name.trim().toLowerCase()
    const safeHdr = SECRET_HEADER_NAME_RE.test(lower) ? sanitizeSecretKey(lower, secrets) : null
    if (!safeHdr || seenHdrNames.has(safeHdr)) continue
    const joined = Array.isArray(rawVal) ? rawVal.join(', ') : String(rawVal)
    const val = joined.trim().slice(0, BROKER_SECRET_HEADER_VALUE_SCAN_MAX_CHARS)
    if (val.length < 6 || isLiteralVal(val)) continue
    const fp = sha256Prefix(val)
    if (seenHdrFp.has(fp)) continue
    seenHdrFp.add(fp)
    seenHdrNames.add(safeHdr)
    extraHeaders.push({
      kind: 'key_value',
      sha256Prefix: fp,
      fieldPath: `header.${safeHdr}`,
      count: 1,
    })
  }
  return [...enrichedBody, ...extraBody, ...headerMatches, ...extraHeaders]
}
