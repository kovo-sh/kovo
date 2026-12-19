/**
 * C69-W1-K1-FLOORS-AND-VSI: the kernel's entity-id floors, a pure zero-import leaf (sublayer k2 `support/`).
 *
 * Extracted verbatim from `oracles/tenancy-secondary-fk.ts` (k3, which re-exports them for zero caller churn) so
 * k2 invariants (`invariants/victim-setup-idor.ts` via `support/value-provenance.ts`) can read the same floors
 * without an upward k2 -> k3 import. The one non-verbatim fold: `isValidBaselineObjectId` read
 * `tenancy-visibility.ts` `PUBLIC_TENANTS` (k3); every member of that set but `unauthenticated` already fails
 * `BASELINE_ID_RE` (< 8 chars) or the no-digit `>= 12`-char tail, so its members join `GENERIC_BASELINE_RE` below
 * (same anchored, case-insensitive membership over the ASCII-only id alphabet).
 */
const TENANCY_CANARY_PREFIX = 'kovo_tc_',
  LEGACY_CANARY_PREFIX = 'kovo_canary_'
const VALID_CANARY_RE = /^(?:kovo_tc_|kovo_canary_)[A-Za-z0-9_-]{22,128}$/
const BASELINE_ID_RE = /^[A-Za-z0-9_.:-]{8,128}$/
const GENERIC_BASELINE_RE =
  /^(?:default|example|sample|public|shared|global|system|template|welcome|onboarding|demo|test|null|undefined|0+|anon|anonymous|unauthenticated|unresolved|unknown|none)$/i
/** Wall-clock ISO-8601 calendar dates / timestamps (extended or basic) are never server-minted entity identifiers. */
const ISO_TIMESTAMP_RE =
  /^(?:\d{4}-\d{2}-\d{2}(?:[T_]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|-\d{2}:?\d{2})?)?|\d{8}T\d{6}(?:\.\d+)?Z?)$/i
const HEX_ONLY_RE = /^[0-9a-fA-F]+$/
const CANARY_PREFIXES: readonly string[] = Object.freeze([
  TENANCY_CANARY_PREFIX,
  LEGACY_CANARY_PREFIX,
])

export const hasPeriodicBody = (s: string): boolean =>
  [1, 2, 3, 4].some(p => [...s].every((c, i) => i < p || c === s[i % p]))

export function isHighEntropyTenancyCanary(token: unknown): token is string {
  if (typeof token !== 'string' || !VALID_CANARY_RE.test(token)) return false
  const pfx = CANARY_PREFIXES.find(p => token.startsWith(p))
  if (!pfx) return false
  const body = token.slice(pfx.length)
  if (body.length < (HEX_ONLY_RE.test(body) ? 32 : 22)) return false
  const counts = new Map<string, number>()
  for (const ch of body) counts.set(ch, (counts.get(ch) ?? 0) + 1)
  if (counts.size < 8) return false
  for (const c of counts.values()) if (c > Math.floor(body.length * 0.45)) return false
  return !hasPeriodicBody(body)
}
/**
 * C-SNOWFLAKE: an all-digit id is a baseline id only as a canonical (no leading zero) >= 15-digit integer — longer than
 * 10/13-digit epoch s/ms — with no ms-scaled `000` tail, >= 6 distinct digits, and no digit over 45% of the string.
 * Above 2^53 the id must not be a lossy double rendering (`String(Number(t)) === t`): a JSON number leaf collapses ~256
 * distinct wire ids onto that one string, so matching it would credit a foreign-but-adjacent id as the victim's.
 */
const isSnowflakeDigitId = (t: string): boolean => {
  if (t.length < 15 || t.startsWith('0') || t.endsWith('000')) return false
  if (Number(t) > Number.MAX_SAFE_INTEGER && String(Number(t)) === t) return false
  const counts = new Map<string, number>()
  for (const ch of t) counts.set(ch, (counts.get(ch) ?? 0) + 1)
  return counts.size >= 6 && Math.max(...counts.values()) <= Math.floor(t.length * 0.45)
}
export function isValidBaselineObjectId(token: unknown): token is string {
  if (typeof token !== 'string' || token.trim() !== token || !BASELINE_ID_RE.test(token))
    return false
  if (
    GENERIC_BASELINE_RE.test(token) ||
    ISO_TIMESTAMP_RE.test(token) ||
    (/^\d+$/.test(token) && !isSnowflakeDigitId(token))
  )
    return false
  const u = new Set(token).size
  return u >= 4 && !hasPeriodicBody(token) && (/\d/.test(token) || (token.length >= 12 && u >= 6))
}
