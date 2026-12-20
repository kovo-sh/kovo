/** Same-terminal composite class-compatibility families (split from `composite-chain-dedup.ts`). */

const AUTHZ_PRIVESC_CWE_SET = new Set([
  'CWE-269',
  'CWE-284',
  'CWE-285',
  'CWE-287',
  'CWE-639',
  'CWE-862',
  'CWE-863',
])
const ECONOMIC_LOGIC_CWE_SET = new Set(['CWE-362', 'CWE-840', 'CWE-841'])
/** Data-authenticity / signature-verification failures (forged webhooks, settlements, signed wire bodies). */
const INTEGRITY_FORGERY_CWE_SET = new Set(['CWE-345', 'CWE-347'])

/** The persisted finding CWE is the only class input the store chokepoint carries. */
interface CompositeCweSide {
  readonly cwe?: string | null
}

const cweOf = (side: CompositeCweSide): string => (side.cwe ?? '').trim().toUpperCase()

/**
 * R6-nx: Exact-same-terminal multi-hop composite class compatibility (`authz`/`privesc`/`economic`/integrity
 * forgery `CWE-345`/`CWE-347`). Strictly rejects concrete injection/XSS/SSRF/XXE/RCE/traversal/redirect CWEs (and an
 * absent CWE) so unrelated classes on the same endpoint are never merged. An integrity-forgery side pairs only with
 * another integrity-forgery or economic-logic side (forged settlement / webhook), never with an authz /
 * tenant-isolation one.
 */
export function isSameTerminalCompositeClassCompatible(
  earlier: CompositeCweSide,
  composite: CompositeCweSide,
): boolean {
  const a = cweOf(earlier)
  const b = cweOf(composite)
  const inScope = (cwe: string): boolean =>
    AUTHZ_PRIVESC_CWE_SET.has(cwe) ||
    ECONOMIC_LOGIC_CWE_SET.has(cwe) ||
    INTEGRITY_FORGERY_CWE_SET.has(cwe)
  if (!inScope(a) || !inScope(b)) return false
  const integrityMeetsAuthz = (x: string, y: string): boolean =>
    INTEGRITY_FORGERY_CWE_SET.has(x) && AUTHZ_PRIVESC_CWE_SET.has(y)
  return !integrityMeetsAuthz(a, b) && !integrityMeetsAuthz(b, a)
}
