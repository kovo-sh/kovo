/** Same-terminal composite class-compatibility families (split from `composite-chain-dedup.ts`). */

/** Composite class family of a MITRE CWE id; a CWE absent from the table is out of composite scope. */
type CompositeCweFamily = 'authz_privesc' | 'economic_logic' | 'integrity_forgery'

const COMPOSITE_CWE_FAMILY: Readonly<Record<string, CompositeCweFamily>> = {
  'CWE-269': 'authz_privesc',
  'CWE-284': 'authz_privesc',
  'CWE-285': 'authz_privesc',
  'CWE-287': 'authz_privesc',
  'CWE-639': 'authz_privesc',
  'CWE-862': 'authz_privesc',
  'CWE-863': 'authz_privesc',
  'CWE-362': 'economic_logic',
  'CWE-840': 'economic_logic',
  'CWE-841': 'economic_logic',
  /** Data-authenticity / signature-verification failures (forged webhooks, settlements, signed wire bodies). */
  'CWE-345': 'integrity_forgery',
  'CWE-347': 'integrity_forgery',
}

const familyOf = (cwe: string): CompositeCweFamily | null =>
  Object.hasOwn(COMPOSITE_CWE_FAMILY, cwe) ? COMPOSITE_CWE_FAMILY[cwe]! : null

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
  const a = familyOf(cweOf(earlier))
  const b = familyOf(cweOf(composite))
  if (a === null || b === null) return false
  const integrityMeetsAuthz = (x: CompositeCweFamily, y: CompositeCweFamily): boolean =>
    x === 'integrity_forgery' && y === 'authz_privesc'
  return !integrityMeetsAuthz(a, b) && !integrityMeetsAuthz(b, a)
}
