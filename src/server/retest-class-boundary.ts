/**
 * Canonical retest boundary kind per vulnerability class (Deep Audit R2 L01 P0-2).
 *
 * The retest-health target-gone gate keys off the finding class. Class labels are resolved through the single
 * canonical taxonomy (`lookupVulnTaxonomy`), never regex guessing over the raw label — underscore-joined canonical
 * IDs such as `cross_tenant_data_access` or `dual_tenant_abac` defeat `\b` word-boundary regexes. Every canonical
 * taxonomy ID must have an explicit entry (checked at module load); a label that resolves to no canonical class is
 * `unresolved` and fails closed at the target-gone gate.
 */
import { lookupVulnTaxonomy, VULN_TAXONOMY } from '../vuln-taxonomy.ts'

/**
 * - `access_read`: object/function-level authorization or disclosure boundary; a read-only retest needs a definitive
 *   denial and a served entitled control before a target-gone-shaped probe counts as remediation.
 * - `auth_boundary`: authentication boundary; probes must be definitively denied (401/403/auth redirect, never 404).
 * - `redirect`: the class itself is a redirect, so a redirect-shaped probe is not an unhealthy arm.
 * - `other`: no class-specific retest boundary.
 */
export type RetestClassBoundaryKind = 'access_read' | 'auth_boundary' | 'redirect' | 'other'

/** `unresolved`: the label maps to no canonical taxonomy class; callers must fail closed. */
export type RetestClassBoundary = RetestClassBoundaryKind | 'unresolved'

const RETEST_BOUNDARY_BY_CANONICAL_ID: Readonly<Record<string, RetestClassBoundaryKind>> =
  Object.freeze({
    bola: 'access_read',
    dual_tenant_abac: 'access_read',
    cross_tenant_data_access: 'access_read',
    bfla: 'access_read',
    info_disclosure: 'access_read',
    auth_bypass: 'auth_boundary',
    missing_authentication: 'auth_boundary',
    open_redirect: 'redirect',
    mass_assignment: 'other',
    path_traversal: 'other',
    sqli: 'other',
    nosqli: 'other',
    ssti: 'other',
    command_injection: 'other',
    injection: 'other',
    xxe: 'other',
    parser_cache_differential: 'other',
    xss: 'other',
    csrf: 'other',
    postmessage: 'other',
    cors_misconfiguration: 'other',
    security_headers: 'other',
    cookie_flags: 'other',
    transport_crypto: 'other',
    ssrf: 'other',
    cross_surface_pivot: 'other',
    webhook_forgery: 'other',
    jwt_forgery: 'other',
    cryptographic_scope_replay: 'other',
    password_recovery: 'other',
    temporal_revocation: 'other',
    race_condition: 'other',
    price_tampering: 'other',
    business_logic: 'other',
    xff_ratelimit_bypass: 'other',
    dos: 'other',
    signed_url_upload_policy: 'other',
    vulnerable_component: 'other',
    prototype_pollution: 'other',
    deserialization: 'other',
    subdomain_takeover: 'other',
    prompt_injection: 'other',
  })

const missingCanonicalIds = VULN_TAXONOMY.map(entry => entry.id).filter(
  id => !Object.hasOwn(RETEST_BOUNDARY_BY_CANONICAL_ID, id),
)
if (missingCanonicalIds.length > 0) {
  throw new Error(
    `retest-class-boundary: canonical taxonomy classes without a retest boundary kind: ${missingCanonicalIds.join(', ')}`,
  )
}

/** Resolve a finding class label (canonical id or registered alias) to its retest boundary kind. */
export function resolveRetestClassBoundary(
  vulnClass: string | null | undefined,
): RetestClassBoundary {
  const entry = lookupVulnTaxonomy(vulnClass)
  return (entry && RETEST_BOUNDARY_BY_CANONICAL_ID[entry.id]) ?? 'unresolved'
}
