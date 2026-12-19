/**
 * `intra_tenant_rbac` sub-oracle dispatch (`layer: verify`, PGT-C). A round settles through a C59 sub-oracle when the
 * call names it (the `--prove` alias first, then `--mode`), or when the round's role tags carry EVERY required role the
 * registry declares for exactly one sub-oracle mode and for no other mode of the route (its slot shape). Without the
 * slot-shape leg a full `self_role_grant` script submitted as `--prove intra_tenant_rbac` / `bfla` / `role_escalation`
 * (mode defaulted to `bfla`) silently settled as tenant-wide BFLA and never reached its own kernel. The exclusive role
 * sets are derived from `ORACLE_SPEC_REGISTRY` (no tag list here); the sub-oracle settlement stays the strict gate.
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { ROUTE_ORACLE_SPECS, type OracleModeSpec } from './oracle-spec-registry.ts'

/** The C59 sub-oracles that settle inside the `intra_tenant_rbac` route family. */
export type AuthzSubOracle = 'self_role_grant' | 'resource_scoped_rbac'
const SUB_ORACLES: Readonly<Record<AuthzSubOracle, true>> = {
  self_role_grant: true,
  resource_scoped_rbac: true,
}
const isSubOracle = (k: string): k is AuthzSubOracle => Object.hasOwn(SUB_ORACLES, k)

/** How the round's settlement contract was chosen (`tenant_wide` = the route's tenant-wide RBAC kernel). */
export type AuthzSubOracleChoice =
  | { readonly kind: 'named'; readonly sub: AuthzSubOracle }
  | { readonly kind: 'slot_shape'; readonly sub: AuthzSubOracle }
  | { readonly kind: 'tenant_wide' }

const ROUTE = 'intra_tenant_rbac'
const TENANT_WIDE: AuthzSubOracleChoice = Object.freeze({ kind: 'tenant_wide' })

const roleNamesOf = (m: OracleModeSpec): readonly string[] => [
  ...m.requiredRoles,
  ...m.optionalRoles,
  ...Object.values(m.roleAliases).flat(),
]

/** Per sub-oracle mode: its required roles no other mode of the route declares (required, optional or synonym). */
function exclusiveRequiredRolesOf(): ReadonlyMap<AuthzSubOracle, readonly string[]> {
  const route = ROUTE_ORACLE_SPECS.find(s => s.canonicalName === ROUTE)
  if (route === undefined) throw new Error(`prove-authz-sub-oracle: route ${ROUTE} missing`)
  const out = new Map<AuthzSubOracle, readonly string[]>()
  for (const m of route.modes) {
    if (!isSubOracle(m.mode)) continue
    const others = new Set(route.modes.filter(o => o !== m).flatMap(roleNamesOf))
    out.set(m.mode, Object.freeze(m.requiredRoles.filter(r => !others.has(r))))
  }
  return out
}
const EXCLUSIVE_REQUIRED_ROLES = exclusiveRequiredRolesOf()

const norm = (s: string | null | undefined): string => (s ?? '').trim().toLowerCase()

/** The settlement contract of an `intra_tenant_rbac` round: named sub-oracle, else its slot shape, else tenant-wide. */
export function authzSubOracleOf(
  input: Pick<ProofScriptInput, 'oracle' | 'mode'>,
  roleTags: ReadonlySet<string>,
): AuthzSubOracleChoice {
  for (const raw of [input.oracle, input.mode]) {
    const k = norm(raw)
    if (isSubOracle(k)) return { kind: 'named', sub: k }
  }
  const shaped = [...EXCLUSIVE_REQUIRED_ROLES].filter(
    ([, roles]) => roles.length > 0 && roles.every(r => roleTags.has(r)),
  )
  return shaped.length === 1 ? { kind: 'slot_shape', sub: shaped[0]![0] } : TENANT_WIDE
}
