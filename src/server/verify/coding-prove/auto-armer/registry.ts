/**
 * The closed canonical-route arm registry (`layer: verify`, pure). Generated once from the oracle route manifest
 * (`describeOracles`), never hand-keyed per route: every canonical route dispatches to its settlement kind, except the
 * canonical sub-routes whose kernels order their own choreography inside a shared settlement kind. Those sub-routes
 * are the only overrides and are validated against the manifest at load (a missing route or a settlement drift
 * throws), so a settlement never re-branches on a canonical name.
 */
import { HANDLE_SQUAT_ORACLE } from '../prove-handle-squat-settlement.ts'
import { describeOracles } from '../prove-oracle-routing.ts'
import { SENSITIVE_DISCLOSURE_ORACLE } from '../prove-sensitive-disclosure-route.ts'
import type { ProveSettlementKind } from '../oracle-spec-registry.ts'
import type { CanonicalSubRouteArm, ResolvedRouteArm } from './types.ts'

interface SubRouteOverride {
  readonly canonical: string
  readonly parent: ProveSettlementKind
  readonly arm: CanonicalSubRouteArm
}

const SUB_ROUTE_OVERRIDES: readonly SubRouteOverride[] = [
  { canonical: HANDLE_SQUAT_ORACLE, parent: 'tenancy', arm: 'tenancy_handle_squat' },
  {
    canonical: SENSITIVE_DISCLOSURE_ORACLE,
    parent: 'field_scope_rls',
    arm: 'sensitive_disclosure',
  },
  // The credential-burst parity kernel orders its own burst -> control -> readback bracket (`anti-abuse-parity.settle.ts`).
  { canonical: 'anti_abuse_parity', parent: 'missing_authentication', arm: 'anti_abuse_parity' },
]

function buildRegistry(): ReadonlyMap<string, ResolvedRouteArm> {
  const overrides = new Map(SUB_ROUTE_OVERRIDES.map(o => [o.canonical, o] as const))
  const rows = new Map<string, ResolvedRouteArm>()
  for (const route of describeOracles()) {
    const sub = overrides.get(route.canonical)
    if (sub !== undefined && sub.parent !== route.settlement)
      throw new Error(
        `auto-armer: sub-route ${sub.canonical} settles as ${route.settlement}, not ${sub.parent}`,
      )
    const { canonical, settlement } = route
    rows.set(canonical, Object.freeze({ canonical, settlement, arm: sub?.arm ?? settlement }))
  }
  for (const o of SUB_ROUTE_OVERRIDES)
    if (!rows.has(o.canonical))
      throw new Error(`auto-armer: sub-route ${o.canonical} missing from the oracle manifest`)
  return rows
}

/** Every canonical route's resolved arm, keyed by canonical oracle route (manifest order). */
export const RESOLVED_ROUTE_ARM_REGISTRY: ReadonlyMap<string, ResolvedRouteArm> = buildRegistry()
