/**
 * C19 W0: counterfactual premise substitution on a saved Kernel-Input Snapshot (KIS).
 *
 * `bindHostRolePremise` is the pure KIS edit that attaches a host-attested, operation-bound `role_defining_mutation`
 * premise to a rejected access-control attempt (shared with the offline `kovo-why` diagnostic, which supplies its own
 * effect resolver). It never produces a verdict, finding, or receipt itself. Pure, synchronous, no I/O.
 */
import { intraTenantRoleRank } from '../../kernel/support/rbac-role-rank.ts'
import type {
  IntraTenantRolePremise,
  RoleDefiningEffectKind,
} from '../../kernel/oracles/intra-tenant-rbac.ts'
import { buildOracleFactGraph } from '../../kernel/oracles/tenancy-visibility.ts'
import { oracleFactId } from '../../kernel/fact-graph/oracle-fact-adapter.ts'
import {
  hydrateIntraTenantRbacInput,
  kernelFamilyOf,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../replay/kernel-input-snapshot.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { attestHostVerifiedPremise } from '../../core/host-verified-premise.ts'

/**
 * Role-defining effect of the probed operation, from a structural host source. `effectKind` is passed through as-is:
 * the unchanged kernel validates it (an unknown kind rejects as an invalid premise, so it can never confirm).
 */
export interface HostRoleEffect {
  readonly effectKind: string
  readonly changedField: string
}
export type HostRoleEffectResolver = (probe: KisFact) => HostRoleEffect | null

const norm = (v: unknown): string => (typeof v === 'string' ? v.trim().toLowerCase() : '')

/** Probe operation key exactly as the kernel derives it (`buildOracleFactGraph`). */
function kernelOperationKey(s: KernelInputSnapshotV1): string | null {
  const probe = hydrateIntraTenantRbacInput(s).probeExchange
  return buildOracleFactGraph([probe]).exchangesById.get(oracleFactId(probe))?.operationKey ?? null
}

/** Attach a host-attested, operation-bound `role_defining_mutation` premise when the attempt lacked a verified one. */
export function bindHostRolePremise(
  s: KernelInputSnapshotV1,
  resolveEffect: HostRoleEffectResolver,
): KernelInputSnapshotV1 | null {
  const probe = s.claims.probe ? s.facts.find(f => f.exchangeId === s.claims.probe) : undefined
  if (kernelFamilyOf(s.oracle) !== 'access_control' || !probe) return null
  if (isReplaySafeReadMethod(probe.method)) return null
  const operationKey = kernelOperationKey(s),
    prior = s.policyPremise
  if (
    !operationKey ||
    (prior && prior.hostVerified === true && prior.operationKey === operationKey)
  )
    return null
  const actorRank = intraTenantRoleRank(probe.actorRole),
    tenant = norm(probe.actorTenant)
  const superior = [
    ...s.facts.filter(f => norm(f.actorTenant) === tenant).map(f => f.actorRole ?? ''),
    ...s.personas.map(p => p.role ?? ''),
  ]
    .filter(r => intraTenantRoleRank(r) > actorRank)
    .sort((a, b) => intraTenantRoleRank(b) - intraTenantRoleRank(a))[0]
  const requiredRole = prior?.requiredRole ?? superior
  const effect = resolveEffect(probe)
  if (!requiredRole || !effect || !effect.changedField.trim()) return null
  const policyPremise: IntraTenantRolePremise = {
    kind: 'role_defining_mutation',
    hostVerified: attestHostVerifiedPremise('role_defining_mutation'),
    operationKey,
    requiredRole,
    effectKind: effect.effectKind as RoleDefiningEffectKind,
    changedField: effect.changedField,
  }
  return { ...s, policyPremise }
}
