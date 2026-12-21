/**
 * `intra_tenant_rbac` route settlement (`layer: verify`, selection only; the untouched kernels judge), discovered by
 * `scripts/gen-oracle-module-index.mts` and settled through `route-settlement-dispatch.ts`.
 *
 * `--prove self_role_grant` / `--prove resource_scoped_rbac` (route aliases, the same `--mode`, or a round tagging the
 * mode's full exclusive slot shape: `authzSubOracleOf`) settle through their own C59 kernels
 * (`intra-tenant-rbac/self-role-grant.variant.ts`, `intra-tenant-rbac/resource-scoped-rbac.variant.ts`; a scoped
 * `not_applicable` falls through to the tenant-wide settlement); every other round settles tenant-wide
 * (`intra-tenant-rbac/tenant-wide.variant.ts`, H2 scoped auto-route first). Every verdict then runs the auto-matrix
 * obligation (`intra-tenant-rbac/auto-matrix.obligation.ts`).
 */
import type { ProofScriptInput } from '../../../core/ports/kovo-scan-runtime.ts'
import { assertNever } from '../../../run-status.ts'
import type { RouteSettle } from '../oracle-module-contract.ts'
import { settleTenantWideRbac } from '../prove-authz-peer-retarget.ts'
import { authzSubOracleOf } from '../prove-authz-sub-oracle.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import type { RoundExecutionResult, RoundState } from '../prove-round-state.ts'
import { settleRbacAutoMatrix } from './intra-tenant-rbac/auto-matrix.obligation.ts'
import { settleResourceScopedRound } from './intra-tenant-rbac/resource-scoped-rbac.variant.ts'
import { settleSelfGrantRound } from './intra-tenant-rbac/self-role-grant.variant.ts'
import { settleTenantWideRound } from './intra-tenant-rbac/tenant-wide.variant.ts'

/** The `intra_tenant_rbac` round's own verdict: the named (or slot-shaped) C59 sub-oracle first, else tenant-wide. */
export async function settleAuthzRound(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<RoundExecutionResult> {
  const choice = authzSubOracleOf(input, new Set(state.exchanges.flatMap(e => e.roleTag ?? [])))
  if (choice.kind === 'slot_shape')
    core.onCounter?.(`coding_prove.authz.sub_oracle_from_slots.${choice.sub}`)
  const sub = choice.kind === 'tenant_wide' ? null : choice.sub
  switch (sub) {
    case 'self_role_grant':
      return settleSelfGrantRound(core, state, input)
    case 'resource_scoped_rbac':
      return (
        (await settleResourceScopedRound(core, state, input)) ??
        settleTenantWideRbac(core, state, input)
      )
    case null:
      return settleTenantWideRound(core, state, input)
    default:
      return assertNever(sub, 'AuthzSubOracle')
  }
}

export const settle: RouteSettle = async ({
  core,
  state,
  input,
  usedPlaintexts,
  priorKernelConfirmations,
}) =>
  settleRbacAutoMatrix(
    core,
    state,
    input,
    usedPlaintexts,
    priorKernelConfirmations,
    await settleAuthzRound(core, state, input),
  )
