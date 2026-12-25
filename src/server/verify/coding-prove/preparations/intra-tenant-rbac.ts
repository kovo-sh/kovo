/**
 * Host preparation of `intra_tenant_rbac` (`layer: verify`, selection only; the untouched kernels judge).
 *
 * `--prove self_role_grant` / `--prove resource_scoped_rbac` (route aliases, the same `--mode`, or a round tagging the
 * mode's full exclusive slot shape: `authzSubOracleOf`) settle through their own C59 kernels
 * (`oracles/intra-tenant-rbac/self-role-grant.variant.ts`, `oracles/intra-tenant-rbac/resource-scoped-rbac.variant.ts`; a
 * scoped `not_applicable` falls through to the tenant-wide settlement); every other round settles tenant-wide
 * (`oracles/intra-tenant-rbac/tenant-wide.variant.ts`, H2 scoped auto-route first). Each kernel evaluation is
 * made here, once, on the pass's judge buffer (`projector/judge-buffer.ts`), which the builder commits.
 */
import type { ProofScriptInput } from '../../../core/ports/kovo-scan-runtime.ts'
import { assertNever } from '../../../run-status.ts'
import type { ArmPrepare } from '../oracle-module-contract.ts'
import { settleResourceScopedRound } from '../oracles/intra-tenant-rbac/resource-scoped-rbac.variant.ts'
import { settleSelfGrantRound } from '../oracles/intra-tenant-rbac/self-role-grant.variant.ts'
import { settleTenantWideRound } from '../oracles/intra-tenant-rbac/tenant-wide.variant.ts'
import { openJudgeBuffer, type JudgeBuffer, type SealedRound } from '../projector/judge-buffer.ts'
import { settleTenantWideRbac } from '../prove-authz-peer-retarget.ts'
import { authzSubOracleOf } from '../prove-authz-sub-oracle.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import type { RoundExecutionResult, RoundState } from '../prove-round-state.ts'

/** The `intra_tenant_rbac` round's own verdict: the named (or slot-shaped) C59 sub-oracle first, else tenant-wide. */
async function settleAuthzRound(
  buffer: JudgeBuffer,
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
      return settleSelfGrantRound(buffer, core, state, input)
    case 'resource_scoped_rbac':
      return (
        (await settleResourceScopedRound(buffer, core, state, input)) ??
        settleTenantWideRbac(buffer, core, state, input)
      )
    case null:
      return settleTenantWideRound(buffer, core, state, input)
    default:
      return assertNever(sub, 'AuthzSubOracle')
  }
}

export const prepare: ArmPrepare<SealedRound> = async ({ core, state, input }) => {
  const buffer = openJudgeBuffer(core)
  const standing = await settleAuthzRound(buffer, core, state, input)
  return { kind: 'ready', evidence: buffer.seal(standing) }
}
