/**
 * The `intra_tenant_rbac` auto-matrix obligation (`layer: verify`): every RBAC round, after its own settlement, sweeps
 * the host's read-only planted-row auto-matrix on the tenancy READ kernel path (`support/auto-matrix-adoption.ts`).
 * Only a read round (its ONE tagged probe a replay-safe read) may adopt a same-endpoint kernel-confirmed
 * representative; any other round keeps its own verdict and gets the grouped `auto_matrix` summary.
 */
import { isReplaySafeReadMethod } from '../../../../core/http/method-semantics.ts'
import type { ProofScriptInput } from '../../../../core/ports/kovo-scan-runtime.ts'
import type { ProveHostCore } from '../../prove-host-core.ts'
import type { SettlementPlan } from '../../projector/sealed-settlement.ts'
import type { RoundExecutionResult, RoundState } from '../../prove-round-state.ts'
import { AUTO_MATRIX_READ_KERNEL, autoMatrixRead } from '../../prove-tenancy-settlement.ts'
import { kernelIdentityKey } from '../../route-settlement-dispatch.ts'
import {
  type AutoMatrixAdoption,
  settleWithAutoMatrix,
} from '../../support/auto-matrix-adoption.ts'

/** An intra-tenant RBAC round's adoption: a read round (its ONE tagged probe a replay-safe read) adopts same-endpoint. */
function rbacAutoMatrixAdoption(state: RoundState): AutoMatrixAdoption {
  const probes = state.exchanges.filter(e => e.roleTag === 'probe')
  return probes.length === 1 && isReplaySafeReadMethod(probes[0]!.method)
    ? 'adopt_same_endpoint_read'
    : 'summary_only'
}

/** The kernel identity the auto-matrix read path confirms through (the tenancy READ kernel). */
const AUTO_MATRIX_READ_IDENTITY = kernelIdentityKey(
  AUTO_MATRIX_READ_KERNEL.oracle,
  AUTO_MATRIX_READ_KERNEL.mode,
)

/**
 * The RBAC round's own `settled` verdict after the auto-matrix sweep (adoption read before the sweep appends cells).
 * In a universal set where an earlier candidate (`cross_tenant_read`) already confirmed through the tenancy READ
 * kernel, the sweep could only re-confirm that same kernel identity: it is skipped and the round keeps its own verdict.
 */
export async function settleRbacAutoMatrix(
  plan: SettlementPlan,
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
  usedPlaintexts: Set<string>,
  priorKernelConfirmations: ReadonlySet<string>,
  settled: RoundExecutionResult,
): Promise<RoundExecutionResult> {
  if (priorKernelConfirmations.has(AUTO_MATRIX_READ_IDENTITY)) {
    core.onCounter?.('coding_prove.auto_matrix.rbac_skipped_prior_tenancy_confirmation')
    return settled
  }
  const adoption = rbacAutoMatrixAdoption(state)
  const read = autoMatrixRead(plan, core, input, usedPlaintexts)
  return settleWithAutoMatrix(plan, core, state, input, settled, adoption, read)
}
