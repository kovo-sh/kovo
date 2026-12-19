/**
 * The `intra_tenant_rbac` auto-matrix obligation (`layer: verify`): every RBAC round, after its own settlement, sweeps
 * the host's read-only planted-row auto-matrix on the tenancy READ kernel path (`support/auto-matrix-adoption.ts`).
 * Only a read round (its ONE tagged probe a replay-safe read) may adopt a same-endpoint kernel-confirmed
 * representative; any other round keeps its own verdict and gets the grouped `auto_matrix` summary.
 */
import { isReplaySafeReadMethod } from '../../../../core/http/method-semantics.ts'
import type { ProofScriptInput } from '../../../../core/ports/kovo-scan-runtime.ts'
import type { ProveHostCore } from '../../prove-host-core.ts'
import type { RoundExecutionResult, RoundState } from '../../prove-round-state.ts'
import { autoMatrixRead } from '../../prove-tenancy-settlement.ts'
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

/** The RBAC round's own `settled` verdict after the auto-matrix sweep (adoption read before the sweep appends cells). */
export function settleRbacAutoMatrix(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
  usedPlaintexts: Set<string>,
  settled: RoundExecutionResult,
): Promise<RoundExecutionResult> {
  const adoption = rbacAutoMatrixAdoption(state)
  const read = autoMatrixRead(core, input, usedPlaintexts)
  return settleWithAutoMatrix(core, state, input, settled, adoption, read)
}
