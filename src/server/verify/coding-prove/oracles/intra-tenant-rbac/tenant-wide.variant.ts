/**
 * Tenant-wide variant of the `intra_tenant_rbac` host preparation (`layer: verify`, selection only; the untouched
 * kernel judges): an UNNAMED round's settlement. H2 auto-route first: when the run's denial ledger orders the tagged
 * `privilegedControl` / `probe` pair BOTH ways across distinct resources (a counter-cell to global dominance,
 * `globalDominanceCounterCell`), the wire-only scoped settlement runs first and only its confirmation stands (scoped
 * wire dominance on the probe's resource); anything else falls through to the tenant-wide kernel
 * (`choreography/families/rbac.choreography.ts`).
 */
import type { ProofScriptInput } from '../../../../core/ports/kovo-scan-runtime.ts'
import { boundPrivilegedControlOf } from '../../choreography/families/rbac.choreography.ts'
import type { ProveHostCore } from '../../prove-host-core.ts'
import { probeSlotOf } from '../../prove-probe-tag.ts'
import { resolveOracleRoute, settlementOracleName } from '../../prove-oracle-routing.ts'
import { globalDominanceCounterCell } from '../../prove-resource-rbac-settlement.ts'
import type { RouteSettlementContext } from '../../oracle-module-contract.ts'
import type { JudgeBuffer } from '../../projector/judge-buffer.ts'
import type { RoundExecutionResult, RoundState } from '../../prove-round-state.ts'
import { GENERATED_CHOREOGRAPHIES } from '../generated-oracle-choreographies.ts'
import { liveWitnessesOf, settleResourceScopedRound } from './resource-scoped-rbac.variant.ts'

/** An unnamed `intra_tenant_rbac` round: the H2 scoped auto-route's confirmation, else the tenant-wide settlement. */
export async function settleTenantWideRound(
  buffer: JudgeBuffer,
  ctx: RouteSettlementContext,
): Promise<RoundExecutionResult> {
  return (
    (await autoScopedRound(buffer, ctx.core, ctx.state, ctx.input)) ??
    GENERATED_CHOREOGRAPHIES.rbac.settle(buffer, ctx)
  )
}

/** The H2 auto-route (see the module doc): the scoped confirmation, else `null` (tenant-wide settles, and rejects an ambiguous probe slot). */
async function autoScopedRound(
  buffer: JudgeBuffer,
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<RoundExecutionResult | null> {
  const slot = probeSlotOf(state.exchanges)
  const sup = boundPrivilegedControlOf(state.exchanges)
  if (slot.kind !== 'one' || !sup) return null
  const { probe } = slot
  const ledger = liveWitnessesOf(core, probe, state.fork)
  if (!globalDominanceCounterCell(ledger, sup.actorPersona, probe.actorPersona)) return null
  core.onCounter?.('coding_prove.resource_rbac.auto_routed')
  const scoped = await settleResourceScopedRound(buffer, core, state, input)
  if (scoped?.confirmed) return scoped
  core.onCounter?.(
    `coding_prove.resource_rbac.auto_route_fallthrough.${scoped?.reasonCode ?? 'not_applicable'}`,
  )
  return null
}

/**
 * The FRESH proof a rejected round-1 RBAC result retargets to: the same script under the pivot's tenancy oracle and
 * mode, fixed for both of its rounds. `null` unless `called` is an `intra_tenant_rbac` proof whose round 1 carried a
 * `peerRetarget` (a tenancy proof never carries one, so a retarget never chains).
 */
export function freshPeerTenancyProofOf(
  called: ProofScriptInput,
  round1: RoundExecutionResult,
  onCounter: (name: string) => void,
): ProofScriptInput | null {
  const retarget = round1.peerRetarget
  if (retarget === undefined || round1.confirmed) return null
  if (resolveOracleRoute(settlementOracleName(called.oracle))?.settlement !== 'intra_tenant_rbac')
    return null
  onCounter('coding_prove.rbac.peer_tenancy_retargeted')
  const { rolePremise: _premise, guardAnchor: _anchor, ...script } = called
  return { ...script, oracle: retarget.route, mode: retarget.mode }
}
