/**
 * Tenant-wide variant of the `intra_tenant_rbac` host preparation (`layer: verify`, selection only; the untouched
 * kernel judges): an UNNAMED round's settlement. H2 auto-route first: when the run's denial ledger orders the tagged
 * `privilegedControl` / `probe` pair BOTH ways across distinct resources (a counter-cell to global dominance,
 * `globalDominanceCounterCell`), the wire-only scoped settlement runs first and only its confirmation stands (scoped
 * wire dominance on the probe's resource); anything else falls through to the tenant-wide kernel
 * (`settleTenantWideRbac`, `prove-authz-peer-retarget.ts`; its whitebox guard premise stays the last resort below both).
 */
import { roundRoleWitnessesOf } from '../../prove-fork-round-ledger.ts'
import type { ProofScriptInput } from '../../../../core/ports/kovo-scan-runtime.ts'
import { settleTenantWideRbac } from '../../prove-authz-peer-retarget.ts'
import type { ProveHostCore } from '../../prove-host-core.ts'
import { probeSlotOf } from '../../prove-probe-tag.ts'
import { boundPrivilegedControlOf } from '../../prove-rbac-settlement.ts'
import { globalDominanceCounterCell } from '../../prove-resource-rbac-settlement.ts'
import type { SettlementPlan } from '../../projector/sealed-settlement.ts'
import type { RoundExecutionResult, RoundState } from '../../prove-round-state.ts'
import { liveWitnessesOf, settleResourceScopedRound } from './resource-scoped-rbac.variant.ts'

/** An unnamed `intra_tenant_rbac` round: the H2 scoped auto-route's confirmation, else the tenant-wide settlement. */
export async function settleTenantWideRound(
  plan: SettlementPlan,
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<RoundExecutionResult> {
  return (
    (await autoScopedRound(plan, core, state, input)) ??
    settleTenantWideRbac(plan, core, state, input)
  )
}

/** The H2 auto-route (see the module doc): the scoped confirmation, else `null` (tenant-wide settles, and rejects an ambiguous probe slot). */
async function autoScopedRound(
  plan: SettlementPlan,
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<RoundExecutionResult | null> {
  const slot = probeSlotOf(state.exchanges)
  const sup = boundPrivilegedControlOf(state.exchanges)
  if (slot.kind !== 'one' || !sup) return null
  const { probe } = slot
  const ledger = liveWitnessesOf(core, probe, roundRoleWitnessesOf(state.fork, core.roleWitnesses))
  if (!globalDominanceCounterCell(ledger, sup.actorPersona, probe.actorPersona)) return null
  core.onCounter?.('coding_prove.resource_rbac.auto_routed')
  const scoped = await settleResourceScopedRound(plan, core, state, input)
  if (scoped?.confirmed) return scoped
  core.onCounter?.(
    `coding_prove.resource_rbac.auto_route_fallthrough.${scoped?.reasonCode ?? 'not_applicable'}`,
  )
  return null
}
