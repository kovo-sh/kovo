/**
 * The standing of a cross-tenant read of a planted host secret (`layer: verify`). A third tenant's `403` shows only that
 * the object is not open to everybody: a document shared with the viewer, or with its team, answers byte for byte the
 * same. Nor does a refusal of the viewer itself, before or after the plant, show a policy: a share that takes effect late
 * (a queue, a cached ACL, a lagging replica) also answers `403`, then `200`. So the wire shows an effect and no policy, and the
 * round stands as `standingTenancyCode` reads it (`effect_policy_open`, the Tier 2 lead), exactly as a read with a bound
 * owner canary does. It never confirms. The claim's anonymous replay is the caller's; the refuters (the prober's own
 * parent listing among them) are sent here, before the round stands.
 */
import { completeTenancyCausalArms } from './choreography/refuters.ts'
import type { SensitiveDisclosureCausalSpec } from './prove-causal-disclosure-producer.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isAuthenticatedActor } from './prove-request-targets.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'
import { tenantHierarchyOf } from './prove-tenancy-kernel-input.ts'
import {
  standingTenancyCode,
  standingTenancyResult,
  TENANCY_STANDING_COUNTER,
} from './prove-tenancy-standing.ts'
import { rejectedSettlement } from './prove-terminal-evidence.ts'
import { derivePersonaTenancy } from './support/prove-exchange-custody-leaves.ts'

/** A read of a planted secret: who planted it, and the viewer's read that showed it. */
export interface PlantedRead {
  readonly plant: RecordedProveExchange
  readonly probe: RecordedProveExchange
  /** The host-minted value the plant sent. */
  readonly secret: string
  readonly pathTemplate: string | undefined
}

/** The round's standing, or `null`: the causal kernel judges one tenant's own read. */
export async function settleUnrefusedForeignRead(
  core: ProveHostCore,
  state: RoundState,
  read: PlantedRead,
): Promise<RoundExecutionResult | null> {
  const { plant, probe, secret, pathTemplate } = read
  const relation = derivePersonaTenancy(core.personaMap, probe.actorPersona, plant.actorPersona)
  if (!relation.ok || relation.tenancy !== 'cross_tenant') return null
  const arms = await completeTenancyCausalArms(core, state, probe, {
    ...{ mode: 'read', owner: plant },
    ...{ beforeRead: undefined, afterRead: undefined },
  })
  if (arms.kind === 'refuter_unsent') return rejectedSettlement(pathTemplate, arms.kind, arms.hint)
  const code = standingTenancyCode({
    ...{ mode: 'read', probe, owner: plant, victimCanary: secret, mutationCanary: null },
    ...{ afterRead: undefined, movedCells: [], isPeerClaim: false },
    hierarchy: tenantHierarchyOf(core),
    exchanges: state.exchanges,
  })
  core.onCounter?.(`${TENANCY_STANDING_COUNTER}.${code}`)
  return standingTenancyResult(code, pathTemplate, probe, null)
}

/**
 * A `secret_mint` read of another tenant (`null`: any other claim, or no one planted mint). Every route that takes a
 * planted secret stops here before the kernel: `sensitive_disclosure` and the planted v8 adapter rounds.
 */
export async function settleUnrefusedSecret(
  core: ProveHostCore,
  state: RoundState,
  spec: SensitiveDisclosureCausalSpec,
  pathTemplate: string | undefined,
): Promise<RoundExecutionResult | null> {
  if (spec.mode !== 'secret_mint') return null
  const plant = state.exchanges.find(e => e.exchangeId === spec.plant)
  const probe = state.exchanges.find(e => e.exchangeId === spec.exposure)
  const [secret, ...others] = [...state.deltaMints.values()].flatMap(m =>
    m.kind === 'string' && plant?.requestBody?.includes(m.value) ? [m.value] : [],
  )
  // The producer names an unrecorded arm, an anonymous viewer and an unbound or ambiguous mint.
  if (plant === undefined || probe === undefined || secret === undefined || others.length > 0)
    return null
  if (!isAuthenticatedActor(probe)) return null
  return settleUnrefusedForeignRead(core, state, { plant, probe, secret, pathTemplate })
}
