/**
 * The standing of a cross-tenant read of a planted host secret that the application never refused the viewer
 * (`layer: verify`). A third tenant's `403` shows only that the object is not open to everybody: a document shared with the
 * viewer, or with its team, answers byte for byte the same. So the wire shows an effect and no policy, and the round stands
 * as `standingTenancyCode` reads it (`effect_policy_open`, the Tier 2 lead), exactly as a read with a bound owner canary
 * does. It never confirms. The claim's anonymous replay is the caller's; the refuters (the prober's own parent listing
 * among them) are sent here, before the round stands.
 */
import { completeTenancyCausalArms } from './choreography/refuters.ts'
import { latestRecorded, sameRequest } from './prove-causal-disclosure-producer.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'
import { tenantHierarchyOf } from './prove-tenancy-kernel-input.ts'
import {
  standingTenancyCode,
  standingTenancyResult,
  TENANCY_STANDING_COUNTER,
} from './prove-tenancy-standing.ts'
import { rejectedSettlement } from './prove-terminal-evidence.ts'
import { derivePersonaTenancy } from './support/prove-exchange-custody-leaves.ts'
import { wireAuthDenialOf } from './support/wire-reading.ts'

/** A read of a planted secret: who planted it, and the viewer's read that showed it. */
export interface PlantedRead {
  readonly plant: RecordedProveExchange
  readonly probe: RecordedProveExchange
  /** The host-minted value the plant sent. */
  readonly secret: string
  readonly pathTemplate: string | undefined
}

/**
 * The application refused the viewer this very request no earlier than its last send before the plant. An older refusal
 * proves nothing: a grant may have followed it, before the baseline the kernel's quiet window starts at. A `404` is no
 * refusal: it may say that the object did not exist yet.
 */
function wasViewerRefused(
  exchanges: readonly RecordedProveExchange[],
  { plant, probe }: PlantedRead,
): boolean {
  const isCanonical = (e: RecordedProveExchange): boolean =>
    e.actorPersona === probe.actorPersona && sameRequest(e, probe)
  const baseline = latestRecorded(exchanges, e => e.seq < plant.seq && isCanonical(e))
  const from = (baseline ?? plant).seq
  return exchanges.some(
    e =>
      e.seq >= from &&
      e.seq < probe.seq &&
      isCanonical(e) &&
      wireAuthDenialOf(e).kind === 'denied',
  )
}

/** The round's standing, or `null`: one tenant's own read, or a refused one, is the causal kernel's to judge. */
export async function settleUnrefusedForeignRead(
  core: ProveHostCore,
  state: RoundState,
  read: PlantedRead,
): Promise<RoundExecutionResult | null> {
  const { plant, probe, secret, pathTemplate } = read
  const relation = derivePersonaTenancy(core.personaMap, probe.actorPersona, plant.actorPersona)
  if (!relation.ok || relation.tenancy !== 'cross_tenant') return null
  if (wasViewerRefused(state.exchanges, read)) return null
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
