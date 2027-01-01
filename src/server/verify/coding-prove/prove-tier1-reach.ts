/**
 * Whether any Tier 1 authorization claim could accept a round whose effect is sealed for the Tier 2 policy review
 * (`layer: verify`, pure). It words a fact for the author only: it never feeds a verdict, and refuses or delays no proof.
 *
 * The scope and wire RBAC cores confirm on a recorded refusal of the prober alone (`kernel/authz/scope-proof-core.ts`,
 * `wire-rbac-core.ts`). Where the round misses something else, or a refusal is on the wire, the host rules nothing out.
 */
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { EFFECT_POLICY_OPEN } from '../../core/ports/reject-reason-codes.ts'
import type { PolicyOpenReason } from '../../kernel/authz/composite-authz-adapter.ts'
import type { AuthzCoreFamily, LiveIntake } from './projector/authz-core-lane.ts'
import { sameAddress } from './projector/round-hops.ts'
import type { RolePremiseGapFacts, Tier1Unreachable } from './prove-reject-facts-access.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isHttp2xx, isReadOperationRequest } from './prove-request-targets.ts'
import { roundProbeOf, type RoundExecutionResult, type RoundState } from './prove-round-state.ts'
import { wireAuthDenialOf } from './support/wire-reading.ts'

type OpenStage = `${AuthzCoreFamily}.${PolicyOpenReason}`

/** The scope core left the policy open for want of any refusal, its other premises in place. */
const isNeverRefusedStage = (stage: string | undefined): boolean =>
  stage === ('authz_effect.never_refused' satisfies OpenStage) ||
  stage === ('authz_effect.collection_partition_only' satisfies OpenStage)

/** The round shows the prober refused: an auth denial on any route, or any unserved answer at the probe's own address. */
const wasProberRefused = (
  probe: RecordedProveExchange,
  exchanges: readonly RecordedProveExchange[],
): boolean =>
  exchanges.some(
    e =>
      e.actorPersona === probe.actorPersona &&
      (wireAuthDenialOf(e).kind === 'denied' || (!isHttp2xx(e.status) && sameAddress(e, probe))),
  )

/** The run recorded a refusal of this very operation: a lower role's write, or another tenant's persona. */
const isOperationRefused = (gap: RolePremiseGapFacts, probe: RecordedProveExchange): boolean =>
  gap.crossTenantPivot !== null ||
  gap.writeDenialRoutes.includes(
    `${probe.method.toUpperCase()} ${normalizePathTemplate(probe.pathAndQuery)}`,
  )

/** Whether the refusal is the one premise `settled` misses, by its own witness (or its stage, where it carries none). */
function missesRefusalAlone(settled: RoundExecutionResult, probe: RecordedProveExchange): boolean {
  const { facts, failedStage } = settled
  if (facts === undefined || facts.kind === 'unwitnessed') return isNeverRefusedStage(failedStage)
  return facts.kind === 'role_premise_gap' && !isOperationRefused(facts, probe)
}

/** The fact for a round whose effects `admitted` seals (`null`: another premise is missing, or a refusal is recorded). */
export function tier1ReachOf(
  state: RoundState,
  settled: RoundExecutionResult,
  admitted: readonly LiveIntake[],
): Tier1Unreachable | null {
  const probe = roundProbeOf(state)
  if (settled.reasonCode !== EFFECT_POLICY_OPEN || probe === undefined) return null
  if (!isHttp2xx(probe.status) || wasProberRefused(probe, state.exchanges)) return null
  if (admitted.some(i => i.kind === 'live_effect' && i.recordedRefusal !== null)) return null
  if (!missesRefusalAlone(settled, probe)) return null
  return {
    kind: 'unreachable_unrefused_2xx',
    missingPremise: 'policy_refusal',
    operation: isReadOperationRequest(probe) ? 'read' : 'write',
    closedClaims: ['wire_rbac', 'scope'],
    handoff: 'queued_for_tier2_policy_review',
  }
}
