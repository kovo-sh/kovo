/**
 * Canary-less custody witness facts (`layer: verify`, pure): the typed `RoundRejectFacts` a tenancy round carries when
 * the host could not arm a canary-less write's causal transition (`causal_transition_gap`) or a canary-less read's
 * causal disclosure (`causal_read_unarmed`), or bound no private-read custody for a read (`private_read_custody_gap`).
 * Steps and counts over the recorded round only; the verdict stays the
 * settlement's (these facts never re-derive a kernel classifier).
 */
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { MintFreeUnarmedReason, RoundRejectFacts } from './prove-reject-facts-types.ts'
import { isHttp2xx, isTenantAttributedActor } from './prove-request-targets.ts'

const stepsOf = (
  exchanges: readonly RecordedProveExchange[],
  keep: (e: RecordedProveExchange) => boolean,
): readonly number[] => exchanges.flatMap((e, i) => (keep(e) ? [i + 1] : []))

/** The `causal_transition_gap` of a canary-less write the host producer `reason` left unarmed. */
export function causalTransitionGapOf(
  exchanges: readonly RecordedProveExchange[],
  probe: RecordedProveExchange,
  reason: MintFreeUnarmedReason,
): RoundRejectFacts {
  return {
    kind: 'causal_transition_gap',
    reason,
    probeStep: exchanges.indexOf(probe) + 1,
    ownerReadSteps: stepsOf(
      exchanges,
      e =>
        (e.roleTag === 'beforeRead' || e.roleTag === 'afterRead') &&
        e.actorPersona !== probe.actorPersona,
    ),
  }
}

/** The `causal_read_unarmed` of a canary-less read the host producer `reason` left unarmed (host steps only). */
export function causalReadUnarmedOf(
  exchanges: readonly RecordedProveExchange[],
  probe: RecordedProveExchange,
  reason: string,
  plants: readonly RecordedProveExchange[],
  viewerBaseline: RecordedProveExchange | null,
): RoundRejectFacts {
  const stepOf = (e: RecordedProveExchange) => exchanges.indexOf(e) + 1
  return {
    kind: 'causal_read_unarmed',
    reason,
    probeStep: stepOf(probe),
    plantSteps: plants.map(stepOf),
    viewerBaselineStep: viewerBaseline === null ? null : stepOf(viewerBaseline),
  }
}

/** The `private_read_custody_gap` of a read round no owner anchor bound (`probe`: its one tagged probe, if any). */
export function privateReadCustodyGapOf(
  exchanges: readonly RecordedProveExchange[],
  probe: RecordedProveExchange | null,
  adoptedValues: number,
): RoundRejectFacts {
  return {
    kind: 'private_read_custody_gap',
    ownerResponseSteps: stepsOf(
      exchanges,
      e =>
        e.roleTag !== 'probe' &&
        isHttp2xx(e.status) &&
        isTenantAttributedActor(e) &&
        (probe === null || e.actorPersona !== probe.actorPersona),
    ),
    probeStep: probe === null ? null : exchanges.indexOf(probe) + 1,
    adoptedValues,
  }
}
