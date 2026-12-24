/**
 * C95 K2-W2: sealed wire-event stream adapter (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM, zero-regex,
 * zero-wordlist). Same contract as `./non-authz-causal-adapter.ts`: event admission only vetoes, and the only
 * confirm is an `evaluateCausalProof` discharge of the composed spec on the same sealed projection.
 *
 * A wire event observes a causal effect. Two observations compose:
 *  - `async_poll` (bounded): the poll's carrier is an HTTP exchange the evaluator reads as the effect's observer.
 *    Control streams the proof cites as never carrying the event are admitted only on the strict `complete_eof`
 *    allow-list (a budget-cut, transport-errored or host-windowed stream may yet carry it; a public stream that
 *    completed is still absence).
 *  - `event_plane` (`ws_frame` / `sse_event`, `effect_controlled`): the carrier is the actor's subscription exchange,
 *    the principal_b write the leaf names is a sealed served exchange whose request carries the canary, and the
 *    `event_plane` leaf judges the canary's delivery in a complete unit (a final WS message, a blank-line
 *    dispatched SSE event), private audience custody, and its own other-principal control stream. PRIM-T1A: the
 *    audience is never caller bytes; it is derived here from the host-armed entitlement reads of the mutated resource
 *    (principal_b's served read carrying the canary vs the actor's wire-`403` read of the same target, both strictly
 *    after the write with no other ledger write between).
 * An out-of-band listener callback is no stream event: it composes only through `oob_custody` (`oob_callback`). An
 * aux-channel mail has no effect kind (a watcher notification never proves the probe's effect), so it is admitted
 * only as an absence stream.
 */
import { streamKindAttestsAbsence, type StreamHorizon } from '../../../core/http/stream-horizon.ts'
import {
  foldSealedOutcome,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../../support/typed-outcome.ts'
import { all, evaluateObligationTree, need } from '../../primitives/obligation-core.ts'
import { credentialHeaderEntries } from '../../support/request-credentials.ts'
import type {
  EventPlaneEffectInput,
  PlanePrincipal,
  WireEventAudience,
} from '../effects/event-plane-race-effect.ts'
import { evaluateCausalProof, type CausalEffect, type CausalProofSpec } from '../evaluator.ts'
import type { BoundaryDimension } from '../neg-control.ts'
import type { PremiseHandoff } from '../premise-chain.ts'
import { poisons } from './authz-causal-bridge-helpers.ts'
import {
  adapterMiss,
  armsForeign,
  assertNever,
  requestCarries,
  servedOk,
  type CausalAdapterEvaluation,
  type CausalAdapterFail,
} from './non-authz-causal-adapter.ts'

/**
 * A control stream the proof relies on never carrying the event; `carrier` is its projected exchange. `termination` is
 * the canonical stream horizon kind (`core/http/stream-horizon.ts`): only `complete_eof` attests absence.
 */
export interface SealedAbsenceStream {
  readonly kind: 'ws_frame' | 'sse_event' | 'aux_mail'
  readonly carrier: CustodyArm
  readonly termination: StreamHorizon['kind']
}

export type StreamWireEventEvidence<D extends BoundaryDimension> =
  | {
      readonly family: 'stream_wire_event'
      readonly kind: 'async_poll'
      /** The poll exchange that observes the bounded effect. */
      readonly carrier: CustodyArm
      readonly spec: CausalProofSpec<D>
      readonly absences: readonly SealedAbsenceStream[]
    }
  | {
      readonly family: 'stream_wire_event'
      readonly kind: 'event_plane'
      /** The actor's subscription exchange (the leaf's probe stream). */
      readonly carrier: CustodyArm
      /** principal_b's served write the leaf's `victimWrite` names (its sealed request carries the canary). */
      readonly victimWrite: CustodyArm
      /** The other principal's subscription exchange the leaf's control stream names (sealed open, target, principal). */
      readonly controlCarrier: CustodyArm
      /** PRIM-T1A: the host-armed entitlement reads the leaf's audience is derived from (never declared). */
      readonly entitlement: EventPlaneEntitlement
      /** The round's whole sealed ledger (the entitlement window's other-write veto reads it). */
      readonly ledger: readonly CustodyArm[]
      readonly event: EventPlaneSealedInput
      readonly premises: readonly PremiseHandoff[]
    }

/** The leaf input a request seals: its audience is derived from {@link EventPlaneEntitlement}, never caller bytes. */
export type EventPlaneSealedInput = Omit<EventPlaneEffectInput, 'audience'>

/**
 * PRIM-T1A: the host-armed entitlement reads of the resource principal_b's write mutated. `ownerRead` is principal_b's
 * served read whose sealed response carries the canary; `actorRead` is the actor's read of the identical target.
 */
export interface EventPlaneEntitlement {
  readonly ownerRead: CustodyArm
  readonly actorRead: CustodyArm
}

const FAM = 'stream_wire_event'

/** A subscription the wire answered `ok` (a stream's units are captured apart, so its recorded body may be empty). */
const subscribedOnWire = (p: FactEvidenceProjection, arm: CustodyArm): boolean =>
  foldSealedOutcome(p.view, arm.ref).kind === 'ok'

const SAME_PRINCIPAL = all(
  need({ kind: 'same', a: 'x', b: 'y', axis: ['principal'] }, 'principal_unbound'),
)
const OTHER_PRINCIPAL = all(
  need(
    { kind: 'neg_control', a: 'x', ctrl: 'y', dimension: 'principal' },
    'principal_uncontrasted',
  ),
)

/**
 * QA-F25EF5CEB: the leaf's principal labels agree with the sealed credential planes of the arms they label. A label
 * is anonymous exactly when its arm carries no credential; two persona labels are equal exactly when the seal binds
 * one credential set, and different only when it contradicts them (an unreadable or repeated plane proves neither).
 */
function sealedPrincipalOf(
  p: FactEvidenceProjection,
  labelled: readonly (readonly [PlanePrincipal, CustodyArm])[],
): boolean {
  const anonymous = ([l, a]: readonly [PlanePrincipal, CustodyArm]) =>
    (l.kind === 'anonymous') === (credentialHeaderEntries(a.fact).length === 0)
  return (
    labelled.every(anonymous) &&
    labelled.every(([la, a], i) =>
      labelled.slice(i + 1).every(([lb, b]) => {
        if (la.kind !== 'persona' || lb.kind !== 'persona') return true
        const spec = la.fingerprint === lb.fingerprint ? SAME_PRINCIPAL : OTHER_PRINCIPAL
        const ctx = { arms: { x: a.fact.exchangeId, y: b.fact.exchangeId }, groups: {} }
        return evaluateObligationTree(spec, p.view, ctx).ok
      }),
    )
  )
}

type EventPlaneEvidence = Extract<
  StreamWireEventEvidence<BoundaryDimension>,
  { kind: 'event_plane' }
>

/**
 * QA-F25EF5CEB: the leaf's control stream and every principal label are read off sealed exchanges. The control stream
 * is the cited control subscription (not the probe's or principal_b's exchange) on its sealed target, its `open` is the
 * sealed outcome (a refusal at the sealed status, a subscription served), the probe stream was served, and the probe,
 * principal_b and control labels agree with their arms' sealed credential planes (never a caller-declared audience split).
 */
function controlStreamGate(
  p: FactEvidenceProjection,
  e: EventPlaneEvidence,
): CausalAdapterFail | null {
  const { control, probe, victimWrite } = e.event
  const ctrl = e.controlCarrier
  const open = control.open
  const opened =
    open.kind === 'refused'
      ? !subscribedOnWire(p, ctrl) && p.view.read(p.view.status(ctrl.ref)) === open.status
      : subscribedOnWire(p, ctrl)
  if (control.target !== ctrl.fact.pathAndQuery || !opened)
    return adapterMiss(
      'causal_boundary_uncontrolled',
      FAM,
      'control_stream_unsealed',
      'witness_dispatched_event',
    )
  if (probe.open.kind === 'subscribed' && !subscribedOnWire(p, e.carrier))
    return adapterMiss(
      'causal_effect_unwitnessed',
      FAM,
      'probe_stream_unserved',
      'witness_dispatched_event',
    )
  const labelled = [
    [probe.principal, e.carrier],
    [victimWrite.principal, e.victimWrite],
    [control.principal, ctrl],
  ] as const
  return sealedPrincipalOf(p, labelled)
    ? null
    : adapterMiss(
        'causal_boundary_uncontrolled',
        FAM,
        'stream_principal_unsealed',
        'cite_projected_arms',
      )
}

const ENTITLEMENT_ORDER = all(
  need({ kind: 'before', a: 'w', b: 'owner' }, 'owner_read_before_write'),
  need({ kind: 'before', a: 'w', b: 'actor' }, 'actor_read_before_write'),
)

/** The host token appears verbatim in the arm's sealed raw response body (absent / unread body: false). */
function responseCarries(p: FactEvidenceProjection, arm: CustodyArm, token: string): boolean {
  const body = p.view.rawBodyText(arm.ref, 'response')
  return token.length !== 0 && !('kind' in body) && p.view.read(body).includes(token)
}

const entitlementMiss = (reason: string): CausalAdapterFail =>
  adapterMiss('causal_boundary_uncontrolled', FAM, reason, 'witness_dispatched_event')

/**
 * PRIM-T1A: the leaf's audience, derived from sealed entitlement reads only. principal_b's own sealed safe read of the
 * mutated resource is served and carries the canary; the actor's sealed safe read of the identical method + target is
 * either a wire `403` (`private` / `outsider`) or served (`private` / `member`, which the leaf vetoes). Both follow the
 * principal_b's write in host order, and no other ledger write may sit between the write and the later read (a
 * membership change in between makes the denial stale; a write concurrent with or unordered against either bound may
 * sit there). A `401` (the credential was not accepted), a `404`, a redirect, an envelope denial or an unsealed read
 * attests nothing.
 */
function derivedAudience(
  p: FactEvidenceProjection,
  e: EventPlaneEvidence,
): WireEventAudience | CausalAdapterFail {
  const { ownerRead: owner, actorRead: actor } = e.entitlement
  const named = [e.carrier, e.victimWrite, e.controlCarrier, owner, actor]
  const ids = new Set(named.map(a => a.fact.exchangeId))
  if (ids.size !== named.length)
    return adapterMiss('causal_spec_malformed', FAM, 'entitlement_arm_reuse', 'cite_projected_arms')
  if (poisons(p, owner) || poisons(p, actor)) return entitlementMiss('entitlement_read_unsafe')
  const arms = {
    w: e.victimWrite.fact.exchangeId,
    owner: owner.fact.exchangeId,
    actor: actor.fact.exchangeId,
  }
  if (!evaluateObligationTree(ENTITLEMENT_ORDER, p.view, { arms, groups: {} }).ok)
    return entitlementMiss('entitlement_read_before_write')
  if (!servedOk(p, owner) || !responseCarries(p, owner, e.event.canary.value))
    return entitlementMiss('entitlement_owner_unserved')
  // The actor read targets the owner read's exact object (same origin, method, target, operation and arguments).
  if ('kind' in p.view.bind(owner.ref, actor.ref, ['object'], { baseline: null }))
    return entitlementMiss('entitlement_target_mismatch')
  const labelled = [
    [e.event.victimWrite.principal, e.victimWrite],
    [e.event.victimWrite.principal, owner],
    [e.event.probe.principal, e.carrier],
    [e.event.probe.principal, actor],
  ] as const
  if (!sealedPrincipalOf(p, labelled)) return entitlementMiss('entitlement_principal_unsealed')
  // Veto polarity: a write the host does not surely place outside `(victim write, read)` (concurrent with or unordered
  // against either bound) may fall inside it; only a strict `before` rules it out.
  const surely = (a: CustodyArm, b: CustodyArm) => p.view.order(a.ref, b.ref) === 'before'
  const between = (x: CustodyArm): boolean =>
    !surely(x, e.victimWrite) && (!surely(owner, x) || !surely(actor, x))
  if (e.ledger.some(x => !ids.has(x.fact.exchangeId) && between(x) && poisons(p, x)))
    return entitlementMiss('entitlement_window_written')
  if (servedOk(p, actor)) return { kind: 'private', actor: 'member' }
  const o = foldSealedOutcome(p.view, actor.ref)
  return o.kind === 'denied' && o.basis === 'wire_status' && o.outcome.kind === 'forbidden'
    ? { kind: 'private', actor: 'outsider' }
    : entitlementMiss('entitlement_actor_unattested')
}

/** The effect arms whose principal observes the effect (a round readback, the dose readback, an exposure read). */
function observerIds(effect: CausalEffect): readonly string[] {
  switch (effect.kind) {
    case 'typed_state_delta':
      return effect.rounds.map(r => r.readback.fact.exchangeId)
    case 'count_dose':
      return [effect.witness.readback.fact.exchangeId]
    case 'read_disclosure': {
      const d = effect.disclosure
      return d.kind === 'secret_mint'
        ? [d.exposure.fact.exchangeId]
        : d.targets.map(t => t.exposure.fact.exchangeId)
    }
    default:
      return assertNever(effect)
  }
}

export function adaptStreamWireEvent<D extends BoundaryDimension>(
  e: StreamWireEventEvidence<D>,
  p: FactEvidenceProjection,
): CausalAdapterEvaluation {
  switch (e.kind) {
    case 'async_poll': {
      const unowned = armsForeign(p, FAM, [e.carrier, ...e.absences.map(a => a.carrier)], [])
      if (unowned !== null) return unowned
      if (!servedOk(p, e.carrier))
        return adapterMiss(
          'causal_effect_unwitnessed',
          FAM,
          'poll_unserved',
          'witness_dispatched_event',
        )
      if (!e.absences.every(a => streamKindAttestsAbsence(a.termination)))
        return adapterMiss(
          'causal_effect_unwitnessed',
          FAM,
          'absence_stream_incomplete',
          'complete_stream_eof',
        )
      if (!observerIds(e.spec.effect).includes(e.carrier.fact.exchangeId))
        return adapterMiss(
          'causal_spec_malformed',
          FAM,
          'observation_not_effect_observer',
          'cite_projected_arms',
        )
      return evaluateCausalProof(e.spec, p)
    }
    case 'event_plane': {
      // The leaf's control stream names the cited control subscription, never the probe's or principal_b's exchange.
      const control = {
        declaredId: e.event.control.streamId,
        arm: e.controlCarrier,
        probes: [e.carrier, e.victimWrite],
      }
      const entitled = [e.entitlement.ownerRead, e.entitlement.actorRead, ...e.ledger]
      const unowned = armsForeign(p, FAM, [e.carrier, e.victimWrite, ...entitled], [control])
      if (unowned !== null) return unowned
      const w = e.victimWrite
      if (
        e.event.victimWrite.id !== w.fact.exchangeId ||
        !servedOk(p, w) ||
        !requestCarries(p, w, e.event.canary.value)
      )
        return adapterMiss(
          'causal_effect_unwitnessed',
          FAM,
          'victim_write_unbound',
          'witness_dispatched_event',
        )
      const controlled = controlStreamGate(p, e)
      if (controlled !== null) return controlled
      const audience = derivedAudience(p, e)
      if ('ok' in audience) return audience
      // Spread first, derived audience last: a smuggled caller `audience` field never survives.
      const input: EventPlaneEffectInput = { ...e.event, audience }
      return evaluateCausalProof(
        {
          boundary: 'effect_controlled',
          probe: e.carrier,
          effect: { kind: 'event_plane', input },
          premises: e.premises,
        },
        p,
      )
    }
    default:
      return assertNever(e)
  }
}
