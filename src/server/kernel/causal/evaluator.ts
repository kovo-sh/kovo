/**
 * C95 K2-W1-A: the causal-proof evaluator (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM, zero-regex,
 * zero-wordlist). The sole composition of the Wave-0 causal primitives behind `kernel.evaluateCausalProof`.
 *
 * A causal proof says the probe's principal caused an observed effect across one security boundary. It confirms only
 * when every stage discharges on ONE sealed fact projection, in this order (the first failing stage rejects):
 *  1. `spec`: every effect and custody arm is minted by this projection, and the effect names the claim's probe.
 *  2. `boundary`: a dimension-typed `NegControl<D>` contrasts the served probe on exactly the claimed dimension
 *     (`dischargeNegControl`; a wrong-dimension control is a `tsc` error and a forged one `dimension_mismatch`), and
 *     the required dimension-typed `ActorEntitlement<D>` (host persona custody) puts the actor on the UNENTITLED side
 *     of that boundary. A control alone only shows SOMEONE is denied; it never shows the served actor should be (R3-05:
 *     a same-tenant teammate, a member over a denied viewer, a member denied only DELETE, or a valid session over an
 *     anonymous 401 are all correct access). Every denied arm is write-quiet against the probe (no host-recorded
 *     write between them, principal_b's create included: a denial before a share / publish / create is stale). Custody,
 *     per dimension:
 *     - `authn`: the probe's sealed broker wire custody holds the claimed `credential_custody` standing (a forgery the
 *       host never issued, or a revoked host-issued grant the host saw refused: `./credential-custody.ts`); or (C101 M3) it is a
 *       credential-free update / delete of an existing entity only its owner may read (`existing_entity_anon_mutation`,
 *       paired 1:1 with `anon_read_denied` and the only custody of a `twin_delete`: `./anon-mutation-entitlement.ts`);
 *     - `cross_tenant`: the principal_b (the effect's create) is in another tenant; a `count_dose` observer owns
 *       none of the probe's target (a global tally moves for an in-tenant write too), so it never binds this custody;
 *     - `intra_tenant_role`: the principal_b shares the actor's tenant, a same-tenant principal whose role the host ranks
 *       strictly above the actor's (a superset of its grants) is visibility-denied the probe's target, and (C108) the
 *       actor's own scope twin is a wire-`403` read of the object it writes (`./visibility-entitlement.ts`); or (C101 M2,
 *       2-role tenants) `role_withheld_projection`: the outranking principal_b is served a read disclosure's value on the
 *       exact request the actor is served a substantive projection WITHOUT it (`same_request_withheld`, never a `403`:
 *       `./role-entitlement.ts`). That control and that entitlement only ever pair with each other.
 *  3. `effect`: a bounded effect witness, each with an observer that is NOT the actor (`neg_control` on
 *     `principal`: a self-observed write is the actor's own state, never a boundary crossing):
 *     - `typed_state_delta`: per round, the obligation `delta` leaf (a positional REST `ObservedDelta` on the write's
 *       own resource over the wired baseline), custody (order, binding, whole bodies, quiet window) on the obligation
 *       IR, then the 128-bit host-randomized entropy ledger (`evaluateTypedStateDelta`) over documents the evaluator
 *       reads off the sealed wire itself, with positional `EntityBinding` to an entity another principal's served
 *       write created (the server minted the handle: the create request never carried it);
 *     - `count_dose`: the host-randomized `count` dose (`verifyCountDose`) with the probe among the dose members, and
 *       every other member the probe principal's request of the probe's operation on its origin;
 *     - `read_disclosure`: a value another principal owns served to the probe's read (`read_disclosure` effect module:
 *       a `>= 128`-bit host-minted `secret_mint`, or a `projection_differential` over `>= 2` entities), the probe an
 *       exposure read. Only a `secret_mint` plant (the planting principal owns the value) binds `cross_tenant` custody.
 *  4. `premise`: every cross-round premise the probe relies on re-mints a `ConfirmedPremise` on this view
 *     (`verifyConfirmedPremise`: same-epoch union or re-observed unchanged), handed off to exactly this probe.
 * An `effect_controlled` spec (`EffectControlledCausalProofSpec`) names no principal boundary: its effect leaf carries
 * its own host-minted control twin and judges it (`oob_callback`, `blind_exec`, `event_plane`, `mixed_op_race`), so
 * stage 2 is the leaf's own control. Stages 1, 3 and 4 run as above; the spec stage binds the leaf's probe identity
 * (exchange, stream or burst slot) to the cited sealed probe arm, and a leaf's recorded request planes to the sealed
 * request (`effect_planes_unsealed`: an echo veto never runs on caller bytes). A bounded effect in an `effect_controlled` spec, or
 * a self-controlled effect in a bounded spec, fails closed (`effect_boundary_mismatch`).
 * A failure is a typed UNSAT: `rejectCode` names the stage, and `unsat.nextMove` is injective over the obligation
 * causes and the stage-level primitive misses (pinned below), ready for host auto-arm settlement.
 */
import { all, evaluateObligationTree, need, quiet } from '../primitives/obligation-core.ts'
import {
  SERVED_2XX_ONLY,
  foldSealedOutcome,
  outcomeAdmits,
  type CustodyArm,
  type FactEvidenceProjection,
  type ProbeAcceptanceMode,
} from '../support/typed-outcome.ts'
import { verifyCountDose } from './count-dose.ts'
import { evaluateTypedStateDelta, type TypedStateDeltaReject } from './delta-witness.ts'
import {
  armOrderOf,
  boundaryMiss,
  fail,
  freshControls,
  witnessOrderMiss,
  OBSERVER_IS_OTHER,
  OWN_TARGET_DELTA,
  primitiveMiss,
  type Fail,
} from './evaluator-stage-kit.ts'
import { smallDomainStage } from './state-transition-stage.ts'
import {
  credentialStandingArms,
  judgeCredentialCustody,
  probeCredentialCustodyOf,
} from './credential-custody.ts'
import { credentialHeaderEntries } from '../support/request-credentials.ts'
import {
  dischargeNegControl,
  sameTenantReject,
  type BoundaryDimension,
  type NegControl,
  type NegControlKind,
} from './neg-control.ts'
import { codecDocumentOf } from './sealed-owner-read.ts'
import {
  boundedCanonicalEqual,
  collectJsonLeavesBounded,
  walkJsonLeavesBounded,
  type JsonLeaf,
} from '../support/bounded-json-walk.ts'
import { sealedBodyText } from '../wire-leaves.ts'
import { verifyConfirmedPremise, type PremiseHandoff } from './premise-chain.ts'
import {
  judgeSameTenantEntitlement,
  visibilityDenialArms,
  type SameTenantMiss,
} from './visibility-entitlement.ts'
import { dischargeEffectClaim } from './effects/effect-module-contract.ts'
import { CAUSAL_EFFECT_REGISTRY } from './effects/generated-effects-index.ts'
import type { RecordedPlanes } from './effects/oob-blind-exec-effect.ts'
import {
  ANON_ROUND_WRITE_IS_PROBE,
  ANON_TYPED_ROUND,
  judgeTwinDelete,
  type AnonMutationMiss,
} from './anon-mutation-entitlement.ts'
import {
  assertNeverEffect,
  assertNeverEntitlement,
  controlArms,
  controlWitnessArms,
  victimArm,
  controlQuietWrites,
  victimOwnsTarget,
  effectArms,
  namesProbe,
  leafNamesProbe,
  ROUND_REQUEST,
  addressedProbe,
  originEntityCustody,
  roleWithheldMiss,
  anonMutationMiss,
  type CausalEffect,
  type DimensionBoundedEffect,
  type SelfControlledCausalEffect,
  type SelfControlledDischarge,
  type CausalEffectKind,
  type BoundedCausalEffectKind,
  type ActorEntitlementByDimension,
  type ActorEntitlement,
  type CausalProofSpec,
  type EffectControlledCausalProofSpec,
  type CausalProofRequest,
  type CausalRejectCode,
  type CausalProofEvidence,
  type CausalProofVerdict,
  type CausalProofEvaluation,
} from './evaluator-helpers.ts'
export type {
  TypedStateRoundArms,
  CausalEffect,
  SmallDomainTransitionEffect,
  DimensionBoundedEffect,
  SelfControlledCausalEffect,
  CausalEffectKind,
  BoundedCausalEffectKind,
  SelfControlledCausalEffectKind,
  PersonaRoleOrder,
  ActorEntitlementByDimension,
  ActorEntitlement,
  CausalProofSpec,
  EffectControlledCausalProofSpec,
  CausalProofRequest,
  CausalRejectCode,
  CausalStageMoveByCode,
  CausalNextMove,
  CausalPrimitiveMiss,
  CausalUnsat,
  CausalProofEvidence,
  CausalProofVerdict,
  CausalProofEvaluation,
  CausalProofResult,
} from './evaluator-helpers.ts'

const TYPED_ROUND = all(
  need({ kind: 'before', a: 'create', b: 'baseline' }, 'round_baseline_precedes_create'),
  need({ kind: 'before', a: 'baseline', b: 'write' }, 'round_write_precedes_baseline'),
  need({ kind: 'before', a: 'write', b: 'readback' }, 'round_readback_precedes_write'),
  need(
    { kind: 'same', a: 'baseline', b: 'readback', axis: ROUND_REQUEST },
    'round_readback_unbound',
  ),
  OWN_TARGET_DELTA,
  need({ ...OBSERVER_IS_OTHER, a: 'write', ctrl: 'readback' }, 'effect_observer_is_actor'),
  need({ ...OBSERVER_IS_OTHER, a: 'write', ctrl: 'create' }, 'effect_entity_self_created'),
  need({ kind: 'whole', a: 'baseline' }, 'effect_baseline_not_whole'),
  need({ kind: 'whole', a: 'readback' }, 'effect_readback_not_whole'),
  // R3-05: no other write (a principal_b share / reassign of the entity) between its create and the round's baseline.
  quiet('create', 'baseline', 'otherWrites', 'effect_entity_regranted'),
  quiet('baseline', 'readback', 'otherWrites', 'effect_window_intruded'),
)
/** A round write other than the probe is the probe principal's write of the probe's operation on its origin. */
const ROUND_WRITE_IS_PROBE = need(
  { kind: 'same', a: 'probe', b: 'write', axis: ['origin', 'operation', 'principal'] },
  'round_write_not_probe_actor',
)
/** R3-05: every dose member is the probe principal's request of the probe's operation (no third-party write carries the dose). */
const DOSE_MEMBER_IS_PROBE = need(
  { kind: 'same', a: 'probe', b: 'member', axis: ['origin', 'operation', 'principal'] },
  'dose_member_not_probe_actor',
)
const DOSE_OBSERVER = need(
  { ...OBSERVER_IS_OTHER, a: 'probe', ctrl: 'readback' },
  'effect_observer_is_actor',
)
/** 2B-Pre-4k: the replay re-sends G0's own whole read (same request, same credential atoms) after it, write-quiet. */
const READ_REPLAY = all(
  need({ kind: 'before', a: 'own', b: 'replay' }, 'replay_precedes_own_read'),
  need({ kind: 'same', a: 'own', b: 'replay', axis: ROUND_REQUEST }, 'replay_unbound_to_own_read'),
  need({ kind: 'whole', a: 'own' }, 'own_read_not_whole'),
  need({ kind: 'whole', a: 'replay' }, 'replay_not_whole'),
  quiet('own', 'replay', 'otherWrites', 'replay_window_intruded'),
)
/** 2B-Pre-2k2: the forged probe re-sends the host-issued baseline's whole read after it, write-quiet. */
const PRIVATE_LEAF_READ = all(
  need({ kind: 'before', a: 'baseline', b: 'probe' }, 'probe_precedes_baseline'),
  need(
    { kind: 'same', a: 'baseline', b: 'probe', axis: ['origin', 'object', 'operation'] },
    'probe_unbound_to_baseline',
  ),
  need({ kind: 'whole', a: 'baseline' }, 'baseline_not_whole'),
  need({ kind: 'whole', a: 'probe' }, 'probe_not_whole'),
  quiet('baseline', 'probe', 'otherWrites', 'leaf_window_intruded'),
)

const ANON_ROUND_WRITE_CREDENTIALED = primitiveMiss(
  'causal_effect_unwitnessed',
  'typed_state_delta',
  'round_write_not_anonymous',
)

/** The arms a control kind cites are the host's own anonymous / third-tenant controls, or same-tenant role arms. */
const armsOf = (kind: NegControlKind): 'host_controls' | 'role_arms' =>
  kind === 'anon_denied' || kind === 'peer_denied' || kind === 'canonical_op_denied'
    ? 'host_controls'
    : 'role_arms'

function boundaryStage<D extends BoundaryDimension>(
  p: FactEvidenceProjection,
  spec: CausalProofSpec<D, DimensionBoundedEffect>,
  acceptance: ProbeAcceptanceMode,
): Fail | NegControlKind {
  const r = dischargeNegControl(p, spec.claim, spec.control, acceptance)
  if (!r.ok) return boundaryMiss(r.reject)
  return controlOrderMiss(p, spec) ?? r.control
}

/** The cited control's arms are write-quiet against the probe in their `ArmOrder` (host custody, never the denial). */
function controlOrderMiss<D extends BoundaryDimension>(
  p: FactEvidenceProjection,
  spec: CausalProofSpec<D, DimensionBoundedEffect>,
): Fail | null {
  const probe = spec.claim.probe
  const order = armOrderOf(spec.effect, spec.entitlement, probe, armsOf(spec.control.kind))
  return (
    freshControls(p, probe, controlArms(spec.control), spec.effect, order) ??
    witnessOrderMiss(p, probe, controlWitnessArms(spec.control), order)
  )
}

/** The one dimension each custody kind serves (a decoded or cast spec pairing any other fails closed). */
const ENTITLEMENT_DIMENSION: {
  readonly [K in BoundaryDimension as ActorEntitlementByDimension[K]['kind']]: K
} = Object.freeze({
  credential_custody: 'authn',
  existing_entity_anon_mutation: 'authn',
  victim_tenancy: 'cross_tenant',
  outranked_peer_denied: 'intra_tenant_role',
  role_withheld_projection: 'intra_tenant_role',
})

const entitlementMiss = (reason: string): Fail =>
  primitiveMiss('causal_boundary_uncontrolled', 'actor_entitlement', reason)

function victimMiss(victim: CustodyArm, effect: DimensionBoundedEffect): Fail | null {
  return victim.fact.exchangeId === victimArm(effect).fact.exchangeId
    ? null
    : entitlementMiss('entitlement_victim_unbound')
}

/**
 * The actor stands on the unentitled side of the claimed boundary per host persona custody (module doc, stage 2).
 * The `spec` stage already checked the custody kind against the claim's dimension and every arm's projection.
 */
function entitlementStage<D extends BoundaryDimension>(
  p: FactEvidenceProjection,
  spec: CausalProofSpec<D, DimensionBoundedEffect>,
): Fail | null {
  const e: ActorEntitlement<BoundaryDimension> = spec.entitlement
  switch (e.kind) {
    case 'credential_custody': {
      const miss = judgeCredentialCustody(p, spec.claim.probe, e.standing)
      if (miss === null) return null
      return miss.kind === 'obligation'
        ? fail('causal_boundary_uncontrolled', miss.unsat)
        : entitlementMiss(miss.reason)
    }
    case 'victim_tenancy':
      // R3-05: only principal_b that owns the effect's target (the delta's server-minted create, the secret's plant)
      // puts the actor across a tenant line. A dose observer owns nothing the probe wrote (a global tally moves for an
      // in-tenant write too), and a privileged reader of a projection need not own the entity it reads: a wire denial
      // of the viewer's canonical read never attests the owning tenant (a pre-run grantee route) (`victimOwnsTarget`).
      return (
        victimMiss(e.victim, spec.effect) ??
        (e.tenancy !== 'cross_tenant'
          ? entitlementMiss('victim_shares_actor_tenant')
          : victimOwnsTarget(spec.effect)
            ? null
            : entitlementMiss('victim_not_target_owner'))
      )
    case 'outranked_peer_denied': {
      const unbound = victimMiss(e.victim, spec.effect)
      if (unbound !== null) return unbound
      if (e.victimTenancy !== 'same_tenant') return entitlementMiss('victim_outside_actor_tenant')
      if (e.peerRole !== 'outranks_actor') return entitlementMiss('denied_peer_not_outranking')
      // C108: the one same-tenant judge (`./visibility-entitlement.ts`): the peer's typed visibility denial AND the
      // actor's mandatory scope twin, quiet against every write the effect's controls must be quiet against.
      const miss = judgeSameTenantEntitlement(p, spec.claim.probe, {
        kind: 'outranked_peer_denied',
        peer: e.peer,
        peerTenancy: e.peerTenancy,
        peerRole: e.peerRole,
        actorScopeTwinDenial: e.actorScopeTwinDenial,
        otherWrites: controlQuietWrites(spec.effect),
      })
      if (miss !== null) return peerEntitlementMiss(miss)
      const order = armOrderOf(spec.effect, e, spec.claim.probe, 'role_arms')
      const arms = visibilityDenialArms(e.peer).all
      return freshControls(p, spec.claim.probe, arms, spec.effect, order)
    }
    case 'role_withheld_projection': {
      const miss =
        victimMiss(e.victim, spec.effect) ??
        roleWithheldMiss(p, spec.claim.probe, e, spec.control, spec.effect)
      if (miss === null || 'rejectCode' in miss) return miss
      return miss.kind === 'obligation'
        ? fail('causal_boundary_uncontrolled', miss.unsat)
        : entitlementMiss(miss.reason)
    }
    case 'existing_entity_anon_mutation':
      return anonFail(
        'causal_boundary_uncontrolled',
        anonMutationMiss(p, spec.claim.probe, e, spec.control, spec.effect),
      )
    default:
      return assertNeverEntitlement(e)
  }
}

/** A twin miss is the entitlement's own (typed `actor_entitlement` reason); a peer denial miss reads as a control's. */
function peerEntitlementMiss(m: SameTenantMiss): Fail {
  switch (m.kind) {
    case 'actor_scope_twin_object_unbound':
    case 'actor_scope_twin_not_denied':
      return entitlementMiss(m.kind)
    default:
      return boundaryMiss(sameTenantReject(m))
  }
}

function entitlementArms(e: ActorEntitlement<BoundaryDimension>): readonly CustodyArm[] {
  switch (e.kind) {
    case 'credential_custody':
      return credentialStandingArms(e.standing)
    case 'existing_entity_anon_mutation':
      return e.ledger
    case 'victim_tenancy':
      return [e.victim]
    case 'outranked_peer_denied':
      return [e.victim, ...visibilityDenialArms(e.peer).all, e.actorScopeTwinDenial]
    case 'role_withheld_projection':
      return [e.victim]
    default:
      return assertNeverEntitlement(e)
  }
}

/**
 * The effect kinds the evaluator judges, by the spec variant that may carry them (a decoded or cast spec naming any
 * other kind fails closed `unknown_effect`; one carried by the other variant `effect_boundary_mismatch`).
 */
const EFFECT_BOUNDARY: {
  readonly [K in CausalEffectKind]: K extends BoundedCausalEffectKind
    ? 'dimension'
    : 'effect_controlled'
} = Object.freeze({
  typed_state_delta: 'dimension',
  small_domain_transition: 'dimension',
  twin_delete: 'dimension',
  count_dose: 'dimension',
  read_disclosure: 'dimension',
  read_replay_post_revoke: 'dimension',
  baseline_private_leaf_read: 'dimension',
  oob_callback: 'effect_controlled',
  blind_exec: 'effect_controlled',
  event_plane: 'effect_controlled',
  mixed_op_race: 'effect_controlled',
})

/**
 * The leaf's recorded request planes are exactly the arm's sealed planes (target, header values, whole raw body). A
 * `truncated` record is left to the leaf, which fails it closed; a sealed body the view cannot show whole binds none.
 */
export function requestPlanesSealed(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  rec: RecordedPlanes,
): boolean {
  if (rec.kind === 'truncated') return true
  const body = p.view.rawBodyText(arm.ref, 'request')
  if ('kind' in body && body.suffix !== 'envelope_absent') return false
  const head = [arm.fact.pathAndQuery, ...Object.values(arm.fact.requestHeaders)]
  const sealed = new Set('kind' in body ? head : [...head, p.view.read(body)])
  const recorded = new Set(rec.planes)
  return recorded.size === sealed.size && [...recorded].every(t => sealed.has(t))
}

/**
 * The self-controlled leaf's discharge (its own control included), tagged by its `effect`, else the leaf's typed miss.
 * Every such leaf is a discovered effect module (`effects/generated-effects-index.ts`); the one `oob_callback` arm
 * only narrows the claim so its module's required witness (the derived K4 `oobBoundaryTier`) types through.
 */
function selfControlledStage(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  effect: SelfControlledCausalEffect,
): Fail | SelfControlledDischarge {
  const ctx = { projection: p, probe }
  if (effect.kind === 'oob_callback') {
    const r = dischargeEffectClaim(CAUSAL_EFFECT_REGISTRY, ctx, effect)
    return r.ok
      ? { effect: effect.kind, entropyBits: r.entropyBits, oobBoundaryTier: r.oobBoundaryTier }
      : fail(r.rejectCode, r.unsat)
  }
  const r = dischargeEffectClaim(CAUSAL_EFFECT_REGISTRY, ctx, effect)
  return r.ok ? { effect: effect.kind, entropyBits: r.entropyBits } : fail(r.rejectCode, r.unsat)
}

/** The effect stage: `entropyBits` on discharge, else the stage's typed miss. */
function effectStage(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  effect: DimensionBoundedEffect,
): Fail | { readonly entropyBits: number } {
  const probeId = probe.fact.exchangeId
  switch (effect.kind) {
    case 'typed_state_delta':
      return typedStateStage(p, probeId, effect)
    case 'small_domain_transition':
      return smallDomainStage(p, probe, effect)
    case 'twin_delete':
      return primitiveMiss('causal_effect_unwitnessed', 'twin_delete', 'twin_delete_unpaired')
    case 'count_dose': {
      const r = verifyCountDose(p, effect.witness)
      if (!r.ok) {
        const rej = r.reject
        return rej.reason === 'obligation_unsat'
          ? fail('causal_effect_unwitnessed', rej.unsat)
          : primitiveMiss('causal_effect_unwitnessed', 'count_dose', rej.reason)
      }
      for (const member of effect.witness.doses) {
        if (member === probeId) continue
        const actor = evaluateObligationTree(DOSE_MEMBER_IS_PROBE, p.view, {
          arms: { probe: probeId, member },
          groups: {},
        })
        if (!actor.ok) return fail('causal_effect_unwitnessed', actor)
      }
      const observer = evaluateObligationTree(DOSE_OBSERVER, p.view, {
        arms: { probe: probeId, readback: effect.witness.readback.fact.exchangeId },
        groups: {},
      })
      return observer.ok
        ? { entropyBits: r.entropyBits }
        : fail('causal_effect_unwitnessed', observer)
    }
    case 'read_disclosure': {
      const claim = { kind: 'read_disclosure', input: effect.disclosure } as const
      const r = dischargeEffectClaim(CAUSAL_EFFECT_REGISTRY, { projection: p, probe }, claim)
      return r.ok ? { entropyBits: r.entropyBits } : fail(r.rejectCode, r.unsat)
    }
    case 'read_replay_post_revoke':
      return readReplayStage(p, effect)
    case 'baseline_private_leaf_read':
      return privateLeafStage(p, effect)
    default:
      return assertNeverEffect(effect)
  }
}

/**
 * 2B-Pre-4k: a revoked grant's own-data read replay. The replay is a served read operation re-sending G0's served
 * pre-revoke read and serves the identical whole JSON document (the sealed outcome fold already refuses a leafless or
 * error-envelope `2xx` as unserved). No host entropy rides a replayed read: the anonymous denial (stage 2) and the
 * revocation custody (stage 3) carry the boundary, so the effect contributes 0 bits.
 */
function readReplayStage(
  p: FactEvidenceProjection,
  e: Extract<DimensionBoundedEffect, { readonly kind: 'read_replay_post_revoke' }>,
): Fail | { readonly entropyBits: number } {
  const miss = (reason: string) =>
    primitiveMiss('causal_effect_unwitnessed', 'read_replay_post_revoke', reason)
  const arms = { own: e.ownBefore.fact.exchangeId, replay: e.replay.fact.exchangeId }
  const r = evaluateObligationTree(READ_REPLAY, p.view, {
    arms,
    groups: { otherWrites: e.otherWrites },
  })
  if (!r.ok) return fail('causal_effect_unwitnessed', r)
  const op = p.view.decodedOperation(e.replay.ref)
  if (!op.ok || !op.value.isReadOperation) return miss('replay_not_read_operation')
  // The replay (the probe) is served under stage 2's `SERVED_2XX_ONLY`; G0's own read must be served too.
  if (!outcomeAdmits(foldSealedOutcome(p.view, e.ownBefore.ref), 'ok', 'credit'))
    return miss('own_read_unserved')
  const [own, replay] = [codecDocumentOf(p, e.ownBefore), codecDocumentOf(p, e.replay)]
  return own.kind === 'json' &&
    replay.kind === 'json' &&
    boundedCanonicalEqual(own.root, replay.root)
    ? { entropyBits: 0 }
    : miss('replay_document_diverged')
}

/** The arm's whole response never carries `v` (raw or JSON spelling, or a decoded JSON leaf); an unread body serves it. */
function withholds(p: FactEvidenceProjection, arm: CustodyArm, v: JsonLeaf['value']): boolean {
  const text = sealedBodyText(p.view, arm.ref, 'response')
  if (text === null || text.includes(String(v)) || text.includes(JSON.stringify(v))) return false
  const doc = codecDocumentOf(p, arm)
  const seen = doc.kind === 'json' ? walkJsonLeavesBounded(doc.root, l => l.value === v) : null
  return seen === null || (seen.kind === 'ok' && !seen.value)
}

/**
 * 2B-Pre-2k2: a forged credential's served read of the host-issued baseline's operation serves every baseline leaf path
 * (legacy `tampered_shape_mismatch`) and re-serves >= 1 baseline leaf no withheld (anonymous / invalid-credential) arm
 * carries (a public leaf is no disclosure). Stages 2 and 3 carry the boundary: the effect adds 0 bits.
 */
function privateLeafStage(
  p: FactEvidenceProjection,
  e: Extract<DimensionBoundedEffect, { readonly kind: 'baseline_private_leaf_read' }>,
): Fail | { readonly entropyBits: number } {
  const miss = (reason: string) =>
    primitiveMiss('causal_effect_unwitnessed', 'baseline_private_leaf_read', reason)
  const arms = { baseline: e.baseline.fact.exchangeId, probe: e.probe.fact.exchangeId }
  const ctx = { arms, groups: { otherWrites: e.otherWrites } }
  const r = evaluateObligationTree(PRIVATE_LEAF_READ, p.view, ctx)
  if (!r.ok) return fail('causal_effect_unwitnessed', r)
  const op = p.view.decodedOperation(e.probe.ref)
  if (!op.ok || !op.value.isReadOperation) return miss('probe_not_read_operation')
  if (!outcomeAdmits(foldSealedOutcome(p.view, e.baseline.ref), 'ok', 'credit'))
    return miss('baseline_unserved')
  if (probeCredentialCustodyOf(p, e.baseline).kind !== 'host_issued')
    return miss('baseline_not_host_issued')
  const [base, probe] = [codecDocumentOf(p, e.baseline), codecDocumentOf(p, e.probe)]
  const bl = base.kind === 'json' ? collectJsonLeavesBounded(base.root) : null
  const pl = probe.kind === 'json' ? collectJsonLeavesBounded(probe.root) : null
  if (bl?.kind !== 'ok' || pl?.kind !== 'ok') return miss('leaf_document_unread')
  const served = new Map(pl.value.map(l => [l.path, l.value]))
  if (bl.value.length === 0 || bl.value.some(l => !served.has(l.path)))
    return miss('probe_shape_diverged')
  const leak = bl.value.some(
    l => served.get(l.path) === l.value && e.withheld.every(w => withholds(p, w, l.value)),
  )
  return leak ? { entropyBits: 0 } : miss('private_leaf_unwitnessed')
}

function typedStateStage(
  p: FactEvidenceProjection,
  probeId: string,
  effect: Extract<CausalEffect, { readonly kind: 'typed_state_delta' }>,
  // A principal's write observed by another (`TYPED_ROUND`), or C101 M3's credential-free write read by its owner.
  writer: 'principal' | 'credential_free' = 'principal',
): Fail | { readonly entropyBits: number } {
  for (const round of effect.rounds) {
    const arms = {
      create: effect.create.fact.exchangeId,
      baseline: round.baseline.fact.exchangeId,
      write: round.write.fact.exchangeId,
      readback: round.readback.fact.exchangeId,
    }
    const groups = { otherWrites: effect.otherWrites }
    const r =
      writer === 'credential_free'
        ? evaluateObligationTree(ANON_TYPED_ROUND, p.view, { arms, groups })
        : evaluateObligationTree(TYPED_ROUND, p.view, { arms, groups })
    if (!r.ok) return fail('causal_effect_unwitnessed', r)
    if (arms.write === probeId) continue
    const actorArms = { arms: { probe: probeId, write: arms.write }, groups: {} }
    // C101 M3: another anonymous round's write is credential-free too (no principal binds two anonymous sends).
    const anonWriter = credentialHeaderEntries(round.write.fact).length === 0
    if (writer === 'credential_free' && !anonWriter) return ANON_ROUND_WRITE_CREDENTIALED
    const actor =
      writer === 'credential_free'
        ? evaluateObligationTree(ANON_ROUND_WRITE_IS_PROBE, p.view, actorArms)
        : evaluateObligationTree(ROUND_WRITE_IS_PROBE, p.view, actorArms)
    if (!actor.ok) return fail('causal_effect_unwitnessed', actor)
  }
  const write = (arm: CustodyArm) =>
    arm.fact.exchangeId === probeId ? addressedProbe(arm, effect.bodyKeyControl) : arm
  const addressed = effect.rounds.flatMap(r => [write(r.write), r.baseline, r.readback])
  const custody = originEntityCustody(
    p,
    effect.create,
    effect.entityOrigin,
    effect.entityPath,
    addressed,
    null,
  )
  if (typeof custody === 'string')
    return primitiveMiss('causal_effect_unwitnessed', 'typed_state_delta', custody)
  const ledger = evaluateTypedStateDelta({
    createResponse: codecDocumentOf(p, effect.create),
    entityPath: effect.entityPath,
    fieldPath: effect.fieldPath,
    hostMints: effect.hostMints,
    rounds: effect.rounds.map(r => ({
      mintId: r.mintId,
      baseline: codecDocumentOf(p, r.baseline),
      readback: codecDocumentOf(p, r.readback),
    })),
  })
  if (ledger.ok && !custody.slotted)
    return primitiveMiss('causal_effect_unwitnessed', 'typed_state_delta', 'entity_slot_unbound')
  if (ledger.ok) return { entropyBits: ledger.bits }
  const reason: TypedStateDeltaReject = ledger.reject
  return primitiveMiss('causal_effect_unwitnessed', 'typed_state_delta', reason)
}

/** C101 M3: a typed or twin-delete miss of `./anon-mutation-entitlement.ts` as the stage's typed UNSAT. */
function anonFail(code: CausalRejectCode, miss: AnonMutationMiss | null): Fail | null {
  if (miss === null) return null
  if (miss.kind === 'obligation') return fail(code, miss.unsat)
  return code === 'causal_boundary_uncontrolled'
    ? entitlementMiss(miss.reason)
    : primitiveMiss(code, 'twin_delete', miss.reason)
}

/** C101 M3 rule d: the owner-read typed delta of an anonymous update, or the verified twin delete. */
function anonEffectStage(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  effect: DimensionBoundedEffect,
  ledger: readonly CustodyArm[],
): Fail | { readonly entropyBits: number } {
  switch (effect.kind) {
    case 'typed_state_delta':
      return typedStateStage(p, probe.fact.exchangeId, effect, 'credential_free')
    case 'twin_delete':
      return (
        anonFail(
          'causal_effect_unwitnessed',
          judgeTwinDelete(p, probe, effect, arm => codecDocumentOf(p, arm), ledger),
        ) ?? { entropyBits: 0 }
      )
    case 'small_domain_transition':
    case 'count_dose':
    case 'read_disclosure':
    case 'read_replay_post_revoke':
    case 'baseline_private_leaf_read':
      return primitiveMiss('causal_effect_unwitnessed', 'spec', 'anon_effect_unsupported')
    default:
      return assertNeverEffect(effect)
  }
}

/** Every premise re-mints on this view and hands off to exactly this probe. */
function premiseStage(
  p: FactEvidenceProjection,
  probeId: string,
  premises: readonly PremiseHandoff[],
): Fail | null {
  for (const handoff of premises) {
    if (handoff.bProbe !== probeId)
      return primitiveMiss('causal_premise_unmet', 'premise_chain', 'premise_probe_mismatch')
    const r = verifyConfirmedPremise(p.view, handoff)
    if (r.ok) continue
    return r.reject === 'obligation_unsat'
      ? fail('causal_premise_unmet', r.unsat)
      : primitiveMiss('causal_premise_unmet', 'premise_chain', `${r.reject}:${r.arm}`)
  }
  return null
}

/**
 * Evaluates one causal proof on a sealed fact projection (see the module doc for every stage). Pure and synchronous:
 * the same spec over the same sealed projection always yields the same result. The verdict core is returned
 * unwitnessed: `kernel.evaluateCausalProof` (the sole facade) mints its `KernelConfirmedVerdict`.
 */
export function evaluateCausalProof<D extends BoundaryDimension>(
  spec: CausalProofRequest<D>,
  p: FactEvidenceProjection,
): CausalProofEvaluation {
  const kind: string = spec.effect.kind
  if (!Object.hasOwn(EFFECT_BOUNDARY, kind))
    return primitiveMiss('causal_spec_malformed', 'spec', 'unknown_effect')
  return 'boundary' in spec ? evaluateEffectControlled(spec, p) : evaluateBounded(spec, p)
}

function evaluateBounded<D extends BoundaryDimension>(
  spec: CausalProofSpec<D, DimensionBoundedEffect>,
  p: FactEvidenceProjection,
): CausalProofEvaluation {
  const probe = spec.claim.probe
  if (EFFECT_BOUNDARY[spec.effect.kind] !== 'dimension')
    return primitiveMiss('causal_spec_malformed', 'spec', 'effect_boundary_mismatch')
  const entitlement: ActorEntitlement<BoundaryDimension> = spec.entitlement
  const dimension: BoundaryDimension = spec.claim.dimension
  if (
    !Object.hasOwn(ENTITLEMENT_DIMENSION, entitlement.kind) ||
    ENTITLEMENT_DIMENSION[entitlement.kind] !== dimension
  )
    return primitiveMiss('causal_spec_malformed', 'spec', 'entitlement_dimension_mismatch')
  // C101 M2: a served-vs-withheld control proves nothing alone; only its projection entitlement judges it (and back).
  const cited: NegControl<BoundaryDimension> = spec.control
  if (
    (cited.kind === 'same_request_withheld') !==
    (entitlement.kind === 'role_withheld_projection')
  )
    return primitiveMiss('causal_spec_malformed', 'spec', 'withheld_control_unpaired')
  // C101 M3: the anonymous read denials, the anon custody and a twin delete only ever pair with one another.
  const anon = entitlement.kind === 'existing_entity_anon_mutation'
  if ((cited.kind === 'anon_read_denied') !== anon || (spec.effect.kind === 'twin_delete' && !anon))
    return primitiveMiss('causal_spec_malformed', 'spec', 'anon_custody_unpaired')
  // R3-05: host_planted entity custody is cross-tenant DB-plant custody only, never authn or intra_tenant_role.
  if (
    (spec.effect.kind === 'typed_state_delta' || spec.effect.kind === 'small_domain_transition') &&
    spec.effect.entityOrigin.kind === 'host_planted' &&
    dimension !== 'cross_tenant'
  )
    return primitiveMiss('causal_spec_malformed', 'spec', 'planted_origin_dimension_mismatch')
  // 2B-Pre-4k: a read replay is a revoked grant's replay only (an un-revoked own read is no boundary crossing).
  if (
    spec.effect.kind === 'read_replay_post_revoke' &&
    (entitlement.kind !== 'credential_custody' || entitlement.standing.kind !== 'revoked_grant')
  )
    return primitiveMiss('causal_spec_malformed', 'spec', 'read_replay_unrevoked')
  // 2B-Pre-2k2: a private-leaf read is a never-issued forgery's read only, over every denied arm the control cites.
  const leafRead = spec.effect.kind === 'baseline_private_leaf_read' ? spec.effect : null
  const ids = new Set(leafRead?.withheld.map(w => w.fact.exchangeId))
  const standing = entitlement.kind === 'credential_custody' && entitlement.standing.kind
  if (
    leafRead &&
    (standing !== 'never_issued' || controlArms(cited).some(c => !ids.has(c.fact.exchangeId)))
  )
    return primitiveMiss('causal_spec_malformed', 'spec', 'private_leaf_read_unforged')
  if (
    !p.owns(probe) ||
    ![...effectArms(spec.effect), ...entitlementArms(entitlement)].every(arm => p.owns(arm))
  )
    return primitiveMiss('causal_spec_malformed', 'spec', 'arm_foreign')
  if (!namesProbe(spec.effect, probe.fact.exchangeId))
    return primitiveMiss('causal_spec_malformed', 'spec', 'effect_omits_probe')
  // Gap 2A W1 (Move 5): a small-domain transition is effect-first; only its witnessed effect mints a PRG acceptance.
  const early =
    spec.effect.kind === 'small_domain_transition' && !anon
      ? (controlOrderMiss(p, spec) ?? smallDomainStage(p, probe, spec.effect))
      : null
  if (early !== null && 'rejectCode' in early) return early
  const control = boundaryStage(p, spec, early?.acceptance ?? SERVED_2XX_ONLY)
  if (typeof control !== 'string') return control
  const unentitled = entitlementStage(p, spec)
  if (unentitled !== null) return unentitled
  const effect =
    early ??
    (anon
      ? anonEffectStage(p, probe, spec.effect, entitlement.ledger)
      : effectStage(p, probe, spec.effect))
  if ('rejectCode' in effect) return effect
  const premise = premiseStage(p, probe.fact.exchangeId, spec.premises)
  if (premise !== null) return premise
  return confirmed({
    dimension: spec.claim.dimension,
    control,
    effect: spec.effect.kind,
    entropyBits: effect.entropyBits,
    premises: Object.freeze(spec.premises.map(h => h.kind)),
  })
}

function evaluateEffectControlled(
  spec: EffectControlledCausalProofSpec,
  p: FactEvidenceProjection,
): CausalProofEvaluation {
  if (
    spec.boundary !== 'effect_controlled' ||
    EFFECT_BOUNDARY[spec.effect.kind] !== 'effect_controlled'
  )
    return primitiveMiss('causal_spec_malformed', 'spec', 'effect_boundary_mismatch')
  const probe = spec.probe
  if (!p.owns(probe)) return primitiveMiss('causal_spec_malformed', 'spec', 'arm_foreign')
  if (!leafNamesProbe(spec.effect, probe))
    return primitiveMiss('causal_spec_malformed', 'spec', 'effect_omits_probe')
  if (
    spec.effect.kind === 'blind_exec' &&
    !requestPlanesSealed(p, probe, spec.effect.input.probe.request)
  )
    return primitiveMiss('causal_spec_malformed', 'spec', 'effect_planes_unsealed')
  const effect = selfControlledStage(p, probe, spec.effect)
  if ('rejectCode' in effect) return effect
  const premise = premiseStage(p, probe.fact.exchangeId, spec.premises)
  if (premise !== null) return premise
  return confirmed({ ...effect, premises: Object.freeze(spec.premises.map(h => h.kind)) })
}

function confirmed(evidence: CausalProofEvidence): CausalProofEvaluation {
  const verdict: CausalProofVerdict = Object.freeze({
    confirmed: true,
    reason: 'causal_proof_confirmed',
  })
  return Object.freeze({ ok: true, confirmed: true, verdict, evidence: Object.freeze(evidence) })
}
