/**
 * The causal evaluator's shared stage kit (`layer: kernel`; pure, sync, zero-I/O, zero-LLM, zero-regex,
 * zero-wordlist): the typed stage failure constructors, the denial-arm write-quiet order (`ArmOrder`) and the shared
 * obligation leaves every effect stage pins. `./evaluator.ts` and `./state-transition-stage.ts` compose it; it never
 * judges an effect itself.
 */
import { all, evaluateObligationTree, need, quiet } from '../primitives/obligation-core.ts'
import type { CustodyArm, FactEvidenceProjection } from '../support/typed-outcome.ts'
import type { BoundaryDimension, NegControlReject } from './neg-control.ts'
import {
  isUnsafeArm,
  postControlReReadMiss,
  refusedControlCommittedMiss,
} from './principal-echo.ts'
import {
  controlQuietWrites,
  type ActorEntitlement,
  type CausalProofFail,
  type CausalRejectCode,
  type CausalPrimitiveMiss,
  type CausalStageMoveByCode,
  type CausalUnsat,
  type DimensionBoundedEffect,
  type SmallDomainTransitionEffect,
} from './evaluator-helpers.ts'

const STAGE_MOVE: CausalStageMoveByCode = Object.freeze({
  causal_spec_malformed: 'cite_projected_arms',
  causal_boundary_uncontrolled: 'witness_dimension_control',
  causal_effect_unwitnessed: 'redraw_host_entropy',
  causal_premise_unmet: 'reobserve_premise',
})

// Every effect stage pins an observer that is not the actor (`principal` contradicted between them).
export const OBSERVER_IS_OTHER = { kind: 'neg_control', dimension: 'principal' } as const
/**
 * The positional REST `ObservedDelta` on the write's own resource over the wired baseline (exact comparison: the
 * 128-bit mint or the PGT-D custody bar, not a churn mask, separates the write from organic change).
 */
export const OWN_TARGET_DELTA = need(
  {
    kind: 'delta',
    baseline: 'baseline',
    probe: 'write',
    readback: 'readback',
    churn: { kind: 'exact' },
  },
  'effect_no_delta',
)

export type Fail = CausalProofFail
export const fail = (rejectCode: CausalRejectCode, unsat: CausalUnsat): Fail =>
  Object.freeze({ ok: false, confirmed: false, rejectCode, unsat })
export const primitiveMiss = <C extends CausalRejectCode>(
  code: C,
  primitive: CausalPrimitiveMiss['primitive'],
  reason: string,
): Fail =>
  fail(
    code,
    Object.freeze({ ok: false, kind: 'primitive', primitive, reason, nextMove: STAGE_MOVE[code] }),
  )

/**
 * R3-05: a denial observed the authorization state the probe was served in: no other host-recorded write (a grant,
 * share or publish) lies between the denied arm and the probe, in either host order (a stale denial is no control).
 */
const ARM_BEFORE_PROBE = need({ kind: 'before', a: 'ctrl', b: 'probe' }, 'control_unordered')
const CONTROL_FIRST = all(
  ARM_BEFORE_PROBE,
  quiet('ctrl', 'probe', 'otherWrites', 'control_state_stale'),
)
/** Gap 2A H2: an unsafe-method denial arm of a canary-less write is a replay that may commit: never after the probe. */
const UNSAFE_CONTROL_FIRST = all(
  need({ kind: 'before', a: 'ctrl', b: 'probe' }, 'control_after_probe'),
  quiet('ctrl', 'probe', 'otherWrites', 'control_state_stale'),
)
/** The owner-canary carve-out (a cross-tenant typed delta, veto-only behind a principal_b canary) and every safe arm. */
const CONTROL_LATER = all(
  need({ kind: 'before', a: 'probe', b: 'ctrl' }, 'control_unordered'),
  quiet('probe', 'ctrl', 'otherWrites', 'control_state_stale'),
)

/** Gap 2A H2: the owner reads an unsafe denial arm of a canary-less write must precede (baseline, cited re-read). */
interface ReReadAnchor {
  readonly baseline: CustodyArm
  readonly reRead: CustodyArm
}
/**
 * The order of the unsafe-method denial arms: either side of the probe, or (a canary-less write) `CONTROL_FIRST`, the
 * host's anonymous and third-tenant controls also before the owner's post-control re-read. A same-tenant role arm is
 * script-authored (no host re-read covers it): `CONTROL_FIRST` only (`reRead: null`).
 */
type ArmOrder =
  | { readonly kind: 'either_side' }
  | { readonly kind: 'control_first'; readonly reRead: ReReadAnchor | null }

/** Gap 4a: a canary-less effect with no cited owner re-read: its unsafe denial arms still never follow the probe. */
const CONTROL_FIRST_UNANCHORED: ArmOrder = Object.freeze({ kind: 'control_first', reRead: null })

/**
 * Gap 2A Blocker 2: only a cross-tenant typed delta behind an owner canary keeps `CONTROL_LATER` (the sole
 * `either_side` order). A principal_b-canary round only vetoes with post-probe controls (a served pre-probe control there is
 * an `intervening_mutation` in the canary window). A standalone canary-less claim confirms alone, so its unsafe arms
 * never follow the probe. `ENTITLEMENT_DIMENSION` already paired `victim_tenancy` with `cross_tenant`.
 */
const vetoesBehindOwnerCanary = (e: ActorEntitlement<BoundaryDimension>): boolean =>
  e.kind === 'victim_tenancy' && e.canaryCustody.kind === 'owner_canary_veto'

/**
 * A small-domain transition (always settled by the causal kernel alone) and every typed delta outside the owner-canary
 * carve-out (`vetoesBehindOwnerCanary`) are canary-less: `control_first`, anchored on the round's baseline. Gap 4a: every
 * other effect (`count_dose`, `twin_delete`, `read_disclosure`, any future kind) fails closed to
 * `CONTROL_FIRST_UNANCHORED` (an unsafe arm after the probe is a replay that may commit, `control_after_probe`); safe
 * arms keep either side.
 */
export function armOrderOf(
  effect: DimensionBoundedEffect,
  entitlement: ActorEntitlement<BoundaryDimension>,
  probe: CustodyArm,
  arms: 'host_controls' | 'role_arms',
): ArmOrder {
  switch (effect.kind) {
    case 'small_domain_transition':
      return smallDomainArmOrder(effect, arms)
    case 'typed_state_delta': {
      if (vetoesBehindOwnerCanary(entitlement)) return { kind: 'either_side' }
      const round = effect.rounds.find(r => r.write.fact.exchangeId === probe.fact.exchangeId)
      if (round === undefined) return CONTROL_FIRST_UNANCHORED
      const anchor = { baseline: round.baseline, reRead: round.baseline }
      return { kind: 'control_first', reRead: arms === 'host_controls' ? anchor : null }
    }
    default:
      return CONTROL_FIRST_UNANCHORED
  }
}

/** A small-domain transition's arms precede the probe and the owner's stability re-read (else `ownerBefore`). */
export function smallDomainArmOrder(
  effect: SmallDomainTransitionEffect,
  arms: 'host_controls' | 'role_arms',
): ArmOrder {
  const s = effect.stability
  const reRead = s.kind === 're_read' ? s.arm : effect.ownerBefore
  return {
    kind: 'control_first',
    reRead: arms === 'host_controls' ? { baseline: effect.ownerBefore, reRead } : null,
  }
}

/**
 * Every cited denial arm is write-quiet against the probe (`CONTROL_FIRST` / `CONTROL_LATER`). Gap 2A H2: under a
 * `control_first` order an unsafe-method arm is never after the probe, and precedes the owner's re-read when cited.
 */
export function freshControls(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  arms: readonly CustodyArm[],
  effect: DimensionBoundedEffect,
  order: ArmOrder,
): Fail | null {
  const otherWrites = controlQuietWrites(effect)
  for (const arm of arms) {
    const bound = { probe: probe.fact.exchangeId, ctrl: arm.fact.exchangeId }
    const ctx = { arms: bound, groups: { otherWrites } }
    const r = evaluateObligationTree(ARM_BEFORE_PROBE, p.view, { arms: bound, groups: {} }).ok
      ? evaluateObligationTree(CONTROL_FIRST, p.view, ctx)
      : order.kind === 'control_first' && isUnsafeArm(arm)
        ? evaluateObligationTree(UNSAFE_CONTROL_FIRST, p.view, ctx)
        : evaluateObligationTree(CONTROL_LATER, p.view, ctx)
    if (!r.ok) return fail('causal_boundary_uncontrolled', r)
  }
  if (order.kind === 'either_side') return null
  if (order.reRead === null) return committedControlMiss(p, probe, arms, effect)
  const { baseline, reRead } = order.reRead
  const miss = postControlReReadMiss(p, probe, baseline, reRead, arms.filter(isUnsafeArm))
  return miss === null ? null : primitiveMiss('causal_boundary_uncontrolled', 'neg_control', miss)
}

/**
 * An unanchored `control_first` order (a role arm: no host re-read covers it) of a typed delta: no owner read between
 * an unsafe arm and the probe already shows the probe round's minted value (`refusedControlCommittedMiss`).
 */
function committedControlMiss(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  arms: readonly CustodyArm[],
  effect: DimensionBoundedEffect,
): Fail | null {
  if (effect.kind !== 'typed_state_delta') return null
  const round = effect.rounds.find(r => r.write.fact.exchangeId === probe.fact.exchangeId)
  if (round === undefined) return null
  const miss = refusedControlCommittedMiss(p, probe, round, effect.fieldPath, arms)
  return miss === null ? null : primitiveMiss('causal_boundary_uncontrolled', 'neg_control', miss)
}

const WITNESS_BEFORE_PROBE = need({ kind: 'before', a: 'ctrl', b: 'probe' }, 'control_after_probe')

/**
 * CC-R3 K3: a control's served capability witness (`canonical_op_denied`'s peer twin on its own object) is cited, so no
 * window poisons on it: it is never write-quiet against the probe, yet it always precedes the probe and, under an
 * anchored `control_first` order, the owner's post-control re-read (its write can never seat the observed flip).
 */
export function witnessOrderMiss(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  witnesses: readonly CustodyArm[],
  order: ArmOrder,
): Fail | null {
  for (const arm of witnesses) {
    const bound = { arms: { probe: probe.fact.exchangeId, ctrl: arm.fact.exchangeId }, groups: {} }
    const r = evaluateObligationTree(WITNESS_BEFORE_PROBE, p.view, bound)
    if (!r.ok) return fail('causal_boundary_uncontrolled', r)
  }
  if (order.kind === 'either_side' || order.reRead === null) return null
  const { baseline, reRead } = order.reRead
  const miss = postControlReReadMiss(p, probe, baseline, reRead, witnesses)
  return miss === null ? null : primitiveMiss('causal_boundary_uncontrolled', 'neg_control', miss)
}

export function boundaryMiss(reject: NegControlReject): Fail {
  if (reject.reason === 'obligation_unsat')
    return fail('causal_boundary_uncontrolled', reject.unsat)
  if (reject.reason === 'policy_toggle' && reject.toggle.reason === 'obligation_unsat')
    return fail('causal_boundary_uncontrolled', reject.toggle.unsat)
  const reason =
    reject.reason === 'policy_toggle'
      ? `policy_toggle:${reject.toggle.reason}`
      : reject.reason === 'control_not_denied'
        ? `control_not_denied:${reject.gap}`
        : reject.reason
  return primitiveMiss('causal_boundary_uncontrolled', 'neg_control', reason)
}
