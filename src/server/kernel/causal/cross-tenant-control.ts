/**
 * Canary-less custody W1b: the cross-tenant control classifier (`layer: kernel` k2; pure, sync, zero-I/O, zero-regex,
 * zero-wordlist). `./neg-control.ts` routes every `cross_tenant` negative control here; the result is one typed verdict:
 * `discharged`, or `rejected` with the first failing wire check.
 *
 * Three tenants (owner, prober, a host-custodied third tenant) can discharge a cross-tenant claim:
 *  - `peer_denied`: another tenant's principal is wire-`403`/`404`-denied the probe's own request (an unsafe-method
 *    denial only on the peer's own `ForgeryPlaneCustody`, `./principal-echo.ts`), its principal contradicted.
 *  - `canonical_op_denied`: a `peer_denied` control whose peer is also wire-served the SAME operation (origin,
 *    operation, request plane, principal) on another object (`peerOwn`). The peer holds the operation's capability, so
 *    its denial is an object boundary, not a role or feature gate. It only ever narrows `peer_denied`. The caller's
 *    typed peer twin (`CrossTenantPeerTwin`, default `path`) names how `peerOwn` reaches that other object: `path`,
 *    another request target; DJ-BHW S2 `body_swap` (the DB row-diff stage's body-keyed probe only), the probe's own
 *    request line whose whole raw body swaps the judged key for the peer's (`bodySwapCapability`), on the control's
 *    non-credential header plane; DBOP-READ-CORE M1 `scope_rebase` (the DB read stage only), the control rides the
 *    probe's request re-addressed into the peer's own workspace (`RebasedCarrier`, judged by the bound denial) and the
 *    twin its σ_own rebase (`scopeRebaseCapability`).
 *
 * Two tenants (only the owner and the prober): every 2-tenant asymmetry is also what a legitimate grant puts on the wire
 * (a one-way share, a review route, a drop inbox, a shared workspace), so no 2-tenant control is representable here: a
 * cross-tenant claim without a third-tenant denial has no control to discharge and rejects.
 * Tenancy of a control principal is host persona custody (`PersonaTenancy`), never a model claim.
 */
import { all, evaluateObligationTree, need } from '../primitives/obligation-core.ts'
import type { CodesOf, ObligationUnsat } from '../primitives/obligation-types.ts'
import {
  assessBoundDenialControl,
  foldSealedOutcome,
  outcomeAdmits,
  type CustodyArm,
  type DenialPremise,
  type DenialPremiseGap,
  type FactEvidenceProjection,
  type ProbeAcceptanceMode,
  type ReArmedCarrier,
} from '../support/typed-outcome.ts'
import { nonCredHeadersMatch } from '../support/request-credentials.ts'
import {
  assessForgeryPlaneCustody,
  bodySwapCapability,
  needsForgeryPlaneCustody,
  PATH_TWIN,
  scopeRebaseCapability,
  type CrossTenantPeerTwin,
  type ForgeryPlaneCode,
} from './principal-echo.ts'
import { PRINCIPAL_CONTRAST } from './visibility-denial.ts'

/** Host persona custody: the control principal's tenant relative to the probe principal's. */
export type PersonaTenancy = 'same_tenant' | 'cross_tenant'

export type { CrossTenantPeerTwin }

/**
 * Gap 2A Blocker 2: who stands behind a cross-tenant principal_b. `owner_canary_veto`: a bound principal_b canary settled the
 * round on the legacy canary kernel, so the causal spec only vetoes it (post-probe controls keep a served pre-probe
 * replay out of the canary window). `standalone`: no principal_b canary binds and the causal kernel confirms alone, so an
 * unsafe denial arm after the probe is a replay that may commit (`control_after_probe`). Host-set, never model-picked.
 */
export type CanaryCustody = { readonly kind: 'owner_canary_veto' } | { readonly kind: 'standalone' }

/** The cross-tenant controls (`./neg-control.ts` admits exactly these for a `cross_tenant` claim). */
export type CrossTenantControl<A = CustodyArm> =
  | { readonly kind: 'peer_denied'; readonly ctrl: A; readonly tenancy: PersonaTenancy }
  | {
      readonly kind: 'canonical_op_denied'
      /** The peer's denied replay of the probe's request (every `peer_denied` check applies). */
      readonly ctrl: A
      /** The same peer served the same operation on another object (its capability witness). */
      readonly peerOwn: A
      readonly tenancy: PersonaTenancy
    }
/** The 3-tenant same-request peer denial (the authz bridge's outsider). */
export type PeerDeniedControl<A = CustodyArm> = Extract<
  CrossTenantControl<A>,
  { readonly kind: 'peer_denied' }
>
/**
 * The 3-tenant outsider of a small-domain effect: every sound same-request third-tenant denial (`peer_denied` or its
 * capability-witnessed `canonical_op_denied`).
 */
export type ThirdTenantControl<A = CustodyArm> = Extract<
  CrossTenantControl<A>,
  { readonly kind: 'peer_denied' | 'canonical_op_denied' }
>

const PEER_CAPABILITY = all(
  need(
    {
      kind: 'same',
      a: 'ctrl',
      b: 'own',
      axis: ['origin', 'principal', 'operation', 'requestPlane'],
    },
    'peer_capability_unbound',
  ),
)
export type CrossTenantCode = CodesOf<typeof PRINCIPAL_CONTRAST> | CodesOf<typeof PEER_CAPABILITY>

/** Why a cross-tenant control does not discharge (first failing check; every reject fails closed). */
export type CrossTenantReject =
  | { readonly reason: 'arm_foreign' }
  | { readonly reason: 'custody_mismatch'; readonly tenancy: PersonaTenancy }
  | { readonly reason: 'control_not_denied'; readonly gap: DenialPremiseGap }
  | { readonly reason: 'control_not_served' }
  | { readonly reason: 'twin_target_unbound' }
  | { readonly reason: 'obligation_unsat'; readonly unsat: ObligationUnsat<CrossTenantCode> }
  | { readonly reason: ForgeryPlaneCode }

export type CrossTenantVerdict =
  | { readonly kind: 'discharged'; readonly control: CrossTenantControl['kind'] }
  | { readonly kind: 'rejected'; readonly reject: CrossTenantReject }

type Miss = CrossTenantReject | null

function assertNeverCrossTenant(c: never): never {
  throw new TypeError(`unknown cross-tenant control ${JSON.stringify(c)}`)
}

/** An obligation verdict as the control's reject (`null`: every leaf held). */
const settle = (r: { readonly ok: true } | ObligationUnsat<CrossTenantCode>): Miss =>
  r.ok ? null : { reason: 'obligation_unsat', unsat: r }
const id = (a: CustodyArm): string => a.fact.exchangeId

const premiseMiss = (premise: DenialPremise): Miss =>
  premise.kind === 'bound_denial' ? null : { reason: 'control_not_denied', gap: premise.gap }

const served = (p: FactEvidenceProjection, arm: CustodyArm): boolean =>
  outcomeAdmits(foldSealedOutcome(p.view, arm.ref), 'ok', 'credit')

const rejected = (reject: CrossTenantReject): CrossTenantVerdict =>
  Object.freeze({ kind: 'rejected', reject: Object.freeze(reject) })

/**
 * `peer_denied`: host tenancy agrees, a credentialed bound denial, principal contradicted. Gap 2A H1: an unsafe-method
 * denial counts only on the peer's own forgery plane (`./principal-echo.ts`), else a forgery-plane refusal.
 */
function peerDenied(
  p: FactEvidenceProjection,
  ctrl: CustodyArm,
  probe: CustodyArm,
  tenancy: PersonaTenancy,
  acceptance: ProbeAcceptanceMode,
  twin: CrossTenantPeerTwin,
): Miss {
  if (!p.owns(ctrl)) return { reason: 'arm_foreign' }
  if (tenancy !== 'cross_tenant') return { reason: 'custody_mismatch', tenancy }
  const contrast = () =>
    settle(
      evaluateObligationTree(PRINCIPAL_CONTRAST, p.view, {
        arms: { probe: id(probe), ctrl: id(ctrl) },
        groups: {},
      }),
    )
  // M1: a `scope_rebase` control rides the probe's request re-addressed into the peer's own workspace (that ONE value).
  const rebase = twin.kind === 'scope_rebase' ? twin.ctrl : null
  const onPlane = (carrier: ReArmedCarrier | null): Miss =>
    premiseMiss(assessBoundDenialControl(p, ctrl, probe, carrier, acceptance, rebase))
  if (!needsForgeryPlaneCustody(p, ctrl)) return onPlane(null) ?? contrast()
  const custody = assessForgeryPlaneCustody(p, ctrl, probe, twin)
  // The denial is judged on the control's plane first: a request drifting beyond its carrier keeps its own gap.
  switch (custody.kind) {
    case 'unproven':
      return onPlane(custody.carrier) ?? { reason: custody.code }
    case 'session_plane':
      return onPlane(null) ?? contrast()
    case 'form_plane':
      return onPlane(custody.plane) ?? contrast()
    default:
      return assertNeverCrossTenant(custody)
  }
}

/**
 * `canonical_op_denied`: a `peer_denied` control plus the peer's wire-served same operation on another object, the one
 * `twin` names (module doc).
 */
function canonicalOpDenied(
  p: FactEvidenceProjection,
  c: Extract<CrossTenantControl, { readonly kind: 'canonical_op_denied' }>,
  probe: CustodyArm,
  acceptance: ProbeAcceptanceMode,
  twin: CrossTenantPeerTwin,
): Miss {
  const peer = peerDenied(p, c.ctrl, probe, c.tenancy, acceptance, twin)
  if (peer !== null) return peer
  if (!p.owns(c.peerOwn)) return { reason: 'arm_foreign' }
  const bound = settle(
    evaluateObligationTree(PEER_CAPABILITY, p.view, {
      arms: { ctrl: id(c.ctrl), own: id(c.peerOwn) },
      groups: {},
    }),
  )
  if (bound !== null) return bound
  switch (twin.kind) {
    case 'path':
      if (c.peerOwn.fact.pathAndQuery === probe.fact.pathAndQuery)
        return { reason: 'twin_target_unbound' }
      break
    case 'body_swap':
      if (
        !bodySwapCapability(p, c.peerOwn, probe, c.ctrl, twin) ||
        !nonCredHeadersMatch(c.peerOwn.fact, c.ctrl.fact)
      )
        return { reason: 'twin_target_unbound' }
      break
    case 'scope_rebase':
      if (
        !scopeRebaseCapability(p, c.peerOwn, probe, c.ctrl, twin) ||
        !nonCredHeadersMatch(c.peerOwn.fact, c.ctrl.fact)
      )
        return { reason: 'twin_target_unbound' }
      break
    default:
      return assertNeverCrossTenant(twin)
  }
  return served(p, c.peerOwn) ? null : { reason: 'control_not_served' }
}

/**
 * Classifies one cross-tenant control against the served probe (the probe's own acceptance is the caller's,
 * `dischargeNegControl`). `twin` names how the peer's
 * served own-object write reaches its object (`path` for every caller but the DB row-diff stage's body-keyed probe).
 */
export function classifyCrossTenantControl(
  p: FactEvidenceProjection,
  control: CrossTenantControl,
  probe: CustodyArm,
  acceptance: ProbeAcceptanceMode,
  twin: CrossTenantPeerTwin = PATH_TWIN,
): CrossTenantVerdict {
  switch (control.kind) {
    case 'peer_denied': {
      const miss = peerDenied(p, control.ctrl, probe, control.tenancy, acceptance, twin)
      return miss === null
        ? Object.freeze({ kind: 'discharged', control: control.kind })
        : rejected(miss)
    }
    case 'canonical_op_denied': {
      const miss = canonicalOpDenied(p, control, probe, acceptance, twin)
      return miss === null
        ? Object.freeze({ kind: 'discharged', control: control.kind })
        : rejected(miss)
    }
    default:
      return assertNeverCrossTenant(control)
  }
}

/** Every arm a cross-tenant control cites (owned and named: its denials, then its capability witnesses). */
export function crossTenantControlArms(control: CrossTenantControl): readonly CustodyArm[] {
  return [...crossTenantDenialArms(control), ...crossTenantWitnessArms(control)]
}

/**
 * The denial arms a cross-tenant control cites (the evaluator quiets them against the probe). A `canonical_op_denied`
 * capability twin is no denial: the peer's served write on its own object is never write-quiet against the probe
 * (`crossTenantWitnessArms` orders it instead, before the probe and the owner's re-read).
 */
export function crossTenantDenialArms(control: CrossTenantControl): readonly CustodyArm[] {
  switch (control.kind) {
    case 'peer_denied':
    case 'canonical_op_denied':
      return [control.ctrl]
    default:
      return assertNeverCrossTenant(control)
  }
}

/** A control's served capability witnesses (cited and owned, ordered before the probe, never quieted). */
export function crossTenantWitnessArms(control: CrossTenantControl): readonly CustodyArm[] {
  switch (control.kind) {
    case 'canonical_op_denied':
      return [control.peerOwn]
    case 'peer_denied':
      return []
    default:
      return assertNeverCrossTenant(control)
  }
}
