/**
 * Canary-less custody W1b: the cross-tenant control classifier (`layer: kernel` k2; pure, sync, zero-I/O, zero-regex,
 * zero-wordlist). `./neg-control.ts` routes every `cross_tenant` negative control here; the result is one typed verdict:
 * `discharged`, the Bedrock `held` (`2t_shared_workspace_ambiguous`), or `rejected` with the first failing wire check.
 *
 * Three tenants (owner, prober, a host-custodied third tenant) can discharge a cross-tenant claim:
 *  - `peer_denied`: another tenant's principal is wire-`403`/`404`-denied the probe's own request (an unsafe-method
 *    denial only on the peer's own `ForgeryPlaneCustody`, `./principal-echo.ts`), its principal contradicted.
 *  - `canonical_op_denied`: a `peer_denied` control whose peer is also wire-served the SAME operation (origin,
 *    operation, request plane, principal) on another object (`peerOwn`). The peer holds the operation's capability, so
 *    its denial is an object boundary, not a role or feature gate. It only ever narrows `peer_denied`.
 *
 * Two tenants (only the owner and the prober) never discharge; a structurally valid `scope_partition` is the Bedrock
 * hold `2t_shared_workspace_ambiguous`. Every 2-tenant asymmetry is also exactly what a legitimate grant puts on the
 * wire, and only a third tenant's denial separates the two:
 *  - Tier `2T-1` `scope_swap_denied`: the owner is wire-`403`-denied the probe's operation on the prober's own object
 *    (`swap`), which the prober is served (`proberOwn`). A one-way share into the prober's workspace, a maker-checker
 *    approval route, a `/edit` or `/flag` review route and an allow-listed drop inbox all show this one-way swap.
 *  - Tier `2T-2` `sym_base_read_isolated`: owner and prober are each served their own partition of one base read
 *    (`ownerBase` / `proberBase`: one read target, principals contradicted). An open drop inbox (anyone writes, no
 *    one reads back) and an all-members projection are isolated the same way, so isolation still proves no crossing.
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
import { isCreditedForbidden } from './policy-toggle.ts'
import {
  assessForgeryPlaneCustody,
  needsForgeryPlaneCustody,
  type ForgeryPlaneCode,
} from './principal-echo.ts'
import { PRINCIPAL_CONTRAST, responseContentType } from './visibility-denial.ts'

/** Host persona custody: the control principal's tenant relative to the probe principal's. */
export type PersonaTenancy = 'same_tenant' | 'cross_tenant'

/**
 * Gap 2A Blocker 2: who stands behind a cross-tenant victim. `owner_canary_veto`: a bound victim canary settled the
 * round on the legacy canary kernel, so the causal spec only vetoes it (post-probe controls keep a served pre-probe
 * replay out of the canary window). `standalone`: no victim canary binds and the causal kernel confirms alone, so an
 * unsafe denial arm after the probe is a replay that may commit (`control_after_probe`). Host-set, never model-picked.
 */
export type CanaryCustody = { readonly kind: 'owner_canary_veto' } | { readonly kind: 'standalone' }

/** The two 2-tenant tiers; neither discharges (module doc). */
export type TwoTenantTier = '2T-1' | '2T-2'

/** A 2-tenant partition witness (owner and prober only; `ownerTenancy`: the owner's tenant relative to the prober). */
export type TwoTenantPartition<A = CustodyArm> =
  | {
      readonly tier: '2T-1'
      readonly kind: 'scope_swap_denied'
      /** The owner's principal on the probe's operation against the prober's own object (wire-`403`). */
      readonly swap: A
      /** The prober's principal served that identical request. */
      readonly proberOwn: A
      readonly ownerTenancy: PersonaTenancy
    }
  | {
      readonly tier: '2T-2'
      readonly kind: 'sym_base_read_isolated'
      /** The owner's principal served the base read. */
      readonly ownerBase: A
      /** The prober's principal served the identical base read. */
      readonly proberBase: A
      readonly ownerTenancy: PersonaTenancy
    }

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
  | { readonly kind: 'scope_partition'; readonly partition: TwoTenantPartition<A> }
/** The 3-tenant same-request peer denial (the authz bridge's outsider). */
export type PeerDeniedControl<A = CustodyArm> = Extract<
  CrossTenantControl<A>,
  { readonly kind: 'peer_denied' }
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
const SCOPE_SWAP = all(
  need(
    { kind: 'same', a: 'probe', b: 'swap', axis: ['origin', 'operation', 'requestPlane'] },
    'scope_swap_unbound',
  ),
  need(
    { kind: 'neg_control', a: 'probe', ctrl: 'swap', dimension: 'principal' },
    'scope_swap_principal_not_contrasted',
  ),
  need(
    {
      kind: 'same',
      a: 'probe',
      b: 'own',
      axis: ['origin', 'principal', 'operation', 'requestPlane'],
    },
    'scope_swap_own_unbound',
  ),
  need({ kind: 'same', a: 'swap', b: 'own', axis: ['object'] }, 'scope_swap_object_unbound'),
)
const BASE_READ = all(
  need(
    {
      kind: 'same',
      a: 'owner',
      b: 'prober',
      axis: ['origin', 'operation', 'requestPlane', 'object'],
    },
    'base_read_unbound',
  ),
  need(
    { kind: 'neg_control', a: 'prober', ctrl: 'owner', dimension: 'principal' },
    'base_read_principal_not_contrasted',
  ),
  need(
    { kind: 'same', a: 'probe', b: 'prober', axis: ['origin', 'principal'] },
    'base_read_not_probers',
  ),
)
export type CrossTenantCode =
  | CodesOf<typeof PRINCIPAL_CONTRAST>
  | CodesOf<typeof PEER_CAPABILITY>
  | CodesOf<typeof SCOPE_SWAP>
  | CodesOf<typeof BASE_READ>

/** Why a cross-tenant control does not discharge (first failing check; every reject fails closed). */
export type CrossTenantReject =
  | { readonly reason: 'arm_foreign' }
  | { readonly reason: 'custody_mismatch'; readonly tenancy: PersonaTenancy }
  | { readonly reason: 'control_not_denied'; readonly gap: DenialPremiseGap }
  | { readonly reason: 'control_not_served' }
  | { readonly reason: 'twin_target_unbound' }
  | { readonly reason: 'base_not_read' }
  | { readonly reason: 'obligation_unsat'; readonly unsat: ObligationUnsat<CrossTenantCode> }
  | { readonly reason: ForgeryPlaneCode }

export type CrossTenantVerdict =
  | { readonly kind: 'discharged'; readonly control: 'peer_denied' | 'canonical_op_denied' }
  | {
      readonly kind: 'held'
      readonly hold: '2t_shared_workspace_ambiguous'
      readonly tier: TwoTenantTier
      readonly witness: TwoTenantPartition['kind']
    }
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
  const onPlane = (carrier: ReArmedCarrier | null): Miss =>
    premiseMiss(assessBoundDenialControl(p, ctrl, probe, carrier, acceptance))
  if (!needsForgeryPlaneCustody(p, ctrl)) return onPlane(null) ?? contrast()
  const custody = assessForgeryPlaneCustody(p, ctrl, probe)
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

/** `canonical_op_denied`: a `peer_denied` control plus the peer's wire-served same operation on another object. */
function canonicalOpDenied(
  p: FactEvidenceProjection,
  c: Extract<CrossTenantControl, { readonly kind: 'canonical_op_denied' }>,
  probe: CustodyArm,
  acceptance: ProbeAcceptanceMode,
): Miss {
  const peer = peerDenied(p, c.ctrl, probe, c.tenancy, acceptance)
  if (peer !== null) return peer
  if (!p.owns(c.peerOwn)) return { reason: 'arm_foreign' }
  const bound = settle(
    evaluateObligationTree(PEER_CAPABILITY, p.view, {
      arms: { ctrl: id(c.ctrl), own: id(c.peerOwn) },
      groups: {},
    }),
  )
  if (bound !== null) return bound
  if (c.peerOwn.fact.pathAndQuery === probe.fact.pathAndQuery)
    return { reason: 'twin_target_unbound' }
  return served(p, c.peerOwn) ? null : { reason: 'control_not_served' }
}

/** Tier 2T-1: the owner's wire-`403` on the prober's own object, in the probe's response media type. */
function scopeSwap(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  swap: CustodyArm,
  own: CustodyArm,
): Miss {
  if (!p.owns(swap) || !p.owns(own)) return { reason: 'arm_foreign' }
  const bound = settle(
    evaluateObligationTree(SCOPE_SWAP, p.view, {
      arms: { probe: id(probe), swap: id(swap), own: id(own) },
      groups: {},
    }),
  )
  if (bound !== null) return bound
  if (own.fact.pathAndQuery === probe.fact.pathAndQuery) return { reason: 'twin_target_unbound' }
  if (!isCreditedForbidden(p, swap)) return { reason: 'control_not_denied', gap: 'not_denied' }
  const media = responseContentType(p, swap)
  if (media === null || media !== responseContentType(p, probe))
    return { reason: 'control_not_denied', gap: 'edge_challenge_not_authz' }
  return served(p, own) ? null : { reason: 'control_not_served' }
}

/** Tier 2T-2: one wire-decoded base read, served to the owner's and the prober's principal each. */
function baseRead(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  owner: CustodyArm,
  prober: CustodyArm,
): Miss {
  if (!p.owns(owner) || !p.owns(prober)) return { reason: 'arm_foreign' }
  const bound = settle(
    evaluateObligationTree(BASE_READ, p.view, {
      arms: { probe: id(probe), owner: id(owner), prober: id(prober) },
      groups: {},
    }),
  )
  if (bound !== null) return bound
  if (owner.fact.pathAndQuery !== prober.fact.pathAndQuery) return { reason: 'twin_target_unbound' }
  const ops = [p.view.decodedOperation(owner.ref), p.view.decodedOperation(prober.ref)]
  if (!ops.every(o => o.ok && o.value.isReadOperation)) return { reason: 'base_not_read' }
  return served(p, owner) && served(p, prober) ? null : { reason: 'control_not_served' }
}

function partitionMiss(p: FactEvidenceProjection, w: TwoTenantPartition, probe: CustodyArm): Miss {
  if (w.ownerTenancy !== 'cross_tenant')
    return { reason: 'custody_mismatch', tenancy: w.ownerTenancy }
  switch (w.kind) {
    case 'scope_swap_denied':
      return scopeSwap(p, probe, w.swap, w.proberOwn)
    case 'sym_base_read_isolated':
      return baseRead(p, probe, w.ownerBase, w.proberBase)
    default:
      return assertNeverCrossTenant(w)
  }
}

const rejected = (reject: CrossTenantReject): CrossTenantVerdict =>
  Object.freeze({ kind: 'rejected', reject: Object.freeze(reject) })

/**
 * Classifies one cross-tenant control against the served probe (the probe's own acceptance is the caller's,
 * `dischargeNegControl`). A 2-tenant partition is at best the Bedrock hold, never a discharge (module doc).
 */
export function classifyCrossTenantControl(
  p: FactEvidenceProjection,
  control: CrossTenantControl,
  probe: CustodyArm,
  acceptance: ProbeAcceptanceMode,
): CrossTenantVerdict {
  switch (control.kind) {
    case 'peer_denied': {
      const miss = peerDenied(p, control.ctrl, probe, control.tenancy, acceptance)
      return miss === null
        ? Object.freeze({ kind: 'discharged', control: control.kind })
        : rejected(miss)
    }
    case 'canonical_op_denied': {
      const miss = canonicalOpDenied(p, control, probe, acceptance)
      return miss === null
        ? Object.freeze({ kind: 'discharged', control: control.kind })
        : rejected(miss)
    }
    case 'scope_partition': {
      const w = control.partition
      const miss = partitionMiss(p, w, probe)
      if (miss !== null) return rejected(miss)
      return Object.freeze({
        kind: 'held',
        hold: '2t_shared_workspace_ambiguous',
        tier: w.tier,
        witness: w.kind,
      })
    }
    default:
      return assertNeverCrossTenant(control)
  }
}

/** Every arm a cross-tenant control cites (the evaluator quiets them against the probe). */
export function crossTenantControlArms(control: CrossTenantControl): readonly CustodyArm[] {
  switch (control.kind) {
    case 'peer_denied':
      return [control.ctrl]
    case 'canonical_op_denied':
      return [control.ctrl, control.peerOwn]
    case 'scope_partition':
      return control.partition.kind === 'scope_swap_denied'
        ? [control.partition.swap, control.partition.proberOwn]
        : [control.partition.ownerBase, control.partition.proberBase]
    default:
      return assertNeverCrossTenant(control)
  }
}
