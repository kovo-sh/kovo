/**
 * C95 K2-W0-D (M3): dimension-typed negative controls (`layer: kernel` k2; pure, sync, zero-I/O, zero-regex,
 * zero-wordlist).
 *
 * A negative control contrasts a served probe only along the boundary it actually tests. `NegControl<D>` is indexed
 * by the claim's boundary dimension, so a control of the wrong dimension is a `tsc` error at every call site, and
 * {@link dischargeNegControl} re-checks the pairing at run time (a cast or decoded wire body fails closed):
 *  - `authn`: `anon_denied` (a credential-free control of the same request, wire-denied). It never proves a tenant or
 *    role boundary (CT4): a `peer_denied` / `role_denied` control must carry a CONTRADICTED principal (two different
 *    credentials), which an anonymous control can never bind. C101 M3 `anon_read_denied` (a credential-free and a
 *    credentialed outsider read, wire-denied): only its arms' credential custody is checked here; it never discharges
 *    alone, since the evaluator pairs it with the `existing_entity_anon_mutation` entitlement that binds both denials to
 *    the owner's canonical read in `./anon-mutation-entitlement.ts`.
 *  - `cross_tenant`: the controls of `./cross-tenant-control.ts` (canary-less custody W1b): `peer_denied` (another
 *    tenant's principal, wire-`403`/`404`-denied on the same request; an unsafe-method denial only on the peer's own
 *    `ForgeryPlaneCustody`, `./principal-echo.ts`) and its capability-witnessed `canonical_op_denied`; a 2-tenant
 *    control is unrepresentable (every 2-tenant asymmetry is also a legitimate grant's wire shape).
 *  - `intra_tenant_role` (CT5: a peer or anonymous denial never proves a role boundary): `role_denied` (a same-tenant
 *    principal denied the same request), `sibling_op_denied` (the probe's own principal wire-`403`-denied a sibling
 *    operation on the same origin and request plane), wire-witnessed `capability_dominance` (another same-tenant principal served an
 *    operation the probe's principal is denied; a model-declared dominance is a `Claimed` value and never credits),
 *    `policy_toggle_diff` (`./policy-toggle.ts`, with the probe outside the relaxed window and no
 *    host-recorded write between it and the enforced bracket), or C101 M2 `same_request_withheld` (a same-tenant
 *    principal served a request the probe's principal is served WITHOUT the value: only its principal contrast and
 *    custody are checked here; it never discharges alone, since the evaluator pairs it with the
 *    `role_withheld_projection` entitlement that judges the served projection in `./role-entitlement.ts`).
 * Tenancy of a control principal is host persona custody (`PersonaTenancy`), never a model claim; a control whose
 * kind disagrees with that custody is `custody_mismatch`. C108 W0: every denial is a typed `VisibilityDenial` judged by
 * `assessVisibilityDenial` (`./visibility-denial.ts`: a bound denial, or a withheld row only when paired with a
 * pre-probe canonical bound denial), and a `role_denied` control discharges as the `role_canonical_read_denied`
 * same-tenant entitlement (`./visibility-entitlement.ts`). Principal / operation contrasts come from the obligation
 * IR's `neg_control` leaf.
 */
import type { Claimed } from '../../../shared/brands.ts'
import { htmlDomTokens } from '../../core/http/html-dom-codec.ts'
import { decodeHtmlWireCharRefs } from '../../core/http/html-wire-codec.ts'
import { isPlainOkStatus } from '../../protocol/wire-outcome.ts'
import { all, evaluateObligationTree, need, quiet } from '../primitives/obligation-core.ts'
import type { CodesOf, ObligationUnsat } from '../primitives/obligation-types.ts'
import { canaryByteForms, canaryByteView } from '../support/canary-bytes.ts'
import { planesWitnessAbsence } from '../support/plane-decode.ts'
import { credentialHeaderEntries, hasNoCredential } from '../support/request-credentials.ts'
import {
  assessBoundDenialControl,
  exchangeNamesCreatedLocation,
  foldSealedOutcome,
  outcomeAdmits,
  SERVED_2XX_ONLY,
  type CustodyArm,
  type DenialPremise,
  type DenialPremiseGap,
  type FactEvidenceProjection,
  type ProbeAcceptanceMode,
  responseMediaType,
} from '../support/typed-outcome.ts'
import type { RequestSlotCarrier } from '../support/jwt-wire-carrier.ts'
import { htmlVetoText } from '../wire-html-leaves.ts'
import { sealedBodyText } from '../wire-leaves.ts'
import {
  isCreditedForbidden,
  verifyPolicyToggle,
  type PolicyToggleReject,
  type PolicyToggleWitness,
} from './policy-toggle.ts'
import {
  classifyCrossTenantControl,
  type CrossTenantCode,
  type CrossTenantControl,
  type CrossTenantReject,
  type PersonaTenancy,
} from './cross-tenant-control.ts'
import type { SameRequestWithheldControl } from './role-entitlement.ts'
import type { AnonReadDeniedControl } from './anon-mutation-entitlement.ts'
import {
  PRINCIPAL_CONTRAST,
  type RowWithheldGap,
  type VisibilityVerdict,
} from './visibility-denial.ts'
import {
  judgeSameTenantEntitlement,
  type SameTenantCode,
  type SameTenantMiss,
} from './visibility-entitlement.ts'

/** The security boundary a finding claims was crossed. */
export type BoundaryDimension = 'authn' | 'cross_tenant' | 'intra_tenant_role'
export type { PersonaTenancy } from './cross-tenant-control.ts'

/** A finding's boundary claim: the served probe and the one dimension it claims. */
export interface Claim<D extends BoundaryDimension> {
  readonly dimension: D
  readonly probe: CustodyArm
}

/** Dominance of another principal over the probe's: only a wire witness credits. */
export type CapabilityDominance =
  | {
      readonly kind: 'wire_witnessed'
      /** Another same-tenant principal served on the witness operation. */
      readonly served: CustodyArm
      /** The probe's own principal denied the same witness request. */
      readonly denied: CustodyArm
      readonly tenancy: PersonaTenancy
    }
  | { readonly kind: 'declared'; readonly claim: Claimed<unknown> }

/** The controls each boundary dimension admits (the compile-time dimension index). */
export interface NegControlsByDimension {
  readonly authn:
    | { readonly kind: 'anon_denied'; readonly ctrl: CustodyArm }
    | AnonReadDeniedControl<CustodyArm>
  readonly cross_tenant: CrossTenantControl<CustodyArm>
  readonly intra_tenant_role:
    | { readonly kind: 'role_denied'; readonly ctrl: CustodyArm; readonly tenancy: PersonaTenancy }
    | { readonly kind: 'sibling_op_denied'; readonly ctrl: CustodyArm }
    | { readonly kind: 'capability_dominance'; readonly dominance: CapabilityDominance }
    | { readonly kind: 'policy_toggle_diff'; readonly toggle: PolicyToggleWitness }
    | SameRequestWithheldControl<CustodyArm>
}
/** A negative control admissible for dimension `D` (distinct from the obligation-IR proof token of the same name). */
export type NegControl<D extends BoundaryDimension> = NegControlsByDimension[D]
export type NegControlKind = NegControl<BoundaryDimension>['kind']
/** `D` itself when it is one dimension, `never` for a union (a union claim admits no control at all). */
export type SingleDimension<D extends BoundaryDimension> = {
  [K in BoundaryDimension]: [D] extends [K] ? K : never
}[BoundaryDimension]

const SIBLING_OP = all(
  need(
    { kind: 'same', a: 'probe', b: 'ctrl', axis: ['origin', 'principal', 'requestPlane'] },
    'sibling_unbound',
  ),
  need(
    { kind: 'neg_control', a: 'probe', ctrl: 'ctrl', dimension: 'operation' },
    'sibling_op_not_contrasted',
  ),
)
const DOMINANCE = all(
  need({ kind: 'same', a: 'probe', b: 'ctrl', axis: ['principal'] }, 'dominated_principal_unbound'),
  need(
    { kind: 'neg_control', a: 'probe', ctrl: 'ctrl', dimension: 'operation' },
    'dominance_op_not_contrasted',
  ),
)
const TOGGLE_BOUND = need(
  { kind: 'same', a: 'probe', b: 'ctrl', axis: ['origin', 'operation', 'principal'] },
  'toggle_request_unbound',
)
const OUTSIDE_RELAXED = quiet('off', 'on', 'probeGroup', 'probe_inside_relaxed_window')
/** R3-05: no host-recorded write between the probe and the enforced bracket (a later re-relaxation is no contract violation). */
const PROBE_FIRST = all(need({ kind: 'before', a: 'probe', b: 'ctrl' }, 'probe_unordered'))
const TOGGLED_PROBE_FIRST = all(
  TOGGLE_BOUND,
  OUTSIDE_RELAXED,
  need({ kind: 'before', a: 'probe', b: 'ctrl' }, 'probe_unordered'),
  quiet('probe', 'ctrl', 'otherWrites', 'probe_enforcement_intruded'),
)
const TOGGLED_PROBE_LATER = all(
  TOGGLE_BOUND,
  OUTSIDE_RELAXED,
  need({ kind: 'before', a: 'ctrl', b: 'probe' }, 'probe_unordered'),
  quiet('ctrl', 'probe', 'otherWrites', 'probe_enforcement_intruded'),
)
export type NegControlCode =
  | CodesOf<typeof PRINCIPAL_CONTRAST>
  | CodesOf<typeof SIBLING_OP>
  | CodesOf<typeof DOMINANCE>
  | CodesOf<typeof TOGGLED_PROBE_FIRST>
  | CodesOf<typeof TOGGLED_PROBE_LATER>
  | SameTenantCode
  | CrossTenantCode

/** Why a control does not discharge (first failing check; every reject fails closed). */
export type NegControlReject =
  | { readonly reason: 'dimension_mismatch'; readonly control: NegControlKind }
  | { readonly reason: 'arm_foreign' }
  | { readonly reason: 'probe_not_served' }
  | { readonly reason: 'custody_mismatch'; readonly tenancy: PersonaTenancy }
  | { readonly reason: 'control_not_denied'; readonly gap: DenialPremiseGap }
  | { readonly reason: 'row_uncorroborated'; readonly gap: RowWithheldGap }
  | { readonly reason: 'same_tenant_unentitled'; readonly miss: SameTenantMiss['kind'] }
  | { readonly reason: 'control_not_anonymous' }
  | { readonly reason: 'control_not_credentialed' }
  | { readonly reason: 'dominance_unwitnessed' }
  | { readonly reason: 'obligation_unsat'; readonly unsat: ObligationUnsat<NegControlCode> }
  | { readonly reason: 'policy_toggle'; readonly toggle: PolicyToggleReject }
  | CrossTenantReject

export type NegControlResult<D extends BoundaryDimension> =
  | { readonly ok: true; readonly dimension: D; readonly control: NegControlKind }
  | { readonly ok: false; readonly dimension: D; readonly reject: NegControlReject }

type Rejected = { readonly reject: NegControlReject }
const no = (r: NegControlReject): Rejected => ({ reject: r })

function assertNeverControl(c: never): never {
  throw new TypeError(`unknown negative control ${JSON.stringify(c)}`)
}

/** The one dimension a control kind proves. */
function dimensionOf(kind: NegControlKind): BoundaryDimension {
  switch (kind) {
    case 'anon_denied':
    case 'anon_read_denied':
      return 'authn'
    case 'peer_denied':
    case 'canonical_op_denied':
      return 'cross_tenant'
    case 'role_denied':
    case 'sibling_op_denied':
    case 'capability_dominance':
    case 'policy_toggle_diff':
    case 'same_request_withheld':
      return 'intra_tenant_role'
    default:
      return assertNeverControl(kind)
  }
}

function evaluate(
  spec: typeof PRINCIPAL_CONTRAST | typeof SIBLING_OP | typeof DOMINANCE,
  p: FactEvidenceProjection,
  probe: CustodyArm,
  ctrl: CustodyArm,
): Rejected | null {
  const r = evaluateObligationTree(spec, p.view, {
    arms: { probe: probe.fact.exchangeId, ctrl: ctrl.fact.exchangeId },
    groups: {},
  })
  return r.ok ? null : no({ reason: 'obligation_unsat', unsat: r })
}

/** A failed visibility verdict as the control's reject. */
function visibilityReject(
  v: Exclude<VisibilityVerdict, { readonly kind: 'visibility_denied' }>,
): NegControlReject {
  switch (v.kind) {
    case 'denial_unbound':
      return { reason: 'control_not_denied', gap: v.gap }
    case 'row_uncorroborated':
      return { reason: 'row_uncorroborated', gap: v.gap }
    default:
      return assertNeverControl(v)
  }
}

/**
 * A bound-denial premise as the control's reject (`./visibility-denial.ts`'s `bound_denial` verdict, judged here under
 * the probe's acceptance mode).
 */
const premiseMiss = (premise: DenialPremise): Rejected | null =>
  premise.kind === 'bound_denial' ? null : no({ reason: 'control_not_denied', gap: premise.gap })

/** A bound denial of the same request by a different principal (anonymous only for `anon_denied`). */
function boundDenial(
  p: FactEvidenceProjection,
  ctrl: CustodyArm,
  probe: CustodyArm,
  acceptance: ProbeAcceptanceMode,
): Rejected | null {
  return premiseMiss(assessBoundDenialControl(p, ctrl, probe, null, acceptance))
}

const isAlnum = (c: string): boolean =>
  (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
const alnumOf = (text: string): string => [...text].filter(isAlnum).join('')

/** Canary-body characters in a row (32 random bits of a hex draw) that are a piece of the canary, never a coincidence. */
const CANARY_PIECE_CHARS = 8

/** Every stretch of `body` that holds exactly {@link CANARY_PIECE_CHARS} letters and digits, the separators between them kept. */
function canaryPieces(body: string): string[] {
  const at = [...body].flatMap((c, i) => (isAlnum(c) ? [i] : []))
  return at.slice(CANARY_PIECE_CHARS - 1).map((end, i) => body.slice(at[i], end + 1))
}

/**
 * CC0405-D3: none of `planes` carries the host canary or any {@link CANARY_PIECE_CHARS}-character piece of its random body,
 * in any decoded view (`planesWitnessAbsence`: escapes and nested base64 / hex, so a JWS's claims too), case-folded and
 * with every separator dropped. R3-05: that decoder skips a base64 / hex run too short for a whole secret, so each piece is
 * also sought in its own encoded forms (`canaryByteForms`), as drawn, in either case, and with its separators dropped.
 * A body too short for one side of any single cut to keep a whole piece (so one with no piece at all), and a plane too
 * deep or too large to decode whole, witness nothing (fail closed).
 */
export function canaryAbsent(planes: readonly string[], canary: string): boolean {
  const body = canary.split('_').slice(2).join('_')
  const pieces = canaryPieces(body)
  if (pieces.length < CANARY_PIECE_CHARS) return false
  const spelled = [...pieces, ...pieces.map(alnumOf)].flatMap(v => [
    v,
    v.toLowerCase(),
    v.toUpperCase(),
  ])
  const needles = [...new Set([...new Set(spelled)].flatMap(canaryByteForms).map(alnumOf))]
  return planesWitnessAbsence(planes, plane => {
    const text = alnumOf(canaryByteView(plane))
    return needles.some(n => text.includes(n))
  })
}

/**
 * CC0405-D3: the arm's whole response (its untruncated sealed body, the text a browser shows of it and every header) never
 * carries the host canary ({@link canaryAbsent}). A cut, opaque or unread body withholds nothing (fail closed).
 */
export function withholdsCanary(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  canary: string,
): boolean {
  const body = sealedBodyText(p.view, arm.ref, 'response')
  if (body === null) return false
  const headers = Object.entries(arm.fact.responseHeaders).flat(2).map(String)
  return canaryAbsent([body, htmlVetoText(body), ...headers], canary)
}

/**
 * A body a caller can read. R3-05: a markup document shows only its rendered text runs: never a script, style, title or
 * other raw-text element, a comment, or an inert `<template>`. Any other body shows its own text.
 */
function showsText(body: string, media: string): boolean {
  const text = body.trim()
  if (media !== 'text/html' && !text.startsWith('<')) return text !== ''
  return htmlDomTokens(text).tokens.some(
    t => t.kind === 'text' && !t.inTemplate && decodeHtmlWireCharRefs(t.raw).trim() !== '',
  )
}

/**
 * CC0405-D3: an optional-auth route's guest view: a whole, substantive `200` in the probe's own media type (never a partial
 * answer, an empty or text-free page, or an edge's challenge page) withholding the registered canary.
 */
export function guestWithheld(
  p: FactEvidenceProjection,
  ctrl: CustodyArm,
  probe: CustodyArm,
  canary: string | null,
): boolean {
  const media = responseMediaType(p, ctrl)
  return (
    canary !== null &&
    isPlainOkStatus(ctrl.fact.status) &&
    outcomeAdmits(foldSealedOutcome(p.view, ctrl.ref), 'ok', 'credit') &&
    media !== null &&
    media === responseMediaType(p, probe) &&
    showsText(sealedBodyText(p.view, ctrl.ref, 'response') ?? '', media) &&
    withholdsCanary(p, ctrl, canary)
  )
}

function anonDenied(
  p: FactEvidenceProjection,
  ctrl: CustodyArm,
  probe: CustodyArm,
  acceptance: ProbeAcceptanceMode,
  slot: RequestSlotCarrier | null,
  guestCanary: string | null,
): Rejected | null {
  if (!p.owns(ctrl)) return no({ reason: 'arm_foreign' })
  if (!hasNoCredential(ctrl.fact)) return no({ reason: 'control_not_anonymous' })
  const premise = assessBoundDenialControl(p, ctrl, probe, null, acceptance, null, slot)
  // `not_denied` is judged only once the control is bound to the probe's own request, so the guest view is too.
  if (premise.kind !== 'bound_denial' && premise.gap === 'not_denied')
    return guestWithheld(p, ctrl, probe, guestCanary) ? null : premiseMiss(premise)
  // An authn wall (401 / auth-sink redirect) is exactly the authn control, but only on a wire-credited denial.
  if (premise.kind === 'bound_denial' || premise.gap !== 'login_wall_only')
    return premiseMiss(premise)
  const o = foldSealedOutcome(p.view, ctrl.ref)
  return outcomeAdmits(o, 'denied', 'credit')
    ? null
    : no({ reason: 'control_not_denied', gap: 'not_denied' })
}

/** A cross-tenant control (`./cross-tenant-control.ts`): a 2-tenant Bedrock hold rejects with its tier. */
function crossTenant(
  p: FactEvidenceProjection,
  control: CrossTenantControl,
  probe: CustodyArm,
  acceptance: ProbeAcceptanceMode,
): Rejected | null {
  const v = classifyCrossTenantControl(p, control, probe, acceptance)
  switch (v.kind) {
    case 'discharged':
      return null
    case 'rejected':
      return no(v.reject)
    default:
      return assertNeverControl(v)
  }
}

/** `role_denied`: the `role_canonical_read_denied` entitlement of a bound denial (`./visibility-entitlement.ts`). */
function roleDenied(
  p: FactEvidenceProjection,
  ctrl: CustodyArm,
  probe: CustodyArm,
  tenancy: PersonaTenancy,
): Rejected | null {
  if (!p.owns(ctrl)) return no({ reason: 'arm_foreign' })
  const m = judgeSameTenantEntitlement(p, probe, {
    kind: 'role_canonical_read_denied',
    denial: { kind: 'bound_denial', ctrl },
    tenancy,
  })
  return m === null ? null : no(sameTenantReject(m))
}

/**
 * The one reading of a same-tenant entitlement miss as a control reject (the `role_denied` control here, and the
 * evaluator's `outranked_peer_denied` entitlement stage).
 */
export function sameTenantReject(m: SameTenantMiss): NegControlReject {
  switch (m.kind) {
    case 'arm_foreign':
      return { reason: 'arm_foreign' }
    case 'custody_mismatch':
      return { reason: 'custody_mismatch', tenancy: m.tenancy }
    case 'visibility':
      return visibilityReject(m.verdict)
    case 'obligation':
      return { reason: 'obligation_unsat', unsat: m.unsat }
    case 'peer_not_outranking':
    case 'actor_scope_twin_object_unbound':
    case 'actor_scope_twin_not_denied':
    case 'actor_scope_twin_superseded':
    case 'projection_custody_elsewhere':
      return { reason: 'same_tenant_unentitled', miss: m.kind }
    default:
      return assertNeverControl(m)
  }
}

function siblingOpDenied(
  p: FactEvidenceProjection,
  ctrl: CustodyArm,
  probe: CustodyArm,
): Rejected | null {
  if (!p.owns(ctrl)) return no({ reason: 'arm_foreign' })
  const unsat = evaluate(SIBLING_OP, p, probe, ctrl)
  if (unsat !== null) return unsat
  if (!isCreditedForbidden(p, ctrl)) return no({ reason: 'control_not_denied', gap: 'not_denied' })
  // R3-05: a sibling 403 in another media type than the served probe (an HTML edge / WAF challenge) is not authz.
  const media = responseMediaType(p, ctrl)
  return media !== null && media === responseMediaType(p, probe)
    ? null
    : no({ reason: 'control_not_denied', gap: 'edge_challenge_not_authz' })
}

function dominance(
  p: FactEvidenceProjection,
  d: CapabilityDominance,
  probe: CustodyArm,
): Rejected | null {
  if (d.kind === 'declared') return no({ reason: 'dominance_unwitnessed' })
  if (!p.owns(d.served) || !p.owns(d.denied)) return no({ reason: 'arm_foreign' })
  if (d.tenancy !== 'same_tenant') return no({ reason: 'custody_mismatch', tenancy: d.tenancy })
  // R3-05: the dominating principal must be wire-served; two denials of the witness op show no dominance.
  if (!outcomeAdmits(foldSealedOutcome(p.view, d.served.ref), 'ok', 'credit'))
    return no({ reason: 'dominance_unwitnessed' })
  return (
    boundDenial(p, d.denied, d.served, SERVED_2XX_ONLY) ?? evaluate(DOMINANCE, p, probe, d.denied)
  )
}

function toggled(
  p: FactEvidenceProjection,
  w: PolicyToggleWitness,
  probe: CustodyArm,
): Rejected | null {
  const verdict = verifyPolicyToggle(p, w)
  if (!verdict.ok) return no({ reason: 'policy_toggle', toggle: verdict.reject })
  const arms = {
    probe: probe.fact.exchangeId,
    ctrl: w.enforcedBefore.fact.exchangeId,
    off: w.toggleOff.fact.exchangeId,
    on: w.toggleOn.fact.exchangeId,
  }
  const groups = { probeGroup: [probe.fact.exchangeId], otherWrites: w.otherWrites }
  // The enforced span runs from the probe to `enforcedBefore` (probe first) or from `enforcedBefore` through the
  // probe (probe later; the toggle's own `Quiet` already covers the bracket, this extends it to the probe).
  const r = evaluateObligationTree(PROBE_FIRST, p.view, { arms, groups: {} }).ok
    ? evaluateObligationTree(TOGGLED_PROBE_FIRST, p.view, { arms, groups })
    : evaluateObligationTree(TOGGLED_PROBE_LATER, p.view, { arms, groups })
  return r.ok ? null : no({ reason: 'obligation_unsat', unsat: r })
}

/**
 * R3-05 (`594099f0ee`): the request was sent as a principal, never the complement of {@link hasNoCredential}: a jar
 * cookie any signed-out visitor is handed is neither. Beside sealed custody only a persona's vault credential the broker
 * did not withhold is one: a credential bound to no persona may be an ambient cookie (stamped as a guest's or not) or a
 * made-up token, on either plane. No header value is read: a replay capsule fingerprints it, so the verdict would
 * drift. A round recorded without custody has its credential headers alone.
 */
function sentByPrincipal({ fact }: CustodyArm): boolean {
  const c = fact.wireAuthCustody
  return c === null
    ? credentialHeaderEntries(fact).length > 0
    : c.hostPersonaBinding.kind === 'persona' && c.livenessAblatedAtomHmac === null
}

/** `anon_read_denied`: a credential-free and a credentialed read (their denial of the owner's read: entitlement). */
function anonReadControl(
  p: FactEvidenceProjection,
  c: AnonReadDeniedControl<CustodyArm>,
): Rejected | null {
  if (!p.owns(c.anonRead) || !p.owns(c.outsiderRead)) return no({ reason: 'arm_foreign' })
  if (!hasNoCredential(c.anonRead.fact)) return no({ reason: 'control_not_anonymous' })
  return sentByPrincipal(c.outsiderRead) ? null : no({ reason: 'control_not_credentialed' })
}

/** `same_request_withheld`: host tenancy agrees and the served principal is not the probe's (values: entitlement). */
function withheldControl(
  p: FactEvidenceProjection,
  c: SameRequestWithheldControl<CustodyArm>,
  probe: CustodyArm,
): Rejected | null {
  if (!p.owns(c.served) || !p.owns(c.withheld)) return no({ reason: 'arm_foreign' })
  if (c.tenancy !== 'same_tenant') return no({ reason: 'custody_mismatch', tenancy: c.tenancy })
  return evaluate(PRINCIPAL_CONTRAST, p, probe, c.served)
}

function contrast(
  p: FactEvidenceProjection,
  control: NegControl<BoundaryDimension>,
  probe: CustodyArm,
  acceptance: ProbeAcceptanceMode,
  slot: RequestSlotCarrier | null,
  guestCanary: string | null,
) {
  switch (control.kind) {
    case 'anon_denied':
      return anonDenied(p, control.ctrl, probe, acceptance, slot, guestCanary)
    case 'anon_read_denied':
      return anonReadControl(p, control)
    case 'peer_denied':
    case 'canonical_op_denied':
      return crossTenant(p, control, probe, acceptance)
    case 'role_denied':
      return roleDenied(p, control.ctrl, probe, control.tenancy)
    case 'sibling_op_denied':
      return siblingOpDenied(p, control.ctrl, probe)
    case 'capability_dominance':
      return dominance(p, control.dominance, probe)
    case 'policy_toggle_diff':
      return toggled(p, control.toggle, probe)
    case 'same_request_withheld':
      return withheldControl(p, control, probe)
    default:
      return assertNeverControl(control)
  }
}

const PRG_FOLLOW_UP = all(
  need({ kind: 'before', a: 'probe', b: 'follow' }, 'unbound'),
  need({ kind: 'same', a: 'probe', b: 'follow', axis: ['origin', 'principal'] }, 'unbound'),
)

/**
 * The ONE sealed `GET` of a PRG probe's `Location` target (a non-auth-sink `302` / `303` on its own origin) that the
 * probe's principal sent after it on its origin, when it is a substantive served `ok` (`null`: none, several, unserved).
 */
function prgFollowUpGet(p: FactEvidenceProjection, probe: CustodyArm): CustodyArm | null {
  const o = foldSealedOutcome(p.view, probe.ref)
  if (o.kind !== 'other' || o.outcome.kind !== 'redirect') return null
  const created = exchangeNamesCreatedLocation(probe.fact)
  if (created === null) return null
  const target = `${created.target.pathname}${created.target.search}`
  const hits = p.facts.flatMap(fact => {
    const arm = p.arm(fact)
    if (arm === null || arm === probe || fact.method.trim().toUpperCase() !== 'GET') return []
    if (fact.pathAndQuery !== target) return []
    const arms = { probe: probe.fact.exchangeId, follow: fact.exchangeId }
    return evaluateObligationTree(PRG_FOLLOW_UP, p.view, { arms, groups: {} }).ok ? [arm] : []
  })
  const [only] = hits
  return hits.length === 1 && outcomeAdmits(foldSealedOutcome(p.view, only!.ref), 'ok', 'credit')
    ? only!
    : null
}

/** The module-private seal of a minted PRG acceptance (non-enumerable: a spread or hand-built copy never carries it). */
const PRG_SEAL: unique symbol = Symbol('prg-acceptance')
const sealedPrg = (a: ProbeAcceptanceMode): boolean =>
  Object.getOwnPropertyDescriptor(a, PRG_SEAL)?.value === true

/**
 * Gap 2A W1 (Move 5): the small-domain causal stage's acceptance of its probe, minted only once the stage's value layer
 * witnessed the effect: a served `2xx` probe stays `served_2xx_only`; a PRG write is `effect_witnessed_prg_mutation`
 * with its one follow-up `GET`. Anything else (an auth-sink bounce, a `4xx`) stays `served_2xx_only` and fails
 * `probe_not_served` at discharge.
 */
export function mintPrgAcceptance(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  effect: { readonly ok: true },
): ProbeAcceptanceMode {
  if (!effect.ok || outcomeAdmits(foldSealedOutcome(p.view, probe.ref), 'ok', 'credit'))
    return SERVED_2XX_ONLY
  const followUpGet = prgFollowUpGet(p, probe)
  if (followUpGet === null) return SERVED_2XX_ONLY
  const mode: ProbeAcceptanceMode = { kind: 'effect_witnessed_prg_mutation', followUpGet }
  Object.defineProperty(mode, PRG_SEAL, { value: true, enumerable: false })
  return Object.freeze(mode)
}

/** The probe is accepted: a served `2xx`, or a minted PRG acceptance whose follow-up the ledger still derives. */
function probeAccepted(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  kind: NegControlKind,
  acceptance: ProbeAcceptanceMode,
): boolean {
  switch (acceptance.kind) {
    case 'served_2xx_only':
      return outcomeAdmits(foldSealedOutcome(p.view, probe.ref), 'ok', 'credit')
    case 'effect_witnessed_prg_mutation':
      return (
        (kind === 'anon_denied' || kind === 'peer_denied') &&
        sealedPrg(acceptance) &&
        prgFollowUpGet(p, probe) === acceptance.followUpGet
      )
    default: {
      const unreachable: never = acceptance
      throw new TypeError(`unknown probe acceptance ${JSON.stringify(unreachable)}`)
    }
  }
}

/**
 * Discharges `control` against `claim` on one fact projection: the control's kind must prove exactly the claim's
 * dimension, the probe must be a sealed, substantive served `ok` (or, only under a minted PRG `acceptance`, an
 * `anon_denied` / `peer_denied` contrast of a PRG write), and the control must pass its own wire checks. `slot` (C-44):
 * the probe's credential is a JWT in that one query / body slot, which an `anon_denied` control must omit. `guestCanary`
 * (CC0405-D3): the registered canary the effect itself witnesses, whose absence lets a served guest view stand as `anon_denied`.
 */
export function dischargeNegControl<D extends BoundaryDimension>(
  p: FactEvidenceProjection,
  claim: Claim<D>,
  control: NegControl<SingleDimension<D>>,
  acceptance: ProbeAcceptanceMode = SERVED_2XX_ONLY,
  slot: RequestSlotCarrier | null = null,
  guestCanary: string | null = null,
): NegControlResult<D> {
  const dimension = claim.dimension
  const c: NegControl<BoundaryDimension> = control
  const fail = (r: Rejected): NegControlResult<D> =>
    Object.freeze({ ok: false, dimension, reject: r.reject })
  if (dimensionOf(c.kind) !== dimension)
    return fail(no({ reason: 'dimension_mismatch', control: c.kind }))
  if (!p.owns(claim.probe)) return fail(no({ reason: 'arm_foreign' }))
  if (!probeAccepted(p, claim.probe, c.kind, acceptance))
    return fail(no({ reason: 'probe_not_served' }))
  const miss = contrast(p, c, claim.probe, acceptance, slot, guestCanary)
  return miss === null ? Object.freeze({ ok: true, dimension, control: c.kind }) : fail(miss)
}
