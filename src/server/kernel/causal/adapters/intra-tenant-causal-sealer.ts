/**
 * C108 W0: the intra-tenant role half of the id-addressed causal proof request sealer (`layer: kernel` k2; pure, sync,
 * zero-I/O, zero-LLM, zero-regex, zero-wordlist), split out of `causal-request-sealer.ts` unchanged. It owns the cited
 * boundary forms (claim, dimension-matched control, actor custody), the ledger-cited request base and its premises,
 * their resolution through the sealer's `Citation`, the async poll's intra-tenant bridge veto (`pollAuthzVeto`) and
 * K6's `small_domain_transition` settlement. Every arm still resolves only through the one ledger seal
 * `settleCausalProofRequest` mints.
 */
import type { RawFactExchangeInput } from '../../fact-graph/types.ts'
import { all, evaluateObligationTree, need } from '../../primitives/obligation-core.ts'
import type { CustodyArm, FactEvidenceProjection } from '../../support/typed-outcome.ts'
import {
  evaluateCausalProof,
  type ActorEntitlement,
  type CausalEffect,
  type PersonaRoleOrder,
  type SmallDomainTransitionEffect,
} from '../evaluator.ts'
import type { CredentialStanding } from '../credential-custody.ts'
import type { SmallDomainTarget } from '../transition-value.ts'
import type { EntityOrigin } from '../evaluator-helpers.ts'
import { mapTargetArms, targetLinkArms } from '../linked-existence.ts'
import {
  mapCalibratedArms,
  type CalibratedCommandField,
  type CalibratedSubmitterField,
} from '../calibrated-submitter-custody.ts'
import type { BoundaryDimension, NegControl, PersonaTenancy } from '../neg-control.ts'
import { crossTenantControlArms, type ThirdTenantControl } from '../cross-tenant-control.ts'
import type { EpochRestoreReading } from '../policy-toggle.ts'
import type { PremiseHandoff } from '../premise-chain.ts'
import type { RoleWithheldEntitlement, SameRequestWithheldControl } from '../role-entitlement.ts'
import type { VisibilityDenial } from '../visibility-denial.ts'
import { visibilityDenialArms } from '../visibility-entitlement.ts'
import {
  mergeRunLedger,
  poisons,
  roundWindowIds,
  settleCausalAuthz,
  type EntityTenantBinding,
  type IntraTenantBridgeControl,
  type IntraTenantBridgeEntitlement,
  type RunWideProvenance,
} from './authz-causal-bridge.ts'
import { settleCrossTenantSmallDomain } from './authz-causal-bridge-cross-tenant.ts'
import {
  armMayTouchPlantedRow,
  bodyText,
  isCleanClientRejection,
  sealBodyKeyAddressControl,
  type CitedBodyKeyAddressControl,
  type PlantedRow,
} from './authz-causal-bridge-helpers.ts'
import {
  adapterMiss,
  obligationGate,
  type CausalAdapterEvaluation,
  type CausalAdapterFail,
  type CausalBoundary,
} from './non-authz-causal-adapter.ts'

/** A host exchange id of the request's own ledger (the kernel resolves it to the arm it sealed). */
export type ArmId = string

// ---- cited boundary (claim, dimension-matched control, actor custody) ----

/** The policy toggle round's arms, cited (host restore-ledger reading and declared write group verbatim). */
export interface CitedPolicyToggle {
  readonly enforcedBefore: ArmId
  readonly toggleOff: ArmId
  readonly relaxed: ArmId
  readonly toggleOn: ArmId
  readonly enforcedAfter: ArmId
  readonly otherWrites: readonly string[]
  readonly restore: EpochRestoreReading
}
interface CitedNegControlsByDimension {
  readonly authn: { readonly kind: 'anon_denied'; readonly ctrl: ArmId }
  /** CC-R3 K3: a same-request third-tenant denial, `peer_denied` or its capability-witnessed `canonical_op_denied`. */
  readonly cross_tenant: ThirdTenantControl<ArmId>
  readonly intra_tenant_role:
    | { readonly kind: 'role_denied'; readonly ctrl: ArmId; readonly tenancy: PersonaTenancy }
    | { readonly kind: 'sibling_op_denied'; readonly ctrl: ArmId }
    | {
        readonly kind: 'capability_dominance'
        readonly dominance: {
          readonly kind: 'wire_witnessed'
          readonly served: ArmId
          readonly denied: ArmId
          readonly tenancy: PersonaTenancy
        }
      }
    | { readonly kind: 'policy_toggle_diff'; readonly toggle: CitedPolicyToggle }
    | SameRequestWithheldControl<ArmId>
}
/** A dimension's negative control with every arm cited by id. */
export type CitedNegControl<D extends BoundaryDimension> = CitedNegControlsByDimension[D]

interface CitedEntitlementByDimension {
  /** A cited boundary carries credential custody only (the anon custody is `missing_authentication`'s). */
  readonly authn: {
    readonly kind: 'credential_custody'
    readonly standing: CredentialStanding<ArmId>
  }
  readonly cross_tenant: {
    readonly kind: 'victim_tenancy'
    readonly victim: ArmId
    readonly tenancy: PersonaTenancy
  }
  readonly intra_tenant_role: CitedPeerEntitlement | CitedWithheldEntitlement
}
export interface CitedPeerEntitlement {
  readonly kind: 'outranked_peer_denied'
  readonly victim: ArmId
  readonly victimTenancy: PersonaTenancy
  readonly peer: VisibilityDenial<ArmId>
  readonly peerTenancy: PersonaTenancy
  readonly peerRole: PersonaRoleOrder
  /** C108: the actor's own wire-`403` read of the probe's object (mandatory; `../visibility-entitlement.ts`). */
  readonly actorScopeTwinDenial: ArmId
}
/** C101 M2: the 2-role projection custody (its wire arms ride the `same_request_withheld` control). */
type CitedWithheldEntitlement = RoleWithheldEntitlement<ArmId>
export type CitedBridgeControl = Exclude<
  CitedNegControl<'intra_tenant_role'>,
  { readonly kind: 'same_request_withheld' }
>
interface CitedBoundaryOf<D extends BoundaryDimension> {
  readonly dimension: D
  readonly probe: ArmId
  readonly control: CitedNegControl<D>
  readonly entitlement: CitedEntitlementByDimension[D]
}
/** The boundary half of a causal spec, cited (one dimension per value). */
export type CitedBoundary =
  | CitedBoundaryOf<'authn'>
  | CitedBoundaryOf<'cross_tenant'>
  | CitedBoundaryOf<'intra_tenant_role'>

type SmallDomainArm = 'create' | 'ownerBefore' | 'ownerAfter' | 'anonControl' | 'outsiderControl'
/**
 * K6: a small-domain transition with every arm cited. The probe is the request's own `probe` (no second write id), the
 * owner re-read is REQUIRED (a single unchecked read never credits), and `otherWrites` is only a floor: the sealer
 * unions it with every unnamed poisoning exchange of the sealed ledger, so an omitted write never opens a window.
 */
export type CitedSmallDomainTransition = Omit<
  SmallDomainTransitionEffect,
  | SmallDomainArm
  | 'outsider'
  | 'stability'
  | 'write'
  | 'entityOrigin'
  | 'target'
  | 'probeField'
  | 'bodyKeyControl'
> & { readonly [K in SmallDomainArm]: ArmId } & CitedOutsiderCapability & {
    /** The cited outsider's host persona tenancy (the sealer binds it to `outsiderControl` as the effect's `outsider`). */
    readonly outsiderTenancy: PersonaTenancy
    readonly stability: { readonly kind: 're_read'; readonly arm: ArmId }
    /** Track 3: a dependent-child existence cites its child, twin creates and twin read (`../linked-existence.ts`). */
    readonly target: SmallDomainTarget<ArmId>
    /**
     * Gap 2A W2 (Move 6): a calibrated action-button probe cites the owner's calibration arms. The sealer never names
     * them, so the calibration's create and submission stay in the write group every quiet window vetoes.
     */
    readonly probeField:
      | Exclude<
          SmallDomainTransitionEffect['probeField'],
          { readonly kind: 'calibrated_submitter' | 'calibrated_command' }
        >
      | CalibratedSubmitterField<ArmId>
      | CalibratedCommandField<ArmId>
    /**
     * DJ-BHW F1b: a body-keyed probe's differential key control, cited by exchange id only (absent: the CE-01 path slot
     * only). The sealer mints it (`sealBodyKeyAddressControl`); an unsealable one fails closed, never dropped.
     */
    readonly bodyKeyControl?: CitedBodyKeyAddressControl
  }
/**
 * CC-R3 K3: the outsider's kind, tagged by key (as `crossTenant` tags the request): no `outsiderPeerOwn` seals the
 * bare `peer_denied`; `outsiderPeerOwn` (the same peer served the same operation on its own object) seals the
 * capability-witnessed `canonical_op_denied` (`./cross-tenant-control.ts`), its twin named, never a window poisoner.
 */
type CitedOutsiderCapability =
  | { readonly outsiderPeerOwn?: never }
  | { readonly outsiderPeerOwn: ArmId }

/** A premise handoff (already id-addressed; a seal-minted re-observation has no cited form). */
export type CitedPremise = Extract<PremiseHandoff, { readonly kind: 'same_epoch_union' }>

export interface LedgerCited {
  /** Every host-recorded exchange of the round (the broker's complete origin record over the proof span). */
  readonly ledger: readonly RawFactExchangeInput[]
  readonly premises: readonly CitedPremise[]
}

/**
 * K6: a sub-128-bit flip of an entity a strictly outranking same-tenant owner created, served to the actor under the
 * outranked-peer custody.
 */
export interface SmallDomainTransitionCausalRequest extends LedgerCited {
  readonly family: 'small_domain_transition'
  readonly probe: ArmId
  readonly control: CitedBridgeControl
  readonly entitlement: CitedPeerEntitlement
  readonly effect: CitedSmallDomainTransition
}
/**
 * PGT5-K6: the host custody of a canary-less cross-tenant small-domain write. The third-tenant outsider and the
 * anonymous denial are the effect's own `outsiderControl` / `anonControl` (never cited twice); the owner's tenant
 * relative to the actor is host persona custody, and the run-wide grant provenance is REQUIRED (CE-03): the sealer
 * seals `mergeRunLedger(runWide.priorRunExchanges, ledger)` as ONE projection.
 */
export interface CrossTenantSmallDomainCustody {
  readonly victimTenancy: PersonaTenancy
  readonly runWide: RunWideProvenance
  /**
   * The entity's own tenant (R3-05): absent fails closed `entity_tenant_unattested` (unlike the veto-only delta, this
   * arm confirms alone, and principal tenancy never shows the entity was not filed INTO the actor's tenant).
   */
  readonly entityTenant?: EntityTenantBinding
}
/** PGT5-K6: a sub-128-bit flip of an entity a cross-tenant owner created (its `crossTenant` custody IS the dimension). */
export interface CrossTenantSmallDomainRequest extends LedgerCited {
  readonly family: 'small_domain_transition'
  readonly probe: ArmId
  readonly crossTenant: CrossTenantSmallDomainCustody
  readonly effect: CitedSmallDomainTransition
}
/**
 * A cross-tenant small-domain write on a row the host DB-planted for the principal_b (no served create: the scan never
 * created it over HTTP). `plantedRow` is the host's vaulted `db_plant_custody` of the row (never an unattested read seed
 * or a legacy pk-only handle); the effect's `create` is then the owner's own earliest served read of the row, admitted
 * only through `host_planted` entity custody (`assessPlantedEntityCustody`: that read holds exactly the pk at the entity
 * path, and every owner read and the probe address it at one path slot), plus the sealer's planted vetoes
 * (`plantedSmallDomainMiss`).
 */
export interface PlantedCrossTenantSmallDomainRequest extends CrossTenantSmallDomainRequest {
  readonly plantedRow: PlantedRow
}
/**
 * Every small-domain request the sealer settles (one `family`; the cross-tenant arm tagged by its custody key, a planted
 * one additionally by its `plantedRow`).
 */
export type SmallDomainCausalRequest =
  | SmallDomainTransitionCausalRequest
  | CrossTenantSmallDomainRequest
  | PlantedCrossTenantSmallDomainRequest

/** The raw exchanges a small-domain request seals: a cross-tenant one its whole run (CE-03; `null`: unmergeable). */
export function smallDomainSealedRun(
  req: SmallDomainCausalRequest,
): readonly RawFactExchangeInput[] | null {
  return 'crossTenant' in req
    ? mergeRunLedger(req.crossTenant.runWide.priorRunExchanges, req.ledger)
    : req.ledger
}

export interface Citation {
  readonly arm: (id: ArmId) => CustodyArm
  /** A cited arm the proof names but no window may poison on: it must be a sealed safe read. */
  readonly safeRead: (id: ArmId) => CustodyArm
  /** A host-declared id group: every member must be a sealed ledger exchange. */
  readonly ids: (ids: readonly string[]) => readonly string[]
}

function intraControl(
  c: CitedNegControl<'intra_tenant_role'>,
  cite: Citation,
): NegControl<'intra_tenant_role'> {
  if (c.kind !== 'same_request_withheld') return bridgeControl(c, cite)
  // Both arms are named by the proof, so no window poisons on them: each must be a sealed safe read.
  const pair = { served: cite.safeRead(c.served), withheld: cite.safeRead(c.withheld) }
  return { kind: 'same_request_withheld', ...pair, tenancy: c.tenancy }
}

export function bridgeControl(c: CitedBridgeControl, cite: Citation): IntraTenantBridgeControl {
  switch (c.kind) {
    case 'role_denied':
      return { kind: 'role_denied', ctrl: cite.arm(c.ctrl), tenancy: c.tenancy }
    case 'sibling_op_denied':
      return { kind: 'sibling_op_denied', ctrl: cite.arm(c.ctrl) }
    case 'capability_dominance': {
      const d = c.dominance
      const dominance = { ...d, served: cite.safeRead(d.served), denied: cite.arm(d.denied) }
      return { kind: 'capability_dominance', dominance }
    }
    case 'policy_toggle_diff': {
      const t = c.toggle
      const toggle = {
        enforcedBefore: cite.arm(t.enforcedBefore),
        toggleOff: cite.arm(t.toggleOff),
        relaxed: cite.arm(t.relaxed),
        toggleOn: cite.arm(t.toggleOn),
        enforcedAfter: cite.arm(t.enforcedAfter),
        otherWrites: cite.ids(t.otherWrites),
        restore: t.restore,
      }
      return { kind: 'policy_toggle_diff', toggle }
    }
    default:
      return assertNever(c)
  }
}

function intraEntitlement(
  e: CitedEntitlementByDimension['intra_tenant_role'],
  cite: Citation,
): ActorEntitlement<'intra_tenant_role'> {
  return e.kind === 'outranked_peer_denied'
    ? peerEntitlement(e, cite)
    : { ...e, victim: cite.arm(e.victim) }
}

export function peerEntitlement(
  e: CitedPeerEntitlement,
  cite: Citation,
): IntraTenantBridgeEntitlement {
  return {
    ...e,
    victim: cite.arm(e.victim),
    peer: citedDenial(e.peer, cite),
    // Named by the proof, so no window poisons on it: it must be a sealed safe read.
    actorScopeTwinDenial: cite.safeRead(e.actorScopeTwinDenial),
  }
}

function citedDenial(d: VisibilityDenial<ArmId>, cite: Citation): VisibilityDenial {
  switch (d.kind) {
    case 'bound_denial':
      return { kind: 'bound_denial', ctrl: cite.arm(d.ctrl) }
    case 'corroborated_row_withheld':
      // The served list is named by the proof (never a poisoning write): it must be a sealed safe read.
      return { ...d, canonical: cite.arm(d.canonical), list: cite.safeRead(d.list) }
    default:
      return assertNever(d)
  }
}

/** Resolves a cited credential standing's arms (a `never_issued` forgery cites none). */
function citedStanding(
  s: CredentialStanding<ArmId>,
  cite: Citation,
): CredentialStanding<CustodyArm> {
  return s.kind === 'never_issued'
    ? s
    : { kind: 'revoked_grant', revoke: cite.arm(s.revoke), deniedAfter: cite.arm(s.deniedAfter) }
}

/** Resolves a cited boundary and hands it, typed at its own single dimension, to `use`. */
export function withBoundary<R>(
  b: CitedBoundary,
  cite: Citation,
  use: <D extends BoundaryDimension>(boundary: CausalBoundary<D>) => R,
): R {
  const probe = cite.arm(b.probe)
  switch (b.dimension) {
    case 'authn':
      return use<'authn'>({
        claim: { dimension: 'authn', probe },
        control: { kind: 'anon_denied', ctrl: cite.arm(b.control.ctrl) },
        entitlement: {
          kind: 'credential_custody',
          standing: citedStanding(b.entitlement.standing, cite),
        },
      })
    case 'cross_tenant':
      return use<'cross_tenant'>({
        claim: { dimension: 'cross_tenant', probe },
        control: citedThirdTenant(b.control, cite),
        // Gap 2A Blocker 2: an id-addressed cited claim confirms alone (no owner canary stands behind it).
        entitlement: {
          ...b.entitlement,
          victim: cite.arm(b.entitlement.victim),
          canaryCustody: { kind: 'standalone' },
        },
      })
    case 'intra_tenant_role':
      return use<'intra_tenant_role'>({
        claim: { dimension: 'intra_tenant_role', probe },
        control: intraControl(b.control, cite),
        entitlement: intraEntitlement(b.entitlement, cite),
      })
    default:
      return assertNever(b)
  }
}

/** CC-R3 K3: a cited third-tenant control, every arm (the denial and any capability twin) cited. */
function citedThirdTenant(c: ThirdTenantControl<ArmId>, cite: Citation): ThirdTenantControl {
  switch (c.kind) {
    case 'peer_denied':
      return { ...c, ctrl: cite.arm(c.ctrl) }
    case 'canonical_op_denied':
      return { ...c, ctrl: cite.arm(c.ctrl), peerOwn: cite.arm(c.peerOwn) }
    default:
      return assertNever(c)
  }
}

export function premises(ps: readonly CitedPremise[], cite: Citation): readonly PremiseHandoff[] {
  return ps.map(h => {
    cite.ids([h.aOut, h.aTerminal, h.bIn, h.bProbe, ...h.restorativeWrites])
    return h
  })
}

/**
 * R3-05: an async poll's typed-state or dose effect across an authz boundary IS the authz bridge's claim (the poll only
 * carries its readback), so it never settles below the bridge. Across `intra_tenant_role` it must also discharge
 * `settleCausalAuthz` (the ledger-derived poisoning / stale-control vetoes); across `cross_tenant` it fails closed (a
 * poll cites neither the bridge's anonymous denial nor its principal_b anchor: that claim is a `CrossTenantDeltaRequest`).
 */
export function pollAuthzVeto(
  b: CitedBoundary,
  caused: CausalEffect,
  handoffs: readonly PremiseHandoff[],
  p: FactEvidenceProjection,
  cite: Citation,
  ledger: readonly CustodyArm[],
): CausalAdapterFail | null {
  if (caused.kind === 'read_disclosure') return null
  switch (b.dimension) {
    case 'authn':
      return null
    case 'cross_tenant':
      return adapterMiss(
        'causal_spec_malformed',
        'stream_wire_event',
        'authz_effect_unbridged',
        'cite_projected_arms',
      )
    case 'intra_tenant_role': {
      const [c, e] = [b.control, b.entitlement]
      // C101 M2: the projection custody judges a read disclosure only; under a polled write it has no bridge.
      if (c.kind === 'same_request_withheld' || e.kind !== 'outranked_peer_denied')
        return adapterMiss(
          'causal_spec_malformed',
          'stream_wire_event',
          'withheld_custody_unbridged',
          'cite_projected_arms',
        )
      const s = settleCausalAuthz(
        {
          dimension: 'intra_tenant_role',
          family: 'intra_tenant_rbac',
          probe: cite.arm(b.probe),
          control: bridgeControl(c, cite),
          entitlement: peerEntitlement(e, cite),
          effect: caused,
          premises: handoffs,
          ledger,
        },
        p,
      )
      return s.ok
        ? null
        : Object.freeze({ ok: false, confirmed: false, rejectCode: s.rejectCode, unsat: s.unsat })
    }
    default:
      return assertNever(b)
  }
}

/** CE-05 (QA-36471066E n2, every intra-tenant settlement): the outranking denied peer is never the owner itself. */
const SAME_PRINCIPAL = all(
  need({ kind: 'same', a: 'x', b: 'y', axis: ['principal'] }, 'principal_unbound'),
)

/** A host planted row as the request names it: a non-empty table and marker, a non-empty string or safe-integer pk. */
function plantedRowNamed(row: PlantedRow): boolean {
  const { table, plaintext, pk } = row
  if (typeof table !== 'string' || typeof plaintext !== 'string') return false
  if (table.length === 0 || plaintext.length === 0 || typeof pk !== 'object' || pk === null)
    return false
  return (
    (pk.kind === 'string' && typeof pk.value === 'string' && pk.value.length > 0) ||
    (pk.kind === 'number' && Number.isSafeInteger(pk.value))
  )
}

/**
 * R3-05: a host-planted row has no creation moment on the sealed run (its `create` is the owner's earliest served read
 * of the row), so the entity window `create..ownerBefore` misses any earlier grant. Mirroring the planted typed-state
 * delta, this vetoes any unnamed in-round poisoning exchange (an interleaved sibling hop included, `roundWindowIds`)
 * not surely after the anchor, and any unnamed run-wide one
 * (a clean client rejection aside) that may address or redirect onto the pk. The anchor's response must hold the
 * marker, and no sealed exchange outside the anchor's own principal may ever have sent it (the prober could have
 * written the value the owner reads back); an unreadable request plane fails closed.
 */
function plantedSmallDomainMiss(
  p: FactEvidenceProjection,
  anchor: CustodyArm,
  row: PlantedRow,
  run: readonly CustodyArm[],
  round: ReadonlySet<string>,
  named: ReadonlySet<string>,
): CausalAdapterFail | null {
  const family = 'small_domain_transition'
  const miss = (reason: string): CausalAdapterFail =>
    adapterMiss('causal_effect_unwitnessed', family, reason, 'cite_projected_arms')
  const held = bodyText(p, anchor, 'response')
  if (held === null || !held.includes(row.plaintext)) return miss('planted_marker_unread')
  const marker = { kind: 'string', value: row.plaintext } as const
  const inWindow = roundWindowIds(run, round)
  for (const arm of run) {
    const id = arm.fact.exchangeId
    const ctx = { arms: { x: anchor.fact.exchangeId, y: id }, groups: {} }
    if (
      armMayTouchPlantedRow(p, arm, marker) &&
      !evaluateObligationTree(SAME_PRINCIPAL, p.view, ctx).ok
    )
      return miss('planted_marker_sent_by_non_owner')
    if (named.has(id) || !poisons(p, arm) || p.view.order(anchor.ref, arm.ref) === 'before')
      continue
    if (
      inWindow.has(id) ||
      (!isCleanClientRejection(p, arm) && armMayTouchPlantedRow(p, arm, row.pk))
    )
      return miss('planted_entity_pre_anchor_poisoned')
  }
  return null
}

/**
 * QA-f79484f9e n4: the dependent child's create, unless the host surely places it before every denial of the proof. A
 * later one may be the grant that seats the prober (a membership row under `P1`), which the earlier denial never saw,
 * so it stays unnamed and the quiet windows read it like any uncited write. The older twin's creates need no check:
 * `LINKED_CUSTODY` already holds both before this child.
 */
function childCreateAfterDenial(
  p: FactEvidenceProjection,
  target: SmallDomainTarget<CustodyArm>,
  denials: readonly CustodyArm[],
): string | null {
  if (target.kind !== 'existence' || target.link === undefined) return null
  const { childCreate } = target.link
  return denials.every(denial => p.view.order(childCreate.ref, denial.ref) === 'before')
    ? null
    : childCreate.fact.exchangeId
}

const PEER_NOT_OWNER = all(
  need({ kind: 'neg_control', a: 'owner', ctrl: 'peer', dimension: 'principal' }, 'peer_is_owner'),
)

/**
 * K6: resolves a small-domain transition and judges it on `evaluateCausalProof` (`smallDomainStage`: strict order,
 * own-target owner reads, the re-read, anon + third-tenant denials, then the value layer). The write group the quiet
 * windows and control freshness read is derived from the sealed ledger (the bridge's poisoning rule), never trusted.
 * PGT5-K6: a cross-tenant request settles on the bridge's `settleCrossTenantSmallDomain` (its run-wide vetoes added).
 */
export function smallDomainTransition(
  req: SmallDomainCausalRequest,
  p: FactEvidenceProjection,
  cite: Citation,
  ledger: readonly CustodyArm[],
  handoffs: readonly PremiseHandoff[],
): CausalAdapterEvaluation {
  const e = req.effect
  const stability: string = e.stability.kind
  if (stability !== 're_read')
    return adapterMiss(
      'causal_spec_malformed',
      req.family,
      'stability_unread',
      'cite_projected_arms',
    )
  const planted = 'plantedRow' in req ? req.plantedRow : null
  if (planted !== null && !plantedRowNamed(planted))
    return adapterMiss(
      'causal_spec_malformed',
      req.family,
      'planted_row_unnamed',
      'cite_projected_arms',
    )
  // `host_planted` only from the request's host custody (a cited effect never names its own origin).
  const entityOrigin: EntityOrigin =
    planted === null ? { kind: 'served_create' } : { kind: 'host_planted', pk: planted.pk }
  const probe = cite.arm(req.probe)
  const arms = {
    create: cite.arm(e.create),
    ownerBefore: cite.arm(e.ownerBefore),
    ownerAfter: cite.arm(e.ownerAfter),
    anonControl: cite.arm(e.anonControl),
  }
  // The cited grammar's outsider is a same-request third-tenant denial; the stage discharges this control verbatim.
  const {
    outsiderControl,
    outsiderTenancy,
    outsiderPeerOwn,
    bodyKeyControl: citedKey,
    ...citedEffect
  } = e
  // DJ-BHW F1b: a cited body-key control is minted on the ONE sealed run, or the request fails closed (never dropped).
  const bodyKeyControl = citedKey === undefined ? undefined : sealBodyKeyAddressControl(p, citedKey)
  if (bodyKeyControl === null)
    return adapterMiss(
      'causal_spec_malformed',
      req.family,
      'body_address_control_unsealed',
      'cite_projected_arms',
    )
  const ctrl = cite.arm(outsiderControl)
  const outsider: ThirdTenantControl =
    outsiderPeerOwn === undefined
      ? { kind: 'peer_denied', ctrl, tenancy: outsiderTenancy }
      : {
          kind: 'canonical_op_denied',
          ctrl,
          peerOwn: cite.arm(outsiderPeerOwn),
          tenancy: outsiderTenancy,
        }
  const check = cite.arm(e.stability.arm)
  const target = mapTargetArms(e.target, id => cite.arm(id))
  const f = e.probeField
  const probeField =
    f.kind === 'calibrated_submitter' || f.kind === 'calibrated_command'
      ? mapCalibratedArms(f, cite.arm)
      : f
  // The write group the windows and control freshness read: the request's floor plus every unnamed poisoning exchange
  // (DJ-BHW F1b: a body-key control's own write is never named, so every window still reads it).
  const sealedEffect = (named: ReadonlySet<string>): SmallDomainTransitionEffect => {
    const poison = ledger.filter(a => !named.has(a.fact.exchangeId) && poisons(p, a))
    const otherWrites = [
      ...new Set([...cite.ids(e.otherWrites), ...poison.map(a => a.fact.exchangeId)]),
    ]
    const stable = { kind: 're_read', arm: check } as const
    const sealed = {
      outsider,
      target,
      probeField,
      stability: stable,
      write: probe,
      otherWrites,
      entityOrigin,
      ...(bodyKeyControl === undefined ? {} : { bodyKeyControl }),
    }
    return { ...citedEffect, ...arms, ...sealed }
  }
  const linked = targetLinkArms(target)
  const outsiderArms = crossTenantControlArms(outsider)
  const cited = [probe, check, ...Object.values(arms), ...outsiderArms, ...linked].map(
    a => a.fact.exchangeId,
  )
  if ('crossTenant' in req) {
    const custody = req.crossTenant
    const named = new Set(cited)
    const round = new Set(req.ledger.map(x => x.exchangeId))
    const settled = settleCrossTenantSmallDomain(
      {
        effect: sealedEffect(named),
        victimTenancy: custody.victimTenancy,
        premises: handoffs,
        arms: new Map(ledger.map(a => [a.fact.exchangeId, a] as const)),
        round,
        freshTenant: custody.runWide.freshTenant,
        entityTenant: custody.entityTenant,
      },
      p,
    )
    // Veto-only (never admits): on an effect-stage reject the planted-row miss names the more specific reason; an
    // earlier-stage reject (premise, spec) keeps its own reason.
    if (planted === null || (!settled.ok && settled.rejectCode !== 'causal_effect_unwitnessed'))
      return settled
    return plantedSmallDomainMiss(p, arms.create, planted, ledger, round, named) ?? settled
  }
  const control = bridgeControl(req.control, cite)
  const entitlement = peerEntitlement(req.entitlement, cite)
  const peerArms = [...visibilityDenialArms(entitlement.peer).all, entitlement.actorScopeTwinDenial]
  const c = req.control
  const controlIds =
    c.kind === 'role_denied' || c.kind === 'sibling_op_denied'
      ? [c.ctrl]
      : c.kind === 'capability_dominance'
        ? [c.dominance.served, c.dominance.denied]
        : []
  // The served dominance witness is no denial: no window holds it against a later write.
  const denialIds = c.kind === 'capability_dominance' ? [c.dominance.denied] : controlIds
  const denials = [arms.anonControl, ctrl, ...peerArms, ...denialIds.map(id => cite.arm(id))]
  const late = childCreateAfterDenial(p, target, denials)
  const named = new Set(
    [...cited, ...peerArms.map(a => a.fact.exchangeId), ...controlIds].filter(id => id !== late),
  )
  const effect = sealedEffect(named)
  const ctx = {
    arms: {
      owner: arms.create.fact.exchangeId,
      peer: visibilityDenialArms(entitlement.peer).principal.fact.exchangeId,
    },
    groups: {},
  }
  const alias = obligationGate(p, PEER_NOT_OWNER, ctx, 'causal_boundary_uncontrolled')
  if (alias !== null) return alias
  const claim = { dimension: 'intra_tenant_role', probe } as const
  return evaluateCausalProof({ claim, control, entitlement, effect, premises: handoffs }, p)
}

export function assertNever(x: never): never {
  throw new TypeError(`unknown causal proof request arm ${JSON.stringify(x)}`)
}
