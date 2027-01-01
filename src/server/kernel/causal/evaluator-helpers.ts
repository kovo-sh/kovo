/** C101-W0-HEADROOM-EXTRACT: causal proof types and pure stage helpers moved verbatim from `evaluator.ts`. */
import type { KernelConfirmedVerdict } from '../../../shared/brands.ts'
import type {
  CausalDisposition,
  ObligationNextMove,
  ObligationUnsat,
  RefutationKind,
} from '../primitives/obligation-types.ts'
import type { ActorLinkWitness, DbRowDiffRejectCode } from './db-row-diff-types.ts'
import {
  foldSealedOutcome,
  outcomeAdmits,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../support/typed-outcome.ts'
import type { DoseResponseWitness } from './count-dose.ts'
import type { CredentialStanding } from './credential-custody.ts'
import type { HostDeltaMint } from './delta-witness.ts'
import type { SmallDomainProbeIntent, SmallDomainTarget } from './transition-value.ts'
import {
  assessCreatedLocationCustody,
  assessEntityRequestCustody,
  assessPlantedEntityCustody,
  type AddressedArm,
} from './entity-request-custody.ts'
import type { SealedBodyKeyAddressControl } from './entity-slot-codec.ts'
import {
  readCodecPath,
  type CodecDocument,
  type CodecPath,
  type EntityHandle,
} from './entity-binding.ts'
import type {
  BoundaryDimension,
  Claim,
  NegControl,
  NegControlKind,
  PersonaTenancy,
  SingleDimension,
} from './neg-control.ts'
import type { CanaryCustody, ThirdTenantControl } from './cross-tenant-control.ts'
import {
  calibratedArms,
  type CalibratedCommandField,
  type CalibratedSubmitterField,
} from './calibrated-submitter-custody.ts'
import { calibratedProbeIntent } from './calibrated-probe-intent.ts'
import {
  crossTenantControlArms,
  crossTenantDenialArms,
  crossTenantWitnessArms,
} from './cross-tenant-control.ts'
import { codecDocumentOf, sealedRequestBody } from './sealed-owner-read.ts'
import { isCreditedForbidden } from './policy-toggle.ts'
import { rehomeArms } from './rehome-move.ts'
import type { PremiseHandoff } from './premise-chain.ts'
import type { VisibilityDenial } from './visibility-denial.ts'
import {
  judgeExistingEntityAnonMutation,
  type AnonMutationMiss,
  type ExistingEntityAnonMutation,
  type TwinDeleteEffect,
} from './anon-mutation-entitlement.ts'
import {
  judgeRoleWithheldEntitlement,
  type RoleWithheldEntitlement,
  type RoleWithheldMiss,
  type WithheldDisclosure,
  type WithheldProjectionPort,
  type WithheldRoleOrder,
  type WithheldTenancy,
} from './role-entitlement.ts'
import type { EffectStageMove } from './effects/event-plane-race-effect.ts'
import type { SelfControlledEffectClaim } from './effects/generated-effects-index.ts'
import type { OobBlindStageMove, OobBoundaryTier } from './effects/oob-blind-exec-effect.ts'
import {
  disclosureArms,
  type ReadDisclosureEffect,
  type ReadDisclosureRejectCode,
  type ReadDisclosureStageMove,
} from './effects/read-disclosure-effect.ts'

/** One alternation round of a typed state delta: sealed baseline read, the actor's write, sealed readback read. */
export interface TypedStateRoundArms {
  readonly mintId: string
  readonly baseline: CustodyArm
  readonly write: CustodyArm
  readonly readback: CustodyArm
}

/**
 * The bounded effect the probe caused, judged under a `CausalProofSpec` boundary (each arm sealed by the projection;
 * group members are host exchange ids). No bare "something changed" effect: an exact delta with no host entropy cannot
 * tell a 1-bit toggle (CT3) or an organic counter (CT1) from the probe's write (each carries the 128-bit host ledger).
 */
/**
 * A typed-state delta's entity custody. `served_create`: the entity is another principal's served create (the server
 * minted its handle). `host_planted`: the host DB-plant custody of principal_b's planted row (a lab plant or a DB-attested
 * seed row the scan never created over HTTP) names its primary key; the delta's `create` may then be principal_b's own
 * served read of that row, admitted only through `assessPlantedEntityCustody` when no served create binds.
 */
export type EntityOrigin =
  | { readonly kind: 'served_create' }
  | { readonly kind: 'host_planted'; readonly pk: EntityHandle }

export type CausalEffect =
  | {
      readonly kind: 'typed_state_delta'
      /** The principal_b entity's host-observed create (`host_planted`: principal_b's served read of the row). */
      readonly create: CustodyArm
      readonly entityOrigin: EntityOrigin
      readonly entityPath: CodecPath
      readonly fieldPath: CodecPath
      readonly hostMints: readonly HostDeltaMint[]
      readonly rounds: readonly TypedStateRoundArms[]
      /** Every other host-recorded write on the origin (host-declared, never model-picked). */
      readonly otherWrites: readonly string[]
      /** DJ-BHW: the sealed key control a body-keyed probe slots beside (absent: CE-01 path slot only). */
      readonly bodyKeyControl?: SealedBodyKeyAddressControl
    }
  | { readonly kind: 'count_dose'; readonly witness: DoseResponseWitness }
  /** A value another principal owns served to the probe's (exposure) read. */
  | { readonly kind: 'read_disclosure'; readonly disclosure: ReadDisclosureEffect }
/**
 * PGT-D: a sub-128-bit typed state transition (boolean, enum, small integer, nullable reference, existence) of an
 * entity another principal's served write created (or, cross-tenant only, a row the host DB-planted for principal_b:
 * `host_planted` entity custody). No host entropy separates the probe's write from an organic toggle
 * (CT3), so it confirms only under the full custody bar (`smallDomainStage`): strict host order create < ownerBefore
 * [< re-read] < probe < ownerAfter, owner reads of the probe's own REST resource (`OWN_TARGET_DELTA`; a bodyless
 * probe never binds), write-quiet from the create through ownerAfter, whole reads, and BOTH an
 * anonymous and a third-tenant denial of the probe's own request; then `evaluateSmallDomainTransition` judges values.
 */
export interface SmallDomainTransitionEffect {
  readonly kind: 'small_domain_transition'
  /** Another principal's served create, or under a `host_planted` origin principal_b's own served read of the row. */
  readonly create: CustodyArm
  /** `host_planted` only under `cross_tenant` (`originEntityCustody`; the sealer derives it, never the request). */
  readonly entityOrigin: EntityOrigin
  readonly entityPath: CodecPath
  readonly target: SmallDomainTarget<CustodyArm>
  readonly ownerBefore: CustodyArm
  /** An owner re-read of the same request strictly between `ownerBefore` and the probe (the field must not drift). */
  readonly stability:
    | { readonly kind: 'single_read' }
    | { readonly kind: 're_read'; readonly arm: CustodyArm }
  /** The probe's served write (must be the claim's probe). */
  readonly write: CustodyArm
  readonly ownerAfter: CustodyArm
  /**
   * Where a body-bearing probe carries the intended value (`none`: the probe must carry no body), or (Gap 2A W2 Move 6)
   * the owner's calibration of the action-button submitter it carries, or (CC-R3) of the REST/JSON command it sends
   * (`P_cal` / `P_cal2`, `./calibrated-submitter-custody.ts`).
   */
  readonly probeField:
    | { readonly kind: 'request_path'; readonly path: CodecPath }
    | { readonly kind: 'none' }
    | CalibratedSubmitterField<CustodyArm>
    | CalibratedCommandField<CustodyArm>
  /** A credential-free control of the probe's own request (wire-denied). */
  readonly anonControl: CustodyArm
  /**
   * A principal of another tenant than the actor and the owner, wire-denied the probe's own request: the stage
   * discharges exactly this control (`peer_denied` or `canonical_op_denied`), never a re-built one.
   */
  readonly outsider: ThirdTenantControl
  /** Every other host-recorded write on the origin (host-declared, never model-picked). */
  readonly otherWrites: readonly string[]
  /** DJ-BHW: the sealed key control a body-keyed probe slots beside (absent: CE-01 path slot only). */
  readonly bodyKeyControl?: SealedBodyKeyAddressControl
}
/** Every effect a dimension-bounded `CausalProofSpec` may carry (C101 M3: a `twin_delete` only under anon custody). */
export type DimensionBoundedEffect =
  | CausalEffect
  | SmallDomainTransitionEffect
  | TwinDeleteEffect<CustodyArm>
  /** 2B-Pre-4k: revoked grant G0's served `replay` (the probe) of the whole own-data read `ownBefore` G0 was served. */
  | {
      readonly kind: 'read_replay_post_revoke'
      readonly ownBefore: CustodyArm
      readonly replay: CustodyArm
      readonly otherWrites: readonly string[]
    }
  /** 2B-Pre-2k2: a forged-credential `probe` read re-serving a leaf of the host-issued `baseline` no `withheld` arm served. */
  | {
      readonly kind: 'baseline_private_leaf_read'
      readonly baseline: CustodyArm
      readonly probe: CustodyArm
      readonly withheld: readonly CustodyArm[]
      /** CC0405-D3: the baseline persona's registered host canary the leaf is (`null`: any private JSON leaf). */
      readonly canary: string | null
      readonly otherWrites: readonly string[]
    }
/**
 * An effect whose leaf carries its own host-minted control twin (no principal boundary to claim): a benign OOB canary
 * twin, a literal control, an other-principal control stream under audience custody, a sequential single-winner twin.
 */
export type SelfControlledCausalEffect = SelfControlledEffectClaim
/** Every effect kind the evaluator judges (bounded `CausalEffect` or `SelfControlledCausalEffect`). */
export type CausalEffectKind = (DimensionBoundedEffect | SelfControlledCausalEffect)['kind']
export type BoundedCausalEffectKind = DimensionBoundedEffect['kind']
export type SelfControlledCausalEffectKind = SelfControlledCausalEffect['kind']

/**
 * Host persona custody of one principal's role against the actor's. `outranks_actor`: the host ranks the role strictly
 * above the actor's, so it holds every grant the actor's role holds (never a model claim).
 */
export type PersonaRoleOrder = 'outranks_actor' | 'same_rank' | 'below_actor' | 'unranked'

/**
 * Host persona custody of the actor's standing on the claimed boundary, indexed by dimension (a wrong-dimension
 * custody is a `tsc` error; a cast one `entitlement_dimension_mismatch`). Only the unentitled arm of each confirms.
 */
export interface ActorEntitlementByDimension {
  readonly authn:
    | {
        readonly kind: 'credential_custody'
        /** The probe credential's claimed standing, re-derived from its sealed wire custody (`./credential-custody.ts`). */
        readonly standing: CredentialStanding<CustodyArm>
      }
    /** C101 M3: a credential-free update / delete of an existing entity (`./anon-mutation-entitlement.ts`). */
    | ExistingEntityAnonMutation<CustodyArm>
  readonly cross_tenant: {
    readonly kind: 'victim_tenancy'
    /** The principal_b arm: the effect's `create` (`typed_state_delta`; a dose `readback` is `victim_not_target_owner`). */
    readonly victim: CustodyArm
    /** principal_b's tenant relative to the actor's. */
    readonly tenancy: PersonaTenancy
    /** Whether an owner canary stands behind the claim (veto-only) or the causal kernel confirms it alone. */
    readonly canaryCustody: CanaryCustody
  }
  readonly intra_tenant_role:
    | {
        readonly kind: 'outranked_peer_denied'
        readonly victim: CustodyArm
        readonly victimTenancy: PersonaTenancy
        /** C108: the peer's typed visibility denial of the probe's target (`./visibility-denial.ts`). */
        readonly peer: VisibilityDenial
        readonly peerTenancy: PersonaTenancy
        /** The peer's role against the actor's: only a strictly higher role's denial shows the actor lacks the grant. */
        readonly peerRole: PersonaRoleOrder
        /**
         * C108 (mandatory): the actor's own wire-`403` READ of the object the probe writes. A peer denial alone never
         * confirms: per-user scope or a per-object ACL denies an outranking peer while the actor is rightly served
         * (`judgeSameTenantEntitlement`, `./visibility-entitlement.ts`).
         */
        readonly actorScopeTwinDenial: CustodyArm
      }
    /**
     * C101 M2 (2-role tenants): an outranking same-tenant principal_b is served a read disclosure's value on the exact
     * request the actor is served WITHOUT it (`same_request_withheld` control; `./role-entitlement.ts`).
     */
    | RoleWithheldEntitlement<CustodyArm>
}
export type ActorEntitlement<D extends BoundaryDimension> = ActorEntitlementByDimension[D]

/**
 * A causal proof request: the boundary claim, its dimension-matched control and actor custody, effect, premises. `E`
 * defaults to the entropy / dose / disclosure effects; a small-domain transition spec names it explicitly.
 */
export interface CausalProofSpec<
  D extends BoundaryDimension,
  E extends DimensionBoundedEffect = CausalEffect,
> {
  readonly claim: Claim<D>
  readonly control: NegControl<SingleDimension<D>>
  readonly entitlement: ActorEntitlement<SingleDimension<D>>
  readonly effect: E
  readonly premises: readonly PremiseHandoff[]
}
/** A causal proof request whose effect leaf judges its own control (no claim, dimension control or actor custody). */
export interface EffectControlledCausalProofSpec {
  readonly boundary: 'effect_controlled'
  /** The probe the leaf names (the trigger / store, the evaluated exchange, the subscription, a burst slot). */
  readonly probe: CustodyArm
  readonly effect: SelfControlledCausalEffect
  readonly premises: readonly PremiseHandoff[]
}
/** Either a dimension-bounded spec or an `effect_controlled` one (tagged by `boundary`). */
export type CausalProofRequest<D extends BoundaryDimension> =
  | CausalProofSpec<D, DimensionBoundedEffect>
  | EffectControlledCausalProofSpec

/** The stage a causal proof failed in (the reject lattice's `causal_*` codes, `reject-codes/causal-proof.ts`). */
export type CausalRejectCode =
  | 'causal_spec_malformed'
  | 'causal_boundary_uncontrolled'
  | 'causal_effect_unwitnessed'
  | 'causal_premise_unmet'

/** The stage-level re-witness move of a miss no obligation leaf reports (one per stage; disjoint from the IR's). */
export interface CausalStageMoveByCode {
  readonly causal_spec_malformed: 'cite_projected_arms'
  readonly causal_boundary_uncontrolled: 'witness_dimension_control'
  readonly causal_effect_unwitnessed: 'redraw_host_entropy'
  readonly causal_premise_unmet: 'reobserve_premise'
}
export type CausalNextMove = ObligationNextMove | CausalStageMoveByCode[CausalRejectCode]

/** A primitive's own fail-closed miss that is not an obligation leaf (a ledger, custody or arm-identity reject). */
export interface CausalPrimitiveMiss<C extends CausalRejectCode = CausalRejectCode> {
  readonly ok: false
  readonly kind: 'primitive'
  readonly primitive:
    | 'spec'
    | 'neg_control'
    | 'actor_entitlement'
    | 'typed_state_delta'
    | 'small_domain_transition'
    | 'twin_delete'
    | 'count_dose'
    | 'read_disclosure'
    | 'read_replay_post_revoke'
    | 'baseline_private_leaf_read'
    | 'oob_callback'
    | 'blind_exec'
    | 'event_plane'
    | 'mixed_op_race'
    | 'browser_sink'
    | 'exported_artifact_read'
    | 'premise_chain'
  readonly reason: string
  readonly nextMove: CausalStageMoveByCode[C]
  /** Only on `db_row_diff_actor_linked`: the cells that link the judged row to the actor. */
  readonly actorLink?: ActorLinkWitness
}
/** Why a stage failed: the obligation IR's typed UNSAT (its own injective `nextMove`), or a primitive miss. */
export type CausalUnsat = ObligationUnsat<string> | CausalPrimitiveMiss

/** A discharge's evidence, tagged by `effect` (a bounded effect names its dimension and control). */
export type CausalProofEvidence =
  | {
      readonly dimension: BoundaryDimension
      readonly control: NegControlKind
      readonly effect: BoundedCausalEffectKind
      /** Host entropy the effect carried (ledger bits, dose draw bits, secret bits; `0`: projection differential). */
      readonly entropyBits: number
      readonly premises: readonly PremiseHandoff['kind'][]
    }
  | (SelfControlledDischarge & { readonly premises: readonly PremiseHandoff['kind'][] })

/**
 * A self-controlled leaf's discharge, tagged by `effect`: host canary / challenge bits (`0`: a race, whose witness is
 * the sequential twin, not entropy); an `oob_callback` leaf also carries the K4 tier it derived from sealed broker
 * receipts (required: every `oob_callback` discharge derives one).
 */
export type SelfControlledDischarge =
  | {
      readonly effect: Exclude<SelfControlledCausalEffectKind, 'oob_callback'>
      readonly entropyBits: number
    }
  | {
      readonly effect: 'oob_callback'
      readonly entropyBits: number
      readonly oobBoundaryTier: OobBoundaryTier
    }
/** The confirmed verdict core (structurally the SPI `Verdict`); only the kernel facade mints its witness. */
export interface CausalProofVerdict {
  readonly confirmed: true
  readonly reason: 'causal_proof_confirmed'
}
export type CausalProofFail = {
  readonly ok: false
  readonly confirmed: false
  readonly rejectCode: CausalRejectCode
  readonly unsat: CausalUnsat
}
/** The evaluator's pure discharge: a confirmed verdict core (not yet witnessed) or the stage's typed UNSAT. */
export type CausalProofEvaluation =
  | {
      readonly ok: true
      readonly confirmed: true
      readonly verdict: CausalProofVerdict
      readonly evidence: CausalProofEvidence
    }
  | CausalProofFail
/** `kernel.evaluateCausalProof`'s result: the facade mints the `KernelConfirmedVerdict` witness of a discharge. */
export type CausalProofResult =
  | (Omit<Extract<CausalProofEvaluation, { readonly ok: true }>, 'verdict'> & {
      readonly verdict: KernelConfirmedVerdict<CausalProofVerdict>
    })
  | CausalProofFail
export function assertNeverEffect(effect: never): never {
  throw new TypeError(`unknown causal effect ${JSON.stringify(effect)}`)
}
function assertNeverControl(c: never): never {
  throw new TypeError(`unknown negative control ${JSON.stringify(c)}`)
}
export function assertNeverEntitlement(e: never): never {
  throw new TypeError(`unknown actor entitlement ${JSON.stringify(e)}`)
}

/** DJ-BHW: the probe as an addressed request, beside its sealed body-key control when the effect carries one. */
export const addressedProbe = (
  probe: CustodyArm,
  control: SealedBodyKeyAddressControl | undefined,
): AddressedArm => (control === undefined ? probe : { probe, control })

/**
 * The victim entity's request custody: another principal's server-minted create, else (a `host_planted` origin only)
 * the host DB custody of the victim's planted row through the victim's own planted-row read
 * (`assessPlantedEntityCustody`). A served create always judges first, so a planted origin never weakens a create that
 * binds. Shared by the typed-state delta and the small-domain transition; only the small-domain transition passes a
 * `createdLocationAnchor` (its owner baseline read), which binds a `303` PRG create (`assessCreatedLocationCustody`).
 * `document`: where the handle was read (the create's response, or the anchor's).
 */
export function originEntityCustody(
  p: FactEvidenceProjection,
  create: CustodyArm,
  origin: EntityOrigin,
  entityPath: CodecPath,
  addressed: readonly AddressedArm[],
  createdLocationAnchor: CustodyArm | null,
):
  | { readonly slotted: boolean; readonly document: CodecDocument }
  | 'entity_not_server_minted'
  | 'planted_entity_unbound' {
  const doc = codecDocumentOf(p, create)
  const served = assessEntityRequestCustody(p, create, doc, entityPath, addressed)
  if (served.kind === 'minted') return { slotted: served.slotted, document: doc }
  if (createdLocationAnchor !== null && origin.kind === 'served_create') {
    const anchorDoc = codecDocumentOf(p, createdLocationAnchor)
    const prg = assessCreatedLocationCustody(
      p,
      create,
      createdLocationAnchor,
      anchorDoc,
      entityPath,
      addressed,
    )
    if (prg.kind === 'minted') return { slotted: prg.slotted, document: anchorDoc }
  }
  switch (origin.kind) {
    case 'served_create':
      return 'entity_not_server_minted'
    case 'host_planted': {
      const planted = assessPlantedEntityCustody(p, create, doc, entityPath, origin.pk, addressed)
      return planted.kind === 'planted'
        ? { slotted: planted.slotted, document: doc }
        : 'planted_entity_unbound'
    }
    default: {
      const unreachable: never = origin
      throw new TypeError(`unknown entity origin ${JSON.stringify(unreachable)}`)
    }
  }
}

/** A control's served capability witnesses (`canonical_op_denied`'s peer twin): ordered, never write-quiet. */
export function controlWitnessArms(control: NegControl<BoundaryDimension>): readonly CustodyArm[] {
  return control.kind === 'canonical_op_denied' ? crossTenantWitnessArms(control) : []
}

/** The denied arms a control cites (a policy toggle quiets its own enforcement bracket through the probe). */
export function controlArms(control: NegControl<BoundaryDimension>): readonly CustodyArm[] {
  switch (control.kind) {
    case 'anon_denied':
    case 'role_denied':
    case 'sibling_op_denied':
      return [control.ctrl]
    case 'peer_denied':
    case 'canonical_op_denied':
      return crossTenantDenialArms(control)
    case 'anon_read_denied':
      return [control.anonRead, control.outsiderRead]
    case 'same_request_withheld':
      return [control.served, control.withheld]
    case 'capability_dominance':
      return control.dominance.kind === 'wire_witnessed'
        ? [control.dominance.served, control.dominance.denied]
        : []
    case 'policy_toggle_diff':
      return []
    default:
      return assertNeverControl(control)
  }
}

/**
 * The effect arm whose principal is the victim: the created entity's creator, the dose's observer, the secret's
 * planter, or the first disclosed entity's privileged reader.
 */
export function victimArm(effect: DimensionBoundedEffect): CustodyArm {
  switch (effect.kind) {
    case 'typed_state_delta':
    case 'small_domain_transition':
    case 'twin_delete':
      return effect.create
    case 'count_dose':
      return effect.witness.readback
    case 'read_replay_post_revoke':
      return effect.ownBefore
    case 'baseline_private_leaf_read':
      return effect.baseline
    case 'read_disclosure':
      return effect.disclosure.kind === 'secret_mint'
        ? effect.disclosure.plant
        : effect.disclosure.targets[0].privileged
    default:
      return assertNeverEffect(effect)
  }
}

/**
 * The writes a denied arm must be quiet against: the effect's host-declared other writes on the origin, plus the
 * victim entity's own create (R3-05: a denial recorded before the entity exists is a pre-create miss, never authz).
 */
export function controlQuietWrites(effect: DimensionBoundedEffect): readonly string[] {
  switch (effect.kind) {
    case 'typed_state_delta':
    case 'small_domain_transition':
    case 'twin_delete':
      return [...effect.otherWrites, effect.create.fact.exchangeId]
    case 'count_dose':
      return effect.witness.otherWrites
    case 'read_replay_post_revoke':
    case 'baseline_private_leaf_read':
      return effect.otherWrites
    case 'read_disclosure':
      // R3-05: a denial recorded before the secret was planted is a pre-plant miss, never authz.
      return effect.disclosure.kind === 'secret_mint'
        ? [...effect.disclosure.otherWrites, effect.disclosure.plant.fact.exchangeId]
        : effect.disclosure.otherWrites
    default:
      return assertNeverEffect(effect)
  }
}

/**
 * Whether the victim arm owns the effect's target, so `victim_tenancy` puts the actor across a tenant line: the
 * delta's server-minted create, the secret's plant. A `projection_differential` has no victim write: a privileged
 * reader need not own the entity it reads, and a wire denial of the viewer's canonical read never attests which tenant
 * owns the entity (a pre-run grantee is denied the owner route yet entitled through a grantee route): never (R3-05).
 */
export function victimOwnsTarget(effect: DimensionBoundedEffect): boolean {
  switch (effect.kind) {
    case 'typed_state_delta':
    case 'small_domain_transition':
    case 'twin_delete':
      return true
    case 'count_dose':
    case 'read_replay_post_revoke':
    case 'baseline_private_leaf_read':
      return false
    case 'read_disclosure':
      return effect.disclosure.kind === 'secret_mint'
    default:
      return assertNeverEffect(effect)
  }
}

/** Every projection arm the bounded effect cites (each must be minted by this projection). */
export function effectArms(effect: DimensionBoundedEffect): readonly CustodyArm[] {
  switch (effect.kind) {
    case 'typed_state_delta':
      return [effect.create, ...effect.rounds.flatMap(r => [r.baseline, r.write, r.readback])]
    case 'small_domain_transition': {
      const e = effect
      const check = e.stability.kind === 're_read' ? [e.stability.arm] : []
      const link = e.target.kind === 'existence' ? e.target.link : undefined
      const linked = link === undefined ? [] : [link.childCreate, ...Object.values(link.twin)]
      const rehomed = e.target.kind === 'rehome' ? rehomeArms(e.target.move) : []
      const f = e.probeField
      return [
        ...(f.kind === 'calibrated_submitter' || f.kind === 'calibrated_command'
          ? calibratedArms(f)
          : []),
        e.create,
        e.ownerBefore,
        ...check,
        e.write,
        e.ownerAfter,
        e.anonControl,
        ...crossTenantControlArms(e.outsider),
        ...linked,
        ...rehomed,
      ]
    }
    case 'twin_delete': {
      const e = effect
      return [e.create, e.ownerBefore, e.write, e.ownerAfter, e.twinCreate, e.twinAfter]
    }
    case 'count_dose':
      return [effect.witness.baseline, effect.witness.readback]
    case 'read_replay_post_revoke':
      return [effect.ownBefore, effect.replay]
    case 'baseline_private_leaf_read':
      return [effect.baseline, effect.probe, ...effect.withheld]
    case 'read_disclosure':
      return disclosureArms(effect.disclosure)
    default:
      return assertNeverEffect(effect)
  }
}

export function namesProbe(effect: DimensionBoundedEffect, probeId: string): boolean {
  switch (effect.kind) {
    case 'typed_state_delta':
      return effect.rounds.some(r => r.write.fact.exchangeId === probeId)
    case 'small_domain_transition':
    case 'twin_delete':
      return effect.write.fact.exchangeId === probeId
    case 'count_dose':
      return effect.witness.doses.includes(probeId)
    case 'read_replay_post_revoke':
      return effect.replay.fact.exchangeId === probeId
    case 'baseline_private_leaf_read':
      return effect.probe.fact.exchangeId === probeId
    case 'read_disclosure': {
      const d = effect.disclosure
      return d.kind === 'secret_mint'
        ? d.exposure.fact.exchangeId === probeId
        : d.targets.some(t => t.exposure.fact.exchangeId === probeId)
    }
    default:
      return assertNeverEffect(effect)
  }
}

/**
 * The self-controlled leaf names the cited sealed probe: the OOB store (stored) or trigger (direct), the evaluated
 * exchange, the subscription (its stream is the probe exchange, subscribed to its own target), a slot, a page load.
 */
export function leafNamesProbe(effect: SelfControlledCausalEffect, probe: CustodyArm): boolean {
  const probeId = probe.fact.exchangeId
  switch (effect.kind) {
    case 'oob_callback': {
      const a = effect.input.arms
      return (a.kind === 'direct_trigger' ? a.trigger : a.write).exchangeId === probeId
    }
    case 'blind_exec':
      return effect.input.probe.exchange.exchangeId === probeId
    case 'event_plane':
      return (
        effect.input.probe.streamId === probeId &&
        effect.input.probe.target === probe.fact.pathAndQuery
      )
    case 'mixed_op_race':
      return effect.input.invariant.burst.slots.some(slot => slot.id === probeId)
    case 'browser_sink':
      return effect.input.custody?.probe?.frameLoad === probeId
    case 'exported_artifact_read':
      return effect.input.probe === probeId
    default:
      return assertNeverEffect(effect)
  }
}

/** One persona's identical request: the round's baseline / readback (and a later re-read of it) axes. */
export const ROUND_REQUEST = ['origin', 'object', 'operation', 'principal', 'requestPlane'] as const

/**
 * The probe's sealed request body as intent: absent / empty is bodyless; any other body binds a declared path, read
 * through the codec its single sealed `content-type` names (an unobserved, repeated or unreadable form media type
 * binds nothing), or an owner-calibrated body (`./calibrated-probe-intent.ts`): a Gap 2A W2 Move 6 form submitter, or a
 * CC-R3 `P_cal` / `P_cal2` REST/JSON command (bodyless or JSON) judged against the owner's two identical commands.
 */
export function probeIntent(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  e: Pick<SmallDomainTransitionEffect, 'create' | 'probeField'>,
): SmallDomainProbeIntent {
  const [body, field] = [sealedRequestBody(p, probe), e.probeField]
  if (field.kind === 'calibrated_command') return calibratedProbeIntent(p, body, e.create, field)
  if (body.kind === 'bodyless') return body
  if (body.kind === 'unread' || body.codec === null || field.kind === 'none')
    return { kind: 'body_unbound' }
  if (field.kind === 'request_path')
    return { kind: 'body_text', codec: body.codec, text: body.text, path: field.path }
  return calibratedProbeIntent(p, body, e.create, field)
}

/** The sealed readings `./role-entitlement.ts` judges, built on this projection (its structural port). */
function withheldPort(p: FactEvidenceProjection): WithheldProjectionPort<CustodyArm> {
  const body = (arm: CustodyArm, plane: 'request' | 'response') => {
    const raw = p.view.rawBodyText(arm.ref, plane)
    if (!('kind' in raw)) return { kind: 'text', text: p.view.read(raw) } as const
    return raw.suffix === 'envelope_absent'
      ? ({ kind: 'absent' } as const)
      : ({ kind: 'unobserved' } as const)
  }
  return {
    view: p.view,
    creditedForbidden: arm => isCreditedForbidden(p, arm),
    substantiveSuccess: arm => {
      const o = foldSealedOutcome(p.view, arm.ref)
      return o.kind === 'ok' && o.payload === 'substantive' && outcomeAdmits(o, 'ok', 'credit')
    },
    document: arm => codecDocumentOf(p, arm),
    responseText: arm => {
      const b = body(arm, 'response')
      return b.kind === 'text' ? b : { kind: 'unobserved' }
    },
    requestPlanes: arm => {
      const b = body(arm, 'request')
      if (b.kind === 'unobserved') return b
      const head = [arm.fact.pathAndQuery, ...Object.values(arm.fact.requestHeaders)]
      return { kind: 'planes', texts: b.kind === 'text' ? [...head, b.text] : head }
    },
    requestBytes: arm => {
      const [pairs, b] = [p.view.queryPairs(arm.ref), body(arm, 'request')]
      if (!pairs.ok || b.kind === 'unobserved') return { kind: 'unobserved' }
      return {
        kind: 'bytes',
        key: JSON.stringify([pairs.value, b.kind === 'text' ? b.text : null]),
      }
    },
  }
}

/** The read disclosure's value-bearing half: the host secret, or every privileged / canonical-read pair. */
function withheldDisclosure(d: ReadDisclosureEffect): WithheldDisclosure<CustodyArm> {
  switch (d.kind) {
    case 'secret_mint':
      return { kind: 'secret_mint', secret: d.mint.value, plant: d.plant, exposure: d.exposure }
    case 'projection_differential':
      return {
        kind: 'projection_differential',
        entityPath: d.privilegedSite.entityPath,
        fieldPath: d.privilegedSite.fieldPath,
        pairs: d.targets.map(t => ({
          served: t.privileged,
          withheld: t.lowBefore,
          exposure: t.exposure,
        })),
      }
    default:
      return assertNeverEffect(d)
  }
}

/**
 * C101 M2: judges a `role_withheld_projection` entitlement (its victim already bound to the effect's victim arm): only a
 * `same_request_withheld` control over a `read_disclosure` effect carries the projection it reads.
 */
export function roleWithheldMiss(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  entitlement: RoleWithheldEntitlement<CustodyArm>,
  control: NegControl<BoundaryDimension>,
  effect: DimensionBoundedEffect,
): RoleWithheldMiss | null {
  if (control.kind !== 'same_request_withheld')
    return { kind: 'primitive', reason: 'withheld_control_missing' }
  if (effect.kind !== 'read_disclosure')
    return { kind: 'primitive', reason: 'withheld_effect_not_disclosure' }
  return judgeRoleWithheldEntitlement(withheldPort(p), {
    probe,
    entitlement,
    control,
    disclosure: withheldDisclosure(effect.disclosure),
    otherWrites: controlQuietWrites(effect),
  })
}

/**
 * C101 M3: judges an `existing_entity_anon_mutation` entitlement (rules a-c of `./anon-mutation-entitlement.ts`) on the
 * owner's canonical read of its effect: a typed delta's first baseline (`update`) or a twin delete's `ownerBefore`.
 */
export function anonMutationMiss(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  entitlement: ExistingEntityAnonMutation<CustodyArm>,
  control: NegControl<BoundaryDimension>,
  effect: DimensionBoundedEffect,
): AnonMutationMiss | null {
  const ctrl = control.kind === 'anon_read_denied' ? control : null
  const handle = (create: CustodyArm, path: CodecPath): readonly string[] => {
    const doc = codecDocumentOf(p, create)
    const read = doc.kind === 'json' ? readCodecPath(doc, path) : null
    return read?.ok && (read.leaf.kind === 'string' || read.leaf.kind === 'number')
      ? [String(read.leaf.value)]
      : []
  }
  switch (effect.kind) {
    case 'typed_state_delta': {
      const first = effect.rounds[0]
      if (first === undefined) return { kind: 'primitive', reason: 'entity_not_server_minted' }
      const mints = effect.hostMints.flatMap(m => ('value' in m ? [String(m.value)] : []))
      return judgeExistingEntityAnonMutation(p, probe, entitlement, ctrl, {
        mutation: 'update',
        create: effect.create,
        entityPath: effect.entityPath,
        ownerRead: first.baseline,
        exempt: [...handle(effect.create, effect.entityPath), ...mints],
      })
    }
    case 'twin_delete':
      return judgeExistingEntityAnonMutation(p, probe, entitlement, ctrl, {
        mutation: 'delete',
        create: effect.create,
        entityPath: effect.entityPath,
        ownerRead: effect.ownerBefore,
        exempt: handle(effect.create, effect.entityPath),
      })
    case 'small_domain_transition':
    case 'count_dose':
    case 'read_disclosure':
    case 'read_replay_post_revoke':
    case 'baseline_private_leaf_read':
      return { kind: 'primitive', reason: 'probe_method_not_entity_mutation' }
    default:
      return assertNeverEffect(effect)
  }
}

/** P2-2A2: every closed reject a causal proof fails with (the evaluator's stage codes and the DB row-diff stage's). */
export type DispositionCode = CausalRejectCode | DbRowDiffRejectCode
/** P2-2A2: the codes a positive host fact refutes (`RefutationKind`); a refutation is opt-in, every other an open goal. */
type RefutationByCode = { readonly db_row_diff_row_owned_by_actor: 'actor_holds_target' }
/** P2-2A2: the total derived `CausalDisposition` of every `DispositionCode` (never a verdict input). */
export type CausalDispositionByCode = {
  readonly [C in DispositionCode]: C extends keyof RefutationByCode ? 'refuted' : 'open_goal'
}

/*
 * Compile-time pins: the stage moves are injective and disjoint from the obligation IR's cause moves, so every
 * `unsat.nextMove` names exactly one re-witness action; the `ObligationDeltaChurn` arms stay the IR's (no regex arm).
 */
type Injective<M> = {
  [K in keyof M]: M[K] extends M[Exclude<keyof M, K>] ? false : true
}[keyof M] extends true
  ? true
  : false
type Exact<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false
type PinTrue<T extends true> = T
type CausalNextMovePins = [
  PinTrue<Injective<CausalStageMoveByCode>>,
  PinTrue<Exact<CausalStageMoveByCode[CausalRejectCode] & ObligationNextMove, never>>,
  PinTrue<Exact<keyof CausalStageMoveByCode, CausalRejectCode>>,
  // Each effect leaf declares its stage moves locally (no file cycle); they are exactly the evaluator's on its codes.
  PinTrue<Exact<ReadDisclosureStageMove, Pick<CausalStageMoveByCode, ReadDisclosureRejectCode>>>,
  PinTrue<Exact<OobBlindStageMove, Omit<CausalStageMoveByCode, 'causal_premise_unmet'>>>,
  PinTrue<Exact<EffectStageMove, Omit<CausalStageMoveByCode, 'causal_premise_unmet'>>>,
  // The role-entitlement leaf declares its custody literals locally (no file cycle); they are exactly the evaluator's.
  PinTrue<Exact<WithheldRoleOrder, PersonaRoleOrder>>,
  PinTrue<Exact<WithheldTenancy, PersonaTenancy>>,
]
/** P2-2A2 pins: refutations name real codes and use every `RefutationKind`; the map is a total record. */
type CausalDispositionPins = [
  PinTrue<Exact<keyof RefutationByCode & DispositionCode, keyof RefutationByCode>>,
  PinTrue<Exact<RefutationByCode[keyof RefutationByCode], RefutationKind>>,
  PinTrue<
    CausalDispositionByCode extends Record<DispositionCode, CausalDisposition> ? true : false
  >,
]
