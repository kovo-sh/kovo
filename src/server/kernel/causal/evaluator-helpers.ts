/** C101-W0-HEADROOM-EXTRACT: causal proof types and pure stage helpers moved verbatim from `evaluator.ts`. */
import type { KernelConfirmedVerdict } from '../../../shared/brands.ts'
import type { ObligationNextMove, ObligationUnsat } from '../primitives/obligation-types.ts'
import {
  foldSealedOutcome,
  outcomeAdmits,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../support/typed-outcome.ts'
import type { DoseResponseWitness } from './count-dose.ts'
import type { CredentialStanding } from './credential-custody.ts'
import type {
  HostDeltaMint,
  SmallDomainOwnerRead,
  SmallDomainProbeIntent,
  SmallDomainTarget,
} from './delta-witness.ts'
import type { ProbeSubmission } from './small-domain-diff.ts'
import { all, evaluateObligationTree, need } from '../primitives/obligation-core.ts'
import {
  assessCreatedLocationCustody,
  assessEntityRequestCustody,
  assessPlantedEntityCustody,
} from './entity-request-custody.ts'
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
import { probeBodyCodecOf } from './form-request-body.ts'
import { crossTenantControlArms } from './cross-tenant-control.ts'
import { decodeHtmlFormDocument } from './html-form-document.ts'
import { isCreditedForbidden } from './policy-toggle.ts'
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
import type { OobBlindStageMove } from './effects/oob-blind-exec-effect.ts'
import type {
  ReadDisclosureEffect,
  ReadDisclosureRejectCode,
  ReadDisclosureStageMove,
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
 * group members are host exchange ids). There is
 * deliberately no bare "something changed" effect: an exact delta with no host entropy cannot tell a 1-bit toggle
 * (CT3) or an organic counter (CT1) from the probe's write, so every delta carries the 128-bit host-randomized ledger.
 */
/**
 * A typed-state delta's entity custody. `served_create`: the entity is another principal's served create (the server
 * minted its handle). `host_planted`: the host DB-plant custody of the victim's planted row (a lab plant or a DB-attested
 * seed row the scan never created over HTTP) names its primary key; the delta's `create` may then be the victim's own
 * served read of that row, admitted only through `assessPlantedEntityCustody` when no served create binds.
 */
export type EntityOrigin =
  | { readonly kind: 'served_create' }
  | { readonly kind: 'host_planted'; readonly pk: EntityHandle }

export type CausalEffect =
  | {
      readonly kind: 'typed_state_delta'
      /**
       * The host-observed create response of the victim entity (another principal's create), or under a
       * `host_planted` origin the victim's own served read of the planted row.
       */
      readonly create: CustodyArm
      readonly entityOrigin: EntityOrigin
      readonly entityPath: CodecPath
      readonly fieldPath: CodecPath
      readonly hostMints: readonly HostDeltaMint[]
      readonly rounds: readonly TypedStateRoundArms[]
      /** Every other host-recorded write on the origin (host-declared, never model-picked). */
      readonly otherWrites: readonly string[]
    }
  | { readonly kind: 'count_dose'; readonly witness: DoseResponseWitness }
  /** A value another principal owns served to the probe's (exposure) read. */
  | { readonly kind: 'read_disclosure'; readonly disclosure: ReadDisclosureEffect }
/**
 * PGT-D: a sub-128-bit typed state transition (boolean, enum, small integer, nullable reference, existence) of an
 * entity another principal's served write created (or, cross-tenant only, a row the host DB-planted for the victim:
 * `host_planted` entity custody). No host entropy separates the probe's write from an organic toggle
 * (CT3), so it confirms only under the full custody bar (`smallDomainStage`): strict host order create < ownerBefore
 * [< re-read] < probe < ownerAfter, owner reads of the probe's own REST resource (`OWN_TARGET_DELTA`; a bodyless
 * probe never binds), write-quiet from the create through ownerAfter, whole reads, and BOTH an
 * anonymous and a third-tenant denial of the probe's own request; then `evaluateSmallDomainTransition` judges values.
 */
export interface SmallDomainTransitionEffect {
  readonly kind: 'small_domain_transition'
  /** Another principal's served create, or under a `host_planted` origin the victim's own served read of the row. */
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
  /** Where a body-bearing probe carries the intended value (`none`: the probe must carry no body). */
  readonly probeField:
    | { readonly kind: 'request_path'; readonly path: CodecPath }
    | { readonly kind: 'none' }
  /** A credential-free control of the probe's own request (wire-denied). */
  readonly anonControl: CustodyArm
  /** A principal of another tenant than the actor and the owner, wire-denied the probe's own request. */
  readonly outsiderControl: CustodyArm
  readonly outsiderTenancy: PersonaTenancy
  /** Every other host-recorded write on the origin (host-declared, never model-picked). */
  readonly otherWrites: readonly string[]
}
/** Every effect a dimension-bounded `CausalProofSpec` may carry (C101 M3: a `twin_delete` only under anon custody). */
export type DimensionBoundedEffect =
  | CausalEffect
  | SmallDomainTransitionEffect
  | TwinDeleteEffect<CustodyArm>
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
    /** The victim arm: the effect's `create` (`typed_state_delta`; a dose `readback` is `victim_not_target_owner`). */
    readonly victim: CustodyArm
    /** The victim principal's tenant relative to the actor's. */
    readonly tenancy: PersonaTenancy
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
     * C101 M2 (2-role tenants): an outranking same-tenant victim is served a read disclosure's value on the exact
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
    | 'oob_callback'
    | 'blind_exec'
    | 'event_plane'
    | 'mixed_op_race'
    | 'premise_chain'
  readonly reason: string
  readonly nextMove: CausalStageMoveByCode[C]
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
  | {
      readonly effect: SelfControlledCausalEffectKind
      /** Host canary / challenge bits (`0`: a race, whose witness is the sequential twin, not entropy). */
      readonly entropyBits: number
      readonly premises: readonly PremiseHandoff['kind'][]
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

/** The single sealed `content-type` of one plane (`''`: none sent; `null`: unobserved or repeated). */
function sealedContentType(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  plane: 'request' | 'response',
): string | null {
  const values = p.view.wireHeaders(arm.ref, plane, 'content-type')
  if ('kind' in values || values.length > 1) return null
  const [only] = values
  return only === undefined ? '' : p.view.read(only)
}

/**
 * The arm's complete raw-wire response as a positional codec document: its JSON tree, or (a single sealed `text/html`
 * content type and a non-JSON body) the page's named form controls (`./html-form-document.ts`, fail closed to
 * `html_document`). Anything else is `unobserved`.
 */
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
  addressed: readonly CustodyArm[],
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

export function codecDocumentOf(p: FactEvidenceProjection, arm: CustodyArm): CodecDocument {
  const walked = p.view.walkPayload(arm.ref, 'response', '')
  if (walked.kind === 'unwalked' && walked.fact.kind === 'contradicted')
    return { kind: 'unobserved' }
  if (p.view.envelope(arm.ref).kind !== 'complete') return { kind: 'unobserved' }
  const json = p.view.responseJson(arm.ref)
  if (!('kind' in json)) return { kind: 'json', root: p.view.read(json) }
  const contentType = sealedContentType(p, arm, 'response')
  const essence = contentType?.split(';')[0]?.trim().toLowerCase()
  const text = p.view.rawBodyText(arm.ref, 'response')
  if (essence !== 'text/html' || 'kind' in text) return { kind: 'unobserved' }
  return decodeHtmlFormDocument(p.view.read(text))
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
    case 'scope_partition':
      return crossTenantControlArms(control)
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
    case 'read_disclosure':
      // R3-05: a denial recorded before the secret was planted is a pre-plant miss, never authz.
      return effect.disclosure.kind === 'secret_mint'
        ? [...effect.disclosure.otherWrites, effect.disclosure.plant.fact.exchangeId]
        : effect.disclosure.otherWrites
    default:
      return assertNeverEffect(effect)
  }
}

export function victimOwnsTarget(effect: DimensionBoundedEffect): boolean {
  switch (effect.kind) {
    case 'typed_state_delta':
    case 'small_domain_transition':
    case 'twin_delete':
      return true
    case 'count_dose':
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
      return [
        e.create,
        e.ownerBefore,
        ...check,
        e.write,
        e.ownerAfter,
        e.anonControl,
        e.outsiderControl,
        ...linked,
      ]
    }
    case 'twin_delete': {
      const e = effect
      return [e.create, e.ownerBefore, e.write, e.ownerAfter, e.twinCreate, e.twinAfter]
    }
    case 'count_dose':
      return [effect.witness.baseline, effect.witness.readback]
    case 'read_disclosure': {
      const d = effect.disclosure
      return d.kind === 'secret_mint'
        ? [d.plant, d.lowBefore, d.exposure, d.anonControl]
        : d.targets.flatMap(t => [t.privileged, t.lowBefore, t.exposure, t.anonControl])
    }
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
 * exchange, the subscription (its stream is the probe exchange, subscribed to the probe's own target), a burst slot.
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
    default:
      return assertNeverEffect(effect)
  }
}

/**
 * A sealed owner read: a served whole JSON document or decidable HTML form page (Gap 2A W1: its forms bind the probe
 * only through `./small-domain-diff.ts`), a wire-credited `404`, or neither (truncated, duplicate key, ...).
 */
export function ownerRead(p: FactEvidenceProjection, arm: CustodyArm): SmallDomainOwnerRead {
  const o = foldSealedOutcome(p.view, arm.ref)
  if (o.kind === 'ok' && o.payload === 'substantive') {
    const document = codecDocumentOf(p, arm)
    return document.kind === 'json' || document.kind === 'html_form'
      ? { kind: 'served', url: arm.fact.pathAndQuery, document }
      : { kind: 'unsettled' }
  }
  return outcomeAdmits(o, 'not_found', 'credit') ? { kind: 'absent' } : { kind: 'unsettled' }
}

/**
 * Gap 2A W1: the probe's request line (origin, method, target, headers; its body binds only through `probeIntent`) and
 * its attested actor identity (`canonicalActor`; anonymous: none).
 */
export function probeSubmission(probe: CustodyArm): ProbeSubmission {
  const actor = probe.fact.isAnonymous ? null : probe.fact.canonicalActor
  const { origin, method, pathAndQuery, requestHeaders } = probe.fact
  return Object.freeze({
    origin,
    method: method.trim().toUpperCase(),
    pathAndQuery,
    requestHeaders,
    actorIds: Object.freeze(actor === null ? [] : [actor]),
  })
}

/** One persona's identical request: the round's baseline / readback (and a later re-read of it) axes. */
export const ROUND_REQUEST = ['origin', 'object', 'operation', 'principal', 'requestPlane'] as const

const POST_READ = all(
  need({ kind: 'before', a: 'readback', b: 'later' }, 'unbound'),
  need({ kind: 'same', a: 'readback', b: 'later', axis: ROUND_REQUEST }, 'unbound'),
)

/**
 * Gap 2A W1 (`after === after'`): every sealed read of the readback's exact request (origin, object, operation,
 * principal, header plane) strictly after it in host order, folded like the readback (veto only: none is required).
 */
export function postOwnerReads(
  p: FactEvidenceProjection,
  readback: CustodyArm,
): readonly SmallDomainOwnerRead[] {
  const later = p.facts.flatMap(fact => {
    const arm = p.arm(fact)
    if (arm === null || arm === readback) return []
    const arms = { readback: readback.fact.exchangeId, later: fact.exchangeId }
    return evaluateObligationTree(POST_READ, p.view, { arms, groups: {} }).ok ? [arm] : []
  })
  return later.map(arm => ownerRead(p, arm))
}

/**
 * The probe is a decoded write (a repeated key is contradicted). Its served substantive `2xx` is already credited by
 * the boundary stage's `dischargeNegControl` (a `204` or `3xx` write never discharges a control, so never confirms).
 */
export function decodedWrite(p: FactEvidenceProjection, probe: CustodyArm): boolean {
  const op = p.view.decodedOperation(probe.ref)
  return op.ok && !op.value.isReadOperation
}

/**
 * The probe's sealed request body as intent: absent / empty is bodyless; any other body binds a declared path, read
 * through the codec its single sealed `content-type` names (an unobserved, repeated or unreadable form media type
 * binds nothing).
 */
export function probeIntent(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  field: SmallDomainTransitionEffect['probeField'],
): SmallDomainProbeIntent {
  const body = p.view.rawBodyText(probe.ref, 'request')
  if ('kind' in body)
    return body.suffix === 'envelope_absent' ? { kind: 'bodyless' } : { kind: 'body_unbound' }
  const text = p.view.read(body)
  if (text.length === 0) return { kind: 'bodyless' }
  const contentType = sealedContentType(p, probe, 'request')
  const codec = contentType === null ? null : probeBodyCodecOf(contentType)
  return field.kind === 'none' || codec === null
    ? { kind: 'body_unbound' }
    : { kind: 'body_text', codec, text, path: field.path }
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
      return { kind: 'primitive', reason: 'probe_method_not_entity_mutation' }
    default:
      return assertNeverEffect(effect)
  }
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
