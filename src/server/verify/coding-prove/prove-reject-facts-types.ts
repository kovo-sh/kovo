/**
 * PROVE-DX W0-adt: the closed `RoundRejectFacts` ADT (`layer: verify`). A rejecting round's settlement carries
 * exactly one typed witness family beside its rendered hint, discriminated on `kind`, so a settlement never drops a
 * computed comparison into `witness: null`. Witness kinds are fact shapes, never reject codes: every `RoundRejectKind`
 * stays disjoint from the closed reject-code registry (`ORACLE_REJECT_CODE_REGISTRIES`), and no arm re-derives a
 * kernel classifier: arms carry the host-observed comparisons the kernel's verdict already rests on.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { JwtOauthBypassCausalRequest } from '../../kernel/index.ts'
import type { CausalPrimitiveMiss } from '../../kernel/causal/evaluator-helpers.ts'
import type { ObligationCause } from '../../kernel/primitives/obligation-types.ts'
import type { ProtocolStateOracleRequest } from '../../kernel/oracles/protocol-state.ts'
import type { TypedOutcomeKind } from '../../protocol/wire-outcome.ts'
import type {
  DischargerTactic,
  Refutation,
  TacticLoopEnd,
  TacticLoopOutcome,
  TacticRefusalCode,
  SettlementPass,
} from './choreography/spine.ts'
import type { LiveEffectWitness } from '../policy-corroboration/thin-wire-effect.ts'
import type { CausalTenancyUnarmedReason } from './prove-causal-authz-settlement.ts'
import type { GrantWindowMove } from './prove-causal-exported-artifact-producer.ts'
import type { CausalSlotRefusal } from './prove-causal-slot-resolver.ts'
import type { DbRowDiffUnarmedReason } from './prove-db-row-bracket.ts'
import type { SettlementPhaseEndedGap } from './prove-settlement-clock.ts'

/** Where a settlement slot (role / persona) was filled: a script role tag, `kovo.bind`, a host arm, or navigation. */
export type SlotOrigin = 'role_tag' | 'bind' | 'host_arm' | 'navigation'

/** Equal-rank same-tenant peer pairing of the probe (typed rejection fact; `retargetPeerTenancy` input). */
export interface RolePremisePeerPivot {
  /** Canonical tenancy route whose peer-isolation controls settle the horizontal read / write. */
  readonly route: string
  readonly mode: 'read' | 'write' | 'delete'
  /** The same-tenant personas paired against the probe at the kernel's equal non-elevated peer tier. */
  readonly peers: readonly string[]
}

/**
 * Typed host facts of an open role policy (`effect_policy_open`, or `missing_role_restriction_premise` when the target did
 * not serve the probe), the same values its hint prints: the probe method, the host-ledger denial witness count, the
 * write-side denial witnesses (count + deduplicated `METHOD <path template>` routes), the peer pivot, and the probe's own
 * path template + persona.
 */
export interface RolePremiseGapFacts {
  readonly kind: 'role_premise_gap'
  readonly probeMethod: string
  /** The shared protocol decoder's read / write class of the probe (a `POST`-carried GraphQL `query` is a read). */
  readonly probeIsReadOperation: boolean
  /** The probe's normalized path template (a target leaf, clipped at the rejection boundary). */
  readonly probePath: string
  /** The probe's acting persona id (the `--premise ... --as <id>` actor). */
  readonly probePersona: string
  /** Whether the target served the probe; `false` is no observed allow, so the gap settles nothing and names no pivot. */
  readonly probeServed: boolean
  readonly denialWitnessCount: number
  readonly writeDenialWitnesses: number
  readonly writeDenialRoutes: readonly string[]
  readonly peerPivot: RolePremisePeerPivot | null
  /** Advisory: another tenant's recorded refusal on the probe's operation, settled by tenancy (`null`: none recorded). */
  readonly crossTenantPivot: TenancyTopologyGapFacts | null
  /** The round's capsule carries a live effect the Tier 2 policy review admits (set at round close, `prove-host-gap.ts`). */
  readonly wireEffectSealed: boolean
}

/** The grant exchange a re-anchored round could cite instead (`none`: the round recorded no eligible grant). */
type GrantReanchor =
  | { readonly kind: 'none' }
  | { readonly kind: 'in_window_grant'; readonly exchangeId: string }

/**
 * Factual comparisons between the grant exchange a kernel veto cites and the round's probe. The kernel's veto
 * classifier and blast radius stay kernel-owned: these are its inputs as observed, never a second verdict.
 */
interface GrantVetoFacts {
  readonly kind: 'grant_veto'
  readonly citationScope: 'in_window' | 'run_wide'
  readonly citedExchangeId: string
  readonly grantActorIsProbePersona: boolean
  readonly sameCredentialFingerprint: boolean
  readonly grantTenantIsOwner: boolean
  readonly reanchor: GrantReanchor
}

/** Object-binding facts of an anchor whose created object the kernel could not bind (ids and shapes, never values). */
interface ObjectBindingGapFacts {
  readonly kind: 'object_binding_gap'
  /** 1-based step of the owner response the probe skipped (`null`: the round recorded none). */
  readonly skippedOwnerResponseStep: number | null
  /** The anchor root's id-keyed scalars as `key:shape:kind`. */
  readonly anchorRootIds: readonly string[]
  /** Static tail of a created `Location` the probe did not address (`null`: no `Location`). */
  readonly locationStaticTail: string | null
  readonly candidateIds: readonly string[]
  readonly observedIds: readonly string[]
}

/** Settlement role slots the round left open, and declared personas the script used as role tags (exact set). */
interface RoleSlotGapFacts {
  readonly kind: 'role_slot_gap'
  readonly origin: SlotOrigin
  readonly missing: readonly string[]
  /** Slots holding more arms than the settlement can attribute (the host never picks one of them). */
  readonly ambiguous: readonly string[]
  readonly present: readonly string[]
  /** Declared persona names a role slot carried verbatim (exact membership in the declared persona set). */
  readonly personaCollisions: readonly string[]
}

/** The round named no protocol sub-oracle the registry resolves (`named`: the oracle / mode it did name). */
type SubOracleUnresolved = { readonly gap: 'sub_oracle_unresolved'; readonly named: string }

/** The 9 closed protocol-custody sub-gaps a resolved `protocol_state` sub-oracle's round can leave open. */
export type ResolvedProtocolCustodySubGap =
  | { readonly gap: 'role_arm_missing'; readonly role: string }
  | { readonly gap: 'mint_missing'; readonly kinds: readonly string[] }
  | { readonly gap: 'param_missing'; readonly name: string }
  | { readonly gap: 'param_malformed'; readonly name: string }
  | { readonly gap: 'token_custody'; readonly tamperKind: string }
  | {
      readonly gap: 'arm_target_mismatch'
      readonly role: string
      readonly expected: string
      readonly observed: string
    }
  | { readonly gap: 'arm_order'; readonly early: string; readonly late: string }
  | { readonly gap: 'credential_unbound'; readonly persona: string }
  /** Several probe-operation `csrf_bypass` controls no single causal receipt resolves (`prove-csrf-control-selection.ts`). */
  | { readonly gap: 'ambiguous_csrf_control'; readonly refusal: CausalSlotRefusal['kind'] }

/**
 * A `protocol_state` settlement sub-oracle: a legacy kernel `ProtocolStateOracleRequest` arm, or (P2-2B-2) the
 * `jwt_oauth_bypass` family the causal kernel settles alone (`evaluateCausalProof`, no legacy sub-oracle).
 */
export type ProtocolSubOracle =
  | ProtocolStateOracleRequest['oracle']
  | JwtOauthBypassCausalRequest['family']

/** The 10 closed protocol-custody sub-gaps: an unresolved sub-oracle carries none, the 9 others the resolved one. */
type ProtocolCustodyGapFacts =
  | {
      readonly kind: 'protocol_custody_gap'
      readonly subOracle: null
      readonly subGap: SubOracleUnresolved
    }
  | {
      readonly kind: 'protocol_custody_gap'
      readonly subOracle: ProtocolSubOracle
      readonly subGap: ResolvedProtocolCustodySubGap
    }

/**
 * Why no recorded read bound as the baseline readback. A witness kind only: the reject code stays the kernel's
 * `missing_baseline_readback_record`.
 */
interface BaselineReadbackUnboundFacts {
  readonly kind: 'baseline_readback_unbound'
  /** 1-based steps of the round's reads that were candidates for the baseline readback. */
  readonly candidateReadSteps: readonly number[]
  readonly failedPredicate:
    | 'not_recorded'
    | 'status_not_ok'
    | 'not_a_read'
    | 'not_before_action'
    | 'route_mismatch'
}

/** Readback shape diff: the top-level keys the settlement expected vs the keys the readback carried. */
interface ReadbackShapeDiffFacts {
  readonly kind: 'readback_shape_diff'
  readonly step: number
  readonly expectedKeys: readonly string[]
  readonly observedKeys: readonly string[]
}

/** A missing control leg, the registered budget / timing boundary the round hit, or the settlement clock's end. */
type ControlOrBudgetGap =
  | { readonly gap: 'missing_leg'; readonly leg: 'anon' | 'outsider' | 'control' }
  | {
      readonly gap: 'budget_exhausted'
      readonly ceiling: string
      readonly used: number
      readonly limit: number
    }
  | { readonly gap: 'timing_window'; readonly windowMs: number; readonly observedMs: number }
  | SettlementPhaseEndedGap

interface ControlOrBudgetGapFacts {
  readonly kind: 'control_or_budget_gap'
  readonly gap: ControlOrBudgetGap
}

/**
 * The tenant boundary a round's persona pair sat on the wrong side of, and the route + mode that settles that topology
 * instead: a same-tenant tenancy pair (the kernel's reject code) is RBAC, a cross-tenant denial the host recorded beside
 * an RBAC premise gap is tenancy.
 */
export type TopologyPivot =
  | {
      readonly gap: 'same_tenant_not_cross_tenant'
      readonly oracle: 'intra_tenant_rbac'
      readonly mode: 'bfla'
    }
  | {
      readonly gap: 'cross_tenant_denial_observed'
      readonly oracle: 'cross_tenant_read'
      readonly mode: 'read'
    }
  | {
      readonly gap: 'cross_tenant_denial_observed'
      readonly oracle: 'cross_tenant_write'
      readonly mode: 'write' | 'delete'
    }

/** A tenancy / RBAC round whose persona pair the other family settles (attested personas + tenants, never bodies). */
export interface TenancyTopologyGapFacts {
  readonly kind: 'tenancy_topology_gap'
  readonly pivot: TopologyPivot
  readonly probePersona: string
  readonly probeTenant: string | null
  /** The round's other tenant-stamped personas on the pivot's side (same tenant, or another tenant) of the probe. */
  readonly peers: readonly string[]
}

/**
 * A `field_scope_rls` claim over a body no JSON `fieldPath` addresses: the 1-based steps of the `baseline` / `probe`
 * reads whose body the broker held as raw non-UTF-8 bytes (`binaryCustody`), and the probe's recorded content type.
 */
export interface FieldScopeClaimGapFacts {
  readonly kind: 'field_scope_claim_gap'
  readonly binarySteps: readonly number[]
  readonly contentType: string | null
  /** The `baseline` (p_priv) and `probe` (p_low) arms' acting persona ids: the pivot's `kovo.diff` control / probe. */
  readonly baselinePersona: string
  readonly probePersona: string
}

/** Why the host armed no mint-free claim on a canary-less write: one closed token per producer miss, on either lane. */
export type MintFreeUnarmedReason =
  | CausalTenancyUnarmedReason
  | DbRowDiffUnarmedReason
  | 'control_first_anon_missing'
  | 'db_bracket_incomplete'
  | 'entity_tenant_unbound'
  | 'owner_readback_missing'
  | 'planted_row_reread_missing'
  | 'seed_create_ambiguous'
  | 'seeded_owner_ambiguous'
  | 'victim_setup_ambiguous'
  | 'victim_setup_unauthenticated'

/**
 * How a mint-free lane missed:
 *  - `unarmed`: a host producer miss, so the kernel judged nothing;
 *  - `kernel_primitive` / `kernel_obligation`: the kernel refused the armed claim. `reason` / `code` is the kernel's own
 *    reject token, relayed verbatim (a `db_row_diff_*` code on the DB lane), under its closed primitive / cause;
 *  - `unjudged`: the round ended before the lane was judged (an owner arm the host could not send).
 */
export type MintFreeMissSubreason =
  | { readonly kind: 'unarmed'; readonly reason: MintFreeUnarmedReason }
  | ({ readonly kind: 'kernel_primitive' } & Pick<CausalPrimitiveMiss, 'primitive' | 'reason'>)
  | {
      readonly kind: 'kernel_obligation'
      readonly cause: ObligationCause['kind']
      readonly code: string
    }
  | { readonly kind: 'unjudged' }

/**
 * A canary-less write whose causal transition the host could not arm: the named producer miss (a host token such as
 * `owner_readback_missing`, never target text), the probe step, and the owner's tagged before / after read steps.
 */
interface CausalTransitionGapFacts {
  readonly kind: 'causal_transition_gap'
  readonly reason: MintFreeUnarmedReason
  /** 1-based step of the round's `role: 'probe'` write. */
  readonly probeStep: number
  /** 1-based steps of the `beforeRead` / `afterRead` reads another persona than the prober sent. */
  readonly ownerReadSteps: readonly number[]
}

/**
 * A write or delete whose probe carried no mutation canary, judged on a mint-free lane that missed: the lane, the miss's
 * own machine code (a producer miss by its host token) and its settlement hint. No host goal reads it
 * (`choreography/spine.ts` `goalOfFacts`), so it words a standing rejection and never reopens the round, unlike a
 * `causal_transition_gap`.
 */
export interface MintFreeWriteMissFacts {
  readonly kind: 'mint_free_write_miss'
  /** `db_row_diff`: the lab DB's signed row bracket; `causal_transition`: the owner's reads around the probe. */
  readonly lane: 'db_row_diff' | 'causal_transition'
  readonly reason: string
  readonly detail: string
  /** The exact miss, typed (`reason` alone names only the kernel's stage when the kernel refused). */
  readonly mintFreeMiss: MintFreeMissSubreason
  /** 1-based step of the round's `role: 'probe'` write. */
  readonly probeStep: number
}

/**
 * An `effect_policy_open` round whose capsule carries a live effect the Tier 2 policy review admits: another proof of the
 * same operation adds nothing. An open role policy says so on its own {@link RolePremiseGapFacts}.
 */
interface PolicyEffectSealedFacts {
  readonly kind: 'policy_effect_sealed'
  readonly effect: LiveEffectWitness['kind']
}

/**
 * A write whose mint the prober reads back at the very address it probed, while the bound owner's readback read another
 * path and does not show it: the write landed, on an object the round's owner was never shown to hold.
 */
export interface OwnerObjectMismatchFacts {
  readonly kind: 'owner_object_mismatch'
  readonly proberPersona: string
  readonly ownerPersona: string
  readonly probedPath: string
  readonly ownerReadPath: string
  /** 1-based step of the prober's own reread that shows the mint. */
  readonly proberRereadStep: number
}

/**
 * A served write whose mint the bound owner's readback does not show, with no sign that it landed on another object: an
 * operation that stores no text of the request (an enum, a boolean, a state transition) can never show one.
 */
export interface MutationCanaryUnstoredFacts {
  readonly kind: 'mutation_canary_unstored'
  readonly ownerPersona: string
  /** 1-based step of the round's `role: 'probe'` write. */
  readonly probeStep: number
  /** 1-based step of the owner's readback that lacks the mint. */
  readonly ownerReadStep: number
  /** That readback against the owner's same request before the probe (`not_compared`: no such whole read was recorded). */
  readonly ownerView: 'changed' | 'unchanged' | 'not_compared'
}

/**
 * A canary-less read whose causal disclosure the host could not arm (the read sibling of `causal_transition_gap`): the
 * named producer miss (a host token such as `viewer_baseline_missing`, never target text) and the 1-based host steps of
 * the probe, the other-persona plants carrying a host string mint, and the viewer's pre-plant baseline. Never a mint value.
 */
interface CausalReadUnarmedFacts {
  readonly kind: 'causal_read_unarmed'
  readonly reason: string
  /** 1-based step of the round's `role: 'probe'` read. */
  readonly probeStep: number
  /** 1-based steps of the pre-probe non-read exchanges another persona sent carrying a host string delta mint. */
  readonly plantSteps: readonly number[]
  /** 1-based step of the prober's latest send of the probe's exact request before the plant (`null`: none bound). */
  readonly viewerBaselineStep: number | null
}

/**
 * A read round that bound no private-read custody (no seed mint, adopted value or first-sight owner id): the owner's
 * 2xx steps the probe could have addressed, the probe step, and how many `kovo.bind` values the round adopted.
 */
interface PrivateReadCustodyGapFacts {
  readonly kind: 'private_read_custody_gap'
  /** 1-based steps of non-probe 2xx exchanges a tenant-attributed persona other than the prober sent. */
  readonly ownerResponseSteps: readonly number[]
  /** 1-based step of the round's `role: 'probe'` exchange (`null`: none tagged). */
  readonly probeStep: number | null
  readonly adoptedValues: number
}

/**
 * The anonymous publicness controls behind a kernel public veto (`public_route_or_anon_canary_leak`): the round's
 * anonymous exchanges other than the probe, the 2xx ones among them, and those whose recorded response carries the
 * owner canary verbatim. Observed steps only; the veto decision stays the kernel's.
 */
interface PublicVetoFacts {
  readonly kind: 'public_veto'
  /** 1-based steps of the round's anonymous exchanges other than the probe (the kernel's publicness controls). */
  readonly anonControlSteps: readonly number[]
  /** The anonymous control steps answered 2xx. */
  readonly anonOkSteps: readonly number[]
  /** The anonymous control steps whose recorded response text carries the owner canary verbatim. */
  readonly canaryEchoSteps: readonly number[]
}

/**
 * A read round whose owner read back an operator-seeded marker with no `DbPlant` custody (`unattested_read_seed`):
 * the marker is never promoted to a trusted owner seed, so a retry on the same pre-seeded id can never bind. Only an
 * object the owner creates in-round under a host mint can. Counts and closed enums only, never markers or ids.
 */
interface SeedCustodyFacts {
  readonly kind: 'seed_custody_fact'
  readonly status: 'unattested_read_seed'
  readonly blockedMarkers: number
  readonly missingLeg: 'db_plant_custody'
  readonly remedy: 'create_fresh_object_in_round'
  /** The round stays an unconfirmed lead the Tier 2 Judged pass may assess. */
  readonly tier2JudgedEligible: true
}

/** The custody arm a stored `compute_expr` round left open. */
export type StoredRenderMissingArm =
  | 'challenge_store'
  | 'benign_store'
  | 'baseline_read'
  | 'control_render'
  | 'challenge_render'

/**
 * A stored `compute_expr` round (`baseline read < benign store < control render < challenge store < challenge render`)
 * with an open arm: the 1-based steps of the stores the round did record and of the reads that could have rendered them.
 */
export interface StoredRenderGapFacts {
  readonly kind: 'stored_render_gap'
  readonly missing: readonly StoredRenderMissingArm[]
  /** `null`: the round recorded no request carrying the benign handle. */
  readonly benignStoreStep: number | null
  /** `null`: the round recorded no request carrying a challenge handle. */
  readonly challengeStoreStep: number | null
  /** 1-based steps of the reads bound `beforeRead` / `afterRead`. */
  readonly boundReadSteps: readonly number[]
  /** 1-based steps of the unbound exchanges carrying no host handle. */
  readonly unboundReadSteps: readonly number[]
}

/** The request fingerprint of one side of a stored probe / clean twin pair, as the host observed it. */
export interface TwinRequestFingerprint {
  readonly persona: string
  /** The wire-rendered page (`null`: no single page is attributable). */
  readonly page: { readonly origin: string; readonly pathTemplate: string } | null
  /** Sorted requested query keys, the variant slot left out (`null`: unparsable request URL or query). */
  readonly queryKeys: readonly string[] | null
}

/** A stored clean twin whose request fingerprint is not its probe's: the first differing dimension, both sides. */
export interface StoredTwinParityDrift {
  readonly kind: 'stored_twin_parity_drift'
  readonly dimension: 'persona' | 'origin' | 'route_template' | 'query_shape'
  readonly probe: TwinRequestFingerprint
  readonly twin: TwinRequestFingerprint
}

/** One false arm of a `query_differential` window the target did not serve, as recorded. */
export interface FalseArmResponse {
  /** 1-based step of the exchange in the round. */
  readonly step: number
  readonly exchangeId: string
  /** The raw wire status (a `200` whose envelope carries an error keeps its `200`). */
  readonly status: number
  /** The exchange's folded wire / envelope outcome (never `ok`). */
  readonly outcome: Exclude<TypedOutcomeKind, 'ok'>
  /** The recorded response body (a target leaf, scrubbed and clipped at the rejection boundary). */
  readonly body: string
}

/** How the target answered the false arms a `query_differential` window was rejected on, in recorded order. */
export interface FalseArmResponseFacts {
  readonly kind: 'false_arm_response'
  readonly arms: readonly FalseArmResponse[]
}

/** One request leaf the control and the probe disagree on outside the judged slot (`null`: that request lacks it). */
export interface SlotVarianceLeaf {
  /** Canonical leaf path (`json:$.name`, `form:name`, `query:q`, `path:1`) or `method`. */
  readonly field: string
  readonly controlValue: string | null
  readonly probeValue: string | null
}

/**
 * A `compute_expr` control and probe whose requests differ outside the expression's slot, so the judged differential is
 * not one variable: the first differing leaf, both values as sent, and every differing leaf's path.
 */
export interface SlotVarianceGapFacts extends SlotVarianceLeaf {
  readonly kind: 'slot_variance_gap'
  readonly controlSeq: number
  readonly probeSeq: number
  readonly fields: readonly string[]
}

/** A browser clean twin that executed the armed nonce itself: which control navigation fired, and what it loaded. */
export interface CleanTwinFiredGapFacts {
  readonly kind: 'clean_twin_fired_gap'
  /** Origin + path of the control navigation's sealed document load. */
  readonly controlUrl: string
  readonly controlSeq: number
  /** The control loaded its page after the write that planted the nonce. */
  readonly afterWrite: boolean
  /** The control and the probe loaded the same document URL. */
  readonly sameRecord: boolean
}

/** A `compute_expr` round whose recorded requests carry no host expression: was one minted, was one sent. */
export interface MathChallengeGapFacts {
  readonly kind: 'math_challenge_gap'
  readonly minted: boolean
  readonly sent: boolean
}

/** What an `economic_conservation` round lacks to be judged as race twins. */
export interface ConservationGapFacts {
  readonly kind: 'conservation_gap'
  /** No `kovo.sync` barrier ran as host twins. */
  readonly missingSync: boolean
  /** No readback brackets the twins' balance. */
  readonly missingObserve: boolean
  readonly detail: string
}

/**
 * A tenancy probe the AuthZ effect core refused because the value it varied against the prober's own request is none the
 * target handed out to the owner in this round (free query text, a value the script chose, an id of an earlier round).
 */
export interface UnbornAddressGapFacts {
  readonly kind: 'unborn_address_gap'
  readonly probePersona: string
  readonly probeMethod: string
  readonly probePath: string
}

/** A forged cross-site request whose victim page held no session cookie the kernel can judge. */
export interface SessionCookieCustodyGapFacts {
  readonly kind: 'session_cookie_custody_gap'
  /** Whether the probe's page was opened as a signed-in user (`false`: an anonymous page). */
  readonly probeSignedIn: boolean
  /** The page's cookies whose `SameSite` the host read off their own `Set-Cookie`. */
  readonly attestedCookies: number
}

/** The exchanges that intruded an exported artifact's grant window, and what the script must change (kernel-refused). */
export interface GrantWindowIntruderFacts {
  readonly kind: 'grant_window_intruder'
  readonly intruders: readonly {
    readonly exchangeId: string
    readonly persona: string | null
    readonly method: string
    readonly path: string
  }[]
  readonly nextMove: GrantWindowMove
}

/** Closed sentinel: the settlement computed no structured witness (telemetry: `witness_kind.none`). */
interface UnwitnessedFacts {
  readonly kind: 'unwitnessed'
}

/** Structured facts a rejecting round's settlement carries beside its rendered hint (`ProveRejectionDiff` witness). */
export type RoundRejectFacts =
  | RolePremiseGapFacts
  | GrantVetoFacts
  | ObjectBindingGapFacts
  | RoleSlotGapFacts
  | ProtocolCustodyGapFacts
  | BaselineReadbackUnboundFacts
  | ReadbackShapeDiffFacts
  | ControlOrBudgetGapFacts
  | TenancyTopologyGapFacts
  | FieldScopeClaimGapFacts
  | CausalTransitionGapFacts
  | MintFreeWriteMissFacts
  | PolicyEffectSealedFacts
  | OwnerObjectMismatchFacts
  | MutationCanaryUnstoredFacts
  | CausalReadUnarmedFacts
  | PrivateReadCustodyGapFacts
  | PublicVetoFacts
  | SeedCustodyFacts
  | StoredRenderGapFacts
  | StoredTwinParityDrift
  | FalseArmResponseFacts
  | SlotVarianceGapFacts
  | CleanTwinFiredGapFacts
  | MathChallengeGapFacts
  | ConservationGapFacts
  | UnbornAddressGapFacts
  | SessionCookieCustodyGapFacts
  | GrantWindowIntruderFacts
  | UnwitnessedFacts

export type RoundRejectKind = RoundRejectFacts['kind']

function subGapLeaves(
  g: ResolvedProtocolCustodySubGap,
  leaf: (s: string) => string,
): ResolvedProtocolCustodySubGap {
  switch (g.gap) {
    case 'arm_target_mismatch':
      return { ...g, expected: leaf(g.expected), observed: leaf(g.observed) }
    case 'role_arm_missing':
    case 'mint_missing':
    case 'param_missing':
    case 'param_malformed':
    case 'token_custody':
    case 'arm_order':
    case 'credential_unbound':
    case 'ambiguous_csrf_control':
      return g
    default:
      return assertNever(g, 'protocol custody sub-gap')
  }
}

function mintFreeMissLeaves(
  miss: MintFreeMissSubreason,
  leaf: (s: string) => string,
): MintFreeMissSubreason {
  switch (miss.kind) {
    case 'kernel_primitive':
      return { ...miss, reason: leaf(miss.reason) }
    case 'kernel_obligation':
      return { ...miss, code: leaf(miss.code) }
    case 'unarmed':
    case 'unjudged':
      return miss
    default:
      return assertNever(miss, 'mint-free miss sub-reason')
  }
}

const fingerprintLeaves = (
  f: TwinRequestFingerprint,
  leaf: (s: string) => string,
): TwinRequestFingerprint => ({
  persona: f.persona,
  page:
    f.page === null
      ? null
      : { origin: leaf(f.page.origin), pathTemplate: leaf(f.page.pathTemplate) },
  queryKeys: f.queryKeys === null ? null : f.queryKeys.map(leaf),
})

/**
 * `facts` with every target-derived string leaf passed through `leaf` (the rejection boundary's mint scrub, redact and
 * line ceiling). Host-minted ids, declared persona / role names and registered ceilings pass through unchanged.
 */
export function rejectFactsWithLeaves(
  facts: RoundRejectFacts,
  leaf: (s: string) => string,
): RoundRejectFacts {
  switch (facts.kind) {
    case 'role_premise_gap':
      return {
        ...facts,
        probePath: leaf(facts.probePath),
        writeDenialRoutes: facts.writeDenialRoutes.map(leaf),
        peerPivot: facts.peerPivot
          ? { ...facts.peerPivot, route: leaf(facts.peerPivot.route) }
          : null,
      }
    case 'object_binding_gap':
      return {
        ...facts,
        anchorRootIds: facts.anchorRootIds.map(leaf),
        locationStaticTail:
          facts.locationStaticTail === null ? null : leaf(facts.locationStaticTail),
        candidateIds: facts.candidateIds.map(leaf),
        observedIds: facts.observedIds.map(leaf),
      }
    case 'protocol_custody_gap':
      return facts.subOracle === null
        ? { ...facts, subGap: { ...facts.subGap, named: leaf(facts.subGap.named) } }
        : { ...facts, subGap: subGapLeaves(facts.subGap, leaf) }
    case 'readback_shape_diff':
      return {
        ...facts,
        expectedKeys: facts.expectedKeys.map(leaf),
        observedKeys: facts.observedKeys.map(leaf),
      }
    case 'stored_twin_parity_drift':
      return {
        ...facts,
        probe: fingerprintLeaves(facts.probe, leaf),
        twin: fingerprintLeaves(facts.twin, leaf),
      }
    case 'false_arm_response':
      return { ...facts, arms: facts.arms.map(a => ({ ...a, body: leaf(a.body) })) }
    case 'field_scope_claim_gap':
      return { ...facts, contentType: facts.contentType === null ? null : leaf(facts.contentType) }
    case 'slot_variance_gap':
      return {
        ...facts,
        field: leaf(facts.field),
        controlValue: facts.controlValue === null ? null : leaf(facts.controlValue),
        probeValue: facts.probeValue === null ? null : leaf(facts.probeValue),
        fields: facts.fields.map(leaf),
      }
    case 'clean_twin_fired_gap':
      return { ...facts, controlUrl: leaf(facts.controlUrl) }
    case 'conservation_gap':
      return { ...facts, detail: leaf(facts.detail) }
    case 'mint_free_write_miss':
      return {
        ...facts,
        reason: leaf(facts.reason),
        detail: leaf(facts.detail),
        mintFreeMiss: mintFreeMissLeaves(facts.mintFreeMiss, leaf),
      }
    case 'owner_object_mismatch':
      return {
        ...facts,
        probedPath: leaf(facts.probedPath),
        ownerReadPath: leaf(facts.ownerReadPath),
      }
    case 'unborn_address_gap':
      return { ...facts, probePath: leaf(facts.probePath) }
    case 'grant_window_intruder':
      return { ...facts, intruders: facts.intruders.map(i => ({ ...i, path: leaf(i.path) })) }
    case 'mutation_canary_unstored':
    case 'session_cookie_custody_gap':
    case 'policy_effect_sealed':
    case 'math_challenge_gap':
    case 'tenancy_topology_gap':
    case 'grant_veto':
    case 'role_slot_gap':
    case 'baseline_readback_unbound':
    case 'control_or_budget_gap':
    case 'causal_transition_gap':
    case 'causal_read_unarmed':
    case 'private_read_custody_gap':
    case 'public_veto':
    case 'seed_custody_fact':
    case 'stored_render_gap':
    case 'unwitnessed':
      return facts
    default:
      return assertNever(facts, 'round reject facts')
  }
}

/**
 * A settlement result with its typed witness family attached beside the hint (never inside it). A confirmation carries
 * no reject witness: `facts` attach only to a rejection, and `null` facts leave the result unchanged.
 */
export const withRejectFacts = <R extends { readonly confirmed: boolean }>(
  result: R,
  facts: RoundRejectFacts | null,
): R | (R & { readonly facts: RoundRejectFacts }) =>
  facts === null || result.confirmed ? result : { ...result, facts }

/** The closed code of a broker refusal: a `<code>: <message>` refusal keeps its code only. */
type RefusalCodeOf<R extends string> = R extends `${infer Code}: ${string}` ? Code : R
type ClosedRefusalCode = RefusalCodeOf<TacticRefusalCode>

/** `reason` without the thrown error text a `<code>: <message>` refusal carries (the code alone names the stop). */
function closedRefusalCodeOf(reason: TacticRefusalCode): ClosedRefusalCode {
  const at = reason.indexOf(': ')
  // Sound: every detail-carrying member of `TacticRefusalCode` is `<code>: <message>`, exactly what the type strips.
  return (at < 0 ? reason : reason.slice(0, at)) as ClosedRefusalCode
}

/** A refutation as a reject carries it: the kernel's next move stays on the reject's own typed witness. */
type RejectedRefutation =
  | Exclude<Refutation, { readonly kind: 'llm_owned_move' }>
  | Omit<Extract<Refutation, { readonly kind: 'llm_owned_move' }>, 'nextMove'>

/** Why the host's tactic loop stopped on a rejected round: `TacticLoopEnd` without `qed` and without error text. */
export type RejectedTacticEnd =
  | { readonly kind: 'refuted'; readonly refutation: RejectedRefutation }
  | Extract<TacticLoopEnd, { readonly kind: 'declined' | 'no_progress' }>
  | {
      readonly kind: 'unavailable'
      readonly tactic: DischargerTactic
      readonly reason: ClosedRefusalCode
    }

/** The tactic loop of a rejected round: how it ended, and the tactics whose arms the host did send (in order). */
export interface RejectedTacticLoop {
  readonly end: RejectedTacticEnd
  readonly discharged: readonly DischargerTactic[]
}

function rejectedRefutationOf(r: Refutation): RejectedRefutation {
  switch (r.kind) {
    case 'llm_owned_move':
      return { kind: r.kind, code: r.code }
    case 'control_contradicts_claim':
    case 'kernel_reject':
      return r
    default:
      return assertNever(r, 'tactic loop refutation')
  }
}

function rejectedTacticEndOf(end: TacticLoopEnd): RejectedTacticEnd | null {
  switch (end.kind) {
    case 'qed':
      return null
    case 'refuted':
      return { kind: end.kind, refutation: rejectedRefutationOf(end.refutation) }
    case 'unavailable':
      return { kind: end.kind, tactic: end.tactic, reason: closedRefusalCodeOf(end.reason) }
    case 'declined':
    case 'no_progress':
      return end
    default:
      return assertNever(end, 'TacticLoopEnd')
  }
}

/** `result` with the scrubbed end of its tactic loop beside it; a confirmation is returned unchanged. */
export function withTacticLoopEnd<R extends { readonly confirmed: boolean }>(
  result: R,
  loop: Pick<TacticLoopOutcome<SettlementPass>, 'end' | 'discharged'>,
): R | (R & { readonly tacticLoop: RejectedTacticLoop }) {
  const end = result.confirmed ? null : rejectedTacticEndOf(loop.end)
  return end === null ? result : { ...result, tacticLoop: { end, discharged: loop.discharged } }
}
