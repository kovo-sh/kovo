/**
 * Reject witness facts of the role, tenancy, grant, object-binding and field-scope gaps (`layer: verify`, types only): who the
 * round acted as, and what the host saw them hold. Arms of the closed `RoundRejectFacts` union (`prove-reject-facts-union.ts`).
 */
import type { GrantWindowMove } from './prove-causal-exported-artifact-producer.ts'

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
 * Typed host facts of an open role policy (`effect_policy_open`, or `rbac_probe_not_served` when the target did not
 * serve the probe), the same values its hint prints: the probe method, the host-ledger denial witness count, the
 * write-side denial witnesses (count + deduplicated `METHOD <path template>` routes), the peer pivot, and the probe's own
 * path template + persona.
 */
interface RolePremiseGapObservation {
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
}

/**
 * No Tier 1 claim accepts the round's shape: the target served the probe `2xx`, nothing recorded refuses the prober, and a
 * refusal is the one premise missing (`prove-tier1-reach.ts`). Information for the author, never a limit: a round with new
 * evidence, or another oracle, is judged as ever.
 */
export interface Tier1Unreachable {
  readonly kind: 'unreachable_unrefused_2xx'
  readonly missingPremise: 'policy_refusal'
  readonly operation: 'read' | 'write'
  /** The Tier 1 claims that need that refusal. */
  readonly closedClaims: readonly ['wire_rbac', 'scope']
  /** The sealed effect is kept: the source review decides it. */
  readonly handoff: 'queued_for_tier2_policy_review'
}

/** Whether the round's capsule carries a live effect the Tier 2 policy review admits (set at round close, `prove-host-gap.ts`). */
type WireEffectStanding =
  | { readonly wireEffectSealed: false }
  | {
      readonly wireEffectSealed: true
      /** The sealed claims the review admits, as `PolicyEffectSealedFacts.sealedClaims`. */
      readonly sealedClaims: readonly string[]
    }

/** `tier1Reach` is `null` where the host rules no Tier 1 claim out. */
type RoleEffectStanding =
  | Extract<WireEffectStanding, { readonly wireEffectSealed: false }>
  | (Extract<WireEffectStanding, { readonly wireEffectSealed: true }> & {
      readonly tier1Reach: Tier1Unreachable | null
    })

export type RolePremiseGapFacts = RolePremiseGapObservation & RoleEffectStanding

/** The grant exchange a re-anchored round could cite instead (`none`: the round recorded no eligible grant). */
type GrantReanchor =
  | { readonly kind: 'none' }
  | { readonly kind: 'in_window_grant'; readonly exchangeId: string }

/**
 * Factual comparisons between the grant exchange a kernel veto cites and the round's probe. The kernel's veto
 * classifier and blast radius stay kernel-owned: these are its inputs as observed, never a second verdict.
 */
export interface GrantVetoFacts {
  readonly kind: 'grant_veto'
  readonly citationScope: 'in_window' | 'run_wide'
  readonly citedExchangeId: string
  readonly grantActorIsProbePersona: boolean
  readonly sameCredentialFingerprint: boolean
  readonly grantTenantIsOwner: boolean
  readonly reanchor: GrantReanchor
}

/** One recorded exchange a rejection names (its host id, who sent it, and what it addressed). */
export interface CitedExchange {
  readonly exchangeId: string
  readonly persona: string | null
  readonly method: string
  readonly path: string
}

/** The exchanges besides the plant and the host's refused replay of it whose request sent the canary (kernel-refused). */
export interface CanaryEchoFacts {
  readonly kind: 'canary_echo_exchanges'
  readonly echoes: readonly CitedExchange[]
}

/** The exchanges that intruded an exported artifact's grant window, and what the script must change (kernel-refused). */
export interface GrantWindowIntruderFacts {
  readonly kind: 'grant_window_intruder'
  readonly intruders: readonly CitedExchange[]
  readonly nextMove: GrantWindowMove
}

/** Object-binding facts of an anchor whose created object the kernel could not bind (ids and shapes, never values). */
export interface ObjectBindingGapFacts {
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
export interface RoleSlotGapFacts {
  readonly kind: 'role_slot_gap'
  readonly origin: SlotOrigin
  readonly missing: readonly string[]
  /** Slots holding more arms than the settlement can attribute (the host never picks one of them). */
  readonly ambiguous: readonly string[]
  readonly present: readonly string[]
  /** Declared persona names a role slot carried verbatim (exact membership in the declared persona set). */
  readonly personaCollisions: readonly string[]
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

/** One recorded request that kept a round open, as the host saw it sent and answered. */
interface UnlistedHop extends CitedExchange {
  readonly status: number
}

/**
 * A round the AuthZ effect core refused because these requests ran between the owner's create and the probe, and the sealed
 * wire does not show that they changed nothing. In host send order; the host names them and judges none of them a grant.
 */
export type UnlistedHopRejectFacts = WireEffectStanding & {
  readonly kind: 'unlisted_hop_reject'
  readonly hops: readonly UnlistedHop[]
}
