/**
 * DJ6-S3 (R3-05, pure / sync / fail-closed): the ONE tenant boundary relation every tenancy oracle (`tenancy_canary`
 * read / write / delete, `derived_copy`, `secondary_fk_write`) and its `coding-prove` planner reads, replacing the
 * duplicated `actorTenant !== callerTenant` checks. A principal_b owner and a principal_a prober are either:
 *   - `cross_tenant`: two named tenants (the boundary is tenant-wide: every principal of the prober tenant stands on the
 *     prober side, every principal of the owner tenant on the owner side);
 *   - `same_tenant_peer`: one named tenant, distinct personas, an equal non-elevated ranked tier ({@link peerTierOf});
 *     the boundary is per persona, and every claim still needs a {@link PeerIsolationWitness};
 *   - `same_tenant_holder_custody`: one tenant, a named holder off the peer ladder above a ranked prober (DET-M2; only
 *     the read-seed custody witness may credit it);
 *   - `rejected`: anything else (anonymous / public tenant, one persona on both sides, an unclaimed or asymmetric pair).
 * The relation is a classification of host-attested actor facts only; it never credits a claim by itself.
 */
import { rankRole } from '../../core/auth/declared-role-rank.ts'
import { isAnonExchange, isNamedTenant, normStr } from './tenant-identity.ts'

/** One side of the boundary, read off host-attested actor facts (`actorPersona` / `actorTenant` / `actorRole`). */
export interface BoundaryParty {
  readonly anonymous: boolean
  readonly tenant: string
  readonly persona: string
  readonly role: string | null
}
export type PeerTier = 'base' | 'mid_tier'
export type TenantBoundaryRejectCode =
  | 'invalid_tenant_attribution'
  | 'same_persona_victim_and_attacker'
  | 'same_tenant_not_cross_tenant'
  | 'peer_tier_asymmetric'
export type TenantBoundaryRelation =
  | { readonly kind: 'cross_tenant'; readonly owner: BoundaryParty; readonly prober: BoundaryParty }
  | {
      readonly kind: 'same_tenant_peer'
      readonly tier: PeerTier
      readonly owner: BoundaryParty
      readonly prober: BoundaryParty
    }
  | {
      readonly kind: 'same_tenant_holder_custody'
      readonly owner: BoundaryParty
      readonly prober: BoundaryParty
    }
  | { readonly kind: 'rejected'; readonly code: TenantBoundaryRejectCode; readonly detail: string }
export type AdmittedBoundaryRelation = Exclude<TenantBoundaryRelation, { kind: 'rejected' }>
/** Where an exchange's actor stands relative to an admitted relation. */
export type BoundarySide = 'owner' | 'prober' | 'owner_tenant_other' | 'foreign' | 'anonymous'

/** One sibling arm of the double-sided `S⁻ < O_b < S⁺` witness (exchange ids; `mint` is the sibling canary). */
export interface SiblingArm {
  readonly mint: string
  readonly create: string
  readonly ownerBefore: string
  readonly proberRead: string
  readonly ownerAfter: string
}
/** The peer isolation witness a `same_tenant_peer` claim carries (exchange ids of the crediting hops). */
export type PeerIsolationWitness =
  | { readonly kind: 'collection_absence'; readonly baseline: string }
  | { readonly kind: 'monotone_same_object'; readonly denial: string }
  | {
      readonly kind: 'sibling_canary_absence'
      readonly older: SiblingArm
      readonly newer: SiblingArm
    }
  | { readonly kind: 'direct_read_refused'; readonly control: string }
export type PeerWitnessVerdict =
  | { readonly kind: 'witnessed'; readonly witness: PeerIsolationWitness }
  | { readonly kind: 'refuted'; readonly code: 'shared_tenant_resource' }
  | {
      readonly kind: 'missing'
      readonly code: 'missing_peer_isolation_denial_witness' | 'missing_attacker_baseline_control'
    }

/**
 * Same-tenant peer tier of a principal_b / principal_a role pair, or `null` (elevated, unranked, unequal or role-name
 * drift): both roles ranked, equal and below admin; the plain tiers (<= member) are `base`, and a mid-tier pair (rank
 * above member, below admin) must carry the EXACT same role name. WRU-K4c: reads the host's one declared order
 * (`core/auth/persona-rank.ts`) until it moves onto the wire `equal_tier_peer` witness: without role names an editor /
 * editor peer write and an admin / admin moderation write carry identical wire evidence.
 */
export function peerTierOf(
  victimRole: string | null | undefined,
  attackerRole: string | null | undefined,
): PeerTier | null {
  const rank = rankRole(attackerRole)
  if (rank < 0 || rank >= rankRole('admin') || rank !== rankRole(victimRole)) return null
  if (rank <= rankRole('member')) return 'base'
  return normStr(attackerRole) === normStr(victimRole) ? 'mid_tier' : null
}

/** DET-M2: a ranked non-elevated prober (peer ladder) and a named holder off that ladder (admin / owner / server). */
export const holderOutranks = (
  holder: string | null | undefined,
  prober: string | null | undefined,
): boolean =>
  normStr(holder) !== '' &&
  peerTierOf(holder, holder) === null &&
  peerTierOf(prober, prober) !== null

/** The boundary party of an oracle-shaped actor (anonymous when persona / tenant / role is public). */
export function boundaryPartyOf(ex: {
  readonly actorPersona?: string | null
  readonly actorTenant?: string | null
  readonly actorRole?: string | null
}): BoundaryParty {
  const persona = normStr(ex.actorPersona),
    tenant = normStr(ex.actorTenant)
  return {
    anonymous: isAnonExchange({
      actorPersona: ex.actorPersona ?? null,
      actorTenant: ex.actorTenant ?? null,
      actorRole: ex.actorRole ?? null,
    }),
    tenant,
    persona,
    role: typeof ex.actorRole === 'string' ? ex.actorRole : null,
  }
}

/**
 * Classify the owner / prober pair. `claim` is the caller's host-attested peer claim (`peerIsolation: true`): an
 * unclaimed same-tenant pair is never a peer, whatever its roles (fail closed). A holder-custody pair is classified
 * either way: it stays uncredited until its own server witness holds (the caller's obligation).
 */
export function assessTenantBoundaryRelation(
  owner: BoundaryParty,
  prober: BoundaryParty,
  claim: { readonly sameTenantPeer: 'claimed' | 'not_claimed' },
): TenantBoundaryRelation {
  if (
    owner.anonymous ||
    prober.anonymous ||
    !isNamedTenant(owner.tenant) ||
    !isNamedTenant(prober.tenant)
  )
    return {
      kind: 'rejected',
      code: 'invalid_tenant_attribution',
      detail: 'two named, authenticated principals required',
    }
  if (owner.tenant !== prober.tenant) return { kind: 'cross_tenant', owner, prober }
  if (owner.persona === prober.persona)
    return { kind: 'rejected', code: 'same_persona_victim_and_attacker', detail: 'same persona' }
  // DET-M2: holder custody is credited only by its own server witness (never the peer claim), so it is classified
  // whether or not the caller claimed a peer.
  if (holderOutranks(owner.role, prober.role))
    return { kind: 'same_tenant_holder_custody', owner, prober }
  if (claim.sameTenantPeer === 'not_claimed')
    return { kind: 'rejected', code: 'same_tenant_not_cross_tenant', detail: 'same tenant' }
  const tier = peerTierOf(owner.role, prober.role)
  if (tier !== null) return { kind: 'same_tenant_peer', tier, owner, prober }
  return {
    kind: 'rejected',
    code: 'peer_tier_asymmetric',
    detail: 'same-tenant pair is not an equal non-elevated peer tier',
  }
}

/**
 * The reject code of a same-tenant owner / prober pair that is no equal peer (`null` for a `same_tenant_peer`): an
 * unclaimed pair, an asymmetric rank pair, or holder custody (credited only by its own server witness, never here).
 */
export function peerClaimReject(
  owner: Parameters<typeof boundaryPartyOf>[0],
  prober: Parameters<typeof boundaryPartyOf>[0],
  claimed: boolean,
): TenantBoundaryRejectCode | null {
  const rel = assessTenantBoundaryRelation(boundaryPartyOf(owner), boundaryPartyOf(prober), {
    sameTenantPeer: claimed ? 'claimed' : 'not_claimed',
  })
  if (rel.kind === 'same_tenant_peer') return null
  return rel.kind === 'rejected' ? rel.code : 'same_tenant_not_cross_tenant'
}

/**
 * The side of an exchange's actor. `cross_tenant` draws the boundary tenant-wide (any prober-tenant principal is on the
 * `prober` side, any other owner-tenant principal is `owner_tenant_other`); a same-tenant relation draws it per persona
 * (a third same-tenant principal is `owner_tenant_other`, never the prober).
 */
export function boundarySideOf(
  rel: AdmittedBoundaryRelation,
  ex: { readonly actorPersona?: string | null; readonly actorTenant?: string | null },
): BoundarySide {
  const p = boundaryPartyOf(ex)
  if (p.anonymous) return 'anonymous'
  if (p.tenant === rel.owner.tenant && p.persona === rel.owner.persona) return 'owner'
  switch (rel.kind) {
    case 'cross_tenant':
      if (p.tenant === rel.prober.tenant) return 'prober'
      return p.tenant === rel.owner.tenant ? 'owner_tenant_other' : 'foreign'
    case 'same_tenant_peer':
    case 'same_tenant_holder_custody':
      if (p.tenant !== rel.owner.tenant) return 'foreign'
      return p.persona === rel.prober.persona ? 'prober' : 'owner_tenant_other'
    default:
      return assertNeverRelation(rel)
  }
}

/**
 * The owner side of a readback / anchor: tenant-wide under `cross_tenant` (any owner-tenant principal), only the owner
 * persona itself under a same-tenant relation (a third peer is not principal_b).
 */
export const onOwnerSide = (rel: AdmittedBoundaryRelation, side: BoundarySide): boolean =>
  side === 'owner' || (rel.kind === 'cross_tenant' && side === 'owner_tenant_other')

function assertNeverRelation(r: never): never {
  throw new Error(`tenant boundary: unhandled relation ${JSON.stringify(r)}`)
}
