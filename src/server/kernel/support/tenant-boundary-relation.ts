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
import { canonicalRole, isPlatformScopeToken } from '../../core/auth/declared-role-rank.ts'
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
  | 'prober_platform_scope'
  | 'prober_tenant_ancestor'
/**
 * DJ-GFT S3: the host-sealed tenant hierarchy (operator-declared `Persona.parentTenantRef` edges, never the wire):
 * `parentsOf` maps a normalized tenant to every normalized parent the host attests for it (a multimap: conflicting
 * declarations are all kept). `unattested`: no hierarchy is attested, so no ancestor veto can fire.
 */
export type TenantHierarchyAttestation =
  | { readonly kind: 'unattested' }
  | { readonly kind: 'sealed'; readonly parentsOf: ReadonlyMap<string, readonly string[]> }
export const UNATTESTED_TENANT_HIERARCHY: TenantHierarchyAttestation = Object.freeze({
  kind: 'unattested',
})
/** The host's peer claim over a same-tenant pair (`peerIsolation: true`); an unclaimed pair is never a peer. */
export interface TenantBoundaryClaim {
  readonly sameTenantPeer: 'claimed' | 'not_claimed'
}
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

/**
 * Same-tenant peer tier of a principal_b / principal_a role pair, or `null` (elevated, opaque or unequal): both roles
 * name the SAME closed `PersonaPrivilege` tier below admin (`viewer` / `viewer`, `member` / `member` -> `base`;
 * `editor` / `editor` -> `mid_tier`); `admin`, `owner`, platform scope and every opaque label (`manager`, `user`) are
 * never a peer. WAVE-BL12: reads the closed typed ladder (`core/auth/declared-role-rank.ts`) until it moves onto the
 * wire `equal_tier_peer` witness: without role names an editor / editor peer write and an admin / admin moderation
 * write carry identical wire evidence.
 */
export function peerTierOf(
  victimRole: string | null | undefined,
  attackerRole: string | null | undefined,
): PeerTier | null {
  const tier = canonicalRole(attackerRole)
  if (tier === null || tier !== canonicalRole(victimRole)) return null
  switch (tier) {
    case 'viewer':
    case 'member':
      return 'base'
    case 'editor':
      return 'mid_tier'
    case 'admin':
    case 'owner':
      return null
    default:
      return assertNeverPrivilege(tier)
  }
}

/** DET-M2: a ranked non-elevated prober (peer ladder) and a named holder off that ladder (admin / owner / server). */
export const holderOutranks = (
  holder: string | null | undefined,
  prober: string | null | undefined,
): boolean =>
  normStr(holder) !== '' &&
  peerTierOf(holder, holder) === null &&
  peerTierOf(prober, prober) !== null

/** The host-attested actor facts of an oracle-shaped exchange a boundary party is read off. */
export interface BoundaryActor {
  readonly actorPersona?: string | null
  readonly actorTenant?: string | null
  readonly actorRole?: string | null
  readonly credentialFingerprint?: string | null
}

/**
 * True when an actor holds platform scope: its host-recorded `actorRole` names the one platform-scope token
 * ({@link isPlatformScopeToken}). pmr-971f05dc5887: the ONE seal path; every member read here is one the host's
 * exchange producers set (the vault's typed `platformScope` flag is not on the exchange, so no optional kernel field
 * silently falls back for it).
 */
export const holdsPlatformScope = (ex: BoundaryActor): boolean =>
  isPlatformScopeToken(ex.actorRole)

/** The boundary party of an oracle-shaped actor (anonymous when persona / tenant / role is public). */
export function boundaryPartyOf(ex: BoundaryActor): BoundaryParty {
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
 * DJ-GFT S3: seal the host's declared parent-tenant edges into a {@link TenantHierarchyAttestation}. Every tenant label
 * is normalized (`normStr`); self edges and edges with an unnamed end are dropped; every remaining parent of a tenant
 * is kept (sorted, deduplicated), so a conflicting declaration widens the veto and never replaces an edge. An empty
 * edge set attests nothing an ancestor veto could read, so it stays `unattested` (its kernel meaning is identical).
 */
export function buildTenantHierarchyAttestation(
  edges: readonly { readonly tenant: string; readonly parentTenant: string | null | undefined }[],
): TenantHierarchyAttestation {
  const parents = new Map<string, Set<string>>()
  for (const e of edges) {
    const tenant = normStr(e.tenant),
      parent = normStr(e.parentTenant)
    if (!isNamedTenant(tenant) || !isNamedTenant(parent) || tenant === parent) continue
    const set = parents.get(tenant) ?? new Set<string>()
    parents.set(tenant, set.add(parent))
  }
  if (parents.size === 0) return UNATTESTED_TENANT_HIERARCHY
  const sorted = [...parents.keys()].sort()
  const parentsOf = new Map(sorted.map(t => [t, Object.freeze([...parents.get(t)!].sort())]))
  return Object.freeze({ kind: 'sealed', parentsOf })
}

/**
 * DJ-GFT S3 (directional, fail closed): whether `proberTenant` is a host-attested ancestor of `ownerTenant`, walking
 * `ownerTenant -> parents -> ...` over the sealed multimap with a visited set (terminates on any cycle). A parent
 * probing its child is an ancestor; a child probing its parent is not (`ancestor: false`, the claim still stands).
 * `cycle`: the owner tenant is itself reachable from its own parents (`A -> B -> A`) while the prober is reachable, so
 * the direction is ambiguous; it stays an ancestor (fail closed). Unattested or one tenant: never an ancestor.
 */
export function isAncestorTenant(
  proberTenant: string,
  ownerTenant: string,
  hierarchy: TenantHierarchyAttestation,
): { readonly ancestor: boolean; readonly cycle: boolean } {
  const prober = normStr(proberTenant),
    owner = normStr(ownerTenant)
  if (hierarchy.kind === 'unattested' || prober === owner) return { ancestor: false, cycle: false }
  const seen = new Set<string>([owner]),
    frontier = [owner]
  let ancestor = false,
    cycle = false
  for (let i = 0; i < frontier.length; i++) {
    for (const parent of hierarchy.parentsOf.get(frontier[i]!) ?? []) {
      if (parent === prober) ancestor = true
      if (parent === owner) cycle = true
      if (seen.has(parent)) continue
      seen.add(parent)
      frontier.push(parent)
    }
  }
  return { ancestor, cycle: ancestor && cycle }
}

/**
 * Classify the owner / prober pair. `claim` is the caller's host-attested peer claim (`peerIsolation: true`): an
 * unclaimed same-tenant pair is never a peer, whatever its roles (fail closed). A holder-custody pair is classified
 * either way: it stays uncredited until its own server witness holds (the caller's obligation). DJ-GFT S3: a
 * cross-tenant pair is no boundary when the prober holds platform scope (`prober_platform_scope`) or its tenant is a
 * host-attested ancestor of the owner's (`prober_tenant_ancestor`, over the sealed `hierarchy`).
 */
export function assessTenantBoundaryRelation(
  ownerActor: Parameters<typeof boundaryPartyOf>[0],
  proberActor: Parameters<typeof boundaryPartyOf>[0],
  claim: TenantBoundaryClaim,
  hierarchy: TenantHierarchyAttestation,
): TenantBoundaryRelation {
  const owner = boundaryPartyOf(ownerActor),
    prober = boundaryPartyOf(proberActor)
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
  if (owner.tenant !== prober.tenant) {
    if (holdsPlatformScope(proberActor))
      return { kind: 'rejected', code: 'prober_platform_scope', detail: PLATFORM_SCOPE_DETAIL }
    const anc = isAncestorTenant(prober.tenant, owner.tenant, hierarchy)
    if (anc.ancestor)
      return { kind: 'rejected', code: 'prober_tenant_ancestor', detail: ancestorDetail(anc) }
    return { kind: 'cross_tenant', owner, prober }
  }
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

/** The reject detail of a platform-scope prober. */
const PLATFORM_SCOPE_DETAIL = 'prober holds a declared platform-scope role'
/** The reject detail of an ancestor prober (a hierarchy cycle names itself: the direction is ambiguous). */
const ancestorDetail = (anc: { readonly cycle: boolean }): string =>
  anc.cycle
    ? 'tenant hierarchy cycle between prober and owner tenants (fail closed)'
    : 'prober tenant is a host-attested ancestor of the owner tenant'

function assertNeverPrivilege(p: never): never {
  throw new Error(`unhandled persona privilege: ${String(p)}`)
}
