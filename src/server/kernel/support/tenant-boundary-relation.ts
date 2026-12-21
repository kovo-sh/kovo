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
import { isAnonExchange, isNamedTenant, normStr, PUBLIC_TENANTS } from './tenant-identity.ts'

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
  /**
   * Host-attested (vault `platformScope`) platform scope of the actor; absent on legacy string-only vaults, whose
   * `actorRole` platform-scope token ({@link isPlatformScopeToken}) still seals them.
   */
  readonly actorPlatformScope?: boolean
  readonly credentialFingerprint?: string | null
}

/** True when an actor holds platform scope: the host-attested typed flag, or the legacy platform-scope role token. */
const holdsPlatformScope = (ex: BoundaryActor): boolean =>
  ex.actorPlatformScope === true || isPlatformScopeToken(ex.actorRole)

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
 * DJ-GFT S3 (fail closed): `prober_platform_scope` when the prober, or any exchange of the pool sent by the same
 * principal, holds platform scope (`actorPlatformScope`, or an `isPlatformScopeToken` role). The principal is keyed by its non-empty,
 * non-public `actorPersona` OR its non-empty `credentialFingerprint` (never its tenant, so a wider match only rejects
 * more): a platform-scope role the prober shows anywhere in the round is never a cross-tenant isolation break.
 */
export function proberScopeReject(
  prober: Parameters<typeof boundaryPartyOf>[0],
  pool: readonly Parameters<typeof boundaryPartyOf>[0][],
): Extract<TenantBoundaryRejectCode, 'prober_platform_scope'> | null {
  const persona = normStr(prober.actorPersona),
    fingerprint = normStr(prober.credentialFingerprint)
  const named = persona !== '' && !PUBLIC_TENANTS.has(persona)
  const samePrincipal = (x: Parameters<typeof boundaryPartyOf>[0]): boolean =>
    (named && normStr(x.actorPersona) === persona) ||
    (fingerprint !== '' && normStr(x.credentialFingerprint) === fingerprint)
  return holdsPlatformScope(prober) || pool.some(x => samePrincipal(x) && holdsPlatformScope(x))
    ? 'prober_platform_scope'
    : null
}

/** The exchanges of a tenancy claim (the `TenancyCanaryInput` shape) the prober seal and the holder witness read. */
export interface ClaimExchanges<E extends BoundaryActor> {
  readonly victimSetupExchange?: E
  readonly probeExchange: E
  readonly attackerBaselineExchange?: E
  readonly beforeReadExchange?: E
  readonly afterReadExchange?: E
  readonly controlExchanges?: readonly E[]
  readonly anonExchanges?: readonly E[]
  readonly transcript?: readonly E[]
  readonly priorRunGrants?: readonly E[] // absent on legacy inputs: read as `[]`
  readonly tenantHierarchy?: TenantHierarchyAttestation
}

/** A claim's round exchanges in order: setup, probe, baseline, readbacks, controls, anon pool, transcript. */
export function claimExchanges<E extends BoundaryActor>(input: ClaimExchanges<E>): E[] {
  const hops = [
    input.victimSetupExchange,
    input.probeExchange,
    input.attackerBaselineExchange,
    input.beforeReadExchange,
    input.afterReadExchange,
  ]
  return [
    ...hops.filter((x): x is E => x !== undefined),
    ...(input.controlExchanges ?? []),
    ...(input.anonExchanges ?? []),
    ...(input.transcript ?? []),
  ]
}

/** A claim's host-sealed tenant hierarchy (absent: `unattested`, no ancestor veto). */
export const hierarchyOf = (input: ClaimExchanges<BoundaryActor>): TenantHierarchyAttestation =>
  input.tenantHierarchy ?? UNATTESTED_TENANT_HIERARCHY

/**
 * DJ-GFT S3: the cross-tenant prober seal of a tenancy claim: `prober_platform_scope` over the claim's round exchanges
 * and run-wide prior grants ({@link proberScopeReject}), else `prober_tenant_ancestor` when the caller's ancestor walk
 * (`anc`, {@link isAncestorTenant} over {@link hierarchyOf}) holds; `null` when neither applies.
 */
export function proberSealReject<E extends BoundaryActor>(
  input: ClaimExchanges<E>,
  anc: { readonly ancestor: boolean; readonly cycle: boolean },
): {
  readonly code: Extract<
    TenantBoundaryRejectCode,
    'prober_platform_scope' | 'prober_tenant_ancestor'
  >
  readonly detail: string
} | null {
  const pool = [...claimExchanges(input), ...(input.priorRunGrants ?? [])]
  if (proberScopeReject(input.probeExchange, pool))
    return { code: 'prober_platform_scope', detail: PLATFORM_SCOPE_DETAIL }
  return anc.ancestor ? { code: 'prober_tenant_ancestor', detail: ancestorDetail(anc) } : null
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

/**
 * The reject code of a same-tenant owner / prober pair that is no equal peer (`null` for a `same_tenant_peer`): an
 * unclaimed pair, an asymmetric rank pair, or holder custody (credited only by its own server witness, never here).
 */
export function peerClaimReject(
  owner: Parameters<typeof boundaryPartyOf>[0],
  prober: Parameters<typeof boundaryPartyOf>[0],
  claimed: boolean,
): TenantBoundaryRejectCode | null {
  // Same-tenant only (the caller's `peer` gate): the hierarchy never reads a same-tenant pair.
  const rel = assessTenantBoundaryRelation(
    owner,
    prober,
    { sameTenantPeer: claimed ? 'claimed' : 'not_claimed' },
    UNATTESTED_TENANT_HIERARCHY,
  )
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

function assertNeverPrivilege(p: never): never {
  throw new Error(`unhandled persona privilege: ${String(p)}`)
}

function assertNeverRelation(r: never): never {
  throw new Error(`tenant boundary: unhandled relation ${JSON.stringify(r)}`)
}
