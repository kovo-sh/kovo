/**
 * Single authoritative typed persona privilege & tenant metadata classifier
 * (`src/server/persona-privilege.ts`).
 *
 * Privilege tier, tenants and revocation come strictly from explicit typed persona config (`privilege`, `tenantRef`,
 * `tenants`, `memberships`, `authState`). Free-text `roleLabel` / `role` words and `handle` spelling are display text and
 * are never parsed: an untyped persona classifies `typed: false` and fails closed (never a default low-privilege actor,
 * so never one side of a privilege premise), and one without a typed tenant is `unscoped`.
 */

import type { PersonaPrivilege, PersonaTenancyScope } from '../domain/persona.ts'
import { isRealTenant } from './core/auth/unauthenticated-persona.ts'

/** Lowest-privilege-first rank of a declared `editor`: strictly above `member` (1), strictly below `elevated` (4-5). */
export const DECLARED_EDITOR_RANK = 2

export type PersonaPrivilegeLevel = 'low' | 'elevated' | 'revoked'
export type PersonaPrivilegeTier = 'low' | 'standard' | 'multi_tenant' | 'revoked_stale' | 'elevated'

export interface PersonaMembershipInput {
  tenant: string
  role?: string | null
  privilege?: string | null
}

export interface PersonaMetadataInput {
  handle: string
  role?: string | null
  roleLabel?: string | null
  privilege?: string | null
  tenant?: string | null
  tenantRef?: string | null
  tenants?: readonly string[] | null
  memberships?: readonly (string | PersonaMembershipInput)[] | Readonly<Record<string, string>> | null
  /** Host-attested credential lifecycle state; exactly `'revoked'` removes eligibility (never confers a tier). */
  authState?: string | null
}

export interface PersonaPrivilegeClassification {
  /** Authoritative 3-level privilege classification. */
  privilege: PersonaPrivilegeLevel
  /** Normalized unique tenant identifiers from structured metadata (never `_a`/`_b` handle suffixes). */
  tenants: string[]
  /** Ordering tier for low-priv-first scheduling. */
  tier: PersonaPrivilegeTier
  elevated: boolean
  multiTenant: boolean
  revokedStale: boolean
  rank: number
  /** True only when the tier comes from explicit typed config; untyped personas are premise-ineligible. */
  typed: boolean
}

/** `\s` membership without a regex: `String.prototype.trim` strips exactly the ECMAScript WhiteSpace + LineTerminator set. */
const isSpace = (ch: string): boolean => ch.length > 0 && ch.trim() === ''

/** A declared typed privilege: the `PersonaPrivilege` enum, plus the classifier's own `elevated` tier name. */
type DeclaredPrivilege = PersonaPrivilege | 'elevated'
interface DeclaredRung {
  readonly privilege: Exclude<PersonaPrivilegeLevel, 'revoked'>
  readonly tier: PersonaPrivilegeTier
  readonly rank: number
}
/**
 * Universal privilege rank ladder over the declared enum only (aligned with `principal.ts` `EXPLICIT_PRIVILEGE_RANK`):
 *   rank 0 `low` — `viewer`; rank 1 `standard` — `member`; rank 2 `standard` — the declared mid-tier `editor`
 *   (`DECLARED_EDITOR_RANK`); rank 5 `elevated` — `admin` / `owner`. Other tiers: rank 2 `multi_tenant`,
 *   rank 3 `revoked_stale`. Any other spelling is not a declared privilege, so the persona stays untyped (fail closed).
 */
const DECLARED_PRIVILEGE_RUNG: Readonly<Record<DeclaredPrivilege, DeclaredRung>> = {
  viewer: { privilege: 'low', tier: 'low', rank: 0 },
  member: { privilege: 'low', tier: 'standard', rank: 1 },
  editor: { privilege: 'low', tier: 'standard', rank: DECLARED_EDITOR_RANK },
  admin: { privilege: 'elevated', tier: 'elevated', rank: 5 },
  owner: { privilege: 'elevated', tier: 'elevated', rank: 5 },
  elevated: { privilege: 'elevated', tier: 'elevated', rank: 5 },
}

/** Exact (case-insensitive) declared privilege lookup; never a substring or token match. */
function declaredPrivilegeOf(raw: string): DeclaredPrivilege | null {
  const norm = raw.trim().toLowerCase()
  return Object.hasOwn(DECLARED_PRIVILEGE_RUNG, norm) ? (norm as DeclaredPrivilege) : null
}
const isPairSeparator = (ch: string | undefined): boolean => ch === ':' || ch === '@'

/** Collapse every run of whitespace / `-` into one `_`. */
function underscoreSeparators(raw: string): string {
  let out = ''
  let inRun = false
  for (const ch of raw) {
    const sep = ch === '-' || isSpace(ch)
    if (sep && !inRun) out += '_'
    else if (!sep) out += ch
    inRun = sep
  }
  return out
}

/**
 * A tenant token is structural: never a declared privilege enum value (that names a role), never a `key=value`
 * pair, and never the host's shared "no tenant" sentinel ({@link isRealTenant}).
 */
function normalizeTenantToken(raw: unknown): string | undefined {
  if (typeof raw !== 'string') return undefined
  const norm = underscoreSeparators(raw.trim().toLowerCase())
  if (norm.length < 2 || norm.includes('=') || declaredPrivilegeOf(norm) !== null || !isRealTenant(norm)) {
    return undefined
  }
  return norm
}

function addTenant(target: Set<string>, raw: unknown): void {
  const norm = normalizeTenantToken(raw)
  if (norm) target.add(norm)
}

type MembershipPair = readonly [left: string, right: string]
type PairOrientation = 'role_first' | 'tenant_first'

/** Exactly one `:` / `@` separator between two non-empty, whitespace-free sides; otherwise `null`. */
function colonPair(part: string): MembershipPair | null {
  const chars = [...part]
  const seps = chars.flatMap((ch, i) => (isPairSeparator(ch) ? [i] : []))
  if (seps.length !== 1) return null
  const left = chars.slice(0, seps[0]).join('').trim()
  const right = chars.slice(seps[0]! + 1).join('').trim()
  const solid = (side: string): boolean => side.length > 0 && ![...side].some(isSpace)
  return solid(left) && solid(right) ? [left, right] : null
}

/** A pair whose exactly one side is a declared privilege fixes its own orientation; otherwise `null`. */
function declaredOrientation([left, right]: MembershipPair): PairOrientation | null {
  const leftDeclared = declaredPrivilegeOf(left) !== null
  const rightDeclared = declaredPrivilegeOf(right) !== null
  if (leftDeclared === rightDeclared) return null
  return rightDeclared ? 'tenant_first' : 'role_first'
}

/**
 * Column orientation of one membership list: the first pair with exactly one declared privilege side fixes the role
 * column for every pair in the list; with none, role-first (`role:tenant`, the kernel's `parseRoleMemberships` grammar).
 */
function listOrientation(pairs: readonly MembershipPair[]): PairOrientation {
  for (const pair of pairs) {
    const fixed = declaredOrientation(pair)
    if (fixed) return fixed
  }
  return 'role_first'
}

function pairTenant(pair: MembershipPair, column: PairOrientation): string {
  return (declaredOrientation(pair) ?? column) === 'tenant_first' ? pair[0] : pair[1]
}

/** Adds every typed membership's tenant to `tenants`; returns how many memberships the persona declares. */
function collectTypedMemberships(raw: PersonaMetadataInput['memberships'], tenants: Set<string>): number {
  if (!raw) return 0
  if (!Array.isArray(raw)) {
    const keys = Object.keys(raw)
    for (const key of keys) addTenant(tenants, key)
    return keys.length
  }
  const items: readonly (string | PersonaMembershipInput)[] = raw
  const pairs = items.map(item => (typeof item === 'string' ? colonPair(item) : null))
  const column = listOrientation(pairs.filter((p): p is MembershipPair => p !== null))
  let count = 0
  items.forEach((item, i) => {
    const pair = pairs[i]
    if (typeof item !== 'string') addTenant(tenants, item.tenant)
    else if (pair) addTenant(tenants, pairTenant(pair, column))
    else return addTenant(tenants, item)
    count += 1
  })
  return count
}

function makeClassification(
  privilege: PersonaPrivilegeLevel,
  tier: PersonaPrivilegeTier,
  rank: number,
  tenants: string[],
  multiTenant = false,
  typed = true,
): PersonaPrivilegeClassification {
  return {
    privilege,
    tenants,
    tier,
    elevated: privilege === 'elevated',
    multiTenant,
    revokedStale: privilege === 'revoked',
    rank,
    typed,
  }
}

/**
 * Authoritative typed persona metadata classifier.
 * Precedence:
 *   1. Revoked status: typed `authState` or `privilege` exactly `revoked` (removes eligibility, never confers a tier)
 *   2. Two or more typed `memberships` (array/map) => `multi_tenant`, whatever the membership role words say (even when
 *      the primary `privilege` is `admin`: a single-tenant privilege field cannot describe other memberships)
 *   3. Explicit single-tenant typed `privilege` config field, matched exactly against the declared enum
 *   4. Explicit typed `tenants: [a, b]` => `multi_tenant`
 *   5. Otherwise untyped (`typed: false`): free-text `roleLabel` and `handle` spelling never confer a tier, so an
 *      untyped persona is never a default low-privilege actor nor an elevated one (fail closed).
 */
export function classifyPersonaMetadata(input: PersonaMetadataInput): PersonaPrivilegeClassification {
  const explicitPriv = (input.privilege ?? '').trim().toLowerCase()
  const declared = declaredPrivilegeOf(explicitPriv)
  const rung = declared === null ? null : DECLARED_PRIVILEGE_RUNG[declared]

  const tenantSet = new Set<string>()
  const membershipCount = collectTypedMemberships(input.memberships, tenantSet)
  const explicitTenants = new Set<string>()
  for (const tenant of input.tenants ?? []) addTenant(explicitTenants, tenant)
  addTenant(tenantSet, input.tenant)
  addTenant(tenantSet, input.tenantRef)
  const tenants = [...new Set([...tenantSet, ...explicitTenants])]

  // 1. Typed revocation.
  if (explicitPriv === 'revoked' || (input.authState ?? '').trim().toLowerCase() === 'revoked') {
    return makeClassification('revoked', 'revoked_stale', 3, tenants, false)
  }

  // 2. Multi-tenant memberships win over a single-tenant `privilege` field.
  if (membershipCount >= 2) return makeClassification('low', 'multi_tenant', 2, tenants, true)

  // 3. Explicit single-tenant declared `privilege` (never overridden by label or handle text). Without structured
  //    memberships an elevated privilege over bare `tenants: [a, b]` stays elevated. The declared mid tier `editor`
  //    keeps its own rung (never collapsed into `member`), yet stays non-elevated.
  if (rung !== null) {
    if (rung.privilege !== 'elevated' && explicitTenants.size >= 2) return makeClassification('low', 'multi_tenant', 2, tenants, true)
    return makeClassification(rung.privilege, rung.tier, rung.rank, tenants, false)
  }

  // 4. Typed multi-tenant `tenants` list without a privilege: multi-tenant personas are never default actors.
  if (explicitTenants.size >= 2) {
    return makeClassification('low', 'multi_tenant', 2, tenants, true)
  }

  // 5. Untyped: ordered as a standard member, but `typed: false` keeps it out of every privilege premise.
  return makeClassification('low', 'standard', 1, tenants, false, false)
}

/**
 * A persona's typed tenancy scope: the operator's `tenantRef` (`declared`), else `unscoped` (fail closed). Label text is
 * never parsed, so `_onLabelFallback` never fires; it stays only for the callers' existing signature.
 */
export function personaTenancyScopeOf(
  input: PersonaMetadataInput,
  _onLabelFallback: (handle: string) => void,
): PersonaTenancyScope {
  const declared = (input.tenantRef ?? '').trim().toLowerCase()
  return declared ? { kind: 'declared', tenant: declared } : { kind: 'unscoped' }
}

/** Backwards-compatible wrapper accepting either `(handle, roleLabel?, extras?)` or a structured `PersonaMetadataInput`. */
export function classifyPersonaPrivilege(
  handleOrInput: string | PersonaMetadataInput,
  roleLabel?: string | null,
  extras?: Omit<PersonaMetadataInput, 'handle' | 'roleLabel'>,
): PersonaPrivilegeClassification {
  if (typeof handleOrInput === 'object' && handleOrInput !== null) {
    return classifyPersonaMetadata(handleOrInput)
  }
  return classifyPersonaMetadata({
    handle: handleOrInput,
    ...(roleLabel === undefined ? {} : { roleLabel }),
    ...extras,
  })
}

/** A persona classification paired with its stable configured position (lower = earlier in config). */
export interface RankedPersona<T> {
  item: T
  cls: PersonaPrivilegeClassification
  configIndex: number
}

/**
 * Default low-privilege origin persona: typed, never elevated, revoked/stale, or multi-tenant. Those (and
 * untyped) personas stay available as explicit fallbacks, but never as the default passive/discovery actor.
 */
export function isDefaultLowPrivPersona(cls: PersonaPrivilegeClassification): boolean {
  return cls.typed && !cls.elevated && !cls.revokedStale && !cls.multiTenant
}

/**
 * Single authoritative lowest-privilege-first persona ordering spine: `classifyPersonaMetadata` rank ASC,
 * tie-broken by `configIndex` ASC (the caller-supplied configured order, else the input position).
 * Never alphabetical — handle spelling carries no privilege meaning.
 */
export function rankPersonasLowestPrivFirst<T>(
  items: Iterable<T>,
  metadataOf: (item: T) => PersonaMetadataInput & { configIndex?: number | null },
): RankedPersona<T>[] {
  return [...items]
    .map((item, position) => {
      const meta = metadataOf(item)
      const configIndex = typeof meta.configIndex === 'number' && Number.isFinite(meta.configIndex) ? meta.configIndex : position
      return { item, cls: classifyPersonaMetadata(meta), configIndex, position }
    })
    .sort((a, b) => (a.cls.rank - b.cls.rank) || (a.configIndex - b.configIndex) || (a.position - b.position))
    .map(({ item, cls, configIndex }) => ({ item, cls, configIndex }))
}
const sharesTenant = (a: readonly string[], b: readonly string[]): boolean =>
  a.some(tenant => b.includes(tenant))

/** Tenants unknown on either side cannot prove a shared tenant, so they never disqualify a candidate. */
const disjointTenants = (a: readonly string[], b: readonly string[]): boolean =>
  a.length === 0 || b.length === 0 || !sharesTenant(a, b)

/**
 * Stratified representative persona selection for the Phase-0 browser crawl: up to one highest-privilege
 * primary-tenant owner/admin, one same-tenant lower-privilege member, and one peer-tenant owner/admin, in that order.
 * The primary tenant is the lowest-privilege member's tenant (the default discovery actor); revoked/stale and
 * multi-tenant personas never qualify. Without any elevated persona, the low-privilege-first fallback is unchanged
 * (low-privilege personas, else every usable persona; `[]` means anonymous-only).
 */
export function selectStratifiedCrawlPersonas(
  ranked: readonly RankedPersona<string>[],
  usable: (handle: string) => boolean = () => true,
): string[] {
  const live = ranked.filter(entry => usable(entry.item) && !entry.cls.revokedStale)
  const lowPriv = live.filter(entry => isDefaultLowPrivPersona(entry.cls))
  // Highest privilege first; configured order breaks ties (never alphabetical).
  const elevated = live
    .filter(entry => entry.cls.elevated && !entry.cls.multiTenant)
    .sort((a, b) => b.cls.rank - a.cls.rank || a.configIndex - b.configIndex)
  if (elevated.length === 0) {
    const fallback = lowPriv.length > 0 ? lowPriv : live
    return fallback.map(entry => entry.item)
  }
  const anchor = lowPriv[0]
  const primaryTenants = anchor?.cls.tenants ?? []
  const owner =
    elevated.find(entry => sharesTenant(entry.cls.tenants, primaryTenants)) ?? elevated[0]!
  const ownerTenants = owner.cls.tenants.length > 0 ? owner.cls.tenants : primaryTenants
  // Same-tenant member first, then a member whose tenant is unknown, then the default discovery actor.
  const member =
    lowPriv.find(entry => sharesTenant(entry.cls.tenants, ownerTenants)) ??
    lowPriv.find(entry => entry.cls.tenants.length === 0) ??
    anchor
  const peer = elevated.find(
    entry => entry !== owner && disjointTenants(entry.cls.tenants, ownerTenants),
  )
  return [owner, member, peer]
    .filter((entry): entry is RankedPersona<string> => Boolean(entry))
    .map(entry => entry.item)
}

/** Why one persona cannot anchor a cross-account premise; `null` when it can. */
export type PersonaAccessGap = 'untyped' | 'tenant' | 'revoked'

/** Non-secret typed access descriptor for one configured persona (never credentials, cookies, or headers). */
export interface PersonaAccessDescriptor {
  handle: string
  roleLabel: string | null
  /** Typed privilege tier, or `untyped` when the persona carries no explicit privilege config (fails closed). */
  privilegeTier: PersonaPrivilegeTier | 'untyped'
  tenantRef: string | null
  /** Picked by the Phase-0 stratified crawl selector itself, so the UI and the crawler never disagree. */
  crawlSelected: boolean
  gap: PersonaAccessGap | null
}

/** N-persona typed access matrix: every configured persona, never a fixed number of slots. */
export interface PersonaAccessMatrix {
  /** Lowest-privilege first (configured order breaks ties). */
  personas: PersonaAccessDescriptor[]
  /** Distinct tenants declared by typed, non-revoked personas. */
  tenants: string[]
  /** A typed elevated persona and a typed lower-privilege persona share a tenant. */
  crossPrivilegeReady: boolean
  /** Typed single-tenant personas sit in at least two disjoint tenants. */
  crossTenantReady: boolean
}

function accessGap(cls: PersonaPrivilegeClassification): PersonaAccessGap | null {
  if (cls.revokedStale) return 'revoked'
  if (!cls.typed) return 'untyped'
  return cls.tenants.length === 0 ? 'tenant' : null
}

/**
 * Typed access matrix over all `N` configured personas, derived from `classifyPersonaMetadata` and the same
 * `selectStratifiedCrawlPersonas` selector the Phase-0 crawl uses. Untyped personas report `gap: 'untyped'`
 * and never count toward cross-privilege / cross-tenant readiness.
 */
export function personaAccessMatrix(personas: readonly PersonaMetadataInput[]): PersonaAccessMatrix {
  const byHandle = new Map(personas.map(p => [p.handle, p]))
  const ranked = rankPersonasLowestPrivFirst(byHandle.keys(), handle => byHandle.get(handle)!)
  const crawl = new Set(selectStratifiedCrawlPersonas(ranked))
  const ready = ranked.filter(entry => accessGap(entry.cls) === null && !entry.cls.multiTenant)
  const elevated = ready.filter(entry => entry.cls.elevated)
  const lower = ready.filter(entry => isDefaultLowPrivPersona(entry.cls))
  const tenants = new Set(
    ranked.filter(entry => entry.cls.typed && !entry.cls.revokedStale).flatMap(entry => entry.cls.tenants),
  )
  return {
    personas: ranked.map(({ item, cls }) => ({
      handle: item,
      roleLabel: byHandle.get(item)!.roleLabel ?? byHandle.get(item)!.role ?? null,
      privilegeTier: cls.typed || cls.revokedStale ? cls.tier : 'untyped',
      tenantRef: byHandle.get(item)!.tenantRef ?? cls.tenants[0] ?? null,
      crawlSelected: crawl.has(item),
      gap: accessGap(cls),
    })),
    tenants: [...tenants],
    crossPrivilegeReady: elevated.some(e => lower.some(m => sharesTenant(e.cls.tenants, m.cls.tenants))),
    crossTenantReady: ready.some(a => ready.some(b => !sharesTenant(a.cls.tenants, b.cls.tenants))),
  }
}
