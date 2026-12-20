/**
 * Single authoritative typed persona privilege & tenant metadata classifier
 * (`src/server/persona-privilege.ts`).
 *
 * Privilege tier comes strictly from explicit typed persona config (`privilege`, structured `memberships`,
 * typed `tenants`). Free-text `roleLabel` / `role` words and `handle` spelling never confer or lower a tier:
 * an untyped persona classifies `typed: false` and fails closed (never a default low-privilege actor, so
 * never one side of a privilege premise). Label annotations only ever remove eligibility (revoked/stale,
 * `memberships=`) or add declared tenants (`tenantRef` first), which same-tenant vetoes rely on.
 */

import type { PersonaPrivilege, PersonaTenancyScope } from '../domain/persona.ts'

/** The declared mid-tier privilege (`viewer < member < editor < admin < owner`); matched exactly, never by label text. */
const DECLARED_EDITOR: PersonaPrivilege = 'editor'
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

const REVOKED_TOKEN_RE = /(?:^|[^a-z0-9])(?:revoked|demoted|stale|disabled|suspended|former|expired)(?:[^a-z0-9]|$)/i
const HIGH_ADMIN_TOKEN_RE = /(?:^|[^a-z0-9])(?:owner|admin|superadmin|superuser|root)(?:[^a-z0-9]|$)/i
const ELEVATED_ROLE_TOKEN_RE = /(?:^|[^a-z0-9])(?:owner|admin|superadmin|superuser|root|elevated|bot|service|svc|system|internal|moderator|mod|staff|operator)(?:[^a-z0-9]|$)/i
/**
 * Universal privilege rank ladder (aligned with `principal.ts` `EXPLICIT_PRIVILEGE_RANK`):
 *   rank 0 `low`      — anonymous / outsider / non-member / guest / viewer / read-only personas;
 *   rank 1 `standard` — ordinary tenant members / users;
 *   rank 2 `standard` — a declared mid-tier `editor` (`DECLARED_EDITOR_RANK`): above members, below every elevated tier;
 *   rank 2 `multi_tenant`, rank 3 `revoked_stale`, rank 4-5 `elevated`.
 */
const LOWEST_PRIV_ROLE_TOKEN_RE = /(?:^|[^a-z0-9])(?:anon|anonymous|unauthenticated|public|outsider|non[_-]?member|no[_-]?org|external|guest|viewer|readonly|read[_-]?only|observer|limited|basic|free|low|unprivileged)(?:[^a-z0-9]|$)/i
const STANDARD_ROLE_TOKEN_RE = /(?:^|[^a-z0-9])(?:member|user|standard|customer|employee|analyst|contributor|reader)(?:[^a-z0-9]|$)/i
const isNonElevatedRoleToken = (text: string): boolean => LOWEST_PRIV_ROLE_TOKEN_RE.test(text) || STANDARD_ROLE_TOKEN_RE.test(text)
const isRoleToken = (text: string): boolean => ELEVATED_ROLE_TOKEN_RE.test(text) || isNonElevatedRoleToken(text)
const MEMBERSHIP_PAIR_RE = /(?:\[[^\]]+\]|[^,;\s]+[:@][^,;\s]+)/
const GENERIC_TENANT_TOKENS = new Set([
  'member', 'user', 'admin', 'owner', 'viewer', 'editor', 'guest', 'staff', 'operator', 'manager',
  'support', 'service', 'bot', 'moderator', 'revoked', 'stale', 'expired', 'disabled', 'inactive',
  'active', 'default', 'standard', 'primary', 'secondary', 'low', 'high', 'read', 'write', 'public',
  'anon', 'anonymous', 'dual', 'multi', 'tenant', 'org', 'workspace', 'account', 'team', 'company', 'role',
])

/**
 * Non-tenant `key=value` annotations (e.g. `[slug=acme]`, `id=...`, `email=...`) carried in role labels.
 * They describe display/lookup metadata, never a tenant membership, so they are stripped before any
 * tenant or membership parsing (`tenant_id=` / `tenant=` / `org=` stay intact).
 */
const NON_TENANT_META_RE = /(^|[\s[;,])(?:(?:org|tenant|workspace|team|account)[_-]?slug|slug|id|uid|uuid|email|handle|name|display[_-]?name|user[_-]?id|sub)\s*=\s*[^\s;,\]]*/gi

function stripNonTenantMetadata(label: string): string {
  return label.replace(NON_TENANT_META_RE, '$1 ')
}

function normalizeTenantToken(raw: unknown): string | undefined {
  if (typeof raw !== 'string') return undefined
  const norm = raw.trim().toLowerCase().replace(/[\s-]+/g, '_')
  if (norm.length < 2 || GENERIC_TENANT_TOKENS.has(norm)) return undefined
  return norm
}

function addTenant(target: Set<string>, raw: unknown): void {
  const norm = normalizeTenantToken(raw)
  if (norm) target.add(norm)
}

interface ParsedMembership {
  tenant?: string
  roleText: string
}

function membership(tenant: string | undefined, roleText: string): ParsedMembership {
  return tenant === undefined ? { roleText } : { tenant, roleText }
}

function parseRoleLabelMemberships(roleLabel: string): ParsedMembership[] {
  const raw = stripNonTenantMetadata(roleLabel).trim()
  if (!raw) return []
  let stripped = raw.replace(/^.*?\bmemberships?\s*[:=]\s*/i, '')
  const hadPrefix = stripped !== raw
  // `memberships=...` embedded in a bracket annotation ends at the closing `]` (drop the `(<tenantId>)` suffix).
  if (hadPrefix) stripped = stripped.replace(/\].*$/s, '').replace(/\s*\([^()]*\)\s*$/, '')
  const parts = stripped.split(/[,;]+/).map(s => s.trim()).filter(Boolean)
  if (parts.length < 2) return []
  const pairCount = parts.filter(part => MEMBERSHIP_PAIR_RE.test(part)).length
  if (!hadPrefix && pairCount < 2) return []
  return parts.map(part => {
    const bracket = /\[([^\]]+)\]/.exec(part)
    if (bracket) {
      return membership(normalizeTenantToken(bracket[1]), part.replace(bracket[0], ' ').trim())
    }
    const colon = /^([^:@\s]+)\s*[:@]\s*([^:@\s]+)$/.exec(part)
    if (colon) {
      const left = colon[1]!, right = colon[2]!
      const leftIsRole = isRoleToken(left)
      const rightIsRole = isRoleToken(right)
      if (rightIsRole && !leftIsRole) return membership(normalizeTenantToken(left), right)
      return membership(normalizeTenantToken(right), left)
    }
    return { roleText: part }
  })
}

function collectStructuredMemberships(input: PersonaMetadataInput, tenants: Set<string>): ParsedMembership[] {
  const out: ParsedMembership[] = []
  const raw = input.memberships
  if (Array.isArray(raw)) {
    for (const item of raw) {
      if (typeof item === 'string') {
        const parsed = parseRoleLabelMemberships(`memberships=${item}`)
        if (parsed.length) out.push(...parsed)
        else {
          const colon = /^([^:@\s]+)\s*[:@]\s*([^:@\s]+)$/.exec(item.trim())
          if (colon) {
            const left = colon[1]!, right = colon[2]!
            const rightIsRole = isRoleToken(right)
            const leftIsRole = isRoleToken(left)
            const tenant = normalizeTenantToken(rightIsRole && !leftIsRole ? left : right)
            const roleText = rightIsRole && !leftIsRole ? right : left
            if (tenant) tenants.add(tenant)
            out.push(membership(tenant, roleText))
          } else {
            addTenant(tenants, item)
          }
        }
      } else if (item && typeof item === 'object') {
        const tenant = normalizeTenantToken(item.tenant)
        if (tenant) tenants.add(tenant)
        out.push(membership(tenant, `${item.privilege ?? ''} ${item.role ?? ''}`.trim()))
      }
    }
  } else if (raw && typeof raw === 'object') {
    for (const [k, v] of Object.entries(raw)) {
      const tenant = normalizeTenantToken(k)
      if (tenant) tenants.add(tenant)
      out.push(membership(tenant, typeof v === 'string' ? v : ''))
    }
  }
  // An explicit `memberships=...` annotation is structured config; it can only demote to `multi_tenant`.
  const roleLabel = (input.roleLabel ?? input.role ?? '').trim()
  if (out.length === 0 && roleLabel) {
    for (const m of parseRoleLabelMemberships(roleLabel)) {
      if (m.tenant) tenants.add(m.tenant)
      out.push(m)
    }
  }
  return out
}

function extractStructuredTenants(input: PersonaMetadataInput, tenants: Set<string>): void {
  addTenant(tenants, input.tenant)
  addTenant(tenants, input.tenantRef)
  if (Array.isArray(input.tenants)) {
    for (const t of input.tenants) addTenant(tenants, t)
  }
  // Declared tenant annotations in the operator label stay tenant facts: same-tenant vetoes (0 FP) need every
  // membership a persona declares. They never confer a privilege tier.
  const roleLabel = stripNonTenantMetadata(input.roleLabel ?? input.role ?? '').trim()
  if (!roleLabel) return
  for (const m of roleLabel.matchAll(/(?:tenant|org|workspace|account|team)\s*[:=]\s*([a-z0-9][a-z0-9._-]{1,40})/gi)) {
    addTenant(tenants, m[1])
  }
  for (const m of roleLabel.matchAll(/\(([a-z0-9][a-z0-9._-]{1,40})\)/gi)) {
    addTenant(tenants, m[1])
  }
  for (const m of roleLabel.matchAll(/\[([a-z0-9][a-z0-9._-]{1,40})\]/gi)) {
    addTenant(tenants, m[1])
  }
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
 *   1. Revoked/stale status (explicit `privilege`, else a revoked marker in `roleLabel` / `handle`; only ever
 *      removes eligibility, never confers a tier)
 *   2. Explicit multi-tenant structured `memberships` (array/map): any non-elevated membership => `multi_tenant`
 *      (even when the primary `privilege` is `admin`, since a single-tenant privilege field cannot describe a
 *      persona's other memberships)
 *   3. Explicit single-tenant typed `privilege` config field
 *   4. Explicit typed `tenants: [a, b]` => `multi_tenant`
 *   5. Otherwise untyped (`typed: false`): free-text `roleLabel` and `handle` spelling never confer a tier, so an
 *      untyped persona is never a default low-privilege actor nor an elevated one (fail closed).
 */
export function classifyPersonaMetadata(input: PersonaMetadataInput): PersonaPrivilegeClassification {
  const handle = (input.handle ?? '').trim()
  const roleLabel = (input.roleLabel ?? input.role ?? '').trim()
  const explicitPriv = (input.privilege ?? '').trim().toLowerCase()

  const tenantSet = new Set<string>()
  const memberships = collectStructuredMemberships(input, tenantSet)
  const explicitTenantsCount = new Set((input.tenants ?? []).map(normalizeTenantToken).filter((t): t is string => Boolean(t))).size
  extractStructuredTenants(input, tenantSet)
  const tenants = [...tenantSet]
  const hasExplicitMultiTenants = memberships.length >= 2 || explicitTenantsCount >= 2

  // 1. Revoked/stale status: privilege field first, then roleLabel or handle whenever not elevated
  //    (a non-elevated privilege enum like `viewer`/`member` cannot itself express revocation).
  const nonElevatedRevokedMeta = (Boolean(roleLabel) && REVOKED_TOKEN_RE.test(roleLabel)) ||
    (Boolean(handle) && REVOKED_TOKEN_RE.test(handle))
  if (explicitPriv
    ? (REVOKED_TOKEN_RE.test(explicitPriv) || (nonElevatedRevokedMeta && !ELEVATED_ROLE_TOKEN_RE.test(explicitPriv)))
    : nonElevatedRevokedMeta) {
    return makeClassification('revoked', 'revoked_stale', 3, tenants, false)
  }

  // 2. Explicit multi-tenant memberships win over a single-tenant `privilege` field.
  if (memberships.length >= 2) {
    const hasNonElevated = memberships.some(
      m => isNonElevatedRoleToken(m.roleText) || !ELEVATED_ROLE_TOKEN_RE.test(m.roleText),
    )
    if (hasNonElevated) {
      return makeClassification('low', 'multi_tenant', 2, tenants, true)
    }
    return makeClassification('elevated', 'elevated', 5, tenants, false)
  }

  // 3. Explicit single-tenant typed `privilege` field (never overridden by label or handle text). Without
  //    structured memberships an elevated privilege over bare `tenants: [a, b]` stays elevated.
  if (explicitPriv) {
    if (HIGH_ADMIN_TOKEN_RE.test(explicitPriv) || explicitPriv === 'elevated') {
      return makeClassification('elevated', 'elevated', 5, tenants, false)
    }
    if (ELEVATED_ROLE_TOKEN_RE.test(explicitPriv)) {
      return makeClassification('elevated', 'elevated', 4, tenants, false)
    }
    if (hasExplicitMultiTenants) return makeClassification('low', 'multi_tenant', 2, tenants, true)
    // The declared mid tier keeps its own rung (never collapsed into `member`), yet stays non-elevated.
    if (explicitPriv === DECLARED_EDITOR) {
      return makeClassification('low', 'standard', DECLARED_EDITOR_RANK, tenants, false)
    }
    // `viewer`-style typed privileges are the lowest rung; every other non-elevated typed privilege
    // (`member`, ...) is a standard tenant member.
    return LOWEST_PRIV_ROLE_TOKEN_RE.test(explicitPriv)
      ? makeClassification('low', 'low', 0, tenants, false)
      : makeClassification('low', 'standard', 1, tenants, false)
  }

  // 4. Typed multi-tenant `tenants` list without a privilege: multi-tenant personas are never default actors.
  if (explicitTenantsCount >= 2) {
    return makeClassification('low', 'multi_tenant', 2, tenants, true)
  }

  // 5. Untyped: ordered as a standard member, but `typed: false` keeps it out of every privilege premise.
  return makeClassification('low', 'standard', 1, tenants, false, false)
}

/**
 * A persona's typed tenancy scope: the operator's `tenantRef` (`declared`) wins; otherwise the first tenant parsed out
 * of the free-text role label (`GENERIC_TENANT_TOKENS` filtered) is a `label_fallback`, reported to `onLabelFallback`
 * so every caller counts how many tenants still rest on label text; else `unscoped`.
 */
export function personaTenancyScopeOf(
  input: PersonaMetadataInput,
  onLabelFallback: (handle: string) => void,
): PersonaTenancyScope {
  const declared = (input.tenantRef ?? '').trim().toLowerCase()
  if (declared) return { kind: 'declared', tenant: declared }
  const parsed = classifyPersonaMetadata(input).tenants[0]
  if (parsed === undefined) return { kind: 'unscoped' }
  onLabelFallback(input.handle)
  return { kind: 'label_fallback', tenant: parsed }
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
