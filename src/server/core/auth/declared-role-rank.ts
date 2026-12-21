/**
 * Declared ASCENDING role rank (`layer: core`, pure, zero imports): the one host-declared role table, split out of
 * `persona-rank.ts` so the confirmation kernel's remaining readers (tenancy `peerTierOf`, the C21 router-scoped guard
 * tier; both pending the wire `equal_tier_peer` / dominance-witness migration) pull in the table alone, never the
 * host's persona-witness ordering. Higher number = more privilege; an undeclared / opaque role ranks `-1`.
 */

/** Canonical declared roles (aliases folded below). */
const CANONICAL_RANK: Readonly<Record<string, number>> = Object.freeze({
  guest: 0,
  viewer: 0,
  member: 1,
  editor: 2,
  manager: 2,
  billing: 2,
  admin: 3,
  owner: 4,
  superadmin: 5,
})
/** Alternate spellings of a canonical role (`user` ranks as `member`, `readonly` as `viewer`). */
const ROLE_ALIASES: Readonly<Record<string, string>> = Object.freeze({
  user: 'member',
  readonly: 'viewer',
})
/** Rank of the lowest ordinary (non-privileged) member tier; a privileged role ranks strictly above it. */
export const MEMBER_RANK = CANONICAL_RANK.member!
/** Rank of the administrative tier; the functional mid tier (`editor`, `manager`, `billing`) sits strictly between. */
export const ADMIN_RANK = CANONICAL_RANK.admin!
/** Rank of the tenant-owner tier: a declared role ranked strictly above it holds platform (cross-tenant) scope. */
export const OWNER_RANK = CANONICAL_RANK.owner!

/** The canonical declared role a role string names (`'User'` -> `member`), else `null` (undeclared / opaque). */
export function canonicalRole(role: string | null | undefined): string | null {
  const r = typeof role === 'string' ? role.trim().toLowerCase() : ''
  const c = Object.hasOwn(ROLE_ALIASES, r) ? ROLE_ALIASES[r]! : r
  return Object.hasOwn(CANONICAL_RANK, c) ? c : null
}

/** Ascending declared rank of a role (`superadmin` 5 > `owner` 4 > `admin` 3 > ...), else `-1`. */
export function rankRole(role: string | null | undefined): number {
  const c = canonicalRole(role)
  return c === null ? -1 : CANONICAL_RANK[c]!
}

/** True when a declared role ranks strictly above the member tier (a role guard can restrict a member to it). */
export const isPrivilegedRole = (role: string): boolean => rankRole(role) > MEMBER_RANK

/** Structural `role@tenant` / `role (tenant)` membership: the role token alone. */
const MEMBERSHIP_ROLE_RE = /^([^@()]+?)\s*(?:@[^@()\s]+|\([^()]+\))$/

/**
 * The declared role token of a configured role string with a structural membership suffix (`role@tenant`,
 * `role (tenant)`) split off (`'superadmin@acme'` -> `'superadmin'`), else the trimmed string; `null` when blank.
 * Purely structural: the token is not ranked here (callers rank it, an opaque token stays opaque).
 */
export function declaredRoleToken(role: string | null | undefined): string | null {
  const r = typeof role === 'string' ? role.trim() : ''
  if (!r) return null
  const token = (MEMBERSHIP_ROLE_RE.exec(r)?.[1] ?? r).trim()
  return token || null
}

/**
 * True when a declared role holds platform (instance-wide, cross-tenant) scope: its membership-split token, folded for
 * case and separators (`Super Admin`, `super-admin`, `super_admin@acme`), ranks strictly above the tenant-owner tier on
 * the one declared ladder. Structural only (no role-name word list): a tenant-scoped `admin`, `owner`, `org_admin`,
 * `staff` or opaque label is never platform scope. DJ-GFT: the tenancy kernel rejects it `prober_platform_scope`.
 */
export function isPlatformScopeRole(role: string | null | undefined): boolean {
  const token = declaredRoleToken(role)
  return token !== null && rankRole(token.replace(/[\s_-]/g, '')) > OWNER_RANK
}

/**
 * The ONE grid role of an operator-configured persona, shared by the live seam (`projectV9Principals`) and the retest
 * projection (`provePersonasOfGrant`): the canonical `superadmin` when the host attests platform scope — the typed
 * vault/seed `platformScope` flag (never the wire) or a structural platform-scope role label — so a tenant-scoped
 * `admin` / `owner` privilege never shadows it; else the declared privilege, the role label, or the classifier tier.
 */
export function declaredGridRoleOf(
  p: {
    readonly platformScope?: boolean | null
    readonly privilege?: string | null
    readonly roleLabel?: string | null
  },
  elevated: boolean,
): string {
  if (p.platformScope === true || isPlatformScopeRole(p.roleLabel)) return 'superadmin'
  return p.privilege || p.roleLabel?.trim() || (elevated ? 'owner' : 'member')
}
