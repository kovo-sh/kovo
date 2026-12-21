/**
 * Declared ASCENDING privilege rank (`layer: core`, pure, type-only imports): the one host-declared role order, split
 * out of `persona-rank.ts` so the confirmation kernel's remaining readers (tenancy `peerTierOf`, the C21 router-scoped
 * guard tier; both pending the wire `equal_tier_peer` / dominance-witness migration) pull in the order alone, never the
 * host's persona-witness ordering. WAVE-BL12: the order is the closed typed `PersonaPrivilege` ladder
 * (`viewer < member < editor < admin < owner`, `domain/persona.ts`) plus the one platform-scope token; there is no
 * alias or free-text role table (`manager`, `user`, `guest` stay opaque). Higher number = more privilege; an
 * undeclared / opaque role ranks `-1`.
 */
import type { PersonaPrivilege } from '../../../domain/persona.ts'

/** The closed declared privilege ladder: every `PersonaPrivilege` tier and nothing else. */
const PRIVILEGE_RANK: Readonly<Record<PersonaPrivilege, number>> = Object.freeze({
  viewer: 0,
  member: 1,
  editor: 2,
  admin: 3,
  owner: 4,
})
/** Rank of the lowest ordinary (non-privileged) member tier; a privileged role ranks strictly above it. */
export const MEMBER_RANK = PRIVILEGE_RANK.member
/** Rank of the administrative tier; the functional mid tier (`editor`) sits strictly between. */
export const ADMIN_RANK = PRIVILEGE_RANK.admin
/** Rank of the tenant-owner tier: only the platform-scope token ranks strictly above it. */
export const OWNER_RANK = PRIVILEGE_RANK.owner
/** Rank of a platform-scope (instance-wide, cross-tenant) role: strictly above every tenant-scoped tier. */
const PLATFORM_SCOPE_RANK = OWNER_RANK + 1

/** The `PersonaPrivilege` tier a role string names exactly (case / whitespace folded: `' Member '` -> `member`), else `null`. */
export function canonicalRole(role: string | null | undefined): PersonaPrivilege | null {
  const r = typeof role === 'string' ? role.trim().toLowerCase() : ''
  return Object.hasOwn(PRIVILEGE_RANK, r) ? (r as PersonaPrivilege) : null
}

/** Ascending declared rank of a role (platform scope 5 > `owner` 4 > `admin` 3 > `editor` 2 > ...), else `-1`. */
export function rankRole(role: string | null | undefined): number {
  const c = canonicalRole(role)
  if (c !== null) return PRIVILEGE_RANK[c]
  return isPlatformScopeToken(role) ? PLATFORM_SCOPE_RANK : -1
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

/** The one declared platform-scope token (folded for case and `[\s_-]` separators). */
const PLATFORM_SCOPE_TOKEN = 'superadmin'

/**
 * True when a declared role string names the one platform (instance-wide, cross-tenant) scope token: its
 * membership-split token, folded for case and separators (`Super Admin`, `super-admin`, `Super_Admin (tenant-b)`), is
 * exactly `superadmin`. A tenant-scoped `admin`, `owner`, `org_admin`, `staff` or opaque label is never platform scope;
 * a typed vault `platformScope` flag is the structural attestation, this token only seals legacy string-only vaults.
 * DJ-GFT: the tenancy kernel rejects it `prober_platform_scope`.
 */
export function isPlatformScopeToken(role: string | null | undefined): boolean {
  const token = declaredRoleToken(role)
  return token !== null && token.replace(/[\s_-]/g, '').toLowerCase() === PLATFORM_SCOPE_TOKEN
}
