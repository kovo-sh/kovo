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
