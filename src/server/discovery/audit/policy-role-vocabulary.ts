/**
 * Canonical role vocabulary of the policy model extractor (`policy-model-extractor.ts`): the role ladder, aliases,
 * and the argument / identifier-name role readers.
 */
import { identifiersIn } from './data-access-obligations.ts'
import type { RoleLadder } from './privilege-tier-lattice.ts'

/** Canonical role ladder (most privileged first); `roleHierarchy` is the observed subset in this order. */
export const ROLE_RANK: readonly string[] = [
  'superadmin',
  'owner',
  'admin',
  'manager',
  'maintainer',
  'moderator',
  'staff',
  'billing',
  'editor',
  'member',
  'viewer',
  'guest',
]
/** Canonical tier ladder for the C21 lattice: ranks at or above `admin` are `tenant_admin_or_owner`. */
export const ROLE_LADDER: RoleLadder = { roles: ROLE_RANK, adminRank: ROLE_RANK.indexOf('admin') }
export const PRIVILEGED_ROLES: ReadonlySet<string> = new Set([
  'superadmin',
  'owner',
  'admin',
  'manager',
  'maintainer',
  'moderator',
  'staff',
])
const ROLE_ALIASES: Readonly<Record<string, string>> = {
  superuser: 'superadmin',
  administrator: 'admin',
  sysadmin: 'superadmin',
}
const NAME_ROLE_WORDS: readonly string[] = [
  'superadmin',
  'superuser',
  'owner',
  'admin',
  'staff',
  'manager',
  'maintainer',
  'moderator',
]
export const roleOf = (token: string): string | undefined => {
  let t = token.toLowerCase().replace(/[^a-z0-9]/g, '')
  if (t.startsWith('role') && t.length > 4) t = t.slice(4)
  t = ROLE_ALIASES[t] ?? t
  return ROLE_RANK.includes(t) ? t : undefined
}
const uniq = <T>(xs: readonly T[]): T[] => [...new Set(xs)]
export const rankRoles = (roles: readonly string[]): string[] =>
  uniq(roles).sort(
    (a, b) =>
      (ROLE_RANK.indexOf(a) + 1 || 99) - (ROLE_RANK.indexOf(b) + 1 || 99) || a.localeCompare(b),
  )
/** Roles named explicitly in an argument / literal list (`'ADMIN'`, `Role.OWNER`, `:owner`, `ROLE_ADMIN`). */
export const rolesInArgs = (text: string): string[] =>
  rankRoles(
    identifiersIn(text)
      .map(roleOf)
      .filter((r): r is string => !!r),
  )
/** Roles implied by a guard identifier name (`requireOrgAdmin`, `is_superuser`, `IsOrgOwner`); never a procedure builder. */
export const rolesInName = (name: string): string[] => {
  const lower = name.toLowerCase().replace(/[^a-z]/g, '')
  if (lower.includes('ownership')) return []
  const hits = NAME_ROLE_WORDS.filter(w => lower.includes(w)).map(w => ROLE_ALIASES[w] ?? w)
  return rankRoles(hits.includes('superadmin') ? hits.filter(h => h !== 'admin') : hits)
}
export const privRoles = (roles: readonly string[]): string[] =>
  roles.filter(r => PRIVILEGED_ROLES.has(r))
/** Advisory-model roles a PHP principal predicate member names (`isAdministrator` -> `admin`); never host-verified. */
export const phpPredicateRoles = (member: string): string[] => privRoles(rolesInName(member))
/** Boolean privilege flag (`admin`, `isAdmin`, `is_staff`, `is_superuser`) -> its tier; `isOwner` flags bind a resource, never a tier. */
export const flagRoles = (flag: string): string[] =>
  privRoles(rolesInArgs(flag.replace(/^(?:is|has)_?(?=[A-Za-z])/i, ''))).filter(r => r !== 'owner')
