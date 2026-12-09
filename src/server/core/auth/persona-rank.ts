/**
 * Canonical ASCENDING persona privilege rank (`layer: core`): the ONE host-side role order, byte-aligned with the
 * untouched kernel's intra-tenant ladder (`kernel/oracles/intra-tenant-rbac-helpers.ts` `ROLE_RANK`): higher number =
 * more privilege, an undeclared / opaque role ranks `-1` and never orders anything. Parity with the kernel table is
 * pinned by `tests/persona-rank-and-guard-anchor-soundness.test.ts` (core cannot import the kernel).
 *
 * Persona order (`createPersonaRankPort`) reads ONLY declared role metadata plus host-recorded, non-contradicted
 * same-tenant denial witnesses (`LiveRoleDenialLedger`); a persona handle's spelling never confers a rank.
 */

const RANK: Readonly<Record<string, number>> = Object.freeze({
  guest: 0,
  readonly: 0,
  viewer: 0,
  member: 1,
  user: 1,
  editor: 2,
  manager: 2,
  billing: 2,
  admin: 3,
  owner: 4,
  superadmin: 5,
})
/** Rank of the lowest ordinary (non-privileged) member tier; a privileged role ranks strictly above it. */
const MEMBER_RANK = 1

/** Ascending kernel-parity rank of a declared role (`superadmin` 5 > `owner` 4 > `admin` 3 > ...), else `-1`. */
export function rankRole(role: string | null | undefined): number {
  const r = typeof role === 'string' ? role.trim().toLowerCase() : ''
  return Object.hasOwn(RANK, r) ? RANK[r]! : -1
}

/** True when a declared role ranks strictly above the member tier (a role guard can restrict a member to it). */
export const isPrivilegedRole = (role: string): boolean => rankRole(role) > MEMBER_RANK

/** Owner-over-member persona pair of one host-recorded same-tenant denial witness (`LiveDynamicDenialWitness`). */
export interface PersonaDenialWitness {
  readonly tenant: string | null
  readonly ownerExchange: { readonly persona?: string | null }
  readonly memberExchange: { readonly persona?: string | null }
}

/** Relative privilege order of the run's personas inside one tenant. */
export interface PersonaRankPort {
  readonly outranks: (persona: string, than: string, tenant: string | null) => boolean
}

const norm = (s: string | null | undefined): string => (s ?? '').trim().toLowerCase()

/**
 * A outranks B in `tenant` when both declared roles rank and order them, or a host-recorded denial witness (A 2xx
 * where B was denied, same tenant) shows it and the declared ranks do not order them the other way.
 */
export function createPersonaRankPort(input: {
  readonly roleOf: (persona: string) => string | null
  readonly witnesses: readonly PersonaDenialWitness[]
}): PersonaRankPort {
  const key = (tenant: string | null, a: string, b: string): string =>
    JSON.stringify([norm(tenant), norm(a), norm(b)])
  const witnessed = new Set(
    input.witnesses.flatMap(w =>
      w.ownerExchange.persona && w.memberExchange.persona
        ? [key(w.tenant, w.ownerExchange.persona, w.memberExchange.persona)]
        : [],
    ),
  )
  const declaredGt = (a: string, b: string): boolean => {
    const ra = rankRole(input.roleOf(a)),
      rb = rankRole(input.roleOf(b))
    return ra >= 0 && rb >= 0 && ra > rb
  }
  return {
    outranks: (persona, than, tenant) =>
      norm(persona) !== norm(than) &&
      (declaredGt(persona, than) ||
        (witnessed.has(key(tenant, persona, than)) && !declaredGt(than, persona))),
  }
}
