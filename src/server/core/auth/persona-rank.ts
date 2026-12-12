/**
 * Canonical ASCENDING persona privilege rank (`layer: core`): the ONE host-side declared role order, byte-aligned with
 * the untouched kernel's intra-tenant ladder (`kernel/oracles/intra-tenant-rbac-helpers.ts` `ROLE_RANK`): higher number
 * = more privilege, an undeclared / opaque role ranks `-1` and never orders anything. Parity with the kernel table is
 * pinned by `tests/persona-rank-and-guard-anchor-soundness.test.ts` (core cannot import the kernel). Every host role
 * order (persona order, principal topology) reads THIS table. Every declared persona `privilege` tier
 * (`viewer < member < editor < admin < owner`, `domain/persona.ts`) is a canonical role here, so a declared mid-tier
 * `editor` ranks strictly between `member` and `admin` and never collapses into `member`.
 *
 * Persona order (`createPersonaRankPort`) is SUBTRACTIVE over declared ranks: a declared rank may only VETO a pair, and
 * only host-recorded behavioral evidence (`LiveRoleDenialLedger` same-tenant denial witnesses) ever promotes one. An
 * undeclared role (`clinical_reviewer`, `maintainer`) is never dropped: it orders exactly when its witnesses show clean
 * asymmetric dominance. A persona handle's spelling never confers a rank.
 */

/** Canonical declared roles (kernel parity, aliases folded below). */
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
/** Kernel-parity spellings of a canonical role (`user` ranks as `member`, `readonly` as `viewer`). */
const ROLE_ALIASES: Readonly<Record<string, string>> = Object.freeze({
  user: 'member',
  readonly: 'viewer',
})
/** Rank of the lowest ordinary (non-privileged) member tier; a privileged role ranks strictly above it. */
const MEMBER_RANK = CANONICAL_RANK.member!

/** The canonical declared role a role string names (`'User'` -> `member`), else `null` (undeclared / opaque). */
export function canonicalRole(role: string | null | undefined): string | null {
  const r = typeof role === 'string' ? role.trim().toLowerCase() : ''
  const c = Object.hasOwn(ROLE_ALIASES, r) ? ROLE_ALIASES[r]! : r
  return Object.hasOwn(CANONICAL_RANK, c) ? c : null
}

/** Ascending kernel-parity rank of a declared role (`superadmin` 5 > `owner` 4 > `admin` 3 > ...), else `-1`. */
export function rankRole(role: string | null | undefined): number {
  const c = canonicalRole(role)
  return c === null ? -1 : CANONICAL_RANK[c]!
}

/** True when a declared role ranks strictly above the member tier (a role guard can restrict a member to it). */
export const isPrivilegedRole = (role: string): boolean => rankRole(role) > MEMBER_RANK

/** One host-recorded same-tenant denial witness (`LiveDynamicDenialWitness`): owner 2xx where member was denied. */
export interface PersonaDenialWitness {
  readonly tenant: string | null
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly ownerExchange: { readonly persona?: string | null }
  readonly memberExchange: { readonly persona?: string | null }
}

/** Relative privilege order of the run's personas inside one tenant. */
export interface PersonaRankPort {
  readonly outranks: (persona: string, than: string, tenant: string | null) => boolean
}

const norm = (s: string | null | undefined): string => (s ?? '').trim().toLowerCase()

/**
 * A outranks B in `tenant` ONLY on clean asymmetric behavioral dominance, never on a declaration:
 *   1. witnessed: A was allowed where B was denied (exclusive-allow evidence), same tenant;
 *   2. direct-pair veto: B was never allowed where A was denied on one operation (horizontal roles never order);
 *   3. both declared: the declared ladder must agree (B ranking equal to or above A vetoes: `member` vs `member`
 *      behind a feature flag is never an order). One ladder has no horizontal capability, so NO run-wide coverage
 *      comparison applies: a sibling worker's unrelated exclusive-allow witness of B (e.g. B allowed where a viewer
 *      was denied on a route A never visited) never demotes A — only a direct A-denied / B-allowed pair (2) does;
 *   4. an undeclared side (never vetoes nor promotes by name): every operation B was witnessed exclusively allowed on,
 *      A was witnessed allowed on too (an unprobed horizontal capability of B never lets A dominate it).
 */
export function createPersonaRankPort(input: {
  readonly roleOf: (persona: string) => string | null
  readonly witnesses: readonly PersonaDenialWitness[]
}): PersonaRankPort {
  const pairKey = (tenant: string | null, a: string, b: string): string =>
    JSON.stringify([norm(tenant), norm(a), norm(b)])
  const opKey = (w: PersonaDenialWitness): string =>
    JSON.stringify([norm(w.origin), w.method.trim().toUpperCase(), w.pathAndQuery])
  const holderKey = (tenant: string | null, persona: string): string =>
    JSON.stringify([norm(tenant), norm(persona)])
  const witnessed = new Set<string>()
  /** Operations a persona was witnessed allowed on (as the 2xx side), keyed by tenant + persona. */
  const allowedOps = new Map<string, Set<string>>()
  for (const w of input.witnesses) {
    const owner = w.ownerExchange.persona,
      member = w.memberExchange.persona
    if (!owner || !member) continue
    witnessed.add(pairKey(w.tenant, owner, member))
    const k = holderKey(w.tenant, owner)
    ;(allowedOps.get(k) ?? allowedOps.set(k, new Set()).get(k)!).add(opKey(w))
  }
  /** Declared ladder order of the pair: both declared -> whether A ranks strictly above B, else `null` (opaque side). */
  const declaredAbove = (a: string, b: string): boolean | null => {
    const ra = rankRole(input.roleOf(a)),
      rb = rankRole(input.roleOf(b))
    return ra >= 0 && rb >= 0 ? ra > rb : null
  }
  const covers = (tenant: string | null, a: string, b: string): boolean => {
    const mine = allowedOps.get(holderKey(tenant, a)) ?? new Set<string>()
    return [...(allowedOps.get(holderKey(tenant, b)) ?? [])].every(op => mine.has(op))
  }
  return {
    outranks: (persona, than, tenant) =>
      norm(persona) !== norm(than) &&
      witnessed.has(pairKey(tenant, persona, than)) &&
      !witnessed.has(pairKey(tenant, than, persona)) &&
      (declaredAbove(persona, than) ?? covers(tenant, persona, than)),
  }
}
