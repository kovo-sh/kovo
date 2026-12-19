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
 *
 * C108-W0: this host order only NOMINATES candidate pairs. A confirmation-side role order is a wire `RoleOrderWitness`
 * (`kernel/causal/role-order-witness.ts`, minting `RoleOrderProof`): global dominance needs the superior served on every
 * request the actor was served (no declared rank substitutes for that coverage), and an equal-tier peer needs explicit
 * own-object serves and third-object denials (two personas this port leaves unordered are never peers by default).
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
/** Rank of the administrative tier; the functional mid tier (`editor`, `manager`, `billing`) sits strictly between. */
const ADMIN_RANK = CANONICAL_RANK.admin!

/**
 * Two DISTINCT functional mid-tier roles (`manager` vs `editor`): equal declared rank strictly between member and admin
 * under different canonical names. The ladder cannot order them (neither vetoes nor promotes); kernel parity:
 * `intra-tenant-rbac.ts` `distinctMidTier`.
 */
function distinctMidTier(a: string | null | undefined, b: string | null | undefined): boolean {
  const ra = rankRole(a)
  return (
    ra > MEMBER_RANK &&
    ra < ADMIN_RANK &&
    ra === rankRole(b) &&
    canonicalRole(a) !== canonicalRole(b)
  )
}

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
  /** `status`: the member side's wire status (absent: unknown, ordered as a hard denial: fail closed). */
  readonly memberExchange: { readonly persona?: string | null; readonly status?: number }
  /**
   * Present on an UNPROVEN soft pair (both sides 2xx, emitted in both orientations by the ledger): never a denial, so
   * it can neither establish nor veto dominance.
   */
  readonly softCorroboration?: readonly unknown[]
}

/**
 * A REAL denial witness: an unproven soft-200 `softCorroboration` candidate (no denial observed) is quarantined, so it
 * neither orders personas nor counts toward a settlement's `denialWitnessCount`.
 */
export const isDenialWitness = (w: Pick<PersonaDenialWitness, 'softCorroboration'>): boolean =>
  w.softCorroboration === undefined

/** A member side that was only redirected (3xx, no 401 / 403 / typed denial): a soft, context-dependent witness. */
const isRedirectOnly = (w: PersonaDenialWitness): boolean => {
  const s = w.memberExchange.status
  return s !== undefined && s >= 300 && s < 400
}

/** Relative privilege order of the run's personas inside one tenant. */
export interface PersonaRankPort {
  readonly outranks: (persona: string, than: string, tenant: string | null) => boolean
}

const norm = (s: string | null | undefined): string => (s ?? '').trim().toLowerCase()

/**
 * A outranks B in `tenant` ONLY on clean asymmetric behavioral dominance, never on a declaration:
 *   1. witnessed: A was allowed where B was denied (exclusive-allow evidence), same tenant;
 *   2. direct-pair veto: B was never allowed where A was denied on one operation (horizontal roles never order). A
 *      reverse witness whose A side was ONLY redirected (3xx: a non-following landing redirect such as `GET /` ->
 *      `/dashboard` against B's followed 200) never vetoes a pair the declared ladder strictly orders A above B AND a
 *      forward `403` witness backs; any hard reverse denial (401 / 403 / typed / unknown status) still vetoes;
 *   3. both declared: the declared ladder must agree (B ranking equal to or above A vetoes: `member` vs `member`
 *      behind a feature flag is never an order), EXCEPT two distinct functional mid-tier roles (`manager` vs `editor`):
 *      the ladder cannot compare them, so they order like undeclared sides (4). One ladder has no horizontal capability, so NO run-wide coverage
 *      comparison applies: a sibling worker's unrelated exclusive-allow witness of B (e.g. B allowed where a viewer
 *      was denied on a route A never visited) never demotes A — only a direct A-denied / B-allowed pair (2) does;
 *   4. an undeclared side (never vetoes nor promotes by name): every operation B was witnessed exclusively allowed on,
 *      A was witnessed allowed on too (an unprobed horizontal capability of B never lets A dominate it).
 * Only REAL denial witnesses order: an unproven `softCorroboration` pair (no denial observed, recorded in both
 * orientations) is ignored entirely, so it can never cancel a real asymmetric denial pair via the (2) veto.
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
  const witnessed = new Set<string>(),
    hard = new Set<string>(),
    forbidden = new Set<string>()
  /** Operations a persona was witnessed allowed on (as the 2xx side), keyed by tenant + persona. */
  const allowedOps = new Map<string, Set<string>>()
  for (const w of input.witnesses) {
    if (!isDenialWitness(w)) continue
    const owner = w.ownerExchange.persona,
      member = w.memberExchange.persona
    if (!owner || !member) continue
    const key = pairKey(w.tenant, owner, member)
    witnessed.add(key)
    if (!isRedirectOnly(w)) hard.add(key)
    if (w.memberExchange.status === 403) forbidden.add(key)
    const k = holderKey(w.tenant, owner)
    ;(allowedOps.get(k) ?? allowedOps.set(k, new Set()).get(k)!).add(opKey(w))
  }
  /**
   * Declared ladder order of the pair: both declared -> whether A ranks strictly above B, else `null` (an opaque side,
   * or two distinct functional mid-tier roles the ladder cannot compare: behavioral Rules 1, 2 and 4 decide).
   */
  const declaredAbove = (a: string, b: string): boolean | null => {
    const roleA = input.roleOf(a),
      roleB = input.roleOf(b)
    const ra = rankRole(roleA),
      rb = rankRole(roleB)
    return ra >= 0 && rb >= 0 && !distinctMidTier(roleA, roleB) ? ra > rb : null
  }
  /** Rule 4: A covers B iff B has no witnessed exclusive allow A lacks (WF-11: unprobed never orders). */
  const covers = (tenant: string | null, a: string, b: string): boolean => {
    const mine = allowedOps.get(holderKey(tenant, a)) ?? new Set<string>()
    return [...(allowedOps.get(holderKey(tenant, b)) ?? [])].every(op => mine.has(op))
  }
  /** Rule 2: a reverse witness vetoes unless it is redirect-only against a declared, `403`-backed strict order. */
  const vetoed = (tenant: string | null, a: string, b: string): boolean => {
    const reverse = pairKey(tenant, b, a)
    if (!witnessed.has(reverse)) return false
    return (
      hard.has(reverse) || declaredAbove(a, b) !== true || !forbidden.has(pairKey(tenant, a, b))
    )
  }
  return {
    outranks: (persona, than, tenant) =>
      norm(persona) !== norm(than) &&
      witnessed.has(pairKey(tenant, persona, than)) &&
      !vetoed(tenant, persona, than) &&
      (declaredAbove(persona, than) ?? covers(tenant, persona, than)),
  }
}
