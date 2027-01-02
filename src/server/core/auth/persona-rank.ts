/**
 * Canonical ASCENDING persona privilege rank (`layer: core`): the ONE declared role order (WRU-K4c: kernel RBAC orders
 * roles from wire witnesses only; the table itself lives in `declared-role-rank.ts`, which the kernel's tenancy
 * `peerTierOf` still reads pending its wire `equal_tier_peer` migration): higher number = more privilege, an
 * undeclared / opaque role ranks `-1` and never orders anything. Pinned by
 * `tests/persona-rank-and-guard-anchor-soundness.test.ts`. Every host role order (persona order, principal topology,
 * premise nomination) reads THIS table. Every declared persona `privilege` tier
 * (`viewer < member < editor < admin < owner`, `domain/persona.ts`) is a canonical role here, so a declared mid-tier
 * `editor` ranks strictly between `member` and `admin` and never collapses into `member`.
 *
 * Persona order (`createPersonaRankPort`) is SUBTRACTIVE over declared ranks: a declared rank may only VETO a pair, and
 * only host-recorded behavioral evidence (`LiveRoleDenialLedger` same-tenant denial witnesses) ever promotes one. An
 * undeclared role (`clinical_reviewer`, `maintainer`) is never dropped: it orders exactly when its witnesses show clean
 * asymmetric dominance. A persona handle's spelling never confers a rank.
 *
 * C108-W0: this host order only NOMINATES candidate pairs; it never confirms a role boundary.
 */

import type { PersonaPrivilege } from '../../../domain/persona.ts'
import {
  ADMIN_RANK,
  canonicalRole,
  declaredRoleToken,
  isPlatformScopeToken,
  rankRole,
} from './declared-role-rank.ts'

export { canonicalRole, isPrivilegedRole, rankRole } from './declared-role-rank.ts'

/**
 * The typed, host-attested privilege facts of one configured persona: the vault/seed `privilege` tier
 * (`PersonaPrivilege`), the vault-attested `platformScope` flag (host config only, never the wire), and the declared
 * grid role string. Every host persona order reads them through {@link declaredPersonaRole}.
 */
export interface TypedPersonaPrivilege {
  readonly role: string | null
  /** Vault/seed-declared privilege tier; absent / `null` => undeclared (the role string alone ranks the persona). */
  readonly privilege?: PersonaPrivilege | null
  /** Vault-attested platform (instance-wide) scope; absent => `false`. */
  readonly platformScope?: boolean
}

/**
 * The ONE canonical declared role of a configured persona (no free-text word search): the canonical `superadmin` when
 * the host attests platform scope (typed `platformScope`, or a structural platform-scope role label), else the typed
 * `privilege` tier, else the exact canonical role of the role string's membership-split token (`member@acme` ->
 * `member`), else `null` (undeclared / opaque: `Tenant Admin`, `maintainer` never borrow a rank from a word).
 */
export function declaredPersonaRole(p: TypedPersonaPrivilege): string | null {
  if (p.platformScope === true || isPlatformScopeToken(p.role)) return 'superadmin'
  if (p.privilege) return p.privilege
  return canonicalRole(declaredRoleToken(p.role))
}

/** True when the host attests platform scope for a persona (typed flag, or a structural platform-scope role). */
export const holdsDeclaredPlatformScope = (p: TypedPersonaPrivilege): boolean =>
  declaredPersonaRole(p) === 'superadmin'

/** One host-recorded same-tenant denial witness (`LiveRoleDenialWitness`): owner 2xx where member was denied. */
export interface PersonaDenialWitness {
  readonly tenant: string | null
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly ownerExchange: { readonly persona?: string | null }
  /** `status`: the member side's wire status (absent: unknown, ordered as a hard denial: fail closed). */
  readonly memberExchange: { readonly persona?: string | null; readonly status?: number }
}

/**
 * The member-side wire statuses a hard denial witness may carry (CE-11 allowlist): a redirect (3xx: a soft, context-
 * dependent landing the ordering rules weigh separately) or a client refusal (4xx). A 2xx member side observed no
 * denial, and a 1xx / 5xx is no answer about authority: neither is ever a denial, however the witness is labelled.
 */
const isDenialStatus = (status: number): boolean => status >= 300 && status < 500

/**
 * A REAL denial witness, by explicit allowlist: a member side whose status is an allowlisted denial (`isDenialStatus`)
 * or unrecorded (unknown, ordered as a hard denial: fail closed, see `PersonaDenialWitness.memberExchange`).
 */
export const isDenialWitness = (w: Pick<PersonaDenialWitness, 'memberExchange'>): boolean =>
  w.memberExchange.status === undefined || isDenialStatus(w.memberExchange.status)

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
 *      behind a feature flag is never an order); an opaque role off the closed ladder (`manager`) orders like an
 *      undeclared side (4), and so does a FLAT elevated pair (both `>= admin` on the ladder, yet distinct configured
 *      role labels: `ROLE_SUPER_ADMIN` vs `ROLE_ADMIN` both vaulted `admin`): the ladder cannot tell them apart, so
 *      only the wire Rules 1, 2 and 4 order them (an equal sub-admin tier still never orders). One ladder has no horizontal capability, so NO run-wide coverage
 *      comparison applies: a sibling worker's unrelated exclusive-allow witness of B (e.g. B allowed where a viewer
 *      was denied on a route A never visited) never demotes A — only a direct A-denied / B-allowed pair (2) does;
 *   4. an undeclared side (never vetoes nor promotes by name): every operation B was witnessed exclusively allowed on,
 *      A was witnessed allowed on too (an unprobed horizontal capability of B never lets A dominate it).
 * `vetoWitnesses` were seen in another universe than the one being judged (the live target's, for a round on its own fork).
 * They only subtract: they count as reverse witnesses (2) and as operations to cover (4), never as the forward evidence of
 * (1) or the `403` backing of (2), and an allow of A seen there never covers a credited one of B.
 * Only REAL denial witnesses order ({@link isDenialWitness}): a pair whose member side is a 2xx observed no denial, so it
 * can never cancel a real asymmetric denial pair via the (2) veto.
 */
export function createPersonaRankPort(input: {
  readonly roleOf: (persona: string) => string | null
  /** The persona's configured role label as written (`null`: none); only splits a flat elevated ladder tier. */
  readonly rawRoleOf: (persona: string) => string | null
  readonly witnesses: readonly PersonaDenialWitness[]
  /** Denials of another universe, which may only veto (`[]`: none). */
  readonly vetoWitnesses: readonly PersonaDenialWitness[]
}): PersonaRankPort {
  const pairKey = (tenant: string | null, a: string, b: string): string =>
    JSON.stringify([norm(tenant), norm(a), norm(b)])
  const opKey = (w: PersonaDenialWitness): string =>
    JSON.stringify([norm(w.origin), w.method.trim().toUpperCase(), w.pathAndQuery])
  const holderKey = (tenant: string | null, persona: string): string =>
    JSON.stringify([norm(tenant), norm(persona)])
  /** The pairs `witnesses` show, and the operations each persona was allowed on (2xx side) by tenant + persona. */
  const indexOf = (witnesses: readonly PersonaDenialWitness[]) => {
    const witnessed = new Set<string>(),
      hard = new Set<string>(),
      forbidden = new Set<string>()
    const allowedOps = new Map<string, Set<string>>()
    for (const w of witnesses.filter(isDenialWitness)) {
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
    return { witnessed, hard, forbidden, allowedOps }
  }
  const credited = indexOf(input.witnesses)
  /** What may veto: the credited witnesses and the veto-only ones. */
  const seen = indexOf([...input.witnesses, ...input.vetoWitnesses])
  /** Two configured role labels that are both present and distinct (case / whitespace folded). */
  const distinctLabels = (a: string, b: string): boolean => {
    const la = norm(input.rawRoleOf(a)),
      lb = norm(input.rawRoleOf(b))
    return la !== '' && lb !== '' && la !== lb
  }
  /**
   * Declared ladder order of the pair: both declared -> whether A ranks strictly above B, else `null` (an opaque side,
   * or a flat elevated tier with distinct labels: behavioral Rules 1, 2 and 4 decide).
   */
  const declaredAbove = (a: string, b: string): boolean | null => {
    const roleA = input.roleOf(a),
      roleB = input.roleOf(b)
    const ra = rankRole(roleA),
      rb = rankRole(roleB)
    if (ra < 0 || rb < 0) return null
    if (ra === rb && ra >= ADMIN_RANK && distinctLabels(a, b)) return null
    return ra > rb
  }
  /**
   * Rule 4: A covers B iff B has no witnessed exclusive allow A lacks (WF-11: unprobed never orders). Judged on the
   * credited witnesses alone too, so a veto-only allow of A never covers a credited one of B.
   */
  const covers = (tenant: string | null, a: string, b: string): boolean =>
    [credited, seen].every(({ allowedOps }) => {
      const mine = allowedOps.get(holderKey(tenant, a)) ?? new Set<string>()
      return [...(allowedOps.get(holderKey(tenant, b)) ?? [])].every(op => mine.has(op))
    })
  /** Rule 2: a reverse witness vetoes unless it is redirect-only against a declared, `403`-backed strict order. */
  const vetoed = (tenant: string | null, a: string, b: string): boolean => {
    const reverse = pairKey(tenant, b, a)
    if (!seen.witnessed.has(reverse)) return false
    return (
      seen.hard.has(reverse) ||
      declaredAbove(a, b) !== true ||
      !credited.forbidden.has(pairKey(tenant, a, b))
    )
  }
  return {
    outranks: (persona, than, tenant) =>
      norm(persona) !== norm(than) &&
      credited.witnessed.has(pairKey(tenant, persona, than)) &&
      !vetoed(tenant, persona, than) &&
      (declaredAbove(persona, than) ?? covers(tenant, persona, than)),
  }
}
