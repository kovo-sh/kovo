/**
 * F2 ordered read-only replay-peer nomination (`layer: verify`; nomination only, never a verdict input).
 *
 * Elevated personas never explore, so a witness-only persona order nominates nobody on an empty ledger, and the declared
 * ladder alone misses two real shapes: a FLAT elevated tier (`ROLE_SUPER_ADMIN` vs `ROLE_ADMIN`, both vaulted `admin`)
 * and an OPAQUE role off the closed ladder. {@link dominanceReplayPeersOf} returns every persona the host may ask to
 * replay a recorded read-only `GET`, in try order:
 *   1. same-tenant personas the witnessed order already ranks above the probe persona;
 *   2. same-tenant personas whose declared rank is strictly above the probe persona's, highest first;
 *   3. same-tenant personas whose role is opaque (no declared rank), or elevated (`>= admin`) on the probe persona's own
 *      tier (or beside an opaque probe persona) under a distinct configured role label (the ladder cannot order them;
 *      only the wire can);
 *   4. ancestor-tenant personas (a host-attested `parentTenant` ancestor of the probe's tenant, never a sibling branch,
 *      a descendant, or a cyclic hierarchy) the witnessed order or a strictly higher declared rank puts above the probe
 *      persona, highest first (an equal, lower or opaque rank is never nominated across tenants);
 *   5. platform-scope personas (any tenant) when the probe persona holds no platform scope.
 * The anonymous alias and the probe persona itself are never nominated. A nominated peer's `2xx` only becomes a
 * witness once the host broker seals it into the role-denial ledger; the persona order (wire Rules 1, 2, 4) and the
 * untouched kernel then judge it, so an extra nomination can only cost a read, never mint a dominance pair.
 */
import { ADMIN_RANK } from '../../core/auth/declared-role-rank.ts'
import {
  buildTenantHierarchyAttestation,
  isAncestorTenant,
} from '../../kernel/support/tenant-boundary-relation.ts'
import {
  holdsDeclaredPlatformScope,
  type TypedPersonaPrivilege,
} from '../../core/auth/persona-rank.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from './persona-aliases.ts'
import { declaredPersonaRank } from './prove-persona-privilege.ts'

/** A configured persona the nomination reads (id, tenant, declared role facts; never a credential). */
export interface ReplayPeerPersona extends TypedPersonaPrivilege {
  readonly id: string
  readonly tenant: string | null
  /** Vault-attested parent tenant (`CodingProvePersonaInfo.parentTenant`); absent / `null` => none declared. */
  readonly parentTenant?: string | null
}

const norm = (s: string | null | undefined): string => (s ?? '').trim().toLowerCase()
const isAnonymous = (id: string): boolean => canonicalPersonaId(id) === ANONYMOUS_PERSONA
const rankOf = (p: ReplayPeerPersona): number | null =>
  declaredPersonaRank({ ...p, authenticated: !isAnonymous(p.id) })

/** The ordered read-only replay peers of the probe persona `actor` in `tenant` (module doc). */
export function dominanceReplayPeersOf<P extends ReplayPeerPersona>(input: {
  readonly personas: readonly P[]
  readonly actor: P
  readonly tenant: string
  /** The witnessed persona order against the probe persona. */
  readonly outranksProbe: (persona: string) => boolean
}): readonly P[] {
  const { actor } = input
  const actorId = norm(actor.id)
  const actorRank = rankOf(actor)
  const actorLabel = norm(actor.role)
  const candidates = input.personas.filter(p => norm(p.id) !== actorId && !isAnonymous(p.id))
  const sameTenant = candidates.filter(
    p => p.tenant !== null && norm(p.tenant) === norm(input.tenant),
  )
  const witnessed = sameTenant.filter(p => input.outranksProbe(p.id))
  const above = sameTenant
    .filter(p => {
      const rank = rankOf(p)
      return actorRank !== null && rank !== null && rank > actorRank
    })
    .sort((a, b) => (rankOf(b) ?? 0) - (rankOf(a) ?? 0))
  const unordered = sameTenant.filter(p => {
    const rank = rankOf(p)
    if (rank === null) return true
    const label = norm(p.role)
    const flat = actorRank === null || rank === actorRank
    return flat && rank >= ADMIN_RANK && label !== '' && label !== actorLabel
  })
  // The host-sealed hierarchy of the configured personas' declared parents (never the wire).
  const hierarchy = buildTenantHierarchyAttestation(
    input.personas.flatMap(p =>
      p.tenant === null ? [] : [{ tenant: p.tenant, parentTenant: p.parentTenant }],
    ),
  )
  const outranksAcross = (p: P): boolean => {
    const rank = rankOf(p)
    const declaredAbove = actorRank !== null && rank !== null && rank > actorRank
    return declaredAbove || (rank !== null && input.outranksProbe(p.id))
  }
  const ancestor = candidates
    .filter(p => {
      if (p.tenant === null) return false
      const rel = isAncestorTenant(p.tenant, input.tenant, hierarchy)
      return rel.ancestor && !rel.cycle && outranksAcross(p)
    })
    .sort((a, b) => (rankOf(b) ?? 0) - (rankOf(a) ?? 0))
  const platform = holdsDeclaredPlatformScope(actor)
    ? []
    : candidates.filter(p => holdsDeclaredPlatformScope(p))
  const out: P[] = []
  const seen = new Set<string>()
  for (const p of [...witnessed, ...above, ...unordered, ...ancestor, ...platform]) {
    const id = norm(p.id)
    if (seen.has(id)) continue
    seen.add(id)
    out.push(p)
  }
  return out
}
