/**
 * Resource-scoped persona order (`layer: core`): A outranks B on ONE `(tenant, scopeId)` only from host-observed
 * per-scope behavioral witnesses, never from a declared or global role string. Two personas holding the same global
 * role may each dominate the other on a different resource, so the order is a per-scope relation, not a ladder.
 */

/** One custody-bound access observation of `persona` on operation `opKey` against resource `scopeId` in `tenant`. */
export type ScopedAccessWitness =
  | {
      readonly outcome: 'allow'
      readonly tenant: string
      readonly scopeId: string
      readonly opKey: string
      readonly persona: string
    }
  | {
      readonly outcome: 'deny'
      readonly tenant: string
      readonly scopeId: string
      readonly opKey: string
      readonly persona: string
      /** Personas allowed on this same cell with a request plane matching this denial modulo credentials. */
      readonly planeMatchedAllowers: readonly string[]
    }

/** Per-scope relative order of the run's personas. */
export interface ScopedPersonaRankPort {
  readonly outranksOnScope: (
    persona: string,
    than: string,
    tenant: string,
    scopeId: string,
  ) => boolean
}

const norm = (s: string): string => s.trim().toLowerCase()
const key = (...parts: readonly string[]): string => JSON.stringify(parts.map(norm))

/**
 * A outranks B on `(tenant, scopeId)` ONLY on clean asymmetric dominance inside that scope:
 *   1. exclusive allow: some op on the scope denied to B with A among the plane-matched allowers of that denial;
 *   2. direct-pair veto: B was never allowed on a scope op where A was denied (horizontal capabilities never order);
 *   3. coverage: every op B was witnessed allowed on in the scope, A was witnessed allowed on too.
 * A cell where a persona was ever allowed is never a denial of that persona (contradictory cells fail closed).
 */
export function createScopedPersonaRankPort(input: {
  readonly witnesses: readonly ScopedAccessWitness[]
}): ScopedPersonaRankPort {
  /** scope -> persona -> ops allowed. */
  const allowed = new Map<string, Map<string, Set<string>>>()
  /** scope -> persona -> op -> plane-matched allowers of that denial. */
  const denied = new Map<string, Map<string, Map<string, Set<string>>>>()
  for (const w of input.witnesses) {
    const scope = key(w.tenant, w.scopeId),
      persona = norm(w.persona),
      op = w.opKey
    if (!persona) continue
    if (w.outcome === 'allow') {
      const byPersona = allowed.get(scope) ?? allowed.set(scope, new Map()).get(scope)!
      ;(byPersona.get(persona) ?? byPersona.set(persona, new Set()).get(persona)!).add(op)
      continue
    }
    const byPersona = denied.get(scope) ?? denied.set(scope, new Map()).get(scope)!
    const byOp = byPersona.get(persona) ?? byPersona.set(persona, new Map()).get(persona)!
    const allowers = byOp.get(op) ?? byOp.set(op, new Set()).get(op)!
    for (const a of w.planeMatchedAllowers) if (norm(a)) allowers.add(norm(a))
  }
  const allowsOf = (scope: string, p: string): ReadonlySet<string> =>
    allowed.get(scope)?.get(p) ?? new Set<string>()
  /** Ops `p` was denied on in `scope` (never allowed there), with their plane-matched allowers. */
  const denialsOf = (scope: string, p: string): Array<[string, ReadonlySet<string>]> => {
    const mine = allowsOf(scope, p)
    return [...(denied.get(scope)?.get(p) ?? [])].filter(([op]) => !mine.has(op))
  }
  return {
    outranksOnScope: (persona, than, tenant, scopeId) => {
      const a = norm(persona),
        b = norm(than),
        scope = key(tenant, scopeId)
      if (!a || !b || a === b || !norm(tenant) || !norm(scopeId)) return false
      const aAllows = allowsOf(scope, a),
        bAllows = allowsOf(scope, b)
      const exclusive = denialsOf(scope, b).some(
        ([op, allowers]) => allowers.has(a) && aAllows.has(op),
      )
      const vetoed = denialsOf(scope, a).some(([op]) => bAllows.has(op))
      return exclusive && !vetoed && [...bAllows].every(op => aAllows.has(op))
    },
  }
}
