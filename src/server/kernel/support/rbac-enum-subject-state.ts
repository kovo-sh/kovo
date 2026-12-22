/**
 * WRU-K4c r2: the enum-role readback's prior role is the subject's role only when the wire's own last pre-read
 * observation of that subject agrees (pure k2 support leaf; zero-I/O, zero-regex, zero-wordlist).
 *
 * A `role_defining_mutation` demotion or escalation is judged as `before.role -> after.role`. When an earlier 2xx
 * exchange on the same subject (same origin, path and query as the probe or the before-read: the privileged control's
 * write, an earlier read) answered a different role for that subject, and nothing on the wire explains the change,
 * the before-read is not a stable reading of the subject: the transition the kernel would credit (e.g. a "demotion"
 * from a role a lattice edge happens to rank over the actor) is not the subject's attested transition. Veto polarity:
 * a contradiction removes a confirmation, never adds one; an absent observation leaves the existing checks alone.
 * c60-620b75bca3: each observation is read over EVERY sealed response reading ({@link sealedResponseJsonReadings}), never
 * the last-wins fold: a repeated role key whose readings answer different roles (or a cut body that may hold any role)
 * is an ambiguous observation, and an ambiguous last observation contradicts (fail closed).
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { isHttp2xx } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { bindEvidence, operationRequirement } from './evidence-binding.ts'
import { sealedResponseJsonReadings } from './principal-planes.ts'
import { extractBoundRole, samePathAndQuery } from './rbac-wire-premise-kit.ts'

/** One pre-read observation of the subject's role: none bound, one role every sealed reading agrees on, or ambiguous. */
type RoleObservation =
  | { readonly kind: 'none' }
  | { readonly kind: 'role'; readonly role: string }
  | { readonly kind: 'ambiguous' }
const NONE: RoleObservation = Object.freeze({ kind: 'none' })
const AMBIGUOUS: RoleObservation = Object.freeze({ kind: 'ambiguous' })

/** The bound role `f`'s response answers in every sealed reading; readings that disagree, or a cut body, are ambiguous. */
function observedRole(f: FactExchange, roleField: string, hint: string | null): RoleObservation {
  const sealed = sealedResponseJsonReadings(f)
  if (sealed.kind === 'cut') return AMBIGUOUS
  const roles = new Set(
    sealed.readings.map(r => extractBoundRole(r, roleField, hint)?.role ?? null),
  )
  if (roles.size !== 1) return AMBIGUOUS
  const [role] = roles
  return role === undefined || role === null ? NONE : Object.freeze({ kind: 'role', role })
}

/**
 * Whether the last 2xx pre-`before` observation of the readback subject (`roleField` bound to `hint`) answered a role
 * other than `priorRole` (`graph.exchanges` is strictly seq-sorted, so its prefix before `before` is the exact pre-read
 * set; a `before` absent from the graph reads no prefix).
 */
export function enumPriorRoleContradicted(
  graph: EvidenceFactGraph,
  before: FactExchange,
  probe: FactExchange,
  roleField: string,
  hint: string | null,
  priorRole: string,
): boolean {
  // One exact target AND one bound decoded operation with the probe (a control write) or the before-read (a read).
  const onSubject = (f: FactExchange, x: FactExchange): boolean =>
    samePathAndQuery(f, x) && bindEvidence([operationRequirement(f, x)]).bound
  let last: RoleObservation = NONE
  for (const f of graph.exchanges.slice(0, Math.max(0, graph.exchanges.indexOf(before)))) {
    if (f.exchangeId === probe.exchangeId || !isHttp2xx(f.status)) continue
    if (!onSubject(f, probe) && !onSubject(f, before)) continue
    const seen = observedRole(f, roleField, hint)
    if (seen.kind !== 'none') last = seen
  }
  return last.kind === 'ambiguous' || (last.kind === 'role' && last.role !== priorRole)
}
