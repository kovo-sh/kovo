/**
 * Declared-role rank pairing for same-tenant RBAC proof rounds (`layer: verify`, diagnostics + recipe text only).
 *
 * The privileged / probe pair is chosen by the host's declared role rank (`kovo.personas[i].rank`, the kernel-parity
 * `rankRole` of the configured role), never by `kovo.personas` array order; a round whose bound `privilegedControl`
 * persona is outranked by its `probe` persona carries a `roles_inverted` diagnostic on its rejection. Nothing here
 * admits or settles anything: the untouched kernel still judges premise, control and probe.
 */
import { rankRole } from '../../core/auth/persona-rank.ts'

/** `same_tenant` recipe preamble: `a` strictly outranks `b` in one tenant by declared role rank. */
export const SAME_TENANT_RANKED_PREAMBLE = `// a outranks b in ONE tenant by declared role rank (p.rank), never kovo.personas order.
const ranked = kovo.personas.filter(p => p.authenticated && p.tenant !== null && p.rank !== null)
  .sort((x, y) => y.rank - x.rank)
const a = ranked.find(p => ranked.some(q => q.tenant === p.tenant && q.rank < p.rank))
const b = ranked.findLast(q => q.tenant === a?.tenant && q.rank < a.rank)
if (!a || !b) throw new Error('needs two same-tenant personas with distinct declared role ranks (kovo.personas[i].rank)')
`

/**
 * `same_tenant_principals` recipe preamble: `a`, `b` are two DISTINCT authenticated principals in ONE tenant. Ranks may
 * be equal (same org role) or undeclared (custom roles, `rank: null`); `a` ranks at or above `b` when both declare one.
 */
export const SAME_TENANT_PRINCIPALS_PREAMBLE = `// a, b = two DISTINCT principals in ONE tenant; equal or custom (rank null) declared roles allowed, a.rank >= b.rank.
const peers = kovo.personas.filter(p => p.authenticated && p.tenant !== null)
  .sort((x, y) => (y.rank ?? -1) - (x.rank ?? -1))
const a = peers.find(p => peers.some(q => q.id !== p.id && q.tenant === p.tenant))
const b = peers.find(q => q.id !== a?.id && q.tenant === a?.tenant)
if (!a || !b) throw new Error('needs two distinct authenticated personas in one tenant')
`

/** The actor facts of one recorded exchange the rank comparison reads. */
export interface RankedActor {
  readonly actorPersona: string
  readonly actorRole: string | null
}

/**
 * `roles_inverted` when the `probe` persona's declared role outranks the `privilegedControl` persona's (both declared);
 * `null` otherwise (no control, an undeclared role, or a correctly ordered pair).
 */
export function rolesInvertedDiagnostic(
  privilegedControl: RankedActor | undefined,
  probe: RankedActor,
): string | null {
  if (!privilegedControl) return null
  const controlRank = rankRole(privilegedControl.actorRole)
  const probeRank = rankRole(probe.actorRole)
  if (controlRank < 0 || probeRank < 0 || probeRank <= controlRank) return null
  return (
    `roles_inverted: probe persona "${probe.actorPersona}" (role ${probe.actorRole}, rank ${probeRank}) ` +
    `outranks privilegedControl persona "${privilegedControl.actorPersona}" ` +
    `(role ${privilegedControl.actorRole}, rank ${controlRank}); swap them — ` +
    'the privileged control is the HIGHER kovo.personas[i].rank, the probe the lower'
  )
}
