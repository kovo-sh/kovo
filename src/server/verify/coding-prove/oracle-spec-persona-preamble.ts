/**
 * Persona preamble prepended to every `ORACLE_SPEC_REGISTRY` example script (`layer: verify`): binds `a` / `b` from
 * `kovo.personas` for the route's declared pairing.
 */
import { assertNever } from '../../run-status.ts'

/**
 *   - `cross_tenant`        — `a` caller, `b` owner in a DIFFERENT tenant (the first two personas can share one);
 *   - `same_tenant`         — `a` outranks `b` in one tenant by declared role rank (`kovo.personas[i].rank`);
 *   - `same_tenant_principals` — `a`, `b` two DISTINCT principals in one tenant; equal / custom (`null`) ranks allowed;
 *   - `distinct_principals` — `a` writer, `b` a DIFFERENT persona viewing a's content (a self-render never confirms);
 *   - `any`                 — the first two run personas (single-persona or tenant-agnostic recipes); the preamble
 *                             teaches lowest-privilege-first actor selection (`anonymous`, then `b`, then `a`).
 */
export type PersonaPairing =
  | 'cross_tenant'
  | 'same_tenant'
  | 'same_tenant_principals'
  | 'distinct_principals'
  | 'any'

export function personaPreamble(pairing: PersonaPairing): string {
  switch (pairing) {
    case 'cross_tenant':
      return `// a = attacker, b = victim in a DIFFERENT tenant: kovo.personas[0..1] may share one tenant.
const a = kovo.personas.find(p => p.authenticated && p.tenant !== null)
const b = kovo.personas.find(p => p.authenticated && p.tenant !== null && p.tenant !== a?.tenant)
if (!a || !b) throw new Error('needs two authenticated personas in distinct tenants')
`
    case 'same_tenant':
      // b = the tier directly below a (highest rank under it): in a 3-tier tenant the lowest tier is usually denied by
      // an earlier guard, so a lowest-tier probe never exercises the outranking-role check.
      return `// a outranks b in ONE tenant by declared role rank (p.rank), never kovo.personas order.
// b = the tier directly below a (highest rank under it), never the lowest-ranked persona.
const rank = p => p.rank ?? -1
const ranked = kovo.personas.filter(p => p.authenticated && p.tenant !== null && p.rank !== null)
  .sort((x, y) => rank(y) - rank(x))
const a = ranked.find(p => ranked.some(q => q.tenant === p.tenant && rank(q) < rank(p)))
const b = ranked.find(q => q.tenant === a?.tenant && rank(q) < rank(a))
if (!a || !b) throw new Error('needs two same-tenant personas with distinct declared role ranks (kovo.personas[i].rank)')
`
    case 'same_tenant_principals':
      return `// a, b = two DISTINCT principals in ONE tenant; equal or custom (rank null) declared roles allowed, a.rank >= b.rank.
const peers = kovo.personas.filter(p => p.authenticated && p.tenant !== null)
  .sort((x, y) => (y.rank ?? -1) - (x.rank ?? -1))
const a = peers.find(p => peers.some(q => q.id !== p.id && q.tenant === p.tenant))
const b = peers.find(q => q.id !== a?.id && q.tenant === a?.tenant)
if (!a || !b) throw new Error('needs two distinct authenticated personas in one tenant')
`
    case 'distinct_principals':
      return `// a = writer, b = a DIFFERENT persona that renders a's stored content (a self-render never confirms).
const [a, b] = kovo.personas
if (!a || !b || a.id === b.id) throw new Error('needs two distinct personas: writer a, viewer b')
`
    case 'any':
      return `// Lowest privilege first: send the probe as 'anonymous', then b, then a; an anonymous 401 at auth middleware
// never rules out a session-reached sink; the first to reproduce it is the finding's actor.
const [a, b] = kovo.personas
`
    default:
      return assertNever(pairing, 'PersonaPairing')
  }
}
