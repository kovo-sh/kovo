/**
 * Persona preamble prepended to every `ORACLE_SPEC_REGISTRY` example script (`layer: verify`): binds `a` / `b` from
 * `kovo.personas` for the route's declared pairing.
 */
import { assertNever } from '../../run-status.ts'
import {
  SAME_TENANT_PRINCIPALS_PREAMBLE,
  SAME_TENANT_RANKED_PREAMBLE,
} from './prove-rbac-role-rank.ts'

/**
 *   - `cross_tenant`        — `a` attacker, `b` victim in a DIFFERENT tenant (the first two personas can share one);
 *   - `same_tenant`         — `a` outranks `b` in one tenant by declared role rank (`kovo.personas[i].rank`);
 *   - `same_tenant_principals` — `a`, `b` two DISTINCT principals in one tenant; equal / custom (`null`) ranks allowed;
 *   - `distinct_principals` — `a` writer, `b` a DIFFERENT persona viewing a's content (a self-render never confirms);
 *   - `any`                 — the first two run personas (single-persona or tenant-agnostic recipes).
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
      return SAME_TENANT_RANKED_PREAMBLE
    case 'same_tenant_principals':
      return SAME_TENANT_PRINCIPALS_PREAMBLE
    case 'distinct_principals':
      return `// a = writer, b = a DIFFERENT persona that renders a's stored content (a self-render never confirms).
const [a, b] = kovo.personas
if (!a || !b || a.id === b.id) throw new Error('needs two distinct personas: writer a, viewer b')
`
    case 'any':
      return 'const [a, b] = kovo.personas\n'
    default:
      return assertNever(pairing, 'PersonaPairing')
  }
}
