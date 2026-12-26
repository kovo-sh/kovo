/**
 * LKD W0d: the persona privilege ADT the causal adapters read (`layer: kernel` k0; pure, zero-regex, zero-wordlist). It
 * replaces privilege guessed from a handle, role word or role label: a persona holds exactly the grants the host's vault
 * declares, and nothing here accepts a name, so `system_bob` is no platform persona and `support` no low-privilege one.
 *  - `anon`: the host's own credential-free persona (it holds no grant);
 *  - `declared`: the typed grants of the vault persona (an ancestor tenant the persona belongs to is a grant too);
 *  - `opaque`: the host has no typed declaration (an untyped persona, or a tenant only its label text names). It never
 *    stands on either side of a boundary: every reading of it is `unknown`, and `unknown` never confirms.
 * The host resolves its "no tenant" sentinels before it declares a grant (`core/auth` `isRealTenant`, as the host persona
 * directory does): a placeholder tenant is `opaque`, never a tenant grant.
 */

/** One typed vault grant: membership of a tenant, or platform (every-tenant) scope. */
export type PersonaGrant =
  | { readonly kind: 'tenant'; readonly tenant: string }
  | { readonly kind: 'platform' }

export type PersonaPrivilege =
  | { readonly kind: 'anon' }
  | { readonly kind: 'declared'; readonly grants: readonly PersonaGrant[] }
  | { readonly kind: 'opaque' }

/** A persona's declared privilege under the vault handle the broker binds on the wire (`HostPersonaBinding`). */
export interface PersonaCustody {
  readonly personaHandle: string
  readonly privilege: PersonaPrivilege
}

/** `disjoint`: the actor holds no grant in any tenant of the victim; `shared`: it holds one; `unknown`: undeclared. */
export type PersonaTenancyContrast = 'disjoint' | 'shared' | 'unknown'

type TenantReach =
  | { readonly kind: 'tenants'; readonly tenants: ReadonlySet<string> }
  | { readonly kind: 'platform' }
  | { readonly kind: 'unknown' }
const UNKNOWN: TenantReach = Object.freeze({ kind: 'unknown' })

/** Tenant names fold case and outer blanks, so two spellings of one tenant are never read as two tenants. */
function reachOf(p: PersonaPrivilege): TenantReach {
  if (p.kind === 'anon') return { kind: 'tenants', tenants: new Set() }
  switch (p.kind) {
    case 'declared': {
      if (p.grants.some(g => g.kind === 'platform')) return { kind: 'platform' }
      const tenants = new Set(
        p.grants.flatMap(g => (g.kind === 'tenant' ? [g.tenant.trim().toLowerCase()] : [])),
      )
      return tenants.size === 0 || tenants.has('') ? UNKNOWN : { kind: 'tenants', tenants }
    }
    case 'opaque':
      return UNKNOWN
    default: {
      // A decoded privilege of any other shape declares nothing (fail closed).
      const undeclared: never = p
      void undeclared
      return UNKNOWN
    }
  }
}

/** Where the actor's grants stand against the victim's tenants (a platform victim names no tenant: `unknown`). */
export function personaTenancyContrast(
  actor: PersonaPrivilege,
  victim: PersonaPrivilege,
): PersonaTenancyContrast {
  const [a, v] = [reachOf(actor), reachOf(victim)]
  if (a.kind === 'unknown' || v.kind !== 'tenants' || v.tenants.size === 0) return 'unknown'
  if (a.kind === 'platform') return 'shared'
  return [...v.tenants].some(t => a.tenants.has(t)) ? 'shared' : 'disjoint'
}
