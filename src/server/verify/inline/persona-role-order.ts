/**
 * Host persona role resolution for the live RBAC verifier (layer `verify`): the typed vault `privilege` when the
 * kernel's own `intraTenantRoleRank` orders it, else the role-label membership resolved by `resolvePersonaIdentity`.
 * Handle spelling never confers a role, and the verifier keeps no second role table: kernel parity is by construction.
 */
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import { intraTenantRoleRank } from '../../kernel/oracles/intra-tenant-rbac-helpers.ts'
import { resolvePersonaIdentity } from '../../oracle-invariants.ts'

export interface HostRole {
  readonly role: string | null
  readonly roleRank: number
}

const norm = (s: string | null | undefined): string =>
  typeof s === 'string' ? s.trim().toLowerCase() : ''

/** Declared host role of one vault persona (typed privilege first, then label membership; never the handle). */
export function resolveHostRole(p: ResolvedPersona): HostRole {
  const priv = norm(p.privilege)
  if (priv && intraTenantRoleRank(priv) >= 0)
    return { role: priv, roleRank: intraTenantRoleRank(priv) }
  const { role } = resolvePersonaIdentity({
    roleLabel: p.roleLabel,
    tenantRef: p.tenantRef ?? null,
  })
  return role ? { role, roleRank: intraTenantRoleRank(role) } : { role: null, roleRank: -1 }
}
