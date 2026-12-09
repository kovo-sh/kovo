/**
 * Host persona role resolution and relative intra-tenant privilege order for the live RBAC verifier (layer `verify`).
 *
 * - Role: the typed vault `privilege` when the kernel's own `intraTenantRoleRank` orders it, else the role-label
 *   membership resolved by `resolvePersonaIdentity`. Handle spelling never confers a role, and the verifier keeps no
 *   second role table: kernel parity is by construction.
 * - Order: A outranks B inside one tenant when both declared roles are ranked and order them, or (either unranked)
 *   when observed evidence shows it — K3 capability dominance (`assessCapabilityDominance`, B only denied where A
 *   succeeded on an identical operation, pre-probe) or a host-recorded dynamic denial witness — and the declared ranks
 *   do not order them the other way. This mirrors the kernel oracle's own `ord`, so selection never outruns the verdict.
 */
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import type { IntraTenantRbacExchange } from '../../kernel/index.ts'
import {
  assessCapabilityDominance,
  buildCapabilityLattice,
  intraTenantRoleRank,
  type CapabilityLattice,
} from '../../kernel/oracles/intra-tenant-rbac-helpers.ts'
import { buildOracleFactGraph } from '../../kernel/oracles/tenancy-visibility.ts'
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

/** The owner-over-member pair of a host-recorded dynamic denial witness (`LiveDynamicDenialWitness` satisfies it). */
export interface DenialWitnessPair {
  readonly tenant: string
  readonly ownerExchange: { readonly persona?: string | null }
  readonly memberExchange: { readonly persona?: string | null }
}

export interface PersonaRoleHolder {
  readonly persona: string | null
  readonly role: string | null
}

/** `outranks(superior, inferior)` inside `tenant`; anonymous or identical principals never outrank. */
export type PersonaRoleOrder = (superior: PersonaRoleHolder, inferior: PersonaRoleHolder) => boolean

/**
 * Relative privilege order over the pre-`beforeSeq` host transcript of one tenant. The capability lattice is built
 * lazily (only when a declared rank is missing) from the same oracle fact graph the kernel judges.
 */
export function createPersonaRoleOrder(params: {
  readonly exchanges: readonly IntraTenantRbacExchange[]
  readonly tenant: string
  readonly beforeSeq: number
  readonly witnesses: readonly DenialWitnessPair[]
}): PersonaRoleOrder {
  const tenant = norm(params.tenant)
  const witnessed = new Set(
    params.witnesses.flatMap(w =>
      norm(w.tenant) === tenant && w.ownerExchange.persona && w.memberExchange.persona
        ? [JSON.stringify([norm(w.ownerExchange.persona), norm(w.memberExchange.persona)])]
        : [],
    ),
  )
  let lattice: CapabilityLattice | null = null
  const latticeOf = (): CapabilityLattice =>
    (lattice ??= buildCapabilityLattice(
      buildOracleFactGraph(params.exchanges.filter(ex => (ex.seq ?? 0) < params.beforeSeq))
        .exchanges,
    ))
  const declaredGt = (a: PersonaRoleHolder, b: PersonaRoleHolder): boolean | null => {
    const ra = intraTenantRoleRank(a.role),
      rb = intraTenantRoleRank(b.role)
    return ra >= 0 && rb >= 0 ? ra > rb : null
  }
  return (superior, inferior) => {
    const hi = norm(superior.persona),
      lo = norm(inferior.persona)
    if (!hi || !lo || hi === lo) return false
    const declared = declaredGt(superior, inferior)
    if (declared !== null) return declared
    return (
      witnessed.has(JSON.stringify([hi, lo])) ||
      assessCapabilityDominance(latticeOf(), tenant, lo, hi)
    )
  }
}
