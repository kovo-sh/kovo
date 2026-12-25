/**
 * Same-tenant equal-rank peer topology (horizontal object isolation) for the `--prove` static preflight. ONE tier predicate: the kernel's own `assessPeerTier` (both roles ranked, equal, below
 * admin; a mid-tier pair above member needs the exact same role name), the same gate `settleTenancy` stamps
 * `peerIsolation` with, so the preflight never refuses a topology the settlement could bind.
 */
import { assessPeerTier } from '../../kernel/oracles/tenancy-peer-unauth.ts'

/** Configured run persona metadata (ids + tenants + roles only, never credentials). */
export interface ProvePersonaView {
  readonly id: string
  readonly tenant: string | null
  readonly role: string | null
  readonly authenticated: boolean
}

/** Two distinct authenticated personas of one tenant at the kernel's equal non-elevated peer tier. */
const isPeerPair = (a: ProvePersonaView, b: ProvePersonaView): boolean =>
  a.id !== b.id && assessPeerTier(a.role, b.role)

/** Distinct tenants holding >= 1 equal-rank, non-elevated pair of authenticated personas (a horizontal peer topology). */
export function peerPairTenantCountOf(personas: Iterable<ProvePersonaView>): number {
  const byTenant = new Map<string, ProvePersonaView[]>()
  for (const p of personas) {
    if (!p.authenticated || p.tenant === null) continue
    byTenant.set(p.tenant, [...(byTenant.get(p.tenant) ?? []), p])
  }
  return [...byTenant.values()].filter(ms =>
    ms.some((a, i) => ms.slice(i + 1).some(b => isPeerPair(a, b))),
  ).length
}
