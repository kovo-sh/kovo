/**
 * Same-tenant equal-rank peer topology (horizontal object isolation) for the `--prove` static preflight and the rejected
 * tenancy round roster hint. ONE tier predicate: the kernel's own `assessPeerTier` (both roles ranked, equal, at most
 * the plain member tier), the same gate `settleTenancy` stamps `peerIsolation` with, so the preflight never refuses a
 * topology the settlement could bind and the hint names exactly the precondition the kernel checked.
 */
import { assessPeerTier } from '../../kernel/oracles/tenancy-peer-unauth.ts'

/** Configured run persona metadata (ids + tenants + roles only, never credentials). */
export interface ProvePersonaView {
  readonly id: string
  readonly tenant: string | null
  readonly role: string | null
  readonly authenticated: boolean
}

/** The probe exchange facts the roster hint reads (structural: never bodies, headers or credentials). */
interface RosterExchange {
  readonly roleTag?: string
  readonly actorPersona: string
  readonly actorTenant: string | null
  readonly actorRole: string | null
  readonly credentialFingerprint: string | null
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

const PEER_TIER_CODE = 'same_tenant_not_cross_tenant'

const roleOf = (role: string | null): string => role ?? 'unset'

/**
 * Which peer precondition a `same_tenant_not_cross_tenant` round missed: the probe's own tier, an equal-rank
 * same-tenant peer, or (both present) the peer-owned host-minted seed + owner anchor the settlement binds.
 */
function peerTierLineOf(
  probe: RosterExchange | undefined,
  personas: readonly ProvePersonaView[],
): string {
  const head = `peer tier (${PEER_TIER_CODE}): `
  const alt = '; or probe from an authenticated persona in another tenant (cross-tenant)'
  if (probe === undefined || probe.credentialFingerprint === null || probe.actorTenant === null)
    return `${head}failed=probe_not_authenticated_in_victim_tenant${alt}`
  const self = `probe=${probe.actorPersona} role=${roleOf(probe.actorRole)} tenant=${probe.actorTenant}`
  if (!assessPeerTier(probe.actorRole, probe.actorRole))
    return `${head}failed=probe_role_elevated_or_unranked ${self} (peers need equal ranked roles <= member)${alt}`
  const peers = personas.filter(
    p => p.authenticated && p.tenant === probe.actorTenant && p.id !== probe.actorPersona,
  )
  const eligible = peers.filter(p => assessPeerTier(p.role, probe.actorRole))
  if (eligible.length === 0) {
    const listed = peers.map(p => `${p.id} role=${roleOf(p.role)}`).join(', ') || 'none'
    return `${head}failed=no_equal_rank_peer ${self} sameTenantPersonas=[${listed}]${alt}`
  }
  return (
    `${head}failed=peer_seed_or_anchor ${self} equalRankPeers=[${eligible.map(p => p.id).join(', ')}]: the victim ` +
    'object must be a host-minted seed (kovo.mint) created by that peer, with its owner anchor (victimSetup for ' +
    `read, beforeRead for write/delete) sent as the peer, never the probe persona${alt}`
  )
}

/**
 * Append the configured authenticated persona roster (ids + tenants) to every rejected tenancy round, plus whether the
 * round's `probe`-tagged exchange carried a credential; a `same_tenant_not_cross_tenant` round also names the failed
 * peer tier precondition. Facts only: the role-slot contract lives in `expectedRoles`; never carries tokens, cookies, or
 * header values.
 */
export function withTenantPersonaHint<
  R extends {
    readonly confirmed: boolean
    readonly reasonCode: string
    readonly hint?: string | undefined
  },
>(result: R, exchanges: readonly RosterExchange[], personas: Iterable<ProvePersonaView>): R {
  if (result.confirmed) return result
  const probe = exchanges.find(e => e.roleTag === 'probe')
  const probeAuth =
    probe === undefined
      ? 'none'
      : probe.credentialFingerprint === null
        ? 'unauthenticated'
        : 'authenticated'
  const roster = [...personas]
  const authed = roster.filter(p => p.authenticated && p.tenant)
  const listed = authed.map(p => `${p.id} (tenant ${p.tenant})`).join(', ') || 'none'
  const tenants = new Set(authed.map(p => p.tenant)).size
  const lines = [
    `personas (${result.reasonCode}): authenticated=[${listed}] distinctTenants=${tenants} ` +
      `probeCredential=${probeAuth}`,
    ...(result.reasonCode === PEER_TIER_CODE ? [peerTierLineOf(probe, roster)] : []),
  ]
  const line = lines.join('\n')
  return { ...result, hint: result.hint ? `${result.hint}\n${line}` : line }
}
