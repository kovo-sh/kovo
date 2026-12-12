/**
 * Grant seed binding (`layer: verify`, selection only): a read-mode tenancy round whose script minted no victim canary
 * and adopted no baseline id may still settle on an operator-seeded private object, through the host-attested seed
 * marker the grant registered on its owner persona (`CodingProvePersonaInfo.seedMarkers`, admitted by
 * `seedHostMintLedgerFromGrant`'s host marker grammar only).
 *
 * The binding forges nothing: the marker is a pre-existing host seed, so its `victim_seed` mint anchors on the
 * owner's own in-round 2xx readback that returned it (the kernel's read-mode `mintedInExchangeId === victimSetup`).
 * The untouched kernel still judges entropy, ownership exclusivity, reflection, publicness and probe targeting.
 */
import type { CodingProvePersonaInfo } from './prove-host-core.ts'
import { norm } from '../inline/live-tenancy-baseline-helpers.ts'
import { toAuthenticatedPersona } from './persona-aliases.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isHttp2xx, isTenantAttributedActor } from './prove-request-targets.ts'
import type { ProveCanaryMint } from './prove-tenant-choreography.ts'

/** Settlement counter: a read round bound its victim to a grant seed marker. */
export const GRANT_SEED_BOUND_COUNTER = 'coding_prove.tenancy.grant_seed_bound'

/** True when the exchange's request (URL, headers or body) carries `marker` verbatim (an echo, never a readback). */
function requestCarries(ex: RecordedProveExchange, marker: string): boolean {
  return (
    ex.rawRequestUrl.includes(marker) ||
    (ex.rawRequestBody ?? '').includes(marker) ||
    Object.values(ex.rawRequestHeaders).some(v => v.includes(marker))
  )
}

/**
 * The `victim_seed` mint of a grant seed marker the owner persona read back in this round before the ONE
 * `role: 'probe'`-tagged exchange of another tenant: anchored on its latest earlier 2xx readback that returned the
 * marker without sending it (an explicit `victimSetup` / `beforeRead` tag preferred). A marker the probe returned is
 * preferred; otherwise the latest-anchored one binds so the kernel names the probe's real outcome (denied / absent)
 * instead of a missing mint. Fails closed (null) when the probe is untagged / ambiguous, the marker is registered by
 * more than one tenant (not victim-exclusive), the probe's own tenant or persona owns it, or no owner readback exists.
 */
export function grantSeedVictimMint(
  personas: Iterable<CodingProvePersonaInfo>,
  exchanges: readonly RecordedProveExchange[],
): ProveCanaryMint | null {
  const tagged = exchanges.filter(e => e.roleTag === 'probe')
  const probe = tagged.length === 1 ? tagged[0]! : null
  if (!probe || !isTenantAttributedActor(probe)) return null
  const owners = new Map<string, CodingProvePersonaInfo[]>()
  for (const p of personas) {
    if (!p.authenticated || !p.tenant) continue
    for (const m of p.seedMarkers ?? []) owners.set(m, [...(owners.get(m) ?? []), p])
  }
  const bound: ProveCanaryMint[] = []
  for (const [marker, list] of owners) {
    const tenants = new Set(list.map(p => norm(p.tenant)))
    if (tenants.size !== 1 || tenants.has(norm(probe.actorTenant))) continue
    if (list.some(p => norm(p.id) === norm(probe.actorPersona))) continue
    const ids = new Set(list.map(p => norm(p.id)))
    const reads = exchanges.filter(
      e =>
        e.seq < probe.seq &&
        e.roleTag !== 'probe' &&
        ids.has(norm(e.actorPersona)) &&
        tenants.has(norm(e.actorTenant)) &&
        isTenantAttributedActor(e) &&
        e.credentialFingerprint !== null &&
        isHttp2xx(e.status) &&
        e.responseBody.includes(marker) &&
        !requestCarries(e, marker),
    )
    const explicit = reads.filter(e => e.roleTag === 'victimSetup' || e.roleTag === 'beforeRead')
    const anchor = explicit.at(-1) ?? reads.at(-1)
    const ownerPersona = anchor ? toAuthenticatedPersona(anchor.actorPersona) : null
    if (!anchor || ownerPersona === null) continue
    bound.push({
      handle: `grant_seed:${ownerPersona}`,
      kind: 'victimCanary',
      plaintext: marker,
      ownerPersona,
      ownerTenant: anchor.actorTenant!,
      mintedInExchangeId: anchor.exchangeId,
      mintedSeq: anchor.seq,
    })
  }
  const latest = [...bound].sort((a, b) => b.mintedSeq! - a.mintedSeq!)
  return latest.find(m => probe.responseBody.includes(m.plaintext)) ?? latest[0] ?? null
}
