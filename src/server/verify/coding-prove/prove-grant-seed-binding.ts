/**
 * Grant seed binding (`layer: verify`, selection only): a read-mode tenancy round whose script minted no victim canary
 * and adopted no baseline id may still settle on an operator-seeded private object, through the host-attested seed
 * marker the grant registered on its owner persona (`CodingProvePersonaInfo.seedMarkers`, admitted by
 * `seedHostMintLedgerFromGrant`'s host marker grammar only).
 *
 * The binding forges nothing: the marker is a pre-existing host seed (a lab `DbPlant` canary under host custody), so its
 * `victim_seed` mint anchors on the owner's own in-round 2xx readback that returned it (the kernel's read-mode
 * `mintedInExchangeId === victimSetup`), through the one planted-seed binder `bindDbPlantedCanaryToOwnerReadback`.
 * The untouched kernel still judges entropy, ownership exclusivity, reflection, publicness and probe targeting.
 *
 * A probe of the owner's OWN tenant binds only as a distinct principal (`distinct_principal` attribution: another
 * persona whose host-attested credential differs from every owner readback's) at a tier the kernel's `tenancy_canary`
 * can admit: an equal non-elevated peer (`assessPeerTier`), or a ranked peer-ladder prober below a named off-ladder
 * holder (the kernel's `holderOutranks` / `heldAbove`). Any other same-tenant pair (a prober that outranks the owner,
 * an unequal ranked role, an unranked prober) is a `tier_refused` binding the settlement names as
 * `same_tenant_not_cross_tenant`, never a missing victim canary. The kernel still judges every bound claim.
 *
 * Origin custody: only a marker under host `DbPlant` custody (every owner persona's vault attests its one planted
 * row) binds. A pre-existing marker the owner merely reads back (`unattested_read_seed`: an operator recipe marker, or
 * a shared object an admin persona can read) is never promoted to a trusted owner seed: settlement counts it and
 * names the missing victim canary instead. Canary-less R3: the block yields only to the round's kernel-CONFIRMED
 * canary-less causal read (`unattestedReadSeedYields`), e.g. a pre-seeded `wire_attested_private` projection the kernel
 * attests from wire denials alone, never from the marker; any other canary-less outcome keeps the typed seed witness.
 *
 * Prober-write anti-forgery: a marker any principal outside its owner personas ever sent in a request (this round, or
 * any earlier round / sibling worker on the run-wide host fact log) never binds: the owner's readback may then serve a
 * value the prober wrote.
 */
import { assessPeerTier } from '../../kernel/oracles/tenancy-peer-unauth.ts'
import type { CodingProvePersonaInfo } from './prove-host-core.ts'
import { norm } from '../inline/live-tenancy-baseline-helpers.ts'
import {
  bindDbPlantedCanaryToOwnerReadback,
  markerSentByNonOwner,
  originProvenanceOf,
  plantedRowSlotOf,
  requestCarriesMarker,
  type MarkerSendRecord,
  type PlantedSeedMarker,
  type PlantedSeedProbeAttribution,
} from './prove-db-plant-binding.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isTenantAttributedActor } from './prove-request-targets.ts'
import type { ProveCanaryMint } from './prove-tenant-choreography.ts'

/** Settlement counter: a read round bound its victim to a grant seed marker. */
export const GRANT_SEED_BOUND_COUNTER = 'coding_prove.tenancy.grant_seed_bound'
/** Settlement counter: a same-tenant grant seed readback the probe's tier refused (`same_tenant_not_cross_tenant`). */
export const GRANT_SEED_TIER_REFUSED_COUNTER = 'coding_prove.tenancy.grant_seed_tier_refused'
/** Settlement counter: grant seed origins classified (`db_plant_custody` bound or `unattested_read_seed` blocked). */
export const ORIGIN_PROVENANCE_CLASSIFIED_COUNTER = 'coding_prove.origin_provenance_classified'
/** Settlement counter: an owner readback of a marker without `DbPlant` custody refused as a victim seed. */
export const UNATTESTED_READ_SEED_BLOCKED_COUNTER = 'coding_prove.unattested_read_seed_blocked'
/** Settlement counter: a blocked `unattested_read_seed` round the kernel confirmed on wire custody alone (R3 lift). */
export const UNATTESTED_READ_SEED_WIRE_LIFTED_COUNTER =
  'coding_prove.unattested_read_seed_wire_lifted'

/**
 * A same-tenant (owner, probe) role pair the host hands the kernel, mirroring `tenancy-canary.ts`'s same-tenant gates
 * exactly: an equal non-elevated peer (`assessPeerTier`), or a ranked non-elevated prober below a named holder off the
 * peer ladder (`holderOutranks`, judged further by the kernel's `heldAbove` custody witness). A prober that outranks
 * the owner, an unequal ranked pair on the ladder, an unranked prober, or an equal elevated pair never qualifies.
 */
function sameTenantTierAdmits(
  ownerRole: string | null | undefined,
  probeRole: string | null | undefined,
): boolean {
  if (assessPeerTier(ownerRole, probeRole)) return true
  return (
    norm(ownerRole) !== '' &&
    !assessPeerTier(ownerRole, ownerRole) &&
    assessPeerTier(probeRole, probeRole)
  )
}

/** The tenant + role of a configured persona (never credentials). */
type PersonaTierView = Pick<CodingProvePersonaInfo, 'tenant' | 'role'>

/**
 * How the planted matrix files an (owner, probe) persona pair: another tenant (`cross_tenant`), an equal-tier
 * horizontal peer of the owner's tenant (`same_tenant_peer`, the kernel's `assessPeerTier`: the only same-tenant pair
 * its peer-isolation claim admits), or any other same-tenant principal (`same_tenant_non_peer`: an outranking,
 * unequal-role or unranked prober, whose read is tier visibility the peer claim never confirms).
 */
export function personaPairTenancyOf(
  owner: PersonaTierView,
  probe: PersonaTierView,
): 'cross_tenant' | 'same_tenant_peer' | 'same_tenant_non_peer' {
  if (norm(owner.tenant) !== norm(probe.tenant)) return 'cross_tenant'
  return assessPeerTier(owner.role, probe.role) ? 'same_tenant_peer' : 'same_tenant_non_peer'
}

/**
 * A grant seed binding: the bound `victim_seed` mint; a same-tenant owner readback the probe's tier refuses
 * ({@link sameTenantTierAdmits}: the settlement names `same_tenant_not_cross_tenant`, never a missing canary); an
 * owner readback of a marker without `DbPlant` custody (`unattested_read_seed`: blocked, settles as no seed); or none.
 */
export type GrantSeedBinding =
  | { readonly kind: 'bound'; readonly mint: ProveCanaryMint }
  | {
      readonly kind: 'tier_refused'
      readonly ownerPersona: string
      readonly ownerRole: string | null
      readonly probePersona: string
      readonly probeRole: string | null
    }
  | { readonly kind: 'unattested_read_seed'; readonly blockedMarkers: number }
  | { readonly kind: 'none' }

/** Count a grant seed's origin classification: a bound custody seed, or a blocked `unattested_read_seed`. */
export function countGrantSeedOrigin(
  b: GrantSeedBinding,
  onCounter: ((name: string, delta?: number) => void) | undefined,
): void {
  if (b.kind !== 'bound' && b.kind !== 'unattested_read_seed') return
  onCounter?.(ORIGIN_PROVENANCE_CLASSIFIED_COUNTER)
  if (b.kind === 'unattested_read_seed')
    onCounter?.(UNATTESTED_READ_SEED_BLOCKED_COUNTER, b.blockedMarkers)
}

/**
 * Whether a settled canary-less causal result may stand for a round whose grant seed binding is `b` (C106 / R3 lift).
 * An `unattested_read_seed` marker never binds as a victim seed; only the kernel's confirmation of the round's causal
 * claim (attested from wire custody, never from the marker) lifts that block. A rejected causal outcome yields to the
 * typed seed custody witness (the actionable fault: seed the object under host `DbPlant` custody). Any other binding: yes.
 */
export function unattestedReadSeedYields(
  b: GrantSeedBinding,
  causal: { readonly confirmed: boolean },
  onCounter: ((name: string, delta?: number) => void) | undefined,
): boolean {
  if (b.kind !== 'unattested_read_seed') return true
  if (causal.confirmed) onCounter?.(UNATTESTED_READ_SEED_WIRE_LIFTED_COUNTER)
  return causal.confirmed
}

/** The settlement hint of a `tier_refused` grant seed (persona ids + roles only, never markers or credentials). */
export function grantSeedTierRefusalHint(
  b: Extract<GrantSeedBinding, { kind: 'tier_refused' }>,
): string {
  const role = (r: string | null) => r ?? 'unset'
  return (
    `grant seed tier refused: owner ${b.ownerPersona} (role ${role(b.ownerRole)}) read its planted marker, but the ` +
    `same-tenant probe ${b.probePersona} (role ${role(b.probeRole)}) is neither its equal-tier peer nor a ranked ` +
    'prober below an off-ladder holder (an outranking or unequal-role read is tier visibility); probe as another ' +
    "tenant's persona or an equal-role peer of the owner"
  )
}

/** Victim-exclusive markers: each held by authenticated personas of exactly one tenant. */
function exclusiveMarkersOf(personas: Iterable<CodingProvePersonaInfo>): PlantedSeedMarker[] {
  const owners = new Map<string, CodingProvePersonaInfo[]>()
  for (const p of personas) {
    if (!p.authenticated || !p.tenant) continue
    for (const m of p.seedMarkers ?? []) owners.set(m, [...(owners.get(m) ?? []), p])
  }
  return [...owners].flatMap(([plaintext, list]) => {
    const tenants = new Set(list.map(p => norm(p.tenant)))
    const [ownerTenant] = tenants
    if (tenants.size !== 1 || ownerTenant === undefined) return []
    const ownerPersonaIds = new Set(list.map(p => norm(p.id)))
    const origin = originProvenanceOf(plantedRowSlotOf(list, plaintext))
    return [{ plaintext, ownerTenant, ownerPersonaIds, origin }]
  })
}

/**
 * The exchange a grant seed binds against: the ONE `role: 'probe'`-tagged exchange; with no tag at all, the unique
 * tenant-attributed non-owner exchange whose 2xx response returned a marker it did not send (settlement still demands
 * the tag, so an untagged leak names its probe gap instead of a missing mint). Several tags or leaks: none.
 */
function bindingProbeOf(
  markers: readonly PlantedSeedMarker[],
  exchanges: readonly RecordedProveExchange[],
): RecordedProveExchange | null {
  const tagged = exchanges.filter(e => e.roleTag === 'probe')
  if (tagged.length > 0) return tagged.length === 1 ? tagged[0]! : null
  const leaks = exchanges.filter(
    e =>
      isTenantAttributedActor(e) &&
      markers.some(
        m =>
          !m.ownerPersonaIds.has(norm(e.actorPersona)) &&
          e.responseBody.includes(m.plaintext) &&
          !requestCarriesMarker(e, m.plaintext),
      ),
  )
  return leaks.length === 1 ? leaks[0]! : null
}

/**
 * The `victim_seed` mint of a grant seed marker the owner persona read back in this round before the binding probe
 * ({@link bindingProbeOf}) of another tenant, or of a distinct same-tenant principal ({@link sameTenantTierAdmits}):
 * anchored on its latest earlier 2xx readback that returned the marker without sending it (an explicit `victimSetup` /
 * `beforeRead` tag preferred). A marker the probe returned is preferred; otherwise the latest-anchored one binds so the
 * kernel names the probe's real outcome (denied / absent) instead of a missing mint. Fails closed (`none`) when no
 * probe is identifiable, the marker is registered by more than one tenant (not victim-exclusive), the probe's persona
 * or credential owns it, a non-owner principal ever sent it (this round, or `runSends`: the run-wide host fact log), or
 * no owner readback exists; a same-tenant readback only the probe's tier refuses is `tier_refused`; an owner readback of
 * a marker without `DbPlant` custody (and nothing bound) is `unattested_read_seed`.
 */
export function grantSeedVictimMint(
  personas: Iterable<CodingProvePersonaInfo>,
  exchanges: readonly RecordedProveExchange[],
  runSends: readonly MarkerSendRecord[],
): GrantSeedBinding {
  const markers = exclusiveMarkersOf(personas)
  const probe = bindingProbeOf(markers, exchanges)
  if (!probe || !isTenantAttributedActor(probe)) return { kind: 'none' }
  const bound: ProveCanaryMint[] = []
  let refused: Extract<GrantSeedBinding, { kind: 'tier_refused' }> | null = null
  let unattested = 0
  for (const marker of markers) {
    if (markerSentByNonOwner(marker, runSends)) continue
    const attribution: PlantedSeedProbeAttribution =
      norm(probe.actorTenant) === marker.ownerTenant ? 'distinct_principal' : 'cross_tenant'
    const binding = bindDbPlantedCanaryToOwnerReadback(marker, probe, exchanges, attribution)
    if (binding.kind !== 'bound') {
      if (binding.gap === 'unattested_read_seed') unattested += 1
      continue
    }
    if (attribution === 'distinct_principal') {
      const anchor = exchanges.find(e => e.exchangeId === binding.mint.mintedInExchangeId)
      if (anchor === undefined) continue
      if (!sameTenantTierAdmits(anchor.actorRole, probe.actorRole)) {
        refused = {
          kind: 'tier_refused',
          ownerPersona: anchor.actorPersona,
          ownerRole: anchor.actorRole,
          probePersona: probe.actorPersona,
          probeRole: probe.actorRole,
        }
        continue
      }
    }
    bound.push(binding.mint)
  }
  const latest = [...bound].sort((a, b) => b.mintedSeq! - a.mintedSeq!)
  const mint = latest.find(m => probe.responseBody.includes(m.plaintext)) ?? latest[0]
  if (mint !== undefined) return { kind: 'bound', mint }
  if (refused !== null) return refused
  return unattested > 0
    ? { kind: 'unattested_read_seed', blockedMarkers: unattested }
    : { kind: 'none' }
}
