/**
 * Planted-seed owner-readback binding (`layer: verify`, selection only): the ONE binder that turns a host-planted,
 * pre-existing seed marker (a grant seed marker, including a lab `DbPlant` canary registered on its owner persona's
 * grant) into the round's `victim_seed` mint. Only a marker under host `DbPlant` custody (`OriginProvenance`
 * `db_plant_custody`) ever binds; an `unattested_read_seed` (an owner merely reading back a pre-existing value) never.
 *
 * A plant is never evidence on its own: it binds only to the owner's own in-round 2xx wire readback that returned the
 * marker without sending it, sequenced before the ONE `role: 'probe'` exchange (the kernel's read-mode
 * `mintedInExchangeId === victimSetup` anchor). No readback, a probe by the marker's own persona (and, under the
 * default `cross_tenant` attribution, its own tenant), or any round request of a non-owner principal carrying the
 * marker (a value the prober could have written), fails closed as `victim_mint_unbound`. The untouched kernel still
 * judges entropy, ownership exclusivity, reflection, publicness and probe targeting.
 */
import { sameSealedCustody, sealedPlantedRowOf, type PersonaPlantedRow } from '../../../domain.ts'
import {
  decodeAddressPlanes,
  foldRequestHeaders,
  type AddressCarrier,
} from '../../kernel/support/object-address-planes.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { HostExchangeFact } from '../../host-fact-log.ts'
import { norm } from '../inline/live-tenancy-baseline-helpers.ts'
import { toAuthenticatedPersona } from './persona-aliases.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isHttp2xx, isTenantAttributedActor } from './prove-request-targets.ts'
import type { ProveCanaryMint } from './support/prove-exchange-custody-leaves.ts'

/** The `{ table, pk }` of the one DB row a lab `DbPlant` inserted a marker into (host custody, never the model). */
export interface PlantedRowRef {
  readonly table: string
  readonly pk: string
}

/**
 * DJ-WIRE-ANCHOR F3: a custody row plus the host-observed wire address carrier of its pk on the mint exchange's request
 * ({@link carriedPlantedRowOf}): the kernel's `plantedRowSlot` reads only a carried row as `custody`.
 */
export interface CarriedPlantedRowRef extends PlantedRowRef {
  readonly carrier: AddressCarrier
}

/**
 * The lossless planted-row slot of a seed marker or mint-ledger record. `custody`: every owner persona's vault attests
 * the same host `DbPlant` row (the only live producer; a mint-ledger record's row may be a {@link CarriedPlantedRowRef});
 * `legacy_pk_only`: a replayed capsule's untagged row handle (pre-C106 SWEEP2 cassettes) or a legacy persona
 * `{ table, pk }` handle (the pk survives for kernel replay parity, custody never re-attests); `none`: no row, or
 * missing / duplicate / disagreeing owner handles (fail closed).
 */
export type PlantedRowSlot =
  | { readonly kind: 'custody'; readonly row: PlantedRowRef | CarriedPlantedRowRef }
  | { readonly kind: 'legacy_pk_only'; readonly row: PlantedRowRef }
  | { readonly kind: 'none' }

const NO_PLANTED_ROW: PlantedRowSlot = Object.freeze({ kind: 'none' })

/**
 * Where a pre-existing seed marker's owner-exclusivity comes from. `db_plant_custody`: the host planted the marker
 * into one attested row (owner exclusivity is a host fact). `unattested_read_seed`: a marker the owner merely reads
 * back (operator recipe, shared object, untagged replay row): its readback never proves the object is owner-exclusive,
 * so it never becomes a trusted `victim_seed` (an admin's readback of a shared object is no owner).
 */
export type OriginProvenance =
  | { readonly kind: 'db_plant_custody'; readonly row: PlantedRowRef }
  | {
      readonly kind: 'unattested_read_seed'
      readonly slot: Exclude<PlantedRowSlot['kind'], 'custody'>
    }

/** The ONE origin classifier of a seed marker's planted-row slot (custody only from host `DbPlant` attestation). */
export function originProvenanceOf(slot: PlantedRowSlot): OriginProvenance {
  switch (slot.kind) {
    case 'custody':
      return { kind: 'db_plant_custody', row: slot.row }
    case 'legacy_pk_only':
    case 'none':
      return { kind: 'unattested_read_seed', slot: slot.kind }
    default:
      return assertNever(slot, 'PlantedRowSlot')
  }
}

/** The custody row of a slot (`null`: no host custody; a `legacy_pk_only` handle is never live custody). */
export const custodyRowOf = (slot: PlantedRowSlot): PlantedRowRef | null =>
  slot.kind === 'custody' ? slot.row : null

/**
 * A host-planted seed marker owned by exactly one tenant (normalised tenant + owner persona ids), with the origin
 * provenance of its host-attested planted row ({@link plantedRowSlotOf} classified by {@link originProvenanceOf}).
 */
export interface PlantedSeedMarker {
  readonly plaintext: string
  readonly ownerTenant: string
  readonly ownerPersonaIds: ReadonlySet<string>
  readonly origin: OriginProvenance
}

/**
 * The planted-row slot `owners` attest for `plaintext` (custody closure). `custody` only when every owner persona
 * carries exactly one handle naming it and every handle is a sealed `PlantedRowCustody` (`sealedPlantedRowOf`) of the
 * identical host row (`sameSealedCustody`). Owners agreeing on `{ table, pk }` with a legacy pk-only handle among them
 * are `legacy_pk_only` (the pk survives for read-mode parity, never custody); a missing, duplicate or disagreeing
 * handle is `none` (fail closed).
 */
export function plantedRowSlotOf(
  owners: readonly { readonly seedRows?: readonly PersonaPlantedRow[] }[],
  plaintext: string,
): PlantedRowSlot {
  const rows = owners.map(o => (o.seedRows ?? []).filter(r => r.plaintext === plaintext))
  const handles = rows.flatMap(r => (r.length === 1 ? r : []))
  const first = handles[0]
  if (first === undefined || handles.length !== owners.length) return NO_PLANTED_ROW
  const { table, pk } = first
  if (!handles.every(h => h.table === table && h.pk === pk)) return NO_PLANTED_ROW
  const sealed = handles.flatMap(h => sealedPlantedRowOf(h) ?? [])
  const [head] = sealed
  if (head !== undefined && !sealed.every(c => sameSealedCustody(c, head))) return NO_PLANTED_ROW
  const row = { table, pk }
  return sealed.length === handles.length
    ? { kind: 'custody', row }
    : { kind: 'legacy_pk_only', row }
}

/**
 * DJ-WIRE-ANCHOR F3: custody `row` with the wire address carrier its pk rides on `mint`'s host-recorded request, else null
 * (fail closed). The request's decoded address planes (path / query / form / JSON body; never a header) must hold EXACTLY
 * one slot whose exact value is the pk: an undecodable request, or a pk riding none or several slots, carries no row.
 */
export function carriedPlantedRowOf(
  row: PlantedRowRef,
  mint: Pick<RecordedProveExchange, 'method' | 'pathAndQuery' | 'requestHeaders' | 'requestBody'>,
): CarriedPlantedRowRef | null {
  const planes = decodeAddressPlanes(
    {
      method: mint.method,
      target: mint.pathAndQuery,
      headers: foldRequestHeaders(mint.requestHeaders),
      attestedAuthHeaders: [],
      body: mint.requestBody ?? null,
    },
    () => false,
  )
  const at =
    planes.kind === 'decoded' && row.pk !== '' ? planes.slots.filter(s => s.exact === row.pk) : []
  const [one] = at
  return one !== undefined && at.length === 1
    ? { table: row.table, pk: row.pk, carrier: one.carrier }
    : null
}

/**
 * Why a planted marker did not bind (the kernel would read each as an unbound owner mint). `marker_sent_by_non_owner`:
 * a principal outside the marker's owner personas (prober, anonymous, another tenant) sent the marker in a request, so
 * the owner's readback may serve a value the prober wrote: never an owner-exclusive canary. `unattested_read_seed`: the
 * owner read the marker back, but no host `DbPlant` custody attests the object is owner-exclusive.
 */
export type PlantedSeedBindingGap =
  | 'probe_owns_marker'
  | 'unattested_read_seed'
  | 'no_owner_readback'
  | 'marker_sent_by_non_owner'

export type PlantedSeedBinding =
  | { readonly kind: 'bound'; readonly mint: ProveCanaryMint }
  | {
      readonly kind: 'unbound'
      readonly code: 'victim_mint_unbound'
      readonly gap: PlantedSeedBindingGap
    }

/** True when the exchange's request (URL, headers or body) carries `marker` verbatim (an echo, never a readback). */
/**
 * A recorded exchange as the planted owner-readback predicates read it: every plane but the folded single-value `query`
 * record (a wire-tap capture carries no lossless one; `pathAndQuery` keeps the raw query).
 */
export type PlantedReadbackExchange = Omit<RecordedProveExchange, 'query'>

export function requestCarriesMarker(ex: PlantedReadbackExchange, marker: string): boolean {
  return sendCarries(roundSendOf(ex), marker)
}

/** The request plane of one host-recorded exchange (a run-wide fact-log fact, or a round exchange's own). */
export type MarkerSendRecord = Pick<
  Readonly<HostExchangeFact>,
  'actor' | 'pathAndQuery' | 'rawRequestBody' | 'requestHeaders'
>

const sendCarries = (s: MarkerSendRecord, marker: string): boolean =>
  s.pathAndQuery.includes(marker) ||
  (s.rawRequestBody ?? '').includes(marker) ||
  // systemic-7f3a7c1298: an unrecorded request header plane may have carried the marker (anti-forgery fails closed).
  s.requestHeaders === null ||
  Object.values(s.requestHeaders).some(v => v.includes(marker))

/** The request plane of one round exchange (the marker anti-forgery scans' input). */
export const roundSendOf = (e: PlantedReadbackExchange): MarkerSendRecord => ({
  actor: e.actorPersona,
  pathAndQuery: e.rawRequestUrl,
  rawRequestBody: e.rawRequestBody ?? null,
  requestHeaders: e.rawRequestHeaders,
})

/**
 * Prober-write anti-forgery: true when any recorded request by a principal outside `marker`'s owner personas (an
 * anonymous request counts as outside) carried the marker verbatim in its path, body or headers.
 */
export function markerSentByNonOwner(
  marker: PlantedSeedMarker,
  sends: Iterable<MarkerSendRecord>,
): boolean {
  for (const s of sends)
    if (!marker.ownerPersonaIds.has(norm(s.actor)) && sendCarries(s, marker.plaintext)) return true
  return false
}

/**
 * The ONE planted-seed owner-readback predicate: a credentialed, tenant-attributed exchange of one of the marker's
 * owner personas in its tenant that answered 2xx with the marker verbatim without sending it, of a marker under host
 * `DbPlant` custody (an `unattested_read_seed` readback is never a planted one). The binder anchors on it;
 * the host planted matrix (`prove-planted-matrix.ts`) admits a row only through it.
 */
export function isPlantedOwnerReadback(
  marker: PlantedSeedMarker,
  e: PlantedReadbackExchange,
): boolean {
  return marker.origin.kind === 'db_plant_custody' && isOwnerMarkerReadback(marker, e)
}

/**
 * The owner-readback wire shape of a marker WITHOUT host custody: never a planted readback (never binds, never a sweep
 * row); its readers only name the `unattested_read_seed` gap so the refusal is counted, never silently dropped.
 */
export function isUnattestedOwnerReadback(
  marker: PlantedSeedMarker,
  e: PlantedReadbackExchange,
): boolean {
  return marker.origin.kind === 'unattested_read_seed' && isOwnerMarkerReadback(marker, e)
}

/** The owner-readback wire shape alone (origin-agnostic: names an `unattested_read_seed` gap, never binds). */
function isOwnerMarkerReadback(marker: PlantedSeedMarker, e: PlantedReadbackExchange): boolean {
  return (
    marker.ownerPersonaIds.has(norm(e.actorPersona)) &&
    norm(e.actorTenant) === marker.ownerTenant &&
    isTenantAttributedActor(e) &&
    e.credentialFingerprint !== null &&
    isHttp2xx(e.status) &&
    e.responseBody.includes(marker.plaintext) &&
    !requestCarriesMarker(e, marker.plaintext)
  )
}

/**
 * Which probes a planted marker may attribute to: `cross_tenant` (settlement's grant seed, another tenant's probe) only
 * another tenant's persona; `distinct_principal` (the host planted-matrix cell summary, and settlement's grant seed
 * for a same-tenant peer / holder-tier probe) also a same-tenant persona whose host-attested
 * credential differs from every owner readback's (intra-tenant reads; the kernel still judges same-tenant claims).
 * Both refuse the marker's own personas and unattributed probes.
 */
export type PlantedSeedProbeAttribution = 'cross_tenant' | 'distinct_principal'

function probeOwnsMarker(
  marker: PlantedSeedMarker,
  probe: RecordedProveExchange,
  ownerReads: readonly RecordedProveExchange[],
  attribution: PlantedSeedProbeAttribution,
): boolean {
  if (!isTenantAttributedActor(probe) || marker.ownerPersonaIds.has(norm(probe.actorPersona)))
    return true
  switch (attribution) {
    case 'cross_tenant':
      return norm(probe.actorTenant) === marker.ownerTenant
    case 'distinct_principal':
      return (
        probe.credentialFingerprint === null ||
        ownerReads.some(r => r.credentialFingerprint === probe.credentialFingerprint)
      )
    default:
      return assertNever(attribution, 'PlantedSeedProbeAttribution')
  }
}

/**
 * Bind `marker` to its owner's latest 2xx readback before `probe` (an explicit `victimSetup` / `beforeRead` tag
 * preferred) that returned the marker without sending it. `probe` must be a principal `attribution` admits (default:
 * another tenant's attributed exchange). A marker without host `DbPlant` custody never binds: its owner readback is
 * `unattested_read_seed` (a pre-existing value the owner can read is no proof the object is owner-exclusive).
 */
export function bindDbPlantedCanaryToOwnerReadback(
  marker: PlantedSeedMarker,
  probe: RecordedProveExchange,
  exchanges: readonly RecordedProveExchange[],
  attribution: PlantedSeedProbeAttribution = 'cross_tenant',
): PlantedSeedBinding {
  const unbound = (gap: PlantedSeedBindingGap): PlantedSeedBinding => ({
    kind: 'unbound',
    code: 'victim_mint_unbound',
    gap,
  })
  const reads = exchanges.filter(
    e => e.seq < probe.seq && e.roleTag !== 'probe' && isOwnerMarkerReadback(marker, e),
  )
  if (probeOwnsMarker(marker, probe, reads, attribution)) return unbound('probe_owns_marker')
  const { origin } = marker
  if (origin.kind === 'unattested_read_seed')
    return unbound(reads.length > 0 ? 'unattested_read_seed' : 'no_owner_readback')
  if (markerSentByNonOwner(marker, exchanges.map(roundSendOf)))
    return unbound('marker_sent_by_non_owner')
  const explicit = reads.filter(e => e.roleTag === 'victimSetup' || e.roleTag === 'beforeRead')
  const anchor = explicit.at(-1) ?? reads.at(-1)
  const ownerPersona = anchor ? toAuthenticatedPersona(anchor.actorPersona) : null
  if (!anchor || ownerPersona === null || !anchor.actorTenant) return unbound('no_owner_readback')
  return {
    kind: 'bound',
    mint: {
      handle: `grant_seed:${ownerPersona}`,
      kind: 'victimCanary',
      plaintext: marker.plaintext,
      ownerPersona,
      ownerTenant: anchor.actorTenant,
      mintedInExchangeId: anchor.exchangeId,
      mintedSeq: anchor.seq,
      plantedRow: origin.row,
    },
  }
}
