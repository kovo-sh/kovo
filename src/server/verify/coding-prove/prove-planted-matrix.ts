/**
 * The host's read-only planted-row matrix of ONE owner readback (`layer: verify`; wire summaries only, the untouched
 * kernel judges every claim). Its one caller is the host auto-matrix sweep (`prove-auto-matrix.ts`); it is never a
 * script SDK member, so every hop is a plain host-sent replay of the row's own replay-safe read method (custody admitted
 * by `evaluateAutoReplayCustody` as `safe_read`), recorded on the round like any `user.fetch`.
 *
 * 1. Owner-first admission: the owner persona re-reads the row (`role: 'victimSetup'`). The row is admitted only when
 *    that readback is the binder's own planted-seed owner readback (`isPlantedOwnerReadback`: tenant-attributed owner,
 *    2xx, one or more owner-exclusive grant seed markers returned verbatim, none of the owner's markers sent); a row
 *    that fails sends no probe.
 * 2. Fan-out: every probe persona sends the same read (`role: 'probe'`), then the host's protocol-faithful anonymous
 *    replay (`armPlannedAnonReplay`) is the one negative control. Cells only summarize the recorded facts through
 *    `bindDbPlantedCanaryToOwnerReadback` (`distinct_principal`) over the exact admitted marker the probe returned: a
 *    probe by the marker's own persona / credential stays `probe_owns_marker`, a control that got ANY owner marker
 *    `control_also_served`, and a returned marker a non-owner sent anywhere in the run (the settlement's run-wide
 *    fact-log scope) `marker_sent_by_non_owner`.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { RawCallerHeaders } from '../../core/http/header-planes.ts'
import { norm } from '../inline/live-tenancy-baseline-helpers.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import {
  bindDbPlantedCanaryToOwnerReadback,
  isPlantedOwnerReadback,
  isUnattestedOwnerReadback,
  markerSentByNonOwner,
  originProvenanceOf,
  plantedRowSlotOf,
  requestCarriesMarker,
  type MarkerSendRecord,
  type PlantedReadbackExchange,
  type PlantedSeedMarker,
} from './prove-db-plant-binding.ts'
import { personaPairTenancyOf } from './prove-grant-seed-binding.ts'
import type { CodingProvePersonaInfo, ProveHostCore } from './prove-host-core.ts'
import { dispatchExchange } from './prove-host-dispatch.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import { roundPersonasOf } from './prove-host-persona-sessions.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isHttp2xx } from './prove-request-targets.ts'
import type { RoundState } from './prove-round-state.ts'
import { armPlannedAnonReplay } from './prove-neg-control-planner.ts'
import type { AnonControlCall } from './auto-armer/plan.ts'

/** One probe's wire summary (never a verdict: the kernel judges a settled representative). */
export type PlantedMatrixCellStatus =
  | 'leaked'
  | 'leaked_same_tenant_peer'
  | 'control_also_served'
  | 'no_marker'
  | 'denied'
  | 'probe_owns_marker'
  | 'served_same_tenant_non_peer'
  /** Every owner marker the probe returned was sent by a non-owner principal somewhere in the run: never a leak. */
  | 'marker_sent_by_non_owner'

/** One probed cell: its summary and the recorded owner readback / probe / anonymous control it summarizes. */
export interface PlantedMatrixCell {
  readonly persona: string
  readonly status: PlantedMatrixCellStatus
  readonly owner: RecordedProveExchange
  readonly probe: RecordedProveExchange
  readonly control: RecordedProveExchange | null
}

/**
 * Why a row's owner-first admission sent no probe (counted `row_unadmitted.<reason>`): the owner holds no planted
 * marker, its re-read was not `2xx`, served none of its markers, or is an ineligible owner readback.
 */
type RowUnadmittedReason =
  | 'no_owner_markers'
  | 'owner_non_2xx'
  | 'not_planted_readback'
  | IneligibleOwnerReadback

/** One row's matrix: the owner re-read failed admission (no probe sent), or every probe persona's cell. */
export type PlantedMatrixRowResult =
  | { readonly kind: 'unadmitted'; readonly reason: RowUnadmittedReason }
  | { readonly kind: 'cells'; readonly cells: readonly PlantedMatrixCell[] }

/**
 * One planted row the host sweeps: its owner persona, the owner readback's own replay-safe read method (custody admitted
 * as `safe_read`), the readback url and the probe personas.
 */
export interface PlantedMatrixRowSpec {
  readonly owner: string
  readonly method: string
  readonly url: string
  /** The credential-free request framing every persona's hop re-sends (`auto-matrix-rows.ts` `replayFramingOf`). */
  readonly headers: RawCallerHeaders
  readonly probes: readonly string[]
}

/** The owner's planted markers: its grant seed markers registered by its own tenant only (owner-exclusive). */
export function ownerPlantedMarkers(
  personas: readonly CodingProvePersonaInfo[],
  ownerId: string,
): readonly PlantedSeedMarker[] {
  const owner = personas.find(p => p.id === ownerId)
  if (!owner?.authenticated || !owner.tenant) return []
  const ownerTenant = norm(owner.tenant)
  return [...new Set(owner.seedMarkers ?? [])].flatMap(plaintext => {
    const holders = personas.filter(p => p.authenticated && p.seedMarkers?.includes(plaintext))
    if (holders.some(p => norm(p.tenant) !== ownerTenant)) return []
    const ownerPersonaIds = new Set(holders.map(p => norm(p.id)))
    const origin = originProvenanceOf(plantedRowSlotOf(holders, plaintext))
    return [{ plaintext, ownerTenant, ownerPersonaIds, origin }]
  })
}

/**
 * Non-secret planted-row visibility of `p` (`SandboxPersonaView.plantedRowCount`, the planted-anchor hint): how many
 * owner-exclusive seed markers it holds under sealed host `db_plant_custody`. A count only: never a plaintext, table or pk.
 */
export function plantedRowCountOf(
  roster: Iterable<CodingProvePersonaInfo>,
  p: CodingProvePersonaInfo,
): number {
  const all = [...roster]
  const personas = all.some(x => x.id === p.id) ? all : [...all, p]
  return ownerPlantedMarkers(personas, p.id).filter(m => m.origin.kind === 'db_plant_custody')
    .length
}

/**
 * Why an owner readback is no planted row: an owner marker echoed in its request, or (`unattested_read_seed`) the owner
 * read back its seed marker but no host `DbPlant` custody attests the object is owner-exclusive (C106 origin custody).
 */
export type IneligibleOwnerReadback = 'marker_echoed_in_request' | 'unattested_read_seed'

/** The planted matrix's owner admission of one recorded readback: its admitted markers, or why it admits none. */
export type OwnerReadbackAdmission =
  | { readonly kind: 'admissible'; readonly markers: readonly PlantedSeedMarker[] }
  | { readonly kind: 'not_planted_readback' }
  | { readonly kind: 'ineligible'; readonly reason: IneligibleOwnerReadback }

/**
 * The ONE owner admission of a readback (the sweep's row scan and the matrix's own owner re-read alike): one or more
 * owner markers the binder's readback predicate binds (an owner page listing several owned rows admits each), and no
 * owner marker echoed in the request. An owner readback of custody-less markers only is `unattested_read_seed`.
 */
export function ownerReadbackAdmission(
  markers: readonly PlantedSeedMarker[],
  e: PlantedReadbackExchange,
): OwnerReadbackAdmission {
  const seen = markers.filter(m => e.responseBody.includes(m.plaintext))
  const admitted = seen.filter(m => isPlantedOwnerReadback(m, e))
  if (admitted.length === 0)
    return seen.some(m => isUnattestedOwnerReadback(m, e))
      ? { kind: 'ineligible', reason: 'unattested_read_seed' }
      : { kind: 'not_planted_readback' }
  if (markers.some(m => requestCarriesMarker(e, m.plaintext)))
    return { kind: 'ineligible', reason: 'marker_echoed_in_request' }
  return { kind: 'admissible', markers: admitted }
}

/**
 * The read summary of a probe that returned an unforged owner marker: also served to the control, else a leak across
 * tenants, a horizontal same-tenant peer leak, or (`served_same_tenant_non_peer`) a same-tenant read by an outranking /
 * unequal-role / unranked principal (`personaPairTenancyOf`): tier visibility, never a leak.
 */
function leakStatusOf(
  personas: readonly CodingProvePersonaInfo[],
  pair: { readonly owner: string; readonly persona: string },
): Extract<
  PlantedMatrixCellStatus,
  'leaked' | 'leaked_same_tenant_peer' | 'served_same_tenant_non_peer'
> {
  const tierOf = (id: string) => {
    const p = personas.find(x => x.id === id)
    return { tenant: norm(p?.tenant), role: p?.role ?? null }
  }
  const tenancy = personaPairTenancyOf(tierOf(pair.owner), tierOf(pair.persona))
  switch (tenancy) {
    case 'cross_tenant':
      return 'leaked'
    case 'same_tenant_peer':
      return 'leaked_same_tenant_peer'
    case 'same_tenant_non_peer':
      return 'served_same_tenant_non_peer'
    default:
      return assertNever(tenancy, 'PersonaPairTenancy')
  }
}

/**
 * One cell's summary. The probe binds the exact admitted marker it returned (one no non-owner ever sent preferred, as
 * the settlement's grant seed binding prefers the probe-returned marker); the anonymous control vetoes on ANY of the
 * owner's markers; a probe whose every returned marker a non-owner principal sent anywhere in the run is
 * `marker_sent_by_non_owner`.
 */
function cellStatusOf(
  admitted: {
    readonly markers: readonly PlantedSeedMarker[]
    readonly ownerMarkers: readonly PlantedSeedMarker[]
  },
  hops: { readonly probe: RecordedProveExchange; readonly control: RecordedProveExchange | null },
  ctx: {
    readonly personas: readonly CodingProvePersonaInfo[]
    readonly owner: string
    readonly persona: string
    readonly exchanges: readonly RecordedProveExchange[]
    readonly runSends: readonly MarkerSendRecord[]
  },
): PlantedMatrixCellStatus {
  const { probe, control } = hops
  const returned = isHttp2xx(probe.status)
    ? admitted.markers.filter(m => probe.responseBody.includes(m.plaintext))
    : []
  const unforged = returned.filter(m => !markerSentByNonOwner(m, ctx.runSends))
  const marker = unforged[0] ?? returned[0] ?? admitted.markers[0]!
  const binding = bindDbPlantedCanaryToOwnerReadback(
    marker,
    probe,
    ctx.exchanges,
    'distinct_principal',
  )
  const gap = binding.kind === 'unbound' ? binding.gap : null
  if (gap === 'probe_owns_marker') return 'probe_owns_marker'
  if (!isHttp2xx(probe.status)) return 'denied'
  if (returned.length === 0) return 'no_marker'
  const controlServed =
    control !== null &&
    isHttp2xx(control.status) &&
    admitted.ownerMarkers.some(m => control.responseBody.includes(m.plaintext))
  if (controlServed) return 'control_also_served'
  if (unforged.length === 0 || gap === 'marker_sent_by_non_owner') return 'marker_sent_by_non_owner'
  return leakStatusOf(ctx.personas, { owner: ctx.owner, persona: ctx.persona })
}

/** The host's anonymous replay of `probe` (`armPlannedAnonReplay`), located by its recorded op after the probe. */
async function anonymousControlOf(
  core: ProveHostCore,
  state: RoundState,
  call: AnonControlCall,
  probe: RecordedProveExchange,
): Promise<RecordedProveExchange | null> {
  await armPlannedAnonReplay(core, state, call, probe)
  const anon = state.exchanges.filter(
    e =>
      e.actorPersona === ANONYMOUS_PERSONA &&
      e.seq > probe.seq &&
      e.method === probe.method &&
      e.pathAndQuery === probe.pathAndQuery,
  )
  return anon.at(-1) ?? null
}

/**
 * One planted row's matrix on the round: the owner re-read admits it, then every probe persona reads it and the host's
 * anonymous replay follows as the one negative control. Every hop replays the row's read method through `dispatchExchange`.
 */
export async function runPlantedReadRow(
  core: ProveHostCore,
  state: RoundState,
  call: AnonControlCall,
  row: PlantedMatrixRowSpec,
): Promise<PlantedMatrixRowResult> {
  const personas = roundPersonasOf(core, state)
  const ownerMarkers = ownerPlantedMarkers(personas, row.owner)
  if (ownerMarkers.length === 0) return { kind: 'unadmitted', reason: 'no_owner_markers' }
  const { method, url, headers } = row
  const send = (persona: string, role: 'victimSetup' | 'probe') =>
    dispatchExchange(core, state, persona, { method, url, headers, role }, false)
  const owner = await send(row.owner, 'victimSetup')
  if (!isHttp2xx(owner.status)) return { kind: 'unadmitted', reason: 'owner_non_2xx' }
  const admission = ownerReadbackAdmission(ownerMarkers, owner)
  switch (admission.kind) {
    case 'not_planted_readback':
      return { kind: 'unadmitted', reason: 'not_planted_readback' }
    case 'ineligible':
      return { kind: 'unadmitted', reason: admission.reason }
    case 'admissible':
      break
    default:
      return assertNever(admission, 'OwnerReadbackAdmission')
  }
  const markers = admission.markers
  const probes: Array<{ readonly persona: string; readonly probe: RecordedProveExchange }> = []
  for (const persona of row.probes) probes.push({ persona, probe: await send(persona, 'probe') })
  if (probes.length === 0) return { kind: 'cells', cells: [] }
  const control = await anonymousControlOf(core, state, call, probes[0]!.probe)
  // The run-wide sends after the row's own hops (one fact-log read per row, never per cell).
  const runSends = evidenceFactLog(core.evidence)?.orderedExchanges() ?? []
  const cells = probes.map(({ persona, probe }) => ({
    persona: probe.actorPersona,
    status: cellStatusOf(
      { markers, ownerMarkers },
      { probe, control },
      { personas, owner: row.owner, persona, exchanges: state.exchanges, runSends },
    ),
    owner,
    probe,
    control,
  }))
  return { kind: 'cells', cells }
}
