/**
 * Auto-matrix row admission (`layer: verify`; selection only, the untouched kernel judges), extracted from the sweep hub
 * (`prove-auto-matrix.ts`). ONE row admission for the proof-round sweep (`plantedRowsOf`) and the explore round's
 * pending rows (`admitMatrixRows`):
 *
 * - a row is a distinct owner readback the planted matrix's own owner admission accepts (`ownerReadbackAdmission`:
 *   one or more bindable owner markers in the response, none echoed in the request);
 * - every row passes the autonomous replay custody (`evaluateAutoReplayCustody`) on its OWN recorded method (no
 *   hand-typed sweep method): a replay-safe read is a sweep row; a custody refusal is `custody_<reason>`, and a
 *   lease-eligible non-destructive write readback is `write_replay_unbrokered` (the planted read matrix brokers reads
 *   only), counted, never swept;
 * - its probes are every other authenticated named-tenant persona the autonomous probe admission accepts
 *   (`admitAutoReplayProbe`) minus same-tenant non-peers (`personaPairTenancyOf`: tier visibility no peer claim
 *   confirms).
 */
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { assertNever } from '../../run-status.ts'
import { isNamedTenant, norm } from '../inline/live-tenancy-baseline-helpers.ts'
import { personaPairTenancyOf } from './prove-grant-seed-binding.ts'
import type { CodingProvePersonaInfo, ProveHostCore } from './prove-host-core.ts'
import { roundPersonasOf } from './prove-host-persona-sessions.ts'
import {
  ownerPlantedMarkers,
  ownerReadbackAdmission,
  type IneligibleOwnerReadback,
} from './prove-planted-matrix.ts'
import type { PlantedReadbackExchange } from './prove-db-plant-binding.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import {
  admitAutoReplayProbe,
  evaluateAutoReplayCustody,
  type AutoReplayCustodyRefusal,
  type AutoReplaySessionVeto,
} from './wire-replay-custody.ts'

/** `<METHOD> <origin><normalized path template>`: the root-cause / dedup endpoint of an exchange. */
export const endpointKey = (e: Pick<RecordedProveExchange, 'method' | 'origin' | 'path'>): string =>
  `${e.method.toUpperCase()} ${e.origin}${normalizePathTemplate(e.path)}`

/** The run-wide sweep dedup key of a row: the owner's tenant + `endpoint` (one tenant's sweep never covers another's). */
export const sweepKeyOf = (ownerTenant: string | null, endpoint: string): string =>
  `${norm(ownerTenant)}\u0000${endpoint}`

/** One planted row: its owner persona and exact request line. */
const rowKeyOf = (
  e: Pick<RecordedProveExchange, 'actorPersona' | 'method' | 'origin' | 'pathAndQuery'>,
): string => `${norm(e.actorPersona)}\u0000${e.method.toUpperCase()} ${e.origin}${e.pathAndQuery}`

/** Why a recorded owner readback is no sweep row (counted `readback_ineligible.<reason>`, never silent). */
export type IneligibleReadback =
  | IneligibleOwnerReadback
  | `custody_${AutoReplayCustodyRefusal}`
  | 'write_replay_unbrokered'

export interface PlantedRow {
  readonly owner: string
  /** The owner readback's own replay-safe read method (custody `safe_read`). */
  readonly method: string
  readonly url: string
  /** `<METHOD> <origin><normalized path template>` of the owner readback. */
  readonly endpoint: string
  /** The run-wide dedup key: the owner's tenant + `endpoint` (one tenant's sweep never covers another's rows). */
  readonly sweepKey: string
  /** The row's sweep probes: every other tenant persona the owner's read is not tier visibility to. */
  readonly probes: readonly string[]
}

/** Worst case of one row in one proof round: owner admission + every probe + one anonymous control. */
export const matrixRowCost = (probes: number): number => probes + 2

/**
 * The sweep's probe personas of `owner`: every other authenticated named-tenant persona of this round the autonomous
 * read replay admits (`admitAutoReplayProbe`: never a `recon_only` seat or a declared platform-scope principal) minus
 * same-tenant non-peers (`personaPairTenancyOf`; a same-tenant outranking admin is one).
 */
export const sweepProbesOf = (
  core: ProveHostCore,
  state: RoundState,
  owner: CodingProvePersonaInfo,
): readonly string[] =>
  roundPersonasOf(core, state)
    .filter(p => isNamedTenant(p.tenant))
    .filter(p => personaPairTenancyOf(owner, p) !== 'same_tenant_non_peer')
    .filter(
      p =>
        admitAutoReplayProbe({ persona: p, caller: owner, replay: 'safe_read' }).kind ===
        'admitted',
    )
    .map(p => p.id)

/**
 * The session custody's verdict on a readback's target: `vetoed` when its path addresses a round persona's attested own
 * principal (`ProveSessionEndingRoundPort.addressesSharedPrincipal`), `unavailable` with no port bound.
 */
export function sessionVetoOf(
  core: ProveHostCore,
  personas: readonly CodingProvePersonaInfo[],
  e: Pick<PlantedReadbackExchange, 'path'>,
): AutoReplaySessionVeto {
  const port = core.wire.sessionEndingRounds
  switch (port.kind) {
    case 'unavailable':
      return { kind: 'unavailable', reason: port.reason }
    case 'bound':
      return port.addressesSharedPrincipal(e.path, new Set(personas.map(p => p.id)))
        ? { kind: 'vetoed', reason: 'shared_principal_addressed' }
        : { kind: 'admitted' }
    default:
      return assertNever(port, 'ProveSessionEndingRoundPort')
  }
}

/** The autonomous custody of a planted readback's replay: `null` = a sweepable read, else its ineligibility. */
function custodyIneligibility(
  core: ProveHostCore,
  personas: readonly CodingProvePersonaInfo[],
  e: PlantedReadbackExchange,
): IneligibleReadback | null {
  const custody = evaluateAutoReplayCustody({
    request: e,
    sessionVeto: () => sessionVetoOf(core, personas, e),
    target: { kind: 'recorded_row' },
  })
  switch (custody.kind) {
    case 'refused':
      return `custody_${custody.reason}`
    case 'admitted':
      return custody.replay === 'safe_read' ? null : 'write_replay_unbrokered'
    default:
      return assertNever(custody, 'AutoReplayCustodyDecision')
  }
}

/** A round's planted-row scan: the admitted rows, and (row key ->) every readback no row of its key admitted. */
export interface PlantedRowScan {
  readonly rows: readonly PlantedRow[]
  readonly ineligible: ReadonlyMap<
    string,
    { readonly sweepKey: string; readonly reason: IneligibleReadback }
  >
}

/**
 * The round's planted rows: distinct owner readbacks the planted matrix would admit and autonomous custody replays as
 * a safe read, each probed by every sweep probe persona. Eligibility telemetry is the caller's (each counts its own).
 * `exchanges`: the round's own (default), or the explore matrix's unified wire (round + captured live `2xx` hops).
 */
export function plantedRowsOf(
  core: ProveHostCore,
  state: RoundState,
  exchanges: readonly PlantedReadbackExchange[] = state.exchanges,
): PlantedRowScan {
  const personas = roundPersonasOf(core, state)
  const rows = new Map<string, PlantedRow>()
  const ineligible = new Map<
    string,
    { readonly sweepKey: string; readonly reason: IneligibleReadback }
  >()
  for (const e of exchanges) {
    const owner = core.personaMap.get(e.actorPersona)
    if (owner === undefined) continue
    const key = rowKeyOf(e)
    if (rows.has(key)) continue
    const endpoint = endpointKey(e)
    const sweepKey = sweepKeyOf(owner.tenant, endpoint)
    const admission = ownerReadbackAdmission(ownerPlantedMarkers(personas, owner.id), e)
    if (admission.kind === 'not_planted_readback') continue
    const reason =
      admission.kind === 'ineligible' ? admission.reason : custodyIneligibility(core, personas, e)
    if (reason !== null) {
      ineligible.set(key, { sweepKey, reason })
      continue
    }
    ineligible.delete(key)
    const probes = sweepProbesOf(core, state, owner)
    const url = `${e.origin}${e.pathAndQuery}`
    rows.set(key, {
      owner: owner.id,
      method: e.method.toUpperCase(),
      url,
      endpoint,
      sweepKey,
      probes,
    })
  }
  return { rows: [...rows.values()], ineligible }
}

/** An explore round's planted row the host settles through a two-round proof (`prove-explore-auto-matrix.ts`). */
export interface MatrixCandidateRow {
  readonly owner: string
  readonly url: string
  readonly endpoint: string
  /** The run-wide dedup key (owner tenant + `endpoint`) the run ledger records once the row is swept. */
  readonly sweepKey: string
  /** The sweep's probe personas of the row (every other named-tenant persona). */
  readonly probes: number
}

/**
 * The explore round's admitted planted owner readbacks (the proof sweep's own row admission), minus the rows no other
 * persona could probe, and every row whose endpoint the run already swept or the round already listed (keyed by owner
 * tenant + endpoint) (`coding_prove.explore_auto_matrix.deduplicated`). Eligibility telemetry is the explore round's
 * own (`coding_prove.explore_auto_matrix.readback_ineligible.<reason>`), once per `(endpoint, reason)` the round
 * neither listed nor the run swept, never a proof sweep's counter re-counted.
 */
export function admitMatrixRows(
  core: ProveHostCore,
  state: RoundState,
  swept: ReadonlySet<string>,
  exchanges: readonly PlantedReadbackExchange[] = state.exchanges,
): readonly MatrixCandidateRow[] {
  const scan = plantedRowsOf(core, state, exchanges)
  const listed = new Set<string>()
  const rows: MatrixCandidateRow[] = []
  for (const r of scan.rows) {
    if (r.probes.length === 0) continue
    if (swept.has(r.sweepKey) || listed.has(r.sweepKey)) {
      core.onCounter?.('coding_prove.explore_auto_matrix.deduplicated')
      continue
    }
    listed.add(r.sweepKey)
    const { owner, url, endpoint, sweepKey } = r
    rows.push({ owner, url, endpoint, sweepKey, probes: r.probes.length })
  }
  const ineligible = new Map<string, IneligibleReadback>()
  for (const { sweepKey, reason } of scan.ineligible.values())
    if (!swept.has(sweepKey) && !listed.has(sweepKey))
      ineligible.set(`${sweepKey} ${reason}`, reason)
  for (const reason of ineligible.values())
    core.onCounter?.(`coding_prove.explore_auto_matrix.readback_ineligible.${reason}`)
  return rows
}
