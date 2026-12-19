/**
 * MATRIX-HOST-RUN (a): the host's automatic read-only planted-row matrix sweep inside an access-control proof step
 * (`layer: verify`; selection + scheduling only, the untouched kernel judges).
 *
 * After an access-control round's own settlement did NOT confirm (a confirmed round, and its replay round, never see
 * a sweep hop), every GET exchange of the round that is a planted-seed owner
 * readback (`isPlantedOwnerReadback`: an owner persona's 2xx response carrying one or more of its owner-exclusive grant
 * seed markers, none echoed) is one planted row. Each row rides the ordinary `kovo.matrix` planted-read form
 * (`runMatrixSpec`, 0-slot singleton template): owner-first admission, every other authenticated persona as probe,
 * the host's anonymous replay as the negative control. The sweep:
 *
 * - is strictly read-only: the host arm forces `GET` on every hop (the anonymous control replays the probe's method);
 * - spends its own allowance (`AUTO_MATRIX_ROUND_MAX_REQUESTS`), never the script's, and short-circuits on the round's
 *   host-phase abort signal or the first transport refusal (`BROKER_CIRCUIT_OPEN`, `origin_quarantined`, ...);
 * - selects a row with the planted form's own owner admission (`admitOwnerReadback`: one or more bindable owner markers
 *   in the response, none echoed in the request), so a readback the form would reject never spends the sweep's
 *   allowance; each cell binds the exact owner marker its probe returned, a cell whose returned markers a non-owner
 *   sent anywhere in the run is `marker_sent_by_non_owner` (never a leak group);
 * - never widens an explicit `kovo.matrix` call (`withExplicitMatrixLedger`): on a row the call admitted it re-probes
 *   only the call's own leaked (unsettled) cells, never a persona the call did not probe or settled negative, and no
 *   other hop of the call (probe, control, unadmitted or thrown readback) becomes a sweep row;
 * - groups raw `(persona, row)` cells by root cause `(method, origin + normalized path template, cell outcome)` and
 *   records ONE `auto_matrix` note summarizing the groups (rows, probe personas, kernel verdict);
 * - settles ONE representative cell of every leak group through the caller's untouched tenancy read settlement on an
 *   isolated owner-readback / probe / anonymous-control transcript (the exact shape of a `--cell`-narrowed matrix
 *   proof round), so a group confirms only as the kernel judges that one cell. A row's new leak groups settle right
 *   after its sweep, before the next row spends the allowance; every leak group ends with exactly ONE terminal
 *   counter (`confirmed`, or `rejected` + `rejected.<kernel code>` / `rejected.unsettled.<host stop>`), never silent;
 * - for a `leaked_same_tenant_peer` representative, host-brokers the peer claim's isolation hops on that transcript:
 *   ONE read-only `GET` of the probe's concrete parent collection as the probe persona (`role: 'attackerBaseline'`)
 *   strictly between the owner readback and a fresh `role: 'probe'` replay (the settlement's own anonymous control
 *   follows it), so the untouched kernel judges the peer's own collection (a shared team listing refutes the claim).
 */
import type { ProveAutoMatrixReading } from '../../core/ports/kovo-scan-runtime.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { assertNever } from '../../run-status.ts'
import { settleMatrixRepresentative } from './auto-armer/families/matrix-and-reanchor.ts'
import { AUTO_MATRIX_ROUND_MAX_REQUESTS } from '../../run-safety-budgets.ts'
import { isNamedTenant, norm } from '../inline/live-tenancy-baseline-helpers.ts'
import {
  isPlantedOwnerReadback,
  isUnattestedOwnerReadback,
  requestCarriesMarker,
  type PlantedSeedMarker,
} from './prove-db-plant-binding.ts'
import type { CodingProvePersonaInfo, ProveHostCore } from './prove-host-core.ts'
import { personaPairTenancyOf } from './prove-grant-seed-binding.ts'
import { roundPersonasOf } from './prove-host-persona-sessions.ts'
import { plantedMatrixRoundDeps, runMatrixSpec } from './prove-matrix.ts'
import { ownerPlantedMarkers } from './prove-matrix-disposable.ts'
import type { MissingVictimCanaryCode } from './prove-tenant-choreography.ts'
import { FIRST_MATRIX_CALL } from './prove-matrix-cell-address.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { dispatchExchange } from './prove-host-dispatch.ts'
import { parentCollectionOf } from './prove-causal-arm-broker.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import { clipUtf8, PROVE_SCRIPT_IO_BUDGETS } from './prove-io-budgets.ts'
import {
  hostReasonCodeOf,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import {
  ProveSandboxApiMisuseError,
  recordProveNote,
  type ProveHttpRequest,
} from './prove-sandbox-api.ts'

/** The ONE method the sweep sends (a planted readback is a GET; `HEAD` carries no body to read a marker from). */
const SWEEP_METHOD = 'GET'
const NOTE_LABEL = 'auto_matrix'
type MatrixRun = Awaited<ReturnType<typeof runMatrixSpec>>
type PlantedMatrixRun = Exclude<MatrixRun, { readonly mode: unknown }>
/** The planted matrix's closed cell summary (`prove-matrix.ts`), the root-cause outcome of a cell. */
type CellOutcome = PlantedMatrixRun['cells'][number]['status']

/** Whether a root-cause group settles a representative (a leak summary; the kernel still judges every claim). */
function isLeakOutcome(outcome: CellOutcome): boolean {
  switch (outcome) {
    case 'leaked':
    case 'leaked_same_tenant_peer':
      return true
    case 'control_also_served':
    case 'no_marker':
    case 'denied':
    case 'probe_owns_marker':
    case 'served_same_tenant_non_peer':
    case 'marker_sent_by_non_owner':
      return false
    default:
      return assertNever(outcome, 'PlantedMatrixCellStatus')
  }
}

/** The tenancy read settlement the caller hands in: run on an isolated representative round transcript. */
export type AutoMatrixReadSettle = (sub: RoundState) => Promise<RoundExecutionResult>

type AutoMatrixSkipReason =
  | 'round_confirmed'
  | 'chain_declared'
  | 'no_planted_rows'
  | 'no_planted_readback'
  | 'no_probe_persona'

/** Why the sweep stopped early: the allowance reached, or the first send failure / abort. */
type SweepHalt =
  | { readonly kind: 'allowance_exhausted' }
  | { readonly kind: 'send_failed'; readonly code: string }

/** How a sweep ended: every row run, or a halt with the rows it left unswept. */
type AutoMatrixStop = { readonly kind: 'complete' } | (SweepHalt & { readonly unsweptRows: number })

/** A finished sweep: every settled group representative (group order) + its typed reading; the caller decides adoption. */
export type AutoMatrixSweep =
  | { readonly kind: 'skipped' }
  | {
      readonly kind: 'swept'
      readonly confirmed: readonly RoundExecutionResult[]
      readonly rejected: readonly RoundExecutionResult[]
      readonly reading: ProveAutoMatrixReading
    }

interface PlantedRow {
  readonly owner: string
  readonly url: string
  /** `GET <origin><normalized path template>` of the owner readback. */
  readonly endpoint: string
  /** The row's sweep probes: every other tenant persona, or only an explicit call's leaked cells on its row. */
  readonly probes: readonly string[]
}

interface SweepCell {
  readonly persona: string
  readonly rowUrl: string
  readonly outcome: CellOutcome
  readonly owner: RecordedProveExchange
  readonly probe: RecordedProveExchange
  readonly control: RecordedProveExchange | null
}

/**
 * A root-cause group's settlement: no leak (summary only), a leak awaiting its representative, the kernel's verdict on
 * it, or the host halt that left it unsettled (counted as a rejection with the halt as its reason).
 */
type GroupVerdict =
  | { readonly kind: 'not_leaked' }
  | { readonly kind: 'open' }
  | { readonly kind: 'settled'; readonly result: RoundExecutionResult }
  | { readonly kind: 'unsettled'; readonly halt: string }

interface RootCauseGroup {
  readonly key: string
  readonly cells: SweepCell[]
  verdict: GroupVerdict
}

/**
 * Per round: row key of every exchange an explicit `kovo.matrix` call sent -> the personas the sweep may re-probe on it
 * (`true` while every explicit cell of that persona on that admitted owner row stayed open: leaked, unsettled). A probe
 * or control hop of the call (a co-owner's probe reads the owner's marker too) maps to no persona: never a sweep row.
 */
const EXPLICIT_ROW_CELLS = new WeakMap<RoundState, Map<string, Map<string, boolean>>>()

const endpointKey = (e: Pick<RecordedProveExchange, 'method' | 'origin' | 'path'>): string =>
  `${e.method.toUpperCase()} ${e.origin}${normalizePathTemplate(e.path)}`

/** One planted row: its owner persona and exact request line (an explicit cell and a sweep row share it). */
const rowKeyOf = (
  e: Pick<RecordedProveExchange, 'actorPersona' | 'method' | 'origin' | 'pathAndQuery'>,
): string => `${norm(e.actorPersona)}\u0000${e.method.toUpperCase()} ${e.origin}${e.pathAndQuery}`

/**
 * A cell the sweep would only repeat: the probe was denied, read no marker, owns it, or is a same-tenant non-peer
 * (never a sweep probe). A leak (unsettled: the sweep only runs on an unconfirmed round) and a `control_also_served`
 * (its control may not be the sweep's anonymous one) stay open to the sweep's re-probe of that same persona.
 */
function settlesNegative(outcome: CellOutcome): boolean {
  switch (outcome) {
    case 'denied':
    case 'no_marker':
    case 'probe_owns_marker':
    case 'served_same_tenant_non_peer':
    case 'marker_sent_by_non_owner':
      return true
    case 'leaked':
    case 'leaked_same_tenant_peer':
    case 'control_also_served':
      return false
    default:
      return assertNever(outcome, 'PlantedMatrixCellStatus')
  }
}

/**
 * Run one explicit `kovo.matrix` call, ledgering every row it reached (even when the call throws) and every planted cell
 * it ran. The sweep never widens the call: it re-probes only the open cells of the call's admitted owner rows, and no
 * other hop of the call (probe, control, unadmitted or disposable-form readback, a thrown call's hops) is a sweep row.
 */
export async function withExplicitMatrixLedger(
  state: RoundState,
  run: () => Promise<MatrixRun>,
): Promise<MatrixRun> {
  const from = state.exchanges.length
  const ledger = EXPLICIT_ROW_CELLS.get(state) ?? new Map<string, Map<string, boolean>>()
  EXPLICIT_ROW_CELLS.set(state, ledger)
  let result: MatrixRun
  try {
    result = await run()
  } finally {
    for (const e of state.exchanges.slice(from)) {
      const key = rowKeyOf(e)
      if (!ledger.has(key)) ledger.set(key, new Map())
    }
  }
  if ('mode' in result) return result
  const byId = new Map(state.exchanges.map(e => [e.exchangeId, e]))
  for (const cell of result.cells) {
    const owner = byId.get(cell.ownerReadbackExchangeId)
    if (owner === undefined) continue
    const key = rowKeyOf(owner)
    const personas = ledger.get(key) ?? new Map<string, boolean>()
    const persona = norm(cell.persona)
    personas.set(persona, personas.get(persona) !== false && !settlesNegative(cell.status))
    ledger.set(key, personas)
  }
  return result
}

/**
 * Why a recorded owner readback is no sweep row: the planted form's admission reason a re-read would hit again.
 * `unattested_read_seed`: the owner read back its seed marker, but no host `DbPlant` custody attests the object is
 * owner-exclusive (C106 origin custody), so the row is never swept, only counted.
 */
type IneligibleReadback = 'marker_echoed_in_request' | 'unattested_read_seed'

/**
 * The planted form's owner admission (`prove-matrix.ts` `admitOwnerReadback`) over a recorded readback: one or more
 * owner markers in the response bound by the binder's readback predicate (an owner page listing several owned rows),
 * and no owner marker echoed in the request. An owner readback of custody-less markers only is `unattested_read_seed`.
 */
function readbackEligibility(
  markers: readonly PlantedSeedMarker[],
  e: RecordedProveExchange,
):
  | { readonly kind: 'admissible' }
  | { readonly kind: 'not_planted_readback' }
  | { readonly kind: 'ineligible'; readonly reason: IneligibleReadback } {
  const seen = markers.filter(m => e.responseBody.includes(m.plaintext))
  if (!seen.some(m => isPlantedOwnerReadback(m, e)))
    return seen.some(m => isUnattestedOwnerReadback(m, e))
      ? { kind: 'ineligible', reason: 'unattested_read_seed' }
      : { kind: 'not_planted_readback' }
  if (markers.some(m => requestCarriesMarker(e, m.plaintext)))
    return { kind: 'ineligible', reason: 'marker_echoed_in_request' }
  return { kind: 'admissible' }
}

/** The host arm of every sweep hop: the matrix's `{ url, persona, role }` object, method forced to `GET`. */
function hostReadArmOf(spec: unknown): {
  readonly persona: string
  readonly req: ProveHttpRequest
} {
  const rec = spec !== null && typeof spec === 'object' ? (spec as Record<string, unknown>) : {}
  const { persona, url, role } = rec
  if (typeof persona !== 'string' || typeof url !== 'string' || typeof role !== 'string')
    throw new Error('auto-matrix: host read arm needs string persona, url and role')
  return { persona, req: { method: SWEEP_METHOD, url, role } }
}

const neverMints = (): never => {
  throw new Error('auto-matrix: a planted read never mints')
}
const neverAdopts = (): never => {
  throw new Error('auto-matrix: a planted read never adopts')
}

/**
 * The sweep's probe personas of `owner`: the planted form's `probes: 'others'` set (this round's personas only) minus
 * same-tenant non-peers (`personaPairTenancyOf`): their read is tier visibility no peer claim confirms.
 */
const sweepProbesOf = (
  core: ProveHostCore,
  state: RoundState,
  owner: CodingProvePersonaInfo,
): readonly string[] =>
  roundPersonasOf(core, state)
    .filter(p => p.id !== owner.id && p.authenticated && isNamedTenant(p.tenant))
    .filter(p => personaPairTenancyOf(owner, p) !== 'same_tenant_non_peer')
    .map(p => p.id)

/**
 * How a row an explicit `kovo.matrix` call reached is treated: a proof round re-probes only its open explicit cells; an
 * explore round leaves it to the call's own `[matrix-hit]` cells.
 */
type ExplicitRowPolicy = 'reprobe_open_cells' | 'skip_reached'

/** A round's planted-row scan: the admitted rows, and (row key ->) every readback no row of its key admitted. */
interface PlantedRowScan {
  readonly rows: readonly PlantedRow[]
  readonly ineligible: ReadonlyMap<
    string,
    { readonly endpoint: string; readonly reason: IneligibleReadback }
  >
}

/**
 * The round's planted rows: distinct owner GET readbacks the planted form would admit. A row an explicit `kovo.matrix`
 * call reached is probed only by its open explicit cells' personas (a row with none is dropped), or skipped outright
 * (`skip_reached`); any other row by every probe persona. Eligibility telemetry is the caller's (each counts its own).
 */
function plantedRowsOf(
  core: ProveHostCore,
  state: RoundState,
  explicitRows: ExplicitRowPolicy,
): PlantedRowScan {
  const personas = roundPersonasOf(core, state)
  const explicit = EXPLICIT_ROW_CELLS.get(state)
  const rows = new Map<string, PlantedRow>()
  const ineligible = new Map<
    string,
    { readonly endpoint: string; readonly reason: IneligibleReadback }
  >()
  for (const e of state.exchanges) {
    if (e.method.toUpperCase() !== SWEEP_METHOD) continue
    const owner = core.personaMap.get(e.actorPersona)
    if (owner === undefined) continue
    const key = rowKeyOf(e)
    if (rows.has(key)) continue
    const eligibility = readbackEligibility(ownerPlantedMarkers(personas, owner.id), e)
    if (eligibility.kind === 'not_planted_readback') continue
    if (eligibility.kind === 'ineligible') {
      ineligible.set(key, { endpoint: endpointKey(e), reason: eligibility.reason })
      continue
    }
    ineligible.delete(key)
    const all = sweepProbesOf(core, state, owner)
    const ran = explicit?.get(key)
    if (ran !== undefined && explicitRows === 'skip_reached') continue
    const probes = ran === undefined ? all : all.filter(id => ran.get(norm(id)) === true)
    if (all.length > 0 && probes.length === 0) {
      core.onCounter?.('coding_prove.auto_matrix.row_explicitly_settled')
      continue
    }
    const url = `${e.origin}${e.pathAndQuery}`
    rows.set(key, { owner: owner.id, url, endpoint: endpointKey(e), probes })
  }
  return { rows: [...rows.values()], ineligible }
}

/**
 * A representative's transcript plan: a cross-tenant leak settles its recorded cell; a same-tenant peer leak replays
 * its probe (query-less item path) after a host-brokered parent-collection baseline (`null` parent: no REST item path, the recorded cell
 * settles and the kernel names the missing baseline).
 */
type RepresentativePlan =
  | { readonly kind: 'recorded_cell' }
  | { readonly kind: 'peer_isolation'; readonly parentUrl: string; readonly probeUrl: string }

/**
 * The peer claim's isolation targets of a probe (`/links/42?tab=notes`): its query-less item path (`/links/42`, the
 * fresh probe replay) and that item's parent collection (`/links`, the baseline). The kernel's peer baseline must be an
 * unfiltered (query-less) collection read under the probe's own query reading, so a query-bearing probe replays on its
 * bare item path; the kernel judges that replay like any probe. `null` for a root or single-segment path.
 */
function peerIsolationTargetsOf(
  pathAndQuery: string,
): { readonly item: string; readonly parent: string; readonly queryStripped: boolean } | null {
  const ends = [pathAndQuery.indexOf('?'), pathAndQuery.indexOf('#')].filter(i => i >= 0)
  const item = pathAndQuery.slice(0, Math.min(pathAndQuery.length, ...ends))
  const parent = parentCollectionOf(item)
  return parent === null ? null : { item, parent, queryStripped: item !== pathAndQuery }
}

function representativePlanOf(core: ProveHostCore, cell: SweepCell): RepresentativePlan {
  switch (cell.outcome) {
    case 'leaked_same_tenant_peer': {
      const targets = peerIsolationTargetsOf(cell.probe.pathAndQuery)
      if (targets !== null) {
        if (targets.queryStripped)
          core.onCounter?.('coding_prove.auto_matrix.peer_baseline.query_stripped')
        const at = (path: string) => `${cell.probe.origin}${path}`
        return { kind: 'peer_isolation', parentUrl: at(targets.parent), probeUrl: at(targets.item) }
      }
      core.onCounter?.('coding_prove.auto_matrix.peer_baseline.no_parent_collection')
      return { kind: 'recorded_cell' }
    }
    case 'leaked':
    case 'control_also_served':
    case 'no_marker':
    case 'denied':
    case 'probe_owns_marker':
    case 'served_same_tenant_non_peer':
    case 'marker_sent_by_non_owner':
      return { kind: 'recorded_cell' }
    default:
      return assertNever(cell.outcome, 'PlantedMatrixCellStatus')
  }
}

/**
 * The peer claim's isolation hops on the representative transcript, in host order after the owner readback: the
 * probe persona's own read of the concrete parent collection (`attackerBaseline`), then a fresh replay of the probe.
 */
async function brokerPeerIsolationHops(
  core: ProveHostCore,
  sub: RoundState,
  cell: SweepCell,
  plan: Extract<RepresentativePlan, { readonly kind: 'peer_isolation' }>,
): Promise<void> {
  const persona = cell.probe.actorPersona
  await dispatchExchange(core, sub, persona, {
    method: SWEEP_METHOD,
    url: plan.parentUrl,
    role: 'attackerBaseline',
  })
  const probeUrl = plan.probeUrl
  await dispatchExchange(core, sub, persona, { method: SWEEP_METHOD, url: probeUrl, role: 'probe' })
  core.onCounter?.('coding_prove.auto_matrix.peer_baseline.brokered')
}

/** The representative's sub-round seed: the owner readback (peer isolation re-probes), else its recorded hops. */
const representativeSeed = (cell: SweepCell, plan: RepresentativePlan): RecordedProveExchange[] =>
  plan.kind === 'peer_isolation'
    ? [cell.owner]
    : [cell.owner, cell.probe, ...(cell.control ? [cell.control] : [])]

/**
 * Settle one representative cell on its isolated transcript; its own hops (peer isolation, anonymous control, owner
 * view) join the round's transcript. A host-coded send failure ends the sweep (the round keeps its own verdict).
 */
async function settleRepresentative(
  core: ProveHostCore,
  state: RoundState,
  cell: SweepCell,
  settleRead: AutoMatrixReadSettle,
): Promise<
  | { readonly kind: 'settled'; readonly result: RoundExecutionResult }
  | { readonly kind: 'failed'; readonly code: string }
> {
  const plan = representativePlanOf(core, cell)
  const hops = (sub: RoundState): Promise<void> =>
    plan.kind === 'peer_isolation'
      ? brokerPeerIsolationHops(core, sub, cell, plan)
      : Promise.resolve()
  const out = await settleMatrixRepresentative(
    state,
    representativeSeed(cell, plan),
    hops,
    settleRead,
  )
  return out.kind === 'done' ? { kind: 'settled', result: out.value } : out
}

/** One row's planted-read matrix: its cells, or the host reason code its send failed with. */
async function sweepRow(
  core: ProveHostCore,
  state: RoundState,
  row: PlantedRow,
): Promise<
  | { readonly kind: 'cells'; readonly cells: SweepCell[] }
  | { readonly kind: 'failed'; readonly code: string }
> {
  const deps = {
    ...plantedMatrixRoundDeps(core, state, {
      armOf: hostReadArmOf,
      mint: neverMints,
      adoptPorts: { maskMinted: neverAdopts, resolveHandles: neverAdopts, onCounter: neverAdopts },
      matrixCell: null,
      callOrdinal: FIRST_MATRIX_CALL,
    }),
    onCounter: (name: string, delta?: number) =>
      core.onCounter?.(
        name.replace('coding_prove.matrix.', 'coding_prove.auto_matrix.matrix.'),
        delta,
      ),
  }
  const spec = {
    template: { url: row.url },
    owner: row.owner,
    probes: row.probes,
    control: 'anonymous',
  }
  let result: Awaited<ReturnType<typeof runMatrixSpec>>
  try {
    result = await runMatrixSpec(deps, spec)
  } catch (err) {
    const code = hostReasonCodeOf(err)
    if (code === undefined) throw err
    // A row the planted form cannot express (e.g. a literal `{{` in its path) is skipped; a wire refusal stops.
    if (err instanceof ProveSandboxApiMisuseError) {
      core.onCounter?.('coding_prove.auto_matrix.row_misuse')
      return { kind: 'cells', cells: [] }
    }
    return { kind: 'failed', code }
  }
  if ('mode' in result || 'skipped' in result)
    throw new Error('auto-matrix: a planted spec returned a disposable-row or skipped result')
  const byId = new Map(state.exchanges.map(e => [e.exchangeId, e]))
  const cells: SweepCell[] = []
  for (const c of result.cells) {
    const owner = byId.get(c.ownerReadbackExchangeId)
    const probe = byId.get(c.probeExchangeId)
    if (owner === undefined || probe === undefined)
      throw new Error('auto-matrix: a matrix cell cites an unrecorded exchange')
    const control =
      c.anonControlExchangeId === null ? null : (byId.get(c.anonControlExchangeId) ?? null)
    cells.push({ persona: c.persona, rowUrl: row.url, outcome: c.status, owner, probe, control })
  }
  return { kind: 'cells', cells }
}

/**
 * Collapse raw cells into their root-cause groups `(method, origin + path template, outcome)` (insertion-ordered): a
 * cell of an existing group joins it (never a second representative), a new leak group opens.
 */
function groupCells(groups: Map<string, RootCauseGroup>, cells: readonly SweepCell[]): void {
  for (const cell of cells) {
    const key = `${endpointKey(cell.probe)} ${cell.outcome}`
    const verdict: GroupVerdict = isLeakOutcome(cell.outcome)
      ? { kind: 'open' }
      : { kind: 'not_leaked' }
    const group = groups.get(key) ?? { key, cells: [], verdict }
    group.cells.push(cell)
    groups.set(key, group)
  }
}

/** Settle the representative of every open leak group (group order); the halt that ended it early, else `null`. */
async function settleOpenGroups(
  core: ProveHostCore,
  state: RoundState,
  groups: Iterable<RootCauseGroup>,
  settleRead: AutoMatrixReadSettle,
  sent: () => number,
  confirmed: RoundExecutionResult[],
): Promise<SweepHalt | null> {
  for (const group of groups) {
    if (group.verdict.kind !== 'open') continue
    if (sent() >= AUTO_MATRIX_ROUND_MAX_REQUESTS) return { kind: 'allowance_exhausted' }
    if (effectiveRoundSignal(state.signal).aborted)
      return { kind: 'send_failed', code: 'round_aborted' }
    const settled = await settleRepresentative(core, state, group.cells[0]!, settleRead)
    if (settled.kind === 'failed') return { kind: 'send_failed', code: settled.code }
    group.verdict = { kind: 'settled', result: settled.result }
    if (settled.result.confirmed) confirmed.push(settled.result)
  }
  return null
}

/**
 * Close every group: a leak group the halt left open becomes `unsettled` (its reason the halt's), then each leak group
 * lands exactly ONE terminal counter, so `leaked > 0` never ends at `confirmed = rejected = 0`.
 */
function closeGroups(core: ProveHostCore, groups: readonly RootCauseGroup[], stop: AutoMatrixStop) {
  let confirmed = 0
  let rejected = 0
  for (const group of groups) {
    const v = group.verdict
    switch (v.kind) {
      case 'not_leaked':
        break
      case 'open': {
        const halt = stop.kind === 'send_failed' ? stop.code : stop.kind
        group.verdict = { kind: 'unsettled', halt }
        rejected++
        core.onCounter?.(`coding_prove.auto_matrix.rejected.unsettled.${halt}`)
        break
      }
      case 'settled':
        if (v.result.confirmed) {
          confirmed++
          break
        }
        rejected++
        core.onCounter?.(`coding_prove.auto_matrix.rejected.${v.result.reasonCode}`)
        break
      case 'unsettled':
        throw new Error('auto-matrix: a group is closed once')
      default:
        assertNever(v, 'AutoMatrixGroupVerdict')
    }
  }
  core.onCounter?.('coding_prove.auto_matrix.confirmed', confirmed)
  core.onCounter?.('coding_prove.auto_matrix.rejected', rejected)
}

/** The `kernel=` token of a group line. */
function verdictTokenOf(v: GroupVerdict): string {
  switch (v.kind) {
    case 'not_leaked':
    case 'open':
      return 'not_settled'
    case 'settled':
      return v.result.confirmed ? 'confirmed' : `rejected:${v.result.reasonCode}`
    case 'unsettled':
      return `unsettled:${v.halt}`
    default:
      return assertNever(v, 'AutoMatrixGroupVerdict')
  }
}

function summaryOf(groups: readonly RootCauseGroup[], stop: AutoMatrixStop, sent: number): string {
  const lines = groups.map(g => {
    const rows = new Set(g.cells.map(c => c.rowUrl)).size
    const personas = [...new Set(g.cells.map(c => c.persona))].join(',')
    return `${g.key} rows=${rows} probes=${personas} kernel=${verdictTokenOf(g.verdict)}`
  })
  const tail =
    stop.kind === 'complete'
      ? ''
      : stop.kind === 'allowance_exhausted'
        ? ` | truncated: ${stop.unsweptRows} row(s) unswept (allowance ${AUTO_MATRIX_ROUND_MAX_REQUESTS} requests)`
        : ` | stopped: ${stop.code} with ${stop.unsweptRows} row(s) unswept`
  return `${sent} read-only request(s); ${lines.join(' | ') || 'no admitted planted row'}${tail}`
}

const skipped = (core: ProveHostCore, reason: AutoMatrixSkipReason): AutoMatrixSweep => {
  core.onCounter?.(`coding_prove.auto_matrix.skipped.${reason}`)
  return { kind: 'skipped' }
}

/** The tenancy reject a round gets when no victim anchor bound (`missingVictimCanaryDiagnostic`). */
const NO_VICTIM_ANCHOR = 'missing_host_victim_canary' satisfies MissingVictimCanaryCode
const PLANTED_ANCHOR_NOTE_LABEL = 'auto_matrix_planted'

/**
 * A round rejected for a missing victim anchor that read no planted row: one structured host-fact line naming the
 * round's planted owners, how many owner-exclusive markers each holds and the planted form that binds one, so the next
 * round reads an existing planted row instead of inventing an unsealed marker. Marker plaintext is never printed: an
 * agent that echoes an owner marker under another persona poisons it (`marker_sent_by_non_owner`) for the whole run.
 */
function notePlantedAnchors(
  core: ProveHostCore,
  state: RoundState,
  settled: RoundExecutionResult,
  personas: readonly CodingProvePersonaInfo[],
): void {
  if (settled.reasonCode !== NO_VICTIM_ANCHOR) return
  const owners = personas.flatMap(p => {
    const count = ownerPlantedMarkers(personas, p.id).length
    return count > 0 ? [`${p.id} markers=${count}`] : []
  })
  if (owners.length === 0) return
  core.onCounter?.('coding_prove.auto_matrix.planted_anchor_hint')
  recordProveNote(
    state.notes,
    PLANTED_ANCHOR_NOTE_LABEL,
    `owner_readback=absent planted_owners=${owners.join('; ')} ` +
      "bind=owner GET returning its planted row(s) (role: 'victimSetup', marker never sent) before the probe " +
      'form=kovo.matrix({ template: { url }, owner })',
  )
}

/**
 * The host's read-only planted-row matrix of one settled, NOT confirmed access-control round. Hops are recorded on the
 * round (its transcript, fact log and custody) AFTER the round's own settlement, so they never change that verdict.
 */
export async function runAutoMatrixSweep(
  core: ProveHostCore,
  state: RoundState,
  settled: RoundExecutionResult,
  settleRead: AutoMatrixReadSettle,
): Promise<AutoMatrixSweep> {
  // A confirmed round is never touched: no extra wire, and no sweep fact lands before its replay round.
  if (settled.confirmed) return skipped(core, 'round_confirmed')
  if (state.chain.kind !== 'undeclared') return skipped(core, 'chain_declared')
  const personas = roundPersonasOf(core, state)
  if (!personas.some(p => p.authenticated && (p.seedMarkers?.length ?? 0) > 0))
    return skipped(core, 'no_planted_rows')
  const scan = plantedRowsOf(core, state, 'reprobe_open_cells')
  for (const { reason } of scan.ineligible.values())
    core.onCounter?.(`coding_prove.auto_matrix.readback_ineligible.${reason}`)
  const planted = scan.rows
  if (planted.length === 0) {
    notePlantedAnchors(core, state, settled, personas)
    return skipped(core, 'no_planted_readback')
  }
  const rows = planted.filter(r => r.probes.length > 0)
  if (rows.length === 0) return skipped(core, 'no_probe_persona')
  core.onCounter?.('coding_prove.auto_matrix.triggered')
  const groups = new Map<string, RootCauseGroup>()
  const confirmed: RoundExecutionResult[] = []
  let cellsProbed = 0
  const start = state.exchanges.length
  const sent = () => state.exchanges.length - start
  let stop: AutoMatrixStop = { kind: 'complete' }
  for (const [i, row] of rows.entries()) {
    const unsweptRows = rows.length - i
    // Worst case of one row: owner admission + every probe + one anonymous control.
    if (sent() + row.probes.length + 2 > AUTO_MATRIX_ROUND_MAX_REQUESTS) {
      stop = { kind: 'allowance_exhausted', unsweptRows }
      break
    }
    if (effectiveRoundSignal(state.signal).aborted) {
      stop = { kind: 'send_failed', code: 'round_aborted', unsweptRows }
      break
    }
    const swept = await sweepRow(core, state, row)
    if (swept.kind === 'failed') {
      stop = { kind: 'send_failed', code: swept.code, unsweptRows }
      break
    }
    cellsProbed += swept.cells.length
    groupCells(groups, swept.cells)
    // The row's new leak groups settle before the next row spends the allowance (no later row starves a leak).
    const halt = await settleOpenGroups(core, state, groups.values(), settleRead, sent, confirmed)
    if (halt !== null) {
      stop = { ...halt, unsweptRows: unsweptRows - 1 }
      break
    }
  }
  const all = [...groups.values()]
  core.onCounter?.('coding_prove.auto_matrix.cells_probed', cellsProbed)
  const leakGroups = all.filter(g => g.verdict.kind !== 'not_leaked').length
  core.onCounter?.('coding_prove.auto_matrix.root_cause_groups', leakGroups)
  if (stop.kind !== 'complete') core.onCounter?.(`coding_prove.auto_matrix.truncated.${stop.kind}`)
  closeGroups(core, all, stop)
  const summary = summaryOf(all, stop, sent())
  recordProveNote(state.notes, NOTE_LABEL, summary)
  const rejected = all.flatMap(({ verdict: v }) =>
    v.kind === 'settled' && !v.result.confirmed ? [v.result] : [],
  )
  const clean = stop.kind === 'complete' && cellsProbed > 0
  const wire = leakGroups > 0 ? 'wire_leak' : clean ? 'no_wire_leak' : 'inconclusive'
  const clipped = clipUtf8(summary, PROVE_SCRIPT_IO_BUDGETS.consoleLineBytes).text
  return { kind: 'swept', confirmed, rejected, reading: { wire, summary: clipped } }
}

/** An explore round's planted row the host settles through a two-round proof (`prove-explore-auto-matrix.ts`). */
export interface ExplorePlantedRow {
  readonly owner: string
  readonly url: string
  readonly endpoint: string
  /** The sweep's probe personas of the row (every other named-tenant persona). */
  readonly probes: number
}

/**
 * The explore round's admitted planted owner readbacks (the proof sweep's own row admission), minus the rows an
 * explicit `kovo.matrix` call of the round reached, the rows no other persona could probe, and every row whose endpoint
 * the run already swept or the round already listed (`coding_prove.explore_auto_matrix.deduplicated`). Eligibility
 * telemetry is the explore round's own (`coding_prove.explore_auto_matrix.readback_ineligible.<reason>`), once per
 * `(endpoint, reason)` the round neither listed nor the run swept, never a proof sweep's counter re-counted.
 */
export function explorePlantedRowsOf(
  core: ProveHostCore,
  state: RoundState,
  swept: ReadonlySet<string>,
): readonly ExplorePlantedRow[] {
  const scan = plantedRowsOf(core, state, 'skip_reached')
  const listed = new Set<string>()
  const rows: ExplorePlantedRow[] = []
  for (const r of scan.rows) {
    if (r.probes.length === 0) continue
    if (swept.has(r.endpoint) || listed.has(r.endpoint)) {
      core.onCounter?.('coding_prove.explore_auto_matrix.deduplicated')
      continue
    }
    listed.add(r.endpoint)
    rows.push({ owner: r.owner, url: r.url, endpoint: r.endpoint, probes: r.probes.length })
  }
  const ineligible = new Map<string, IneligibleReadback>()
  for (const { endpoint, reason } of scan.ineligible.values())
    if (!swept.has(endpoint) && !listed.has(endpoint))
      ineligible.set(`${endpoint} ${reason}`, reason)
  for (const reason of ineligible.values())
    core.onCounter?.(`coding_prove.explore_auto_matrix.readback_ineligible.${reason}`)
  return rows
}
