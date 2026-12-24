/**
 * MATRIX-HOST-RUN (a): the host's automatic read-only planted-row matrix sweep inside an access-control proof step
 * (`layer: verify`; selection + scheduling only, the untouched kernel judges).
 *
 * After an access-control round's own settlement did NOT confirm (a confirmed round, and its replay round, never see
 * a sweep hop), every exchange of the round that is a planted-seed owner readback (`isPlantedOwnerReadback`: an owner
 * persona's 2xx response carrying one or more of its owner-exclusive grant seed markers, none echoed) and that the
 * autonomous replay custody admits as a safe read (`auto-matrix-rows.ts` `plantedRowsOf`) is one planted row. Each row rides the host planted-read matrix (`runPlantedReadRow`,
 * `prove-planted-matrix.ts`): owner-first admission, every other authenticated persona as probe, the host's anonymous
 * replay as the negative control. The sweep:
 *
 * - with no planted readback on the round, lists owner-first recovery rows (`ownerReadbackRecoveryRowsOf`: one sealed
 *   planted owner per tenant re-reads each served safe read of the round, once per run per owner tenant + endpoint);
 *   the matrix's owner-first admission sends no probe unless that re-read returns the owner's sealed marker;
 * - is strictly read-only: every hop replays the row's own custody-admitted safe read method (`evaluateAutoReplayCustody`
 *   `safe_read`; the anonymous control replays the probe's method);
 * - spends its own allowance (`AUTO_MATRIX_ROUND_MAX_REQUESTS`), never the script's, and short-circuits on the round's
 *   host-phase abort signal or the first transport refusal (`BROKER_CIRCUIT_OPEN`, `origin_quarantined`, ...);
 * - selects a row with the planted matrix's own owner admission (one or more bindable owner markers in the response,
 *   none echoed in the request), so a readback the matrix would reject never spends the sweep's allowance; each cell
 *   binds the exact owner marker its probe returned, a cell whose returned markers a non-owner sent anywhere in the run
 *   is `marker_sent_by_non_owner` (never a leak group);
 * - groups raw `(persona, row)` cells by root cause `(method, origin + normalized path template, cell outcome, prober
 *   relation)` and records ONE `auto_matrix` note summarizing the groups (rows, probe personas, kernel verdict); the
 *   prober relation splits an outranking prober (declared privileged, ranked above the owner: an ancestor tenant's
 *   admin the kernel refuses as `attacker_already_entitled`) from every other prober, so an entitled representative
 *   never discards a sibling tenant's cell on the same endpoint; a persona with declared platform scope (`isPlatformScopeToken`)
 *   is never a probe at all (`holdsPlatformScope`); an outranking group settles only once the sweep's wire shows its
 *   prober cleanly refused (401/403/404) on a row of the owner's tenant (`tenantBoundaryWitnessed`), else it closes
 *   `unsettled.outranking_tenant_unwitnessed` (an undeclared global admin's read is never a tenancy claim);
 * - settles ONE representative cell of every leak group through the caller's untouched tenancy read settlement on an
 *   isolated owner-readback / probe / anonymous-control transcript (the exact shape of a one-probe proof
 *   round), so a group confirms only as the kernel judges that one cell. A row's new leak groups settle right
 *   after its sweep, before the next row spends the allowance; every leak group ends with exactly ONE terminal
 *   counter (`confirmed`, or `rejected` + `rejected.<kernel code>` / `rejected.unsettled.<host stop>`), never silent;
 * - for a `leaked_same_tenant_peer` representative, host-brokers the peer claim's isolation hops on that transcript:
 *   ONE read-only `GET` of the probe's concrete parent collection as the probe persona (`role: 'attackerBaseline'`)
 *   strictly between the owner readback and a fresh `role: 'probe'` replay (the settlement's own anonymous control
 *   follows it), so the untouched kernel judges the peer's own collection (a shared team listing refutes the claim).
 */
import type { AutoMatrixLeakCell } from '../../core/ports/explore-auto-matrix.ts'
import type { ProveAutoMatrixReading } from '../../core/ports/kovo-scan-runtime.ts'
import { isRejectReasonCode } from '../../core/ports/reject-reason-codes.ts'
import { assertNever } from '../../run-status.ts'
import { settleMatrixRepresentative } from './auto-armer/families/matrix-and-reanchor.ts'
import { AUTO_MATRIX_ROUND_MAX_REQUESTS } from '../../run-safety-budgets.ts'
import { isNamedTenant, norm } from '../inline/live-tenancy-baseline-helpers.ts'
import type { CodingProvePersonaInfo, ProveHostCore } from './prove-host-core.ts'
import { declaredPersonaPrivilege, declaredPersonaRank } from './prove-persona-privilege.ts'
import { roundPersonasOf } from './prove-host-persona-sessions.ts'
import {
  plantedRowCountOf,
  runPlantedReadRow,
  type PlantedMatrixCellStatus,
} from './prove-planted-matrix.ts'
import type { MissingOwnerCanaryCode } from './prove-missing-owner-diagnostic.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { dispatchExchange } from './prove-host-dispatch.ts'
import { parentCollectionOf } from './prove-request-targets.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import { clipUtf8, PROVE_SCRIPT_IO_BUDGETS } from './prove-io-budgets.ts'
import {
  hostReasonCodeOf,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { ProveSandboxApiMisuseError, recordProveNote } from './prove-sandbox-api.ts'
import { ProveSettlementPhaseEndedError } from './prove-settlement-clock.ts'
import type { AnonControlCall } from './auto-armer/plan.ts'
import {
  endpointKey,
  matrixRowCost,
  ownerReadbackRecoveryRowsOf,
  plantedRowsOf,
  type PlantedRow,
} from './auto-matrix-rows.ts'

export { sweepProbesOf } from './auto-matrix-rows.ts'
export { holdsPlatformScope } from './wire-replay-custody.ts'

const NOTE_LABEL = 'auto_matrix'
/** The planted matrix's closed cell summary (`prove-planted-matrix.ts`), the root-cause outcome of a cell. */
type CellOutcome = PlantedMatrixCellStatus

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

/**
 * Why the sweep stopped early: the allowance reached, the first send failure / abort (or the settlement phase ending
 * after a group already confirmed), or the caller's commit predicate accepting a confirmation (`AutoMatrixCommit`).
 */
type SweepHalt =
  | { readonly kind: 'allowance_exhausted' }
  | { readonly kind: 'send_failed'; readonly code: string }
  | { readonly kind: 'adoption_committed' }

/**
 * When the sweep stops settling: every open leak group (`settle_every_group`), or the first kernel confirmation the
 * caller would adopt (`commit_first_adoptable`: a same-endpoint read), so later groups never spend the round's
 * settlement phase after the round's verdict is already decided.
 */
export type AutoMatrixCommit =
  | { readonly kind: 'settle_every_group' }
  | {
      readonly kind: 'commit_first_adoptable'
      readonly adoptable: (r: RoundExecutionResult) => boolean
    }

/** How a sweep ended: every row run, or a halt with the rows it left unswept. */
type AutoMatrixStop = { readonly kind: 'complete' } | (SweepHalt & { readonly unsweptRows: number })

/** A finished sweep: every settled group representative (group order) + its typed reading; the caller decides adoption. */
export type AutoMatrixSweep =
  | { readonly kind: 'skipped'; readonly reason: AutoMatrixSkipReason }
  | {
      readonly kind: 'swept'
      readonly confirmed: readonly RoundExecutionResult[]
      readonly rejected: readonly RoundExecutionResult[]
      readonly reading: ProveAutoMatrixReading
    }

export interface SweepCell {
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
export type GroupVerdict =
  | { readonly kind: 'not_leaked' }
  | { readonly kind: 'open' }
  | { readonly kind: 'settled'; readonly result: RoundExecutionResult }
  | { readonly kind: 'unsettled'; readonly halt: string }

/** A probe persona's declared rank relation to the row owner (`proberRelationOf`). */
export type ProberRelation = 'outranking' | 'non_outranking'

export interface RootCauseGroup {
  readonly key: string
  readonly relation: ProberRelation
  readonly cells: SweepCell[]
  verdict: GroupVerdict
}

/**
 * The halt an outranking leak group closes with when no clean refusal of its prober on the owner's tenant was ever
 * observed on the wire (`tenantBoundaryWitnessed`): an undeclared global admin's read, never a tenancy claim.
 */
const OUTRANKING_UNWITNESSED = 'outranking_tenant_unwitnessed'

/** Clean client refusals: the server answered the prober and withheld the row (never a 5xx / transport failure). */
const CLEAN_REFUSAL_STATUSES: ReadonlySet<number> = new Set([401, 403, 404])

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
  // The row's own custody-admitted safe read method and framing (the probe replayed them): never hand-typed.
  const { actorPersona: persona, method, requestHeaders: headers } = cell.probe
  await dispatchExchange(core, sub, persona, {
    method,
    url: plan.parentUrl,
    headers,
    role: 'attackerBaseline',
  })
  await dispatchExchange(core, sub, persona, { method, url: plan.probeUrl, headers, role: 'probe' })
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
): Promise<RepresentativeOutcome> {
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
  call: AnonControlCall,
  row: PlantedRow,
): Promise<
  | { readonly kind: 'cells'; readonly cells: SweepCell[] }
  | { readonly kind: 'failed'; readonly code: string }
> {
  let result: Awaited<ReturnType<typeof runPlantedReadRow>>
  try {
    result = await runPlantedReadRow(core, state, call, row)
  } catch (err) {
    const code = hostReasonCodeOf(err)
    if (code === undefined) throw err
    // A row the host dispatch refuses to send (a request misuse) is skipped; a wire refusal stops.
    if (err instanceof ProveSandboxApiMisuseError) {
      core.onCounter?.('coding_prove.auto_matrix.row_misuse')
      return { kind: 'cells', cells: [] }
    }
    return { kind: 'failed', code }
  }
  if (result.kind === 'unadmitted') {
    core.onCounter?.('coding_prove.auto_matrix.row_unadmitted')
    core.onCounter?.(`coding_prove.auto_matrix.row_unadmitted.${result.reason}`)
    return { kind: 'cells', cells: [] }
  }
  const cells = result.cells.map(c => ({
    persona: c.persona,
    rowUrl: row.url,
    outcome: c.status,
    owner: c.owner,
    probe: c.probe,
    control: c.control,
  }))
  return { kind: 'cells', cells }
}

/**
 * The probe persona's declared rank relation to the row owner: `outranking` only for a declared privileged prober
 * ranked strictly above a declared-rank owner (an undeclared rank never orders the pair), else `non_outranking`.
 * BL12 Trap 3 seal: ranks read the TYPED privilege facts (`declaredPersonaRank` -> `declaredPersonaRole`), so a
 * vault-typed `admin` / `owner` prober whose role label is opaque is never `undeclared`, never `non_outranking`.
 */
function proberRelationOf(core: ProveHostCore, cell: SweepCell): ProberRelation {
  const owner = core.personaMap.get(cell.owner.actorPersona)
  const prober = core.personaMap.get(cell.probe.actorPersona)
  if (owner === undefined || prober === undefined) return 'non_outranking'
  const [ownerRank, proberRank] = [declaredPersonaRank(owner), declaredPersonaRank(prober)]
  if (ownerRank === null || proberRank === null || proberRank <= ownerRank) return 'non_outranking'
  return declaredPersonaPrivilege(prober) === 'privileged' ? 'outranking' : 'non_outranking'
}

/**
 * Collapse raw cells into their root-cause groups `(method, origin + path template, outcome, prober relation)`
 * (insertion-ordered): a cell of an existing group joins it (never a second representative), a new leak group opens.
 * An outranking prober's cell never shares a group (nor its representative's verdict) with a non-outranking one.
 */
function groupCells(
  core: ProveHostCore,
  groups: Map<string, RootCauseGroup>,
  cells: readonly SweepCell[],
): void {
  for (const cell of cells) {
    const relation = proberRelationOf(core, cell)
    const tag = relation === 'outranking' ? ' prober=outranking' : ''
    const key = `${endpointKey(cell.probe)} ${cell.outcome}${tag}`
    const verdict: GroupVerdict = isLeakOutcome(cell.outcome)
      ? { kind: 'open' }
      : { kind: 'not_leaked' }
    const group = groups.get(key) ?? { key, relation, cells: [], verdict }
    group.cells.push(cell)
    groups.set(key, group)
  }
}

/**
 * Whether the sweep's wire shows `cell`'s prober bounded by the row owner's tenant: a clean refusal
 * (`CLEAN_REFUSAL_STATUSES`) of that prober's probe on a planted row owned by a persona of the owner's named tenant.
 * Without one, an outranking prober's 2xx is indistinguishable from undeclared global authority (fail closed).
 */
function tenantBoundaryWitnessed(
  core: ProveHostCore,
  groups: ReadonlyMap<string, RootCauseGroup>,
  cell: SweepCell,
): boolean {
  const tenant = core.personaMap.get(cell.owner.actorPersona)?.tenant
  if (!isNamedTenant(tenant)) return false
  const prober = cell.probe.actorPersona
  for (const { cells } of groups.values())
    for (const c of cells) {
      if (c.probe.actorPersona !== prober || !CLEAN_REFUSAL_STATUSES.has(c.probe.status)) continue
      const rowTenant = core.personaMap.get(c.owner.actorPersona)?.tenant
      if (isNamedTenant(rowTenant) && norm(rowTenant) === norm(tenant)) return true
    }
  return false
}

/**
 * The cell an open leak group settles: its first cell, or for an outranking group the first cell whose prober the
 * wire shows tenant-bounded on its owner's tenant (`null` until one is: the group stays open for later rows).
 */
function representativeOf(
  core: ProveHostCore,
  groups: ReadonlyMap<string, RootCauseGroup>,
  group: RootCauseGroup,
): SweepCell | null {
  switch (group.relation) {
    case 'non_outranking':
      return group.cells[0]!
    case 'outranking':
      return group.cells.find(c => tenantBoundaryWitnessed(core, groups, c)) ?? null
    default:
      return assertNever(group.relation, 'ProberRelation')
  }
}

/** One representative's settlement on its isolated transcript, or the host send failure that ended it. */
export type RepresentativeOutcome =
  | { readonly kind: 'settled'; readonly result: RoundExecutionResult }
  | { readonly kind: 'failed'; readonly code: string }

/** What settling the open groups reads: the round's signal + sweep spend, the per-cell settlement, the commit rule. */
export interface OpenGroupSettlement {
  readonly core: ProveHostCore
  readonly signal: AbortSignal
  readonly sent: () => number
  readonly settleOne: (cell: SweepCell) => Promise<RepresentativeOutcome>
  readonly commit: AutoMatrixCommit
}

/**
 * Settle the representative of every open leak group (group order); the halt that ended it early, else `null`. A
 * confirmation the commit rule adopts halts at once (`adoption_committed`). The settlement phase ending
 * (`ProveSettlementPhaseEndedError`) after a group already confirmed halts with the groups settled so far (every
 * confirmed one kept in `confirmed`); before any confirmation it propagates (the round's one settlement mapping).
 */
export async function settleOpenGroups(
  s: OpenGroupSettlement,
  groups: ReadonlyMap<string, RootCauseGroup>,
  confirmed: RoundExecutionResult[],
): Promise<SweepHalt | null> {
  for (const group of groups.values()) {
    if (group.verdict.kind !== 'open') continue
    const representative = representativeOf(s.core, groups, group)
    if (representative === null) continue
    if (s.sent() >= AUTO_MATRIX_ROUND_MAX_REQUESTS) return { kind: 'allowance_exhausted' }
    if (effectiveRoundSignal(s.signal).aborted)
      return { kind: 'send_failed', code: 'round_aborted' }
    let settled: RepresentativeOutcome
    try {
      settled = await s.settleOne(representative)
    } catch (err) {
      if (!(err instanceof ProveSettlementPhaseEndedError) || confirmed.length === 0) throw err
      s.core.onCounter?.('coding_prove.auto_matrix.phase_ended_after_confirmation')
      return { kind: 'send_failed', code: err.reasonCode }
    }
    if (settled.kind === 'failed') return { kind: 'send_failed', code: settled.code }
    group.verdict = { kind: 'settled', result: settled.result }
    if (!settled.result.confirmed) continue
    confirmed.push(settled.result)
    if (s.commit.kind === 'commit_first_adoptable' && s.commit.adoptable(settled.result))
      return { kind: 'adoption_committed' }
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
        // A complete sweep leaves open only an outranking group no clean tenant refusal ever witnessed.
        const halt =
          stop.kind === 'complete'
            ? OUTRANKING_UNWITNESSED
            : stop.kind === 'send_failed'
              ? stop.code
              : stop.kind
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

/** Every leaked cell of the sweep with its group's kernel token (`AutoMatrixLeakCell`: typed, never `summary` text). */
function leakCellsOf(groups: readonly RootCauseGroup[]): AutoMatrixLeakCell[] {
  return groups.flatMap(({ cells, verdict: v }) => {
    const kernelToken =
      v.kind === 'settled' ? (v.result.confirmed ? 'confirmed' : 'rejected') : 'unsettled'
    const code = v.kind === 'settled' && !v.result.confirmed ? v.result.reasonCode : undefined
    const reasonCode = code !== undefined && isRejectReasonCode(code) ? code : 'unknown'
    return cells
      .filter(c => isLeakOutcome(c.outcome))
      .map(c => ({ persona: c.persona, status: c.probe.status, kernelToken, reasonCode }))
  })
}

function summaryOf(groups: readonly RootCauseGroup[], stop: AutoMatrixStop, sent: number): string {
  const lines = groups.map(g => {
    const rows = new Set(g.cells.map(c => c.rowUrl)).size
    const personas = [...new Set(g.cells.map(c => c.persona))].join(',')
    return `${g.key} rows=${rows} probes=${personas} kernel=${verdictTokenOf(g.verdict)}`
  })
  return `${sent} read-only request(s); ${lines.join(' | ') || 'no admitted planted row'}${stopTailOf(stop)}`
}

function stopTailOf(stop: AutoMatrixStop): string {
  switch (stop.kind) {
    case 'complete':
      return ''
    case 'allowance_exhausted':
      return ` | truncated: ${stop.unsweptRows} row(s) unswept (allowance ${AUTO_MATRIX_ROUND_MAX_REQUESTS} requests)`
    case 'send_failed':
      return ` | stopped: ${stop.code} with ${stop.unsweptRows} row(s) unswept`
    case 'adoption_committed':
      return ` | committed: an adoptable confirmation landed with ${stop.unsweptRows} row(s) unswept`
    default:
      return assertNever(stop, 'AutoMatrixStop')
  }
}

const skipped = (core: ProveHostCore, reason: AutoMatrixSkipReason): AutoMatrixSweep => {
  core.onCounter?.(`coding_prove.auto_matrix.skipped.${reason}`)
  return { kind: 'skipped', reason }
}

/** The tenancy reject a round gets when no owner anchor bound (`missingOwnerCanaryDiagnostic`); adoption reads it too. */
export const NO_VICTIM_ANCHOR = 'missing_host_victim_canary' satisfies MissingOwnerCanaryCode
const PLANTED_ANCHOR_NOTE_LABEL = 'auto_matrix_planted'

/**
 * A round rejected for a missing owner anchor that read no planted row: one structured host-fact line naming the
 * round's planted owners, how many sealed `db_plant_custody` markers each holds (`plantedRowCountOf`), the personas
 * holding none (`fresh_mint=`: they need a fresh owner mint) and the planted form that binds one,
 * so the next round reads an existing planted row instead of inventing an unsealed marker. Marker plaintext is never printed: an
 * agent that echoes an owner marker under another persona poisons it (`marker_sent_by_non_owner`) for the whole run.
 */
function notePlantedAnchors(
  core: ProveHostCore,
  state: RoundState,
  settled: RoundExecutionResult,
  personas: readonly CodingProvePersonaInfo[],
): void {
  if (settled.reasonCode !== NO_VICTIM_ANCHOR) return
  // Only sealed host custody binds an owner anchor: an `unattested_read_seed` marker never earns a planted hint.
  const counted = personas
    .filter(p => p.authenticated)
    .map(p => ({ id: p.id, count: plantedRowCountOf(personas, p) }))
  const owners = counted.flatMap(p => (p.count > 0 ? [`${p.id} markers=${p.count}`] : []))
  if (owners.length === 0) return
  // Personas with no sealed planted row (`kovo.personas[i].plantedRowCount === 0`) need a fresh owner mint.
  const fresh = counted.flatMap(p => (p.count === 0 ? [p.id] : []))
  core.onCounter?.('coding_prove.auto_matrix.planted_anchor_hint')
  recordProveNote(
    state.notes,
    PLANTED_ANCHOR_NOTE_LABEL,
    `owner_readback=absent planted_owners=${owners.join('; ')} ` +
      `fresh_mint=${fresh.join(',') || 'none'} ` +
      'bind=owner GET returning its planted row(s) (kovo.bind({ victimSetup: res }), marker never sent) before the probe ' +
      'form=await owner.fetch(url) (kovo.users; the host auto-matrix probes every other persona)',
  )
}

/**
 * The host's read-only planted-row matrix of one settled, NOT confirmed access-control round. Hops are recorded on the
 * round (its transcript, fact log and custody) AFTER the round's own settlement, so they never change that verdict.
 */
export async function runAutoMatrixSweep(
  core: ProveHostCore,
  state: RoundState,
  call: AnonControlCall,
  settled: RoundExecutionResult,
  settleRead: AutoMatrixReadSettle,
  commit: AutoMatrixCommit,
): Promise<AutoMatrixSweep> {
  // A confirmed round is never touched: no extra wire, and no sweep fact lands before its replay round.
  if (settled.confirmed) return skipped(core, 'round_confirmed')
  if (state.chain.kind !== 'undeclared') return skipped(core, 'chain_declared')
  const personas = roundPersonasOf(core, state)
  if (!personas.some(p => p.authenticated && (p.seedMarkers?.length ?? 0) > 0))
    return skipped(core, 'no_planted_rows')
  const scan = plantedRowsOf(core, state)
  for (const { reason } of scan.ineligible.values())
    core.onCounter?.(`coding_prove.auto_matrix.readback_ineligible.${reason}`)
  // No planted readback: one planted owner per tenant re-reads the round's served safe reads (owner-first admission).
  const planted = scan.rows.length > 0 ? scan.rows : ownerReadbackRecoveryRowsOf(core, state)
  if (planted.length === 0) {
    notePlantedAnchors(core, state, settled, personas)
    return skipped(core, 'no_planted_readback')
  }
  if (scan.rows.length === 0)
    core.onCounter?.('coding_prove.auto_matrix.owner_readback_recovery', planted.length)
  const rows = planted.filter(r => r.probes.length > 0)
  if (rows.length === 0) return skipped(core, 'no_probe_persona')
  core.onCounter?.('coding_prove.auto_matrix.triggered')
  const groups = new Map<string, RootCauseGroup>()
  const confirmed: RoundExecutionResult[] = []
  let cellsProbed = 0
  const start = state.exchanges.length
  const sent = () => state.exchanges.length - start
  const settlement: OpenGroupSettlement = {
    core,
    signal: state.signal,
    sent,
    settleOne: cell => settleRepresentative(core, state, cell, settleRead),
    commit,
  }
  let stop: AutoMatrixStop = { kind: 'complete' }
  for (const [i, row] of rows.entries()) {
    const unsweptRows = rows.length - i
    if (sent() + matrixRowCost(row.probes.length) > AUTO_MATRIX_ROUND_MAX_REQUESTS) {
      stop = { kind: 'allowance_exhausted', unsweptRows }
      break
    }
    if (effectiveRoundSignal(state.signal).aborted) {
      stop = { kind: 'send_failed', code: 'round_aborted', unsweptRows }
      break
    }
    const swept = await sweepRow(core, state, call, row)
    if (swept.kind === 'failed') {
      stop = { kind: 'send_failed', code: swept.code, unsweptRows }
      break
    }
    cellsProbed += swept.cells.length
    groupCells(core, groups, swept.cells)
    // The row's new leak groups settle before the next row spends the allowance (no later row starves a leak).
    const halt = await settleOpenGroups(settlement, groups, confirmed)
    if (halt !== null) {
      stop = { ...halt, unsweptRows: unsweptRows - 1 }
      break
    }
  }
  // Recovery rows that probed no cell leave the round as anchorless as before: it still gets the planted-anchor hint.
  if (scan.rows.length === 0 && cellsProbed === 0)
    notePlantedAnchors(core, state, settled, personas)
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
  const reading = { wire, summary: clipped, leakCells: leakCellsOf(all) } as const
  return { kind: 'swept', confirmed, rejected, reading }
}
