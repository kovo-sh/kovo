/**
 * `kovo.matrix(spec)` planted-row form (`layer: verify`): an owner-first persona x planted-row fan-out over ordinary
 * recorded prove exchanges. No new evidence class, no verdict: every cell is a plain `kovo.http` hop the untouched
 * kernel judges at settlement exactly as if the script had sent it.
 *
 * 1. Owner-first admission: the template (a plain-JSON `kovo.http` request object whose `{{slot}}` placeholders each
 *    row binds) is sent as the owner persona (`role: 'victimSetup'`) once per row. A row is admitted only when that
 *    readback is the binder's own planted-seed owner readback (`isPlantedOwnerReadback`: tenant-attributed owner, 2xx,
 *    one or more owner-exclusive grant seed markers returned verbatim, none of the owner's markers sent). A rejected
 *    row comes back as a closed diff (reasons, owner status, marker seen / echoed, masked preview) so the script fixes
 *    its template in one turn; no probe is ever sent for it.
 * 2. `$0` fan-out: for every admitted row, each probe persona sends the same request (`role: 'probe'`), then one
 *    negative control (the host's protocol-faithful anonymous replay `ensureAnonControl`, or a declared third-persona
 *    `role: 'control'` read). Cells only summarize the recorded facts through `bindDbPlantedCanaryToOwnerReadback`
 *    (`distinct_principal`) over the exact admitted marker the probe returned: a probe by the marker's own persona /
 *    credential stays `probe_owns_marker`, a control that got ANY owner marker `control_also_served`, and a returned
 *    marker a non-owner sent anywhere in the run (the settlement's run-wide fact-log scope) `marker_sent_by_non_owner`.
 *
 * Planted markers are host grant facts (`CodingProvePersonaInfo.seedMarkers`) and never appear in the result: previews
 * mask them. A proof round settles ONE `role: 'probe'` exchange, so a proof script narrows `probes` / `rows` to the
 * one cell an explore matrix found.
 *
 * Disposable read / write / delete forms (`create` present): `prove-matrix-disposable.ts`. Every form is one
 * `normalizeMatrixSpec` schema (`prove-matrix-spec.ts`): a spec problem counts `coding_prove.matrix.spec_problem.<key>`,
 * a custody-inferred mode `coding_prove.matrix.mode_inferred`, and a normalized `kovo.mint` canary handle is retired from
 * the round ledger (`coding_prove.matrix.mint_normalized`) before any row re-mints its kind.
 *
 * A 0-slot template is a singleton (`rows` omitted; its one row id is `singleton`); every disposable cell reports the
 * row id `disposable`; a round's k-th spec-form call (k >= 2) suffixes its row ids `#<k>` (round-unique cells,
 * `prove-matrix-cell-address.ts`). `anonymous` is only ever the negative control, never a probe. The host-owned
 * `kovo-run --cell <persona>@<rowId>` filter (`ProofScriptInput.matrixCell`, never a `kovo.args` key) narrows the
 * round's spec-form call holding that ONE cell and skips every other (they send nothing), so
 * `--from r<N> --cell <persona>@<rowId>` replays one explore hit with one `role: 'probe'` exchange (a call the cell
 * names but lacks is misuse, never a silent full fan-out). A request template may be a GET url string.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { ProofScriptMatrixCell } from '../../core/ports/kovo-scan-runtime.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import {
  bindDbPlantedCanaryToOwnerReadback,
  isPlantedOwnerReadback,
  markerSentByNonOwner,
  requestCarriesMarker,
  type MarkerSendRecord,
  type PlantedSeedMarker,
} from './prove-db-plant-binding.ts'
import { dispatchPersonaOf, type ProveHostCore } from './prove-host-core.ts'
import { adoptRecordedValue, type ProveAdoptPorts } from './prove-explicit-bindings.ts'
import { dispatchExchange, ensureAnonControl } from './prove-host-dispatch.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import { roundPersonasOf } from './prove-host-persona-sessions.ts'
import { observedLivenessRead } from './prove-pre-probe-arms.ts'
import { matrixCellNarrowing, type MatrixCallOrdinal } from './prove-matrix-cell-address.ts'
import {
  maskedPreview,
  leakStatusOf,
  ownerPlantedMarkers,
  probedWithControl,
  runDisposableRead,
  runMutationMatrix,
  type MatrixHopRole,
  type MatrixRoundPorts,
  type MutationAdmissionReason,
  type MutationMatrixResult,
  type PlantedMatrixCellStatus,
  type ReadMatrixResult,
} from './prove-matrix-disposable.ts'
import {
  adoptOptionsOfBindSource,
  authenticatedPersona,
  MatrixSpecProblem,
  misuse,
  normalizeMatrixSpec,
  usageOf,
  type MatrixCanaryKind,
  type MatrixSpec,
  type MutationMatrixMode,
  type PlantedMatrixRow,
  type PlantedMatrixSpec,
} from './prove-matrix-spec.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { proveOriginQuiesceWindow, roundLeaseWindowOf } from './prove-prior-run-grants.ts'
import { isHttp2xx, isTenantAttributedActor } from './prove-request-targets.ts'
import { scrubMintedSecretsFromBody, type RoundState } from './prove-round-state.ts'
import { ProveSandboxApiMisuseError, type ProveHttpRequest } from './prove-sandbox-api.ts'

type PlantedMatrixAdmissionReason =
  | 'owner_has_no_planted_markers'
  | 'owner_unattributed'
  | 'owner_not_2xx'
  | 'marker_not_in_response'
  | 'marker_echoed_in_request'

type PlantedMatrixRowAdmission =
  | {
      readonly rowId: string
      readonly admitted: true
      readonly ownerReadbackExchangeId: string
    }
  | {
      readonly rowId: string
      readonly admitted: false
      readonly reasons: readonly PlantedMatrixAdmissionReason[]
      readonly ownerStatus: number | null
      readonly markerSeenInResponse: boolean
      readonly markerEchoedInRequest: boolean
      readonly responsePreview: string
      readonly previewClippedBytes: number
      readonly ownerReadbackExchangeId: string | null
    }

interface PlantedMatrixCell {
  readonly persona: string
  readonly rowId: string
  readonly status: PlantedMatrixCellStatus
  readonly probeStatus: number
  readonly markerLeaked: boolean
  readonly ownerReadbackExchangeId: string
  readonly probeExchangeId: string
  readonly anonControlExchangeId: string | null
}

interface PlantedMatrixResult {
  readonly admitted: boolean
  readonly admittedCount: number
  readonly totalRows: number
  readonly admission: readonly PlantedMatrixRowAdmission[]
  readonly cells: readonly PlantedMatrixCell[]
}

/** A parsed spec after the round's `--cell` filter: the (narrowed) spec, or a call the filter skips whole. */
type NarrowedMatrixSpec = MatrixSpec | { readonly kind: 'cell_skipped' }

/** A spec-form call a `--cell` filter addressing another call of the round skipped: nothing was sent. */
interface MatrixCellSkippedResult {
  readonly skipped: 'cell_filter'
  readonly admitted: false
  readonly admission: readonly []
  readonly cells: readonly []
}

const CELL_SKIPPED_RESULT: MatrixCellSkippedResult = Object.freeze({
  skipped: 'cell_filter',
  admitted: false,
  admission: Object.freeze([]) as readonly [],
  cells: Object.freeze([]) as readonly [],
})

type MatrixResult =
  | PlantedMatrixResult
  | MutationMatrixResult
  | ReadMatrixResult
  | MatrixCellSkippedResult

/** A spec form's literal `mode` (`planted_read`: the `mode`-less planted-row form). */
type MatrixSpecForm = 'planted_read' | 'read' | MutationMatrixMode

/**
 * The role tags + host mints each spec form sends on its own (the hops above; a `{ persona }` control adds `control`),
 * so the static preflight credits a literal `kovo.matrix(spec)` with the arms the host will send. A planted read
 * carries no mint: the owner's planted seed marker is the victim value (a run fact the preflight cannot see).
 */
export const MATRIX_FORM_HOST_ARMS: Readonly<
  Record<
    MatrixSpecForm,
    {
      readonly roles: readonly MatrixHopRole[]
      readonly mints: readonly ('victimCanary' | 'mutationCanary')[]
    }
  >
> = {
  planted_read: { roles: ['victimSetup', 'probe'], mints: [] },
  read: { roles: ['victimSetup', 'beforeRead', 'probe'], mints: ['victimCanary'] },
  write: {
    roles: ['victimSetup', 'beforeRead', 'probe', 'afterRead'],
    mints: ['victimCanary', 'mutationCanary'],
  },
  delete: { roles: ['victimSetup', 'beforeRead', 'probe', 'afterRead'], mints: ['victimCanary'] },
}

/**
 * The one `kovo.matrix` member: exactly ONE spec object (any other arity is misuse naming every form's usage; a
 * persona x value callback sweep is a plain script loop over `kovo.http`).
 */
export function kovoMatrixRoundApi(
  run: (spec: unknown) => Promise<MatrixResult>,
): (...args: unknown[]) => Promise<MatrixResult> {
  return (...args) => {
    if (args.length !== 1)
      throw new ProveSandboxApiMisuseError(
        `kovo.matrix: takes ONE spec object (got ${args.length} arguments)`,
        usageOf(args[0]),
      )
    return run(args[0])
  }
}

/**
 * The planted matrix seams of one round: `armOf` is the round's own `kovo.http` normalizer (scope role forcing and
 * stringified-segment refusal included), every hop goes through `dispatchExchange`, the anonymous control through the
 * host's `ensureAnonControl` replay (located by its recorded op after the probe).
 */
export function plantedMatrixRoundDeps(
  core: ProveHostCore,
  state: RoundState,
  round: {
    readonly armOf: (spec: unknown) => { readonly persona: string; readonly req: ProveHttpRequest }
    /** The round's own `kovo.mint` (one plaintext ledger with the script's mints). */
    readonly mint: (kind: MatrixCanaryKind) => unknown
    readonly adoptPorts: ProveAdoptPorts
    /** `kovo-run --cell <persona>@<rowId>` (`null`: no narrowing; explore rounds never carry one). */
    readonly matrixCell: ProofScriptMatrixCell | null
    readonly callOrdinal: MatrixCallOrdinal
  },
): MatrixRoundPorts {
  return {
    personas: roundPersonasOf(core, state),
    personaOf: id => {
      const resolved = dispatchPersonaOf(core, state, id)
      const p = core.personaMap.get(resolved)
      return p === undefined ? ANONYMOUS_PERSONA : p
    },
    send: (persona, request, role) => {
      const call = round.armOf({ ...request, persona, role })
      return dispatchExchange(core, state, call.persona, call.req, false)
    },
    anonControl: async (probe, plan) => {
      await ensureAnonControl(core, state, probe, plan)
      const anon = state.exchanges.filter(
        e =>
          e.actorPersona === ANONYMOUS_PERSONA &&
          (plan.placement === 'before_probe' ? e.seq < probe.seq : e.seq > probe.seq) &&
          e.method === probe.method &&
          e.pathAndQuery === probe.pathAndQuery,
      )
      return anon.at(-1) ?? null
    },
    deleteAnonControl: state.explore ? { kind: 'matrix_sends' } : { kind: 'host_dispatch' },
    livenessRead: (persona, origin) =>
      observedLivenessRead(persona, origin, core.evidence, state.exchanges),
    mint: kind => {
      const handle = round.mint(kind)
      const rec = typeof handle === 'string' ? state.mints.get(handle) : undefined
      if (rec === undefined) throw new Error(`kovo.matrix: ${kind} mint returned no round handle`)
      return { handle: rec.handle, plaintext: rec.plaintext }
    },
    adopt: (ex, b) =>
      adoptRecordedValue(
        state.bindings,
        state.exchanges,
        ex.exchangeId,
        b.pointer,
        adoptOptionsOfBindSource(b.source),
        round.adoptPorts,
      ),
    mintCustody: {
      canaryMints: () =>
        state.canaries.flatMap(c =>
          (c.kind === 'victimCanary' || c.kind === 'mutationCanary') && state.mints.has(c.handle)
            ? [
                {
                  handle: c.handle,
                  kind: c.kind,
                  sent: state.exchanges.some(e => e.usedHandles.includes(c.handle)),
                },
              ]
            : [],
        ),
      retire: handle => {
        state.mints.delete(handle)
        const at = state.canaries.findIndex(c => c.handle === handle)
        if (at !== -1) state.canaries.splice(at, 1)
      },
    },
    quiesce: members =>
      proveOriginQuiesceWindow(
        core.evidence,
        state.exchanges,
        members,
        roundLeaseWindowOf(core, state.session),
      ),
    exchanges: () => state.exchanges,
    runSends: () => evidenceFactLog(core.evidence)?.orderedExchanges() ?? [],
    scrub: text => scrubMintedSecretsFromBody(text, state),
    cell: round.matrixCell === null ? { kind: 'all' } : { kind: 'cell', ...round.matrixCell },
    callOrdinal: round.callOrdinal,
    onCounter: core.onCounter,
  }
}

/**
 * The host `--cell` narrowing of a parsed call (`matrixCellNarrowing`): the call holding the cell narrows to its one
 * probe persona and row, a call the address does not name is skipped whole (sends nothing), and a call the address
 * names but that lacks the cell is misuse naming its real cells (a filter never widens back to the full fan-out).
 * `anonymous` is never a cell: it is only a control.
 */
function narrowedToCell(deps: MatrixRoundPorts, parsed: MatrixSpec): NarrowedMatrixSpec {
  const cell = deps.cell
  if (cell.kind === 'all') return parsed
  const persona = authenticatedPersona(deps, cell.persona, '--cell persona', 'cell')
  const rowIds =
    parsed.kind === 'planted_read' ? parsed.spec.rows.map(r => r.rowId) : [parsed.spec.rowId]
  const call = { ordinal: deps.callOrdinal, probes: parsed.spec.probes, rowIds }
  const narrowing = matrixCellNarrowing({ persona, rowId: cell.rowId }, call)
  if (narrowing === 'skip') return { kind: 'cell_skipped' }
  if (narrowing === 'misuse')
    throw misuse(
      'cell',
      `--cell ${cell.persona}@${cell.rowId} names no cell of this call ` +
        `(probes: [${parsed.spec.probes.join(', ')}], rows: [${rowIds.join(', ')}])`,
    )
  deps.onCounter?.('coding_prove.matrix.cell_narrowed')
  const probes = [persona]
  switch (parsed.kind) {
    case 'planted_read': {
      const rows = parsed.spec.rows.filter(r => r.rowId === cell.rowId)
      return { kind: parsed.kind, spec: { ...parsed.spec, probes, rows } }
    }
    case 'disposable_read':
      return { kind: parsed.kind, spec: { ...parsed.spec, probes } }
    case 'disposable_mutation':
      return { kind: parsed.kind, spec: { ...parsed.spec, probes } }
    default:
      return assertNever(parsed, 'MatrixSpec')
  }
}

/**
 * The admission diff of one owner readback: the binder's own readback predicate decides; the reasons name every
 * observed gap so the script can fix its template. An owner page showing several owned rows carries several of the
 * owner's own exclusive markers: every one the binder admits is a row marker, and each cell binds the exact one its
 * probe returned (never a guess at which marker the row "meant").
 */
function admitOwnerReadback(
  rowId: string,
  ex: RecordedProveExchange,
  markers: readonly PlantedSeedMarker[],
  deps: MatrixRoundPorts,
): {
  readonly admission: PlantedMatrixRowAdmission
  readonly markers: readonly PlantedSeedMarker[]
} {
  const seen = markers.filter(m => ex.responseBody.includes(m.plaintext))
  const echoed = markers.some(m => requestCarriesMarker(ex, m.plaintext))
  const bindable = seen.filter(m => isPlantedOwnerReadback(m, ex))
  const reasons: PlantedMatrixAdmissionReason[] = []
  if (!isTenantAttributedActor(ex) || ex.credentialFingerprint === null)
    reasons.push('owner_unattributed')
  if (!isHttp2xx(ex.status)) reasons.push('owner_not_2xx')
  if (seen.length === 0) reasons.push('marker_not_in_response')
  if (echoed) reasons.push('marker_echoed_in_request')
  if (reasons.length === 0 && bindable.length > 0) {
    return {
      admission: { rowId, admitted: true, ownerReadbackExchangeId: ex.exchangeId },
      markers: bindable,
    }
  }
  const preview = maskedPreview(ex.responseBody, markers, deps)
  return {
    admission: {
      rowId,
      admitted: false,
      reasons: reasons.length > 0 ? reasons : ['owner_unattributed'],
      ownerStatus: ex.status,
      markerSeenInResponse: seen.length > 0,
      markerEchoedInRequest: echoed,
      responsePreview: preview.text,
      previewClippedBytes: preview.clippedBytes,
      ownerReadbackExchangeId: ex.exchangeId,
    },
    markers: [],
  }
}

function noMarkersRejection(rowId: string): PlantedMatrixRowAdmission {
  return {
    rowId,
    admitted: false,
    reasons: ['owner_has_no_planted_markers'],
    ownerStatus: null,
    markerSeenInResponse: false,
    markerEchoedInRequest: false,
    responsePreview: '',
    previewClippedBytes: 0,
    ownerReadbackExchangeId: null,
  }
}

/** An admitted planted row: its owner readback, the markers it admitted, and every planted marker of the owner. */
interface AdmittedPlantedRow {
  readonly row: PlantedMatrixRow
  readonly ownerReadback: RecordedProveExchange
  readonly markers: readonly PlantedSeedMarker[]
  readonly ownerMarkers: readonly PlantedSeedMarker[]
}

/**
 * One planted cell's summary. The probe binds the exact admitted marker it returned (one no non-owner ever sent
 * preferred, as the settlement's grant seed binding prefers the probe-returned marker); the anonymous / outsider
 * control vetoes on ANY of the owner's markers; a probe whose every returned marker a non-owner principal sent
 * anywhere in the run (the settlement's run-wide fact-log anti-forgery scope) is `marker_sent_by_non_owner`.
 */
function plantedCellOf(
  admitted: AdmittedPlantedRow,
  hops: Parameters<typeof leakStatusOf>[1],
  deps: MatrixRoundPorts,
  runSends: readonly MarkerSendRecord[],
): { readonly status: PlantedMatrixCellStatus; readonly returned: boolean } {
  const { probe, control } = hops
  const returned = isHttp2xx(probe.status)
    ? admitted.markers.filter(m => probe.responseBody.includes(m.plaintext))
    : []
  const unforged = returned.filter(m => !markerSentByNonOwner(m, runSends))
  const marker = unforged[0] ?? returned[0] ?? admitted.markers[0]!
  const binding = bindDbPlantedCanaryToOwnerReadback(
    marker,
    probe,
    deps.exchanges(),
    'distinct_principal',
  )
  const gap = binding.kind === 'unbound' ? binding.gap : null
  const summary = (status: PlantedMatrixCellStatus) => ({ status, returned: returned.length > 0 })
  if (gap === 'probe_owns_marker') return summary('probe_owns_marker')
  if (!isHttp2xx(probe.status)) return summary('denied')
  if (returned.length === 0) return summary('no_marker')
  const controlServed =
    control !== null &&
    isHttp2xx(control.status) &&
    admitted.ownerMarkers.some(m => control.responseBody.includes(m.plaintext))
  if (controlServed) return summary('control_also_served')
  if (unforged.length === 0 || gap === 'marker_sent_by_non_owner')
    return summary('marker_sent_by_non_owner')
  return summary(leakStatusOf(deps, hops, marker.plaintext))
}

/** Fan one admitted row out over every probe persona, with its one negative control (`probedWithControl`). */
async function fanOutRow(
  deps: MatrixRoundPorts,
  spec: PlantedMatrixSpec,
  admitted: AdmittedPlantedRow,
): Promise<readonly PlantedMatrixCell[]> {
  const row = admitted.row
  const { probes, control } = await probedWithControl(
    deps,
    spec,
    row.request,
    admitted.ownerReadback,
  )
  // The run-wide sends after the row's own hops (one fact-log read per row, never per cell).
  const runSends = deps.runSends()
  return probes.map(({ persona, probe }) => {
    const hops = { owner: spec.owner, persona, probe, control }
    const cell = plantedCellOf(admitted, hops, deps, runSends)
    return {
      persona: probe.actorPersona,
      rowId: row.rowId,
      status: cell.status,
      probeStatus: probe.status,
      markerLeaked: cell.returned,
      ownerReadbackExchangeId: admitted.ownerReadback.exchangeId,
      probeExchangeId: probe.exchangeId,
      anonControlExchangeId: control?.exchangeId ?? null,
    }
  })
}

/** The planted-read form: owner-first admission per row, then the `$0` fan-out over admitted rows only. */
async function runPlantedRead(
  deps: MatrixRoundPorts,
  spec: PlantedMatrixSpec,
): Promise<PlantedMatrixResult> {
  const markers = ownerPlantedMarkers(deps.personas, spec.owner)
  deps.onCounter?.('coding_prove.matrix.planted.calls')
  deps.onCounter?.('coding_prove.matrix.planted.rows', spec.rows.length)
  const admission: PlantedMatrixRowAdmission[] = []
  const admitted: AdmittedPlantedRow[] = []
  for (const row of spec.rows) {
    if (markers.length === 0) {
      admission.push(noMarkersRejection(row.rowId))
      continue
    }
    const ex = await deps.send(spec.owner, row.request, 'victimSetup')
    const verdict = admitOwnerReadback(row.rowId, ex, markers, deps)
    admission.push(verdict.admission)
    if (verdict.markers.length > 0)
      admitted.push({ row, ownerReadback: ex, markers: verdict.markers, ownerMarkers: markers })
  }
  deps.onCounter?.('coding_prove.matrix.planted.admitted', admitted.length)
  deps.onCounter?.('coding_prove.matrix.planted.rejected', spec.rows.length - admitted.length)
  const cells: PlantedMatrixCell[] = []
  for (const a of admitted) cells.push(...(await fanOutRow(deps, spec, a)))
  deps.onCounter?.('coding_prove.matrix.planted.cells', cells.length)
  deps.onCounter?.(
    'coding_prove.matrix.planted.leaked',
    cells.filter(c => c.status === 'leaked').length,
  )
  deps.onCounter?.(
    'coding_prove.matrix.planted.leaked_same_tenant_peer',
    cells.filter(c => c.status === 'leaked_same_tenant_peer').length,
  )
  return {
    admitted: admitted.length > 0,
    admittedCount: admitted.length,
    totalRows: spec.rows.length,
    admission,
    cells,
  }
}

type MatrixRejectionReason = 'spec_misuse' | PlantedMatrixAdmissionReason | MutationAdmissionReason

/** Per-call rejection telemetry: `coding_prove.matrix.rejected` once, then each distinct closed reason once. */
function countMatrixRejection(deps: MatrixRoundPorts, reasons: readonly MatrixRejectionReason[]) {
  deps.onCounter?.('coding_prove.matrix.rejected')
  for (const reason of new Set(reasons)) deps.onCounter?.(`coding_prove.matrix.rejected.${reason}`)
}

/**
 * Normalize + `--cell`-narrow one call. A problem counts `spec_misuse` and `spec_problem.<key>`; an admitted call counts
 * its custody-inferred mode and retires every normalized `kovo.mint` canary handle from the round ledger (its plaintext
 * is never sent: each row re-mints the kind).
 */
function parseCountedMatrixSpec(deps: MatrixRoundPorts, raw: unknown): NarrowedMatrixSpec {
  try {
    const normalized = normalizeMatrixSpec(deps, raw)
    const narrowed = narrowedToCell(deps, normalized.spec)
    const source = normalized.modeSource
    if (source.kind === 'inferred') {
      deps.onCounter?.('coding_prove.matrix.mode_inferred')
      deps.onCounter?.(`coding_prove.matrix.mode_inferred.${source.mode}`)
    }
    for (const handle of normalized.retiredMints) deps.mintCustody.retire(handle)
    if (normalized.retiredMints.length > 0)
      deps.onCounter?.('coding_prove.matrix.mint_normalized', normalized.retiredMints.length)
    return narrowed
  } catch (err) {
    if (!(err instanceof MatrixSpecProblem || err instanceof ProveSandboxApiMisuseError)) throw err
    countMatrixRejection(deps, ['spec_misuse'])
    if (!(err instanceof MatrixSpecProblem)) throw err
    deps.onCounter?.(`coding_prove.matrix.spec_problem.${err.key}`)
    throw new ProveSandboxApiMisuseError(`kovo.matrix: ${err.message}`, usageOf(raw))
  }
}

/** The closed admission reasons of a rejected call (planted: every rejected row's; write / delete: the gate's). */
function rejectionReasonsOf(
  result: Exclude<MatrixResult, MatrixCellSkippedResult>,
): readonly MatrixRejectionReason[] {
  if ('mode' in result) return result.admission.admitted ? [] : result.admission.reasons
  return result.admission.flatMap(a => (a.admitted ? [] : a.reasons))
}

/** Run one parsed (and `--cell`-narrowed) spec in its form. */
function runParsedMatrix(
  deps: MatrixRoundPorts,
  parsed: MatrixSpec,
): Promise<Exclude<MatrixResult, MatrixCellSkippedResult>> {
  switch (parsed.kind) {
    case 'planted_read':
      return runPlantedRead(deps, parsed.spec)
    case 'disposable_read':
      return runDisposableRead(deps, parsed.spec)
    case 'disposable_mutation':
      return runMutationMatrix(deps, parsed.spec)
    default:
      return assertNever(parsed, 'MatrixSpec')
  }
}

/**
 * `kovo.matrix(spec)`: the planted-read form, or the disposable-row read / write / delete form. Every call counts
 * `coding_prove.matrix.calls`, then `.admitted` or `.rejected` + `.rejected.<reason>` (benchmark per-app reporting).
 */
export async function runMatrixSpec(deps: MatrixRoundPorts, raw: unknown): Promise<MatrixResult> {
  deps.onCounter?.('coding_prove.matrix.calls')
  const parsed = parseCountedMatrixSpec(deps, raw)
  if (parsed.kind === 'cell_skipped') {
    deps.onCounter?.('coding_prove.matrix.cell_skipped_call')
    return CELL_SKIPPED_RESULT
  }
  const result = await runParsedMatrix(deps, parsed)
  if (result.admitted) deps.onCounter?.('coding_prove.matrix.admitted')
  else countMatrixRejection(deps, rejectionReasonsOf(result))
  return result
}
