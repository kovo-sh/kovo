/**
 * The one `$0` reader of recorded Kernel-Input Snapshots (KIS): streams every capsule of a run's `kovo.sqlite` or of a
 * `.jsonl[.gz]` corpus through THIS worktree's kernel, one row in memory at a time.
 *
 * `streamKisCorpus` yields what each row was ({@link KisCapsuleEvaluation}), how each final settlement joins to a replayed
 * row, and every input it could not read. `replayKisCorpus` folds that stream into a {@link KisReplayOutcome}. A round that
 * left no kernel input by design (`non_kernel_custody`) is never a gap; a round a kernel judged whose capsule the store
 * lost (`capsule_lost`) always fails closed. The caller maps an outcome to its own exit codes.
 *
 * Diagnostic only: no finding, receipt or verdict is made here. A throw of the replayed kernel is {@link KisKernelThrew}; an
 * unreadable input is an `input_gap` event; any other throw is a fault of this process.
 */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import type {
  KisUncapturedReason,
  PreKernelStage,
  VerifyResultLinkage,
} from '../../src/server/verify/adjudicator/v11-claim-adjudicator.ts'
import {
  type KernelInputSnapshotV1,
  type KisReadFailure,
  type KisReadResult,
  readKernelInputSnapshot,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import { evaluateSnapshot } from '../../src/server/verify/replay/kis-evaluate-snapshot.ts'
import {
  kernelJudgmentOf,
  type NonCodecCustody,
} from '../../src/server/verify/replay/kis-host-gap-capsule.ts'
import { sqliteKisExchangeResolvers } from '../../src/server/verify/replay/kis-v3-store-codec.ts'
import { assertNever } from '../../src/shared/run-status.ts'
import { runDirOf, runLabelOf } from '../bench-trajectory-digest.mts'
import { classifyPairMember, PAIR_ROLES, type PairRole } from './arena-pair-eligibility.mts'
import { hasTable } from './kis-canary-runs-dir.mts'
import {
  cassetteFiles,
  ProofGtCassetteError,
  streamProofGtCassetteRecords,
} from './proof-gt-cassette-stream.mts'
import {
  parseProofGtCassette,
  PROOF_GT_CASSETTE_SCHEMA,
  readCassetteSnapshot,
} from './proof-gt-cassette.mts'

const KIS_REPLAY_ROW_SCHEMA = 'kovo.kis-replay-row/v1'
const VERIFY_RESULT = 'v9.option7.verify_result'
const VERIFY_RESULT_LINKAGE = 'v9.option7.verify_result_linkage'
const TWIN_SUFFIX = /-(?:clean-twin|clean|twin)$/

// ---- evaluated rows ------------------------------------------------------------------------------------------------

/** One recorded row; `runId` is `null` for a cassette or a line too malformed to name its run. */
export interface KisSnapshotRowId {
  readonly source: string
  readonly runId: string | null
  readonly id: string
}

export type KernelVerdictSummary =
  | { readonly kind: 'confirmed' }
  | { readonly kind: 'rejected'; readonly rejectCode: string }

export type KisIntegrityReason =
  | KisReadFailure
  /** The row's own columns, or its capsule's outcome and verdict, contradict each other. */
  | 'row_columns_mismatch'
  /** A JSONL record that is no `kovo.kis-replay-row/v1` row and no valid cassette. */
  | 'malformed_row'
  /** A second JSONL record of one row: counting it twice would inflate the clean-twin denominator. */
  | 'duplicate_row'

export type KisCapsuleEvaluation =
  | {
      readonly kind: 'evaluated'
      readonly rowId: KisSnapshotRowId
      readonly before: KernelVerdictSummary
      readonly after: KernelVerdictSummary
      readonly snapshot: KernelInputSnapshotV1
    }
  | {
      /** No kernel input exists by design: the host refused the round, or a kernel without a capsule codec judged it. */
      readonly kind: 'non_kernel_custody'
      readonly rowId: KisSnapshotRowId
      readonly custody: Exclude<NonCodecCustody, 'kernel_capsule_lost'>
    }
  /** A kernel judged the round, but the store kept no capsule of it. */
  | { readonly kind: 'capsule_lost'; readonly rowId: KisSnapshotRowId }
  | {
      readonly kind: 'unsupported_oracle'
      readonly rowId: KisSnapshotRowId
      readonly oracle: string
    }
  | {
      readonly kind: 'integrity_rejected'
      readonly rowId: KisSnapshotRowId
      readonly reason: KisIntegrityReason
    }

/** The replayed tree's own kernel threw on a readable capsule: a verdict on that tree, not on the corpus. */
export class KisKernelThrew extends Error {
  override name = 'KisKernelThrew'
  readonly rowId: KisSnapshotRowId
  constructor(rowId: KisSnapshotRowId, cause: unknown) {
    super(`${rowId.source}: kernel threw replaying ${rowId.id}: ${errorText(cause)}`, { cause })
    this.rowId = rowId
  }
}

const errorText = (err: unknown): string => (err instanceof Error ? err.message : String(err))
const isRec = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
const isText = (v: unknown): v is string => typeof v === 'string' && v !== ''

const summaryOf = (
  v: {
    readonly confirmed: boolean
    readonly rejectedBy: string | null
    readonly reasonCode: string | null
  },
  recordedCode: string | null,
): KernelVerdictSummary =>
  v.confirmed
    ? { kind: 'confirmed' }
    : { kind: 'rejected', rejectCode: v.rejectedBy ?? v.reasonCode ?? recordedCode ?? 'unknown' }

/** The `oracle` / `outcome` a row states beside its capsule; a cassette states none. */
type RowColumns =
  | { readonly kind: 'recorded'; readonly oracle: unknown; readonly outcome: unknown }
  | { readonly kind: 'none' }

function columnsAgree(s: KernelInputSnapshotV1, columns: RowColumns): boolean {
  if (s.outcome !== (s.verdict.confirmed ? 'confirmed' : 'rejected')) return false
  return columns.kind === 'none' || (columns.oracle === s.oracle && columns.outcome === s.outcome)
}

function evaluateRow(
  rowId: KisSnapshotRowId,
  read: KisReadResult,
  columns: RowColumns,
): KisCapsuleEvaluation {
  if (!read.ok) return { kind: 'integrity_rejected', rowId, reason: read.reason }
  const { snapshot } = read
  if (!columnsAgree(snapshot, columns))
    return { kind: 'integrity_rejected', rowId, reason: 'row_columns_mismatch' }
  const judgment = kernelJudgmentOf(snapshot)
  switch (judgment) {
    case 'unjudged_host_gap':
      return { kind: 'non_kernel_custody', rowId, custody: 'host_gap' }
    case 'judged_direct':
      return { kind: 'non_kernel_custody', rowId, custody: 'kernel_direct' }
    case 'judged_capsule_lost':
      return { kind: 'capsule_lost', rowId }
    case 'judged_replayable':
      break
    default:
      return assertNever(judgment, 'KernelJudgment')
  }
  let after: ReturnType<typeof evaluateSnapshot>
  try {
    after = evaluateSnapshot(snapshot)
  } catch (err) {
    throw new KisKernelThrew(rowId, err)
  }
  if (after === null) return { kind: 'unsupported_oracle', rowId, oracle: snapshot.oracle }
  return {
    kind: 'evaluated',
    rowId,
    before: summaryOf(snapshot.verdict, snapshot.reasonCode),
    after: summaryOf(after, null),
    snapshot,
  }
}

// ---- stream --------------------------------------------------------------------------------------------------------

/** One input. A JSONL path is a file or a directory of them; `root` is the runs directory a DB's run label is read under. */
export type KisReplaySource =
  | { readonly kind: 'sqlite'; readonly path: string; readonly root: string }
  | { readonly kind: 'jsonl'; readonly path: string }

/** Which side of which vulnerable / clean-twin pair a row was recorded on. */
export interface KisPairMember {
  readonly cohort: string
  readonly role: PairRole
}

export type KisSettlementStatus =
  /** Joined to a capsule this replay re-evaluated. */
  | 'linked'
  /** Refused before any kernel ran. */
  | 'pre_kernel_reject'
  /** A rejection joined to a `non_kernel_custody` row. */
  | 'non_kernel_custody'
  /** No replayed capsule backs it. */
  | 'unreplayable'
  /** Recorded before settlements carried a linkage. */
  | 'pre_linkage'
  /** A confirmation that claims no kernel ever ran. */
  | 'firewall_violation'

export type KisReplayEvent =
  | {
      readonly kind: 'capsule'
      /** `null`: a line too malformed to name its app. */
      readonly member: KisPairMember | null
      readonly evaluation: KisCapsuleEvaluation
    }
  | {
      readonly kind: 'settlements'
      readonly source: string
      readonly status: KisSettlementStatus
      readonly count: number
    }
  | {
      readonly kind: 'input_gap'
      readonly source: string
      readonly reason: 'unreadable' | 'no_snapshots'
      readonly detail: string
    }

/** Every row, settlement and input gap of `sources`, in source order; rows of a DB by `run_id, attempt_index, id`. */
export async function* streamKisCorpus(
  sources: Iterable<KisReplaySource>,
): AsyncGenerator<KisReplayEvent> {
  for (const source of sources) {
    switch (source.kind) {
      case 'sqlite':
        yield* streamSqlite(source.path, source.root)
        break
      case 'jsonl':
        yield* streamJsonl(source.path)
        break
      default:
        assertNever(source, 'KisReplaySource')
    }
  }
}

const unreadable = (source: string, err: unknown): KisReplayEvent => ({
  kind: 'input_gap',
  source,
  reason: 'unreadable',
  detail: errorText(err),
})
const noSnapshots = (source: string, detail: string): KisReplayEvent => ({
  kind: 'input_gap',
  source,
  reason: 'no_snapshots',
  detail,
})

const codeOf = (err: unknown): unknown => (err instanceof Error && 'code' in err ? err.code : null)

// ---- SQLite --------------------------------------------------------------------------------------------------------

/** The run's own `scorecard.json` markers, or why they cannot be read; a run without the file has none. */
function scorecardMarkers(
  runDir: string,
):
  | { readonly kind: 'read'; readonly markers: Record<string, unknown> }
  | { readonly kind: 'unreadable'; readonly error: unknown } {
  let markers: unknown
  try {
    markers = JSON.parse(readFileSync(join(runDir, 'scorecard.json'), 'utf8'))
  } catch (error) {
    return codeOf(error) === 'ENOENT'
      ? { kind: 'read', markers: {} }
      : { kind: 'unreadable', error }
  }
  return isRec(markers)
    ? { kind: 'read', markers }
    : { kind: 'unreadable', error: new Error('scorecard.json is not an object') }
}

function memberOf(label: string, markers: Record<string, unknown>): KisPairMember {
  const str = (v: unknown): string | null => (typeof v === 'string' ? v : null)
  const target = str(markers.target)?.trim() || label
  const role = classifyPairMember({
    target: TWIN_SUFFIX.test(label) ? label : target,
    cohort: str(markers.cohort),
    role: str(markers.role),
    kind: str(markers.kind),
    variant: str(markers.variant),
    cleanTwin: typeof markers.cleanTwin === 'boolean' ? markers.cleanTwin : null,
  })
  return { cohort: target.replace(TWIN_SUFFIX, ''), role }
}

/** What each row of one DB can back, by row id: its recorded verdict, or that no kernel input exists by design. */
type SettlementTargets = Map<string, KernelVerdictSummary['kind'] | 'non_kernel_custody'>

function* streamSqlite(path: string, root: string): Generator<KisReplayEvent> {
  const runDir = runDirOf(path)
  const label = runLabelOf(runDir, root)
  const scorecard = scorecardMarkers(runDir)
  // An unreadable scorecard leaves the pair side unknown; its rows still replay.
  if (scorecard.kind === 'unreadable')
    yield unreadable(join(runDir, 'scorecard.json'), scorecard.error)
  const member: KisPairMember =
    scorecard.kind === 'read'
      ? memberOf(label, scorecard.markers)
      : { cohort: label.replace(TWIN_SUFFIX, ''), role: PAIR_ROLES.unknown }
  try {
    using db = new DatabaseSync(path, { readOnly: true })
    // One read transaction: a live run's settlements never outrun the snapshots they join to.
    db.exec('BEGIN')
    const targets: SettlementTargets = new Map()
    yield* streamSnapshotRows(db, path, member, targets)
    yield* streamSettlements(db, path, targets)
  } catch (err) {
    if (codeOf(err) !== 'ERR_SQLITE_ERROR') throw err
    yield unreadable(path, err)
  }
}

function* streamSnapshotRows(
  db: DatabaseSync,
  source: string,
  member: KisPairMember,
  targets: SettlementTargets,
): Generator<KisReplayEvent> {
  if (!hasTable(db, 'kernel_input_snapshots')) {
    yield noSnapshots(source, 'no kernel_input_snapshots table')
    return
  }
  const exchangesOf = sqliteKisExchangeResolvers(db)
  const rows = db.prepare(
    'SELECT id, run_id, oracle, outcome, snapshot_json FROM kernel_input_snapshots ORDER BY run_id, attempt_index, id',
  )
  let seen = false
  for (const row of rows.iterate()) {
    seen = true
    const runId = String(row.run_id)
    const rowId: KisSnapshotRowId = { source, runId, id: String(row.id) }
    const read: KisReadResult =
      typeof row.snapshot_json === 'string'
        ? readKernelInputSnapshot(row.snapshot_json, exchangesOf(runId))
        : { ok: false, reason: 'malformed_json' }
    const columns: RowColumns = { kind: 'recorded', oracle: row.oracle, outcome: row.outcome }
    const evaluation = evaluateRow(rowId, read, columns)
    if (evaluation.kind === 'evaluated') targets.set(rowId.id, evaluation.before.kind)
    if (evaluation.kind === 'non_kernel_custody') targets.set(rowId.id, evaluation.kind)
    yield { kind: 'capsule', member, evaluation }
  }
  if (!seen) yield noSnapshots(source, 'kernel_input_snapshots is empty')
}

const PRE_KERNEL_STAGES: Readonly<Record<PreKernelStage, true>> = {
  oracle_unroutable: true,
  seam_fact_log_absent: true,
}
const UNCAPTURED_REASONS: Readonly<Record<KisUncapturedReason, true>> = {
  no_decisive_probe: true,
  no_snapshot_for_probe: true,
  storage_ceiling_clipped: true,
  snapshot_verdict_mismatch: true,
}

const isLinkage = (l: unknown): l is VerifyResultLinkage =>
  isRec(l) &&
  ((l.kind === 'linked' && isText(l.kisId)) ||
    (l.kind === 'pre_kernel_reject' && Object.hasOwn(PRE_KERNEL_STAGES, String(l.stage))) ||
    (l.kind === 'uncaptured' && Object.hasOwn(UNCAPTURED_REASONS, String(l.reason))))

/** How one recorded linkage joins to this replay; a malformed or self-contradicting record backs nothing. */
function settlementStatusOf(raw: unknown, targets: SettlementTargets): KisSettlementStatus {
  let detail: unknown
  try {
    detail = JSON.parse(String(raw))
  } catch (err) {
    if (err instanceof SyntaxError) return 'unreplayable'
    throw err
  }
  if (!isRec(detail) || !isLinkage(detail.linkage)) return 'unreplayable'
  const { verified, outcome, linkage } = detail
  // Either field claiming a confirmation trips the firewall, so a record that contradicts itself cannot slip past it.
  const confirmed = verified === true || outcome === 'confirmed'
  if (linkage.kind === 'pre_kernel_reject' && confirmed) return 'firewall_violation'
  if (typeof verified !== 'boolean' || outcome !== (verified ? 'confirmed' : 'rejected'))
    return 'unreplayable'
  switch (linkage.kind) {
    case 'pre_kernel_reject':
      return 'pre_kernel_reject'
    case 'linked': {
      // A sink may downgrade a confirmed capsule to a rejection; a confirmation needs a confirmed capsule.
      const target = targets.get(linkage.kisId)
      if (target === undefined || (confirmed && target !== 'confirmed')) return 'unreplayable'
      return target === 'non_kernel_custody' ? target : 'linked'
    }
    case 'uncaptured':
      return 'unreplayable'
    default:
      return assertNever(linkage, 'VerifyResultLinkage')
  }
}

function* streamSettlements(
  db: DatabaseSync,
  source: string,
  targets: SettlementTargets,
): Generator<KisReplayEvent> {
  if (!hasTable(db, 'events')) return
  const settlements = Number(
    db.prepare('SELECT COUNT(*) AS n FROM events WHERE kind = ?').get(VERIFY_RESULT)?.n,
  )
  const records = db.prepare('SELECT detail FROM events WHERE kind = ? ORDER BY id')
  let linkages = 0
  for (const row of records.iterate(VERIFY_RESULT_LINKAGE)) {
    ++linkages
    const status = settlementStatusOf(row.detail, targets)
    yield { kind: 'settlements', source, status, count: 1 }
  }
  // A DB with no linkage at all predates it; otherwise every settlement carries exactly one record.
  const count = Math.abs(settlements - linkages)
  if (count > 0) {
    const status = linkages === 0 ? 'pre_linkage' : 'unreplayable'
    yield { kind: 'settlements', source, status, count }
  }
}

// ---- JSONL ---------------------------------------------------------------------------------------------------------

/** What one JSONL source has already streamed. */
interface JsonlState {
  readonly seen: Set<string>
  /** Content-addressed bodies by run. A row resolves bodies from its own line or an earlier one, never a later one. */
  readonly bodies: Map<string, Map<string, string>>
}

async function* streamJsonl(path: string): AsyncGenerator<KisReplayEvent> {
  let files: readonly string[]
  try {
    files = cassetteFiles(path)
  } catch (err) {
    if (!(err instanceof ProofGtCassetteError)) throw err
    yield unreadable(path, err)
    return
  }
  const state: JsonlState = { seen: new Set(), bodies: new Map() }
  if (files.length === 0) yield noSnapshots(path, 'no .jsonl / .json file')
  for (const file of files) {
    let seen = false
    try {
      for await (const { bytes, where } of streamProofGtCassetteRecords(file)) {
        seen = true
        yield jsonlEvent(Buffer.from(bytes).toString('utf8'), file, where, state)
      }
    } catch (err) {
      // A truncated gzip replays its complete prefix, then reports the loss.
      if (!(err instanceof ProofGtCassetteError)) throw err
      yield unreadable(file, err)
      continue
    }
    if (!seen) yield noSnapshots(file, 'no records')
  }
}

function jsonlEvent(
  text: string,
  source: string,
  where: string,
  state: JsonlState,
): KisReplayEvent {
  const refused = (
    reason: KisIntegrityReason,
    member: KisPairMember | null = null,
    rowId: KisSnapshotRowId = { source, runId: null, id: where },
  ): KisReplayEvent => ({
    kind: 'capsule',
    member,
    evaluation: { kind: 'integrity_rejected', rowId, reason },
  })
  let v: unknown
  try {
    v = JSON.parse(text)
  } catch (err) {
    if (err instanceof SyntaxError) return refused('malformed_json')
    throw err
  }
  const row = jsonlRowOf(v, where, state)
  if (row === null) return refused('malformed_row')
  const rowId: KisSnapshotRowId = { source, runId: row.runId, id: row.id }
  const key = JSON.stringify([row.member.cohort, row.runId, row.id])
  if (state.seen.has(key)) return refused('duplicate_row', row.member, rowId)
  state.seen.add(key)
  const evaluation = evaluateRow(rowId, row.read(), row.columns)
  return { kind: 'capsule', member: row.member, evaluation }
}

interface JsonlRow {
  readonly member: KisPairMember
  readonly runId: string | null
  readonly id: string
  readonly columns: RowColumns
  readonly read: () => KisReadResult
}

/** One decoded record as its row; `null`: neither known schema, or a malformed one. */
function jsonlRowOf(v: unknown, where: string, state: JsonlState): JsonlRow | null {
  if (!isRec(v)) return null
  if (v.schema === PROOF_GT_CASSETTE_SCHEMA) return cassetteRowOf(v, where)
  if (v.schema !== KIS_REPLAY_ROW_SCHEMA) return null
  const { app, runId, id, oracle, outcome, snapshot, kisExchanges = {} } = v
  if (!isText(app) || !isText(runId) || !isText(id) || !isText(oracle) || !isText(outcome))
    return null
  if ((!isRec(snapshot) && typeof snapshot !== 'string') || !isRec(kisExchanges)) return null
  const run = JSON.stringify([app, runId])
  const bodies = state.bodies.get(run) ?? new Map<string, string>()
  state.bodies.set(run, bodies)
  for (const [sha256, body] of Object.entries(kisExchanges)) {
    if (typeof body !== 'string') return null
    bodies.set(sha256, body)
  }
  const json = typeof snapshot === 'string' ? snapshot : JSON.stringify(snapshot)
  return {
    member: memberOf(app, {}),
    runId,
    id,
    columns: { kind: 'recorded', oracle, outcome },
    read: () => readKernelInputSnapshot(json, sha256 => bodies.get(sha256) ?? null),
  }
}

function cassetteRowOf(v: Record<string, unknown>, where: string): JsonlRow | null {
  try {
    const c = parseProofGtCassette(v, where)
    return {
      member: { cohort: c.app, role: c.isDecoy ? PAIR_ROLES.cleanTwin : PAIR_ROLES.target },
      runId: null,
      id: c.caseId,
      columns: { kind: 'none' },
      read: () => readCassetteSnapshot(c.snapshot),
    }
  } catch (err) {
    if (err instanceof ProofGtCassetteError) return null
    throw err
  }
}

// ---- outcome -------------------------------------------------------------------------------------------------------

export type KisDrift = 'none' | 'flip' | 'regression' | 'veto_shift'

/** How the current kernel's verdict on one capsule differs from the recorded one. */
export function kisDriftOf(before: KernelVerdictSummary, after: KernelVerdictSummary): KisDrift {
  if (before.kind === 'confirmed') return after.kind === 'confirmed' ? 'none' : 'regression'
  if (after.kind === 'confirmed') return 'flip'
  return before.rejectCode === after.rejectCode ? 'none' : 'veto_shift'
}

const emptyTotals = () => ({
  snapshots: 0,
  replayed: 0,
  beforeConfirmed: 0,
  afterConfirmed: 0,
  flips: 0,
  regressions: 0,
  vetoShifts: 0,
  hostGap: 0,
  kernelDirect: 0,
  capsuleLost: 0,
  unsupportedOracle: 0,
  integrityRejected: 0,
  /** Evaluated rows whose side of the pair is unknown: a false positive among them would go unseen. */
  ambiguousRole: 0,
  /** The denominator of `cleanTwinFPs`. */
  cleanTwinSnapshotsEvaluated: 0,
  cleanTwinFPs: 0,
  linkedSettlements: 0,
  preKernelRejects: 0,
  nonKernelSettlements: 0,
  unreplayableSettlements: 0,
  preLinkageSettlements: 0,
  firewallViolations: 0,
  unreadableInputs: 0,
  inputsWithoutSnapshots: 0,
})
export type KisReplayTotals = Readonly<ReturnType<typeof emptyTotals>>
type Totals = ReturnType<typeof emptyTotals>

/** One app with its clean twin, and the clean-twin false positives over its own evaluated twins. */
export interface KisReplayCohort {
  readonly cohort: string
  readonly cleanTwinSnapshotsEvaluated: number
  readonly cleanTwinFPs: number
}

/** Why a replay that did evaluate rows cannot certify its clean-twin false-positive count. */
export type KisReplayGap =
  | 'cohort_without_clean_twin'
  | 'ambiguous_pair_roles'
  | 'unreadable_inputs'
  | 'inputs_without_snapshots'
  | 'integrity_rejected'
  | 'unsupported_oracle'
  | 'unreplayable_settlements'
  | 'pre_linkage_settlements'

export interface KisReplayReport {
  readonly totals: KisReplayTotals
  readonly cohorts: readonly KisReplayCohort[]
  readonly gaps: readonly KisReplayGap[]
}

/**
 * Whether the corpus was fully replayed, worst failure first. Only `complete` certifies `totals.cleanTwinFPs`; it says
 * nothing of the count itself, nor of flips and regressions, which the caller gates on.
 */
export type KisReplayOutcome =
  | { readonly kind: 'firewall_violation'; readonly report: KisReplayReport }
  | { readonly kind: 'capsule_lost'; readonly report: KisReplayReport }
  /** No row was re-evaluated, whatever else was read. */
  | { readonly kind: 'empty'; readonly report: KisReplayReport }
  | { readonly kind: 'incomplete'; readonly report: KisReplayReport }
  | { readonly kind: 'complete'; readonly report: KisReplayReport }

type Cohorts = Map<string, { cleanTwinSnapshotsEvaluated: number; cleanTwinFPs: number }>

function tallyEvaluated(
  t: Totals,
  cohorts: Cohorts,
  member: KisPairMember | null,
  e: Extract<KisCapsuleEvaluation, { kind: 'evaluated' }>,
): void {
  const confirms = e.after.kind === 'confirmed'
  t.replayed++
  if (e.before.kind === 'confirmed') t.beforeConfirmed++
  if (confirms) t.afterConfirmed++
  const drift = kisDriftOf(e.before, e.after)
  switch (drift) {
    case 'none':
      break
    case 'flip':
      t.flips++
      break
    case 'regression':
      t.regressions++
      break
    case 'veto_shift':
      t.vetoShifts++
      break
    default:
      assertNever(drift, 'KisDrift')
  }
  if (member === null || member.role === PAIR_ROLES.unknown) t.ambiguousRole++
  const cohort = member === null ? undefined : cohorts.get(member.cohort)
  if (cohort === undefined || member?.role !== PAIR_ROLES.cleanTwin) return
  for (const c of [t, cohort]) {
    c.cleanTwinSnapshotsEvaluated++
    if (confirms) c.cleanTwinFPs++
  }
}

function tallyCapsule(
  t: Totals,
  cohorts: Cohorts,
  { member, evaluation: e }: Extract<KisReplayEvent, { kind: 'capsule' }>,
): void {
  t.snapshots++
  if (member !== null && !cohorts.has(member.cohort))
    cohorts.set(member.cohort, { cleanTwinSnapshotsEvaluated: 0, cleanTwinFPs: 0 })
  switch (e.kind) {
    case 'evaluated':
      tallyEvaluated(t, cohorts, member, e)
      return
    case 'non_kernel_custody':
      t[e.custody === 'host_gap' ? 'hostGap' : 'kernelDirect']++
      return
    case 'capsule_lost':
      t.capsuleLost++
      return
    case 'unsupported_oracle':
      t.unsupportedOracle++
      return
    case 'integrity_rejected':
      t.integrityRejected++
      return
    default:
      assertNever(e, 'KisCapsuleEvaluation')
  }
}

const SETTLEMENT_TOTAL = {
  linked: 'linkedSettlements',
  pre_kernel_reject: 'preKernelRejects',
  non_kernel_custody: 'nonKernelSettlements',
  unreplayable: 'unreplayableSettlements',
  pre_linkage: 'preLinkageSettlements',
  firewall_violation: 'firewallViolations',
} as const satisfies Record<KisSettlementStatus, keyof Totals>

function outcomeOf(t: KisReplayTotals, byCohort: Cohorts): KisReplayOutcome {
  const cohorts = [...byCohort].map(([cohort, c]) => ({ cohort, ...c }))
  cohorts.sort((a, b) => a.cohort.localeCompare(b.cohort))
  const gapIf: Readonly<Record<KisReplayGap, boolean>> = {
    // One cohort's twins never stand in for another's.
    cohort_without_clean_twin: cohorts.some(c => c.cleanTwinSnapshotsEvaluated === 0),
    ambiguous_pair_roles: t.ambiguousRole > 0,
    unreadable_inputs: t.unreadableInputs > 0,
    inputs_without_snapshots: t.inputsWithoutSnapshots > 0,
    integrity_rejected: t.integrityRejected > 0,
    unsupported_oracle: t.unsupportedOracle > 0,
    unreplayable_settlements: t.unreplayableSettlements > 0,
    pre_linkage_settlements: t.preLinkageSettlements > 0,
  }
  const gaps = (Object.keys(gapIf) as KisReplayGap[]).filter(gap => gapIf[gap])
  const report: KisReplayReport = { totals: t, cohorts, gaps }
  if (t.firewallViolations > 0) return { kind: 'firewall_violation', report }
  if (t.capsuleLost > 0) return { kind: 'capsule_lost', report }
  if (t.replayed === 0) return { kind: 'empty', report }
  return { kind: gaps.length > 0 ? 'incomplete' : 'complete', report }
}

/** Replay `sources` in one pass; `onEvent` sees every event as it streams, and only counts are retained. */
export async function replayKisCorpus(
  sources: Iterable<KisReplaySource>,
  onEvent: (event: KisReplayEvent) => void,
): Promise<KisReplayOutcome> {
  const t = emptyTotals()
  const cohorts: Cohorts = new Map()
  for await (const event of streamKisCorpus(sources)) {
    switch (event.kind) {
      case 'capsule':
        tallyCapsule(t, cohorts, event)
        break
      case 'settlements':
        t[SETTLEMENT_TOTAL[event.status]] += event.count
        break
      case 'input_gap':
        t[event.reason === 'unreadable' ? 'unreadableInputs' : 'inputsWithoutSnapshots']++
        break
      default:
        assertNever(event, 'KisReplayEvent')
    }
    onEvent(event)
  }
  return outcomeOf(t, cohorts)
}
