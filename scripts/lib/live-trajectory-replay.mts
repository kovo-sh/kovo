/**
 * `$0 / <5s` offline live-trajectory replay core (`scripts/replay-live-flash-trajectory.mts`).
 *
 * Replays the persisted Kernel-Input Snapshots (KIS) of recorded live runs through THIS worktree's production code:
 *   - Tier 1: the single KIS reader (`readKernelInputSnapshot`) + the pure kernel replay (`evaluateSnapshot`), exactly
 *     as `check-kis-flips.mts` does: confirmations + a reject-code histogram per app.
 *   - Tier 2: every replayed capsule, re-stamped with the CURRENT kernel outcome / reject code, goes through the
 *     production pre-close wire selector (`selectWireLeads`, uncapped; the default `TIER2_JUDGED_BUDGET.maxCalls`
 *     bounds only the Judged pass):
 *     recorded rows carry no finding receipts, so every kernel-confirmed capsule stands in for a committed finding on
 *     its operation (a live close trusts only the finding ledger). The selector reads
 *     only sealed KIS capsule facts, so the report names `tier2WitnessSource: 'kis_facts'`.
 *   - Optional Tier 2 judge: admitted leads go through the production `runTier2JudgedPass` (case file from the
 *     replayed capsule, citations resolved at `--repo`'s pinned `HEAD`) with a `$0` in-process stub attorney that
 *     cites the operator's `--judge-citations` lines (the host-gate ceiling; no model opinion involved).
 * Zero duplicate kernel / admission logic: this module only loads recorded rows and tallies production outcomes.
 *
 * Inputs (fail closed, never fabricated): `kovo.sqlite` files under `--run-dir` (`kernel_input_snapshots` +
 * `kis_exchanges` bodies), and `--input` JSONL (`.jsonl` / `.jsonl.gz`, a file or a directory of them) whose lines
 * are `kovo.kis-replay-row/v1` rows or `proof_gt_cassette_v1` cassettes. Every unreadable / truncated / malformed row
 * counts in `unreadableSnapshots` (by reason) and every unreadable input file lands in `inputErrors`.
 */
import { UNRECORDED_REVIEW } from '../../src/server/observability/post-loop-review.ts'
import { SCRIPTED_SPAN_CLAIMS } from './scripted-span-claims.mts'
import { NO_SOURCE_FACTS } from '../../tests/fixtures/c111-open-by-design/no-source-facts.ts'
import { lstatSync, readdirSync, readFileSync } from 'node:fs'
import { join, relative, resolve, sep } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { constants as zlibConstants, gunzipSync } from 'node:zlib'
import type { VerificationLead } from '../../src/lead.ts'
import { splitLeadOperationKey } from '../../src/server/core/url/lead-operation-key.ts'
import type { StoredVerificationLead } from '../../src/server/storage/repos/verification-leads.ts'
import { LEXICAL_SPAN_LIVENESS } from '../../src/server/verify/policy-corroboration/lexical-liveness.ts'
import {
  runTier2JudgedPass,
  type AttorneyPort,
} from '../../src/server/verify/policy-corroboration/attorney-runner.ts'
import type {
  PinnedRepo,
  SpanCitation,
} from '../../src/server/verify/policy-corroboration/span-attestor.ts'
import { CITATION_ROLES } from '../../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import { evaluateSnapshot } from '../../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  confirmedProbeOfCapsule,
  selectWireLeads,
  type SealedKisRow,
} from '../../src/server/verify/leads/lead-admission.ts'
import {
  kisOracleIdentityOf,
  readKernelInputSnapshot,
  type KernelInputSnapshotV1,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  KIS_INLINE_ONLY,
  sqliteKisExchangeResolvers,
  type KisExchangeResolver,
} from '../../src/server/verify/replay/kis-v3-store-codec.ts'
import { runDirOf, SQLITE_NAME } from '../bench-trajectory-digest.mts'
import { parseProofGtCassette, PROOF_GT_CASSETTE_SCHEMA } from './proof-gt-cassette.mts'
import { NO_RUN_AUTHORITY } from '../../src/server/verify/policy-corroboration/state-pollution.ts'

export const LIVE_TRAJECTORY_REPLAY_SCHEMA = 'kovo.live-trajectory-replay/v1'
const KIS_REPLAY_ROW_SCHEMA = 'kovo.kis-replay-row/v1'
/** App label of an input line too malformed to name its own app. */
const UNATTRIBUTED_APP = '(unattributed)'

// ------------------------------------------------------------------------------------------------
// Recorded inputs
// ------------------------------------------------------------------------------------------------

/** One recorded prove attempt (a persisted KIS row) as the replay reads it. */
type RecordedKisRow =
  | {
      readonly kind: 'capsule'
      readonly rowId: string
      /** The row's own `oracle` / `outcome` columns (cross-checked against the capsule), `null` when none exist. */
      readonly columns: { readonly oracle: string; readonly outcome: string } | null
      readonly snapshotJson: string
    }
  | { readonly kind: 'unreadable'; readonly rowId: string; readonly reason: string }

/** One recorded run: its KIS rows in attempt order + the run-scoped content-addressed body resolver. */
interface RecordedRun {
  readonly app: string
  readonly runId: string
  readonly rows: readonly RecordedKisRow[]
  readonly readKisExchange: KisExchangeResolver
  /** Legacy fingerprint-less RBAC capsules: the run's broker attestation restores the principal on replay. */
  readonly brokerCredential: ((exchangeId: string) => string | null) | null
}

interface InputError {
  readonly path: string
  readonly reason: string
}

/** A loaded input batch. SQLite batches stay bound to their open DB, so they are consumed inside `withRuns`. */
interface RunBatch {
  readonly source: string
  readonly runs: readonly RecordedRun[]
  readonly errors: readonly InputError[]
}

const errorText = (err: unknown): string => (err instanceof Error ? err.message : String(err))
const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

function* filesNamed(root: string, accept: (name: string) => boolean): Generator<string> {
  const pending = [root]
  while (pending.length > 0) {
    const dir = pending.pop()!
    const entries = readdirSync(dir, { withFileTypes: true }).sort((a, b) =>
      a.name.localeCompare(b.name),
    )
    for (const entry of entries) {
      if (entry.isDirectory()) pending.push(join(dir, entry.name))
      else if (entry.isFile() && accept(entry.name)) yield join(dir, entry.name)
    }
  }
}

const hasTable = (db: DatabaseSync, table: string): boolean =>
  db.prepare("SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?").get(table) !==
  undefined

function brokerCredentials(
  db: DatabaseSync,
): ((runId: string, exchangeId: string) => string | null) | null {
  if (!hasTable(db, 'broker_exchanges')) return null
  const col = db.prepare("SELECT 1 FROM pragma_table_info('broker_exchanges') WHERE name = ?")
  if (col.get('credential_fingerprint') === undefined) return null
  const lookup = db.prepare(
    'SELECT credential_fingerprint AS fp FROM broker_exchanges WHERE id = ? AND run_id = ?',
  )
  return (runId, id) => {
    const fp = lookup.get(id, runId)?.fp
    return typeof fp === 'string' ? fp : null
  }
}

/** App label of a run DB: its run directory relative to the `--run-dir` root (POSIX separators). */
function appLabelOf(dbPath: string, root: string): string {
  const runDir = runDirOf(dbPath)
  const rel = relative(root, runDir).split(sep).join('/')
  return rel || runDir.split(sep).at(-1) || runDir
}

/** Group rows into runs (first-seen order), each keeping its rows in recorded order. */
function groupRuns(
  rows: Iterable<{ app: string; runId: string; row: RecordedKisRow }>,
  resolverOf: (app: string, runId: string) => KisExchangeResolver,
  credentialOf: ((runId: string, exchangeId: string) => string | null) | null,
): RecordedRun[] {
  const runs = new Map<string, { app: string; runId: string; rows: RecordedKisRow[] }>()
  for (const { app, runId, row } of rows) {
    const key = `${app}\n${runId}`
    let run = runs.get(key)
    if (!run) runs.set(key, (run = { app, runId, rows: [] }))
    run.rows.push(row)
  }
  return [...runs.values()].map(r => ({
    ...r,
    readKisExchange: resolverOf(r.app, r.runId),
    brokerCredential: credentialOf ? id => credentialOf(r.runId, id) : null,
  }))
}

/**
 * Every `kovo.sqlite` under `root` (sorted), each opened read-only and handed to `consume` while its DB is open.
 * A file that is not a readable SQLite DB, or that has no `kernel_input_snapshots` table, is an input error.
 */
async function withRunDirBatches(
  root: string,
  consume: (batch: RunBatch) => Promise<void>,
): Promise<void> {
  const abs = resolve(root)
  if (!lstatSync(abs, { throwIfNoEntry: false })?.isDirectory())
    throw new Error(`--run-dir ${root}: not a directory`)
  for (const path of filesNamed(abs, name => name === SQLITE_NAME)) {
    let db: DatabaseSync | null = null
    let batch: RunBatch
    try {
      db = new DatabaseSync(path, { readOnly: true })
      batch = sqliteBatch(db, path, abs)
    } catch (err) {
      db?.close()
      await consume({
        source: path,
        runs: [],
        errors: [{ path, reason: `unreadable_sqlite: ${errorText(err)}` }],
      })
      continue
    }
    try {
      await consume(batch)
    } finally {
      db.close()
    }
  }
}

function sqliteBatch(db: DatabaseSync, path: string, root: string): RunBatch {
  if (!hasTable(db, 'kernel_input_snapshots'))
    return { source: path, runs: [], errors: [{ path, reason: 'no_kernel_input_snapshots_table' }] }
  const app = appLabelOf(path, root)
  const exchangesOf = sqliteKisExchangeResolvers(db)
  const stmt = db.prepare(
    'SELECT id, run_id, oracle, outcome, snapshot_json FROM kernel_input_snapshots ORDER BY run_id, attempt_index, id',
  )
  const rows = stmt.all().map(r => {
    const rowId = String(r.id)
    const row: RecordedKisRow =
      typeof r.snapshot_json === 'string'
        ? {
            kind: 'capsule',
            rowId,
            columns: { oracle: String(r.oracle), outcome: String(r.outcome) },
            snapshotJson: r.snapshot_json,
          }
        : { kind: 'unreadable', rowId, reason: 'snapshot_json_not_text' }
    return { app, runId: String(r.run_id), row }
  })
  return {
    source: path,
    runs: groupRuns(rows, (_app, runId) => exchangesOf(runId), brokerCredentials(db)),
    errors: [],
  }
}

/** Decode one `.jsonl` / `.jsonl.gz` file; a truncated gzip keeps its complete prefix and is reported. */
function jsonlText(path: string, errors: InputError[]): string {
  const raw = readFileSync(path)
  if (!path.endsWith('.gz')) return raw.toString('utf8')
  try {
    return gunzipSync(raw).toString('utf8')
  } catch (err) {
    try {
      const prefix = gunzipSync(raw, { finishFlush: zlibConstants.Z_SYNC_FLUSH }).toString('utf8')
      errors.push({ path, reason: `truncated_gzip: ${errorText(err)}` })
      return prefix
    } catch (inner) {
      errors.push({ path, reason: `unreadable_gzip: ${errorText(inner)}` })
      return ''
    }
  }
}

const isJsonl = (name: string): boolean => name.endsWith('.jsonl') || name.endsWith('.jsonl.gz')

/** One decoded JSONL line -> its recorded row (a malformed line is an `unreadable` row, never dropped). */
function jsonlRow(
  line: string,
  where: string,
  exchanges: Map<string, Map<string, string>>,
): { app: string; runId: string; row: RecordedKisRow } {
  let v: unknown
  try {
    v = JSON.parse(line)
  } catch {
    const row: RecordedKisRow = { kind: 'unreadable', rowId: where, reason: 'malformed_jsonl_line' }
    return { app: UNATTRIBUTED_APP, runId: UNATTRIBUTED_APP, row }
  }
  const app = isRecord(v) && typeof v.app === 'string' && v.app.trim() ? v.app : UNATTRIBUTED_APP
  const runOf = isRecord(v) && typeof v.runId === 'string' && v.runId ? v.runId : UNATTRIBUTED_APP
  const bad = (reason: string) => ({
    app,
    runId: runOf,
    row: { kind: 'unreadable' as const, rowId: where, reason },
  })
  if (!isRecord(v)) return bad('jsonl_line_not_object')
  if (v.schema === PROOF_GT_CASSETTE_SCHEMA) {
    try {
      const c = parseProofGtCassette(v, where)
      const row: RecordedKisRow = {
        kind: 'capsule',
        rowId: c.caseId,
        columns: null,
        snapshotJson: JSON.stringify(c.snapshot),
      }
      return { app: c.app, runId: PROOF_GT_CASSETTE_SCHEMA, row }
    } catch (err) {
      return bad(`malformed_cassette: ${errorText(err)}`)
    }
  }
  if (v.schema !== KIS_REPLAY_ROW_SCHEMA) return bad('unknown_row_schema')
  const { runId, id, oracle, outcome, snapshot, kisExchanges } = v
  if (typeof runId !== 'string' || !runId || typeof id !== 'string' || !id)
    return bad('row_identity_missing')
  if (typeof oracle !== 'string' || typeof outcome !== 'string') return bad('row_columns_missing')
  if (snapshot === undefined || snapshot === null) return bad('snapshot_missing')
  if (kisExchanges !== undefined) {
    if (!isRecord(kisExchanges)) return bad('kis_exchanges_not_object')
    const bodies = exchanges.get(`${app}\n${runId}`) ?? new Map<string, string>()
    for (const [sha, body] of Object.entries(kisExchanges)) {
      if (typeof body !== 'string') return bad('kis_exchange_body_not_text')
      bodies.set(sha, body)
    }
    exchanges.set(`${app}\n${runId}`, bodies)
  }
  const snapshotJson = typeof snapshot === 'string' ? snapshot : JSON.stringify(snapshot)
  return {
    app,
    runId,
    row: { kind: 'capsule', rowId: id, columns: { oracle, outcome }, snapshotJson },
  }
}

/** Every row of a JSONL input (a file, or a directory of `.jsonl` / `.jsonl.gz` files, recursively, sorted). */
function loadJsonlBatch(input: string): RunBatch {
  const abs = resolve(input)
  const st = lstatSync(abs, { throwIfNoEntry: false })
  if (!st) throw new Error(`--input ${input}: no such file or directory`)
  const files = st.isDirectory() ? [...filesNamed(abs, isJsonl)] : [abs]
  const errors: InputError[] = []
  const exchanges = new Map<string, Map<string, string>>()
  const rows: { app: string; runId: string; row: RecordedKisRow }[] = []
  for (const file of files) {
    const lines = jsonlText(file, errors).split('\n')
    lines.forEach((line, i) => {
      if (line.trim()) rows.push(jsonlRow(line, `${file}:${i + 1}`, exchanges))
    })
  }
  const resolverOf = (app: string, runId: string): KisExchangeResolver => {
    const bodies = exchanges.get(`${app}\n${runId}`)
    return bodies ? sha => bodies.get(sha) ?? null : KIS_INLINE_ONLY
  }
  return { source: abs, runs: groupRuns(rows, resolverOf, null), errors }
}

// ------------------------------------------------------------------------------------------------
// Replay
// ------------------------------------------------------------------------------------------------

/** The optional Tier 2 judge over admitted leads (`none` keeps the replay pure and `$0`). */
export type JudgeConfig =
  | { readonly mode: 'none' }
  | { readonly mode: 'stub'; readonly attorney: AttorneyPort; readonly repo: PinnedRepo }

/**
 * The `$0` stub attorney: always argues a steelman first, then submits `EXPLICIT_RESTRICTION_VIOLATED` citing exactly
 * `citations`. The host gate still resolves every citation at the pinned intake commit, so a stub `judged` count is the
 * ceiling of the Tier 2 host gate over the admitted leads (no model opinion involved).
 */
export function stubAttorney(citations: readonly SpanCitation[]): AttorneyPort {
  return {
    spanClaims: SCRIPTED_SPAN_CLAIMS,
    argue: async () => ({
      kind: 'submitted',
      args: {
        violationCase: 'Offline replay stub: the cited source may restrict this access.',
        steelmanDefense:
          'Offline replay stub: the observed access may be intended by the cited source.',
        platformGlobalAuthority: 'none',
        executedBranchData: 'tenant_private_or_state_change',
        executedBranchPolicy: 'restricted_or_bypassed',
        restrictionBasis: 'same_entity_read_restricted',
        requirementBasis: 'executable_production_code',
        label: 'EXPLICIT_RESTRICTION_VIOLATED',
        // Each line is cited for both sides: the stub argues a misapplied check.
        citations: citations.flatMap(c => CITATION_ROLES.map(role => ({ ...c, role }))),
      },
    }),
  }
}

interface CodeCount {
  readonly code: string
  readonly count: number
}

export interface ReplayMetrics {
  readonly app: string
  runs: number
  provesTotal: number
  tier1Confirmed: number
  tier1Rejected: number
  /** Readable capsules whose oracle has no offline hydrator (`evaluateSnapshot` -> `null`): neither verdict. */
  unsupportedSnapshots: number
  unreadableSnapshots: number
  unreadableReasons: Record<string, number>
  topRejects: CodeCount[]
  /** Kernel-rejected capsules handed to the wire selector. */
  tier2Tapped: number
  tier2Evaluated: number
  tier2Admitted: number
  tier2Refuted: number
  tier2AdmittedByReason: Record<string, number>
  tier2DropReasons: Record<string, number>
  tier2JudgedConfirmed: number
  tier2JudgedRejected: number
  tier2JudgeOutcomes: Record<string, number>
  tier1ConfirmedIds: string[]
  tier2AdmittedIds: string[]
}

export interface ReplayReport {
  readonly schema: typeof LIVE_TRAJECTORY_REPLAY_SCHEMA
  readonly judgeMode: JudgeConfig['mode']
  readonly tier2WitnessSource: 'kis_facts'
  readonly inputs: readonly string[]
  readonly inputErrors: readonly InputError[]
  readonly apps: readonly ReplayMetrics[]
  readonly overall: ReplayMetrics
  readonly wallMs: number
}

const bump = (m: Record<string, number>, k: string, n = 1): void => {
  m[k] = (m[k] ?? 0) + n
}
const sortedHistogram = (m: Record<string, number>): Record<string, number> =>
  Object.fromEntries(Object.entries(m).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])))

export function emptyMetrics(app: string): ReplayMetrics {
  return {
    app,
    runs: 0,
    provesTotal: 0,
    tier1Confirmed: 0,
    tier1Rejected: 0,
    unsupportedSnapshots: 0,
    unreadableSnapshots: 0,
    unreadableReasons: {},
    topRejects: [],
    tier2Tapped: 0,
    tier2Evaluated: 0,
    tier2Admitted: 0,
    tier2Refuted: 0,
    tier2AdmittedByReason: {},
    tier2DropReasons: {},
    tier2JudgedConfirmed: 0,
    tier2JudgedRejected: 0,
    tier2JudgeOutcomes: {},
    tier1ConfirmedIds: [],
    tier2AdmittedIds: [],
  }
}

/** The production `verification_leads` projection the judged pass reads (method / template split + cited ids). */
function storedLeadOf(runId: string, lead: VerificationLead): StoredVerificationLead {
  const { method, path } = splitLeadOperationKey(lead.operationKey)
  return {
    id: lead.leadId,
    runId,
    origin: lead.origin,
    method: method || '*',
    pathTemplate: path,
    operationKey: lead.operationKey,
    vulnClass: lead.family,
    oracle: lead.oracle,
    rejectCode: lead.reasonCode,
    admitClass: lead.admitClass,
    missingFact: lead.missingFact,
    witnessKind: lead.witnesses.map(w => w.kind).join(','),
    kisSnapshotId: lead.kisSnapshotId,
    exchangeIds: [
      ...new Set([lead.probeExchangeId, ...lead.witnesses.flatMap(w => w.exchangeIds)]),
    ],
    evidence: { leadId: lead.leadId },
    attemptCount: 1,
    supersededByFindingId: null,
    operatorDisposition: 'open',
    operatorNote: null,
    createdAt: 0,
    updatedAt: 0,
  }
}

/** Run one recorded run's Tier 2 judged pass through the production `runTier2JudgedPass` (replayed capsules). */
async function judgeRun(
  run: RecordedRun,
  judge: Exclude<JudgeConfig, { mode: 'none' }>,
  leads: readonly VerificationLead[],
  snapshots: ReadonlyMap<string, KernelInputSnapshotV1>,
  m: ReplayMetrics,
): Promise<void> {
  const summary = await runTier2JudgedPass({
    timeline: UNRECORDED_REVIEW,
    onAbstain: () => undefined,
    source: NO_SOURCE_FACTS,
    repo: judge.repo,
    leads: leads.map(l => storedLeadOf(run.runId, l)),
    snapshotOf: (_lead, witness) =>
      witness.kind === 'sealed' ? (snapshots.get(witness.kisSnapshotId) ?? null) : null,
    observedDenialsOf: () => [], // replayed capsules carry no run broker exchanges
    record: () => undefined, // replay is read-only: the summary carries every judged count
    attorney: judge.attorney,
    liveness: LEXICAL_SPAN_LIVENESS,
    random: { kind: 'seeded', seed: 0 },
    secrets: [],
    authority: NO_RUN_AUTHORITY,
    effects: { runId: run.runId, port: { kind: 'wire_only' } }, // recorded runs carry no sensor facts
    lanes: leads.length,
    signal: new AbortController().signal,
  })
  m.tier2JudgedConfirmed += summary.judged
  m.tier2JudgedRejected += summary.leads - summary.judged
  for (const [k, n] of Object.entries(summary.outcomes)) bump(m.tier2JudgeOutcomes, k, n)
}

/** Replay one recorded run: Tier 1 kernel per row, then the run's Tier 2 pre-close wire selector (-> judge). */
async function replayRun(run: RecordedRun, judge: JudgeConfig, m: ReplayMetrics): Promise<void> {
  m.runs++
  const rejects: Record<string, number> = Object.fromEntries(
    m.topRejects.map(r => [r.code, r.count]),
  )
  const snapshots = new Map<string, KernelInputSnapshotV1>()
  // Capsules re-stamped with the CURRENT kernel verdict (the selector reads the sealed outcome / reject code).
  const sealed: SealedKisRow[] = []
  const unreadable = (reason: string): void => {
    m.unreadableSnapshots++
    bump(m.unreadableReasons, reason)
  }
  for (const row of run.rows) {
    m.provesTotal++
    if (row.kind === 'unreadable') {
      unreadable(row.reason)
      continue
    }
    const read = readKernelInputSnapshot(row.snapshotJson, run.readKisExchange)
    if (!read.ok) {
      unreadable(read.reason)
      continue
    }
    const s = read.snapshot
    if (row.columns && (row.columns.oracle !== s.oracle || row.columns.outcome !== s.outcome)) {
      unreadable('row_columns_mismatch')
      continue
    }
    const credentialOf = run.brokerCredential
    const after = evaluateSnapshot(s, credentialOf ? f => credentialOf(f.exchangeId) : undefined)
    // A host-gap row has no kernel verdict: `evaluateSnapshot` answers `null` for it.
    if (after === null || s.custody !== undefined) {
      m.unsupportedSnapshots++
      continue
    }
    snapshots.set(row.rowId, s)
    const code = after.confirmed ? null : (after.rejectedBy ?? after.reasonCode ?? 'unknown')
    const verdict = { ...s.verdict, confirmed: after.confirmed, reasonCode: code }
    const outcome = after.confirmed ? ('confirmed' as const) : ('rejected' as const)
    sealed.push({ id: row.rowId, snapshot: { ...s, outcome, reasonCode: code, verdict } })
    if (after.confirmed) {
      m.tier1Confirmed++
      m.tier1ConfirmedIds.push(`${m.app}:${run.runId}/${row.rowId}`)
      continue
    }
    m.tier1Rejected++
    m.tier2Tapped++
    bump(rejects, code ?? 'unknown')
  }
  // Every admitted lead persists and is reviewed: no count cap exists.
  const { leads, drops, refutingCapsules } = selectWireLeads({
    rows: sealed,
    // The recording holds no finding: a confirmed capsule stands for one, of the class its own oracle proves.
    confirmed: sealed.flatMap(({ snapshot }) => {
      const probe = confirmedProbeOfCapsule(snapshot)
      return probe === null ? [] : [{ ...probe, vulnClass: kisOracleIdentityOf(snapshot) }]
    }),
  })
  m.tier2Evaluated += sealed.filter(r => r.snapshot.outcome === 'rejected').length
  for (const [reason, n] of drops) bump(m.tier2DropReasons, reason, n)
  m.tier2Refuted += refutingCapsules
  for (const lead of leads) {
    m.tier2Admitted++
    bump(m.tier2AdmittedByReason, lead.reasonCode)
    m.tier2AdmittedIds.push(`${m.app}:${run.runId}/${lead.leadId}`)
  }
  m.topRejects = Object.entries(rejects).map(([code, count]) => ({ code, count }))
  if (judge.mode !== 'none' && leads.length > 0) await judgeRun(run, judge, leads, snapshots, m)
}

const SUMMED_KEYS = [
  'runs',
  'provesTotal',
  'tier1Confirmed',
  'tier1Rejected',
  'unsupportedSnapshots',
  'unreadableSnapshots',
  'tier2Tapped',
  'tier2Evaluated',
  'tier2Admitted',
  'tier2Refuted',
  'tier2JudgedConfirmed',
  'tier2JudgedRejected',
] as const satisfies readonly (keyof ReplayMetrics)[]

const HISTOGRAM_KEYS = [
  'unreadableReasons',
  'tier2AdmittedByReason',
  'tier2DropReasons',
  'tier2JudgeOutcomes',
] as const satisfies readonly (keyof ReplayMetrics)[]

/** Canonical (sorted) form of one metrics row, so equal replays serialize byte-identically. */
function finalized(m: ReplayMetrics): ReplayMetrics {
  const out = { ...m }
  for (const k of HISTOGRAM_KEYS) out[k] = sortedHistogram(m[k])
  out.topRejects = [...m.topRejects].sort(
    (a, b) => b.count - a.count || a.code.localeCompare(b.code),
  )
  out.tier1ConfirmedIds = [...m.tier1ConfirmedIds].sort()
  out.tier2AdmittedIds = [...m.tier2AdmittedIds].sort()
  return out
}

function overallOf(apps: readonly ReplayMetrics[]): ReplayMetrics {
  const o = emptyMetrics('TOTAL')
  const rejects: Record<string, number> = {}
  for (const a of apps) {
    for (const k of SUMMED_KEYS) o[k] += a[k]
    for (const k of HISTOGRAM_KEYS)
      for (const [code, n] of Object.entries(a[k])) bump(o[k], code, n)
    for (const r of a.topRejects) bump(rejects, r.code, r.count)
    o.tier1ConfirmedIds.push(...a.tier1ConfirmedIds)
    o.tier2AdmittedIds.push(...a.tier2AdmittedIds)
  }
  o.topRejects = Object.entries(rejects).map(([code, count]) => ({ code, count }))
  return finalized(o)
}

interface ReplayRequest {
  readonly runDirs: readonly string[]
  readonly inputs: readonly string[]
  readonly judge: JudgeConfig
}

/** Replay every recorded run of every input through the current Tier 1 kernel + Tier 2 admission (+ judge). */
export async function replayLiveTrajectories(req: ReplayRequest): Promise<ReplayReport> {
  const started = performance.now()
  const byApp = new Map<string, ReplayMetrics>()
  const inputErrors: InputError[] = []
  const inputs: string[] = []
  const consume = async (batch: RunBatch): Promise<void> => {
    inputs.push(batch.source)
    inputErrors.push(...batch.errors)
    for (const run of batch.runs) {
      let m = byApp.get(run.app)
      if (!m) byApp.set(run.app, (m = emptyMetrics(run.app)))
      await replayRun(run, req.judge, m)
    }
  }
  for (const dir of req.runDirs) await withRunDirBatches(dir, consume)
  for (const input of req.inputs) await consume(loadJsonlBatch(input))
  const apps = [...byApp.keys()].sort().map(app => finalized(byApp.get(app)!))
  return {
    schema: LIVE_TRAJECTORY_REPLAY_SCHEMA,
    judgeMode: req.judge.mode,
    tier2WitnessSource: 'kis_facts',
    inputs,
    inputErrors,
    apps,
    overall: overallOf(apps),
    wallMs: Math.round(performance.now() - started),
  }
}
