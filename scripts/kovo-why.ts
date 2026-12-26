#!/usr/bin/env node
/**
 * kovo-why: offline "why was this attempt rejected, and what would have converted it?" for one kovo.sqlite.
 *
 *   node scripts/kovo-why.ts --db <path/to/kovo.sqlite> [--json] [--top 10] [--run <runId>] [--max-snapshots <n>]
 *
 * `--run <runId>` scopes every table to one run; a run id matching zero rows in BOTH `kernel_input_snapshots` and
 * `events` fails closed (exit 2) naming the DB's available run count and latest run id, never an empty report.
 * The report's `modeReason` says why native or legacy mode was chosen.
 *
 * Two modes, chosen automatically:
 *   1. Native KIS mode: `kernel_input_snapshots` has rows -> each rejected Kernel-Input Snapshot is re-evaluated
 *      against the UNCHANGED kernel under single/pair counterfactual edits (`analyzeCounterfactuals`), yielding ranked,
 *      kernel-verified unlock explanations plus rejecting negative-control pin candidates. `$0`, no network, no LLM.
 *   2. Legacy fallback: no snapshots -> reads findings and exchange counts alongside the events projection.
 *
 * Both modes project event rejections (including `submit_verify_script`) into counts and ranked reject tuples.
 * `kisCoverage` divides rejected snapshots by rejected `verify_result` events, or is null when the denominator is
 * zero or either scan is truncated. `runHealth` counts lifecycle, auth, KIS persistence, and lead settlement events
 * and reports structured details from the latest terminal, checkpoint, and lead settlement events in scope.
 * `contractTrips` groups the run's `contract.violation` events by runtime contract, most severe first.
 * `unverifiedLeadsOracleGaps` joins live leads to their linked or latest matching KIS row and groups them by
 * `{ admitClass, oracle, rejectCode, missingFact }`.
 *
 * The DB is opened read-only. Output is limited to codes, counts, operation templates, and edit names.
 * Exit codes: 0 ok, 1 unreadable DB (prints the SQLite error code), 2 usage error or unknown `--run`.
 */
import { existsSync, readFileSync } from 'node:fs'
import { basename, dirname, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import {
  REASON_REMEDIATION_HINTS, analyzeCounterfactuals, rejectTuplesFromSnapshots,
  type CounterfactualEdit, type CounterfactualStats, type CounterfactualUnlockSummary, type KisRejectTuple,
} from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import { readKernelInputSnapshot, type KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { sqliteKisExchangeResolvers, type KisExchangeResolver } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { readKisSnapshots } from '../src/server/session-query/run-db.ts'
import { contractTripSummary, renderContractTrips, type ContractTripSummary } from './lib/kovo-why-contract-trips.mts'
import { isCredentialShapedCode } from './lib/secret-code-sanitizer.mts'

export const KOVO_WHY_SCHEMA = 'kovo.why/v1'
export const USAGE = 'Usage: node scripts/kovo-why.ts --db <path/to/kovo.sqlite> [--json] [--top 10] [--run <runId>] [--max-snapshots <n>]'
const DEFAULT_TOP = 10
/** Finite snapshot scan ceiling (OOM guard); hitting it is reported as `truncated`, never silent. */
const MAX_SNAPSHOTS = 200_000

export class KovoWhyUsageError extends Error {
  constructor(message: string) { super(message); this.name = 'KovoWhyUsageError' }
}
/** `--run <id>` matched zero rows in both `kernel_input_snapshots` and `events` (fail closed, exit 2). */
export class KovoWhyUnknownRunError extends Error {
  constructor(runId: string, availableRuns: number, latestRunId: string | null) {
    super(`kovo-why: --run ${safeRunId(runId)} matches no kernel_input_snapshots or events rows `
      + `(available runs: ${availableRuns}; latest run id: ${latestRunId === null ? 'none' : safeRunId(latestRunId)})`)
    this.name = 'KovoWhyUnknownRunError'
  }
}
/** The DB is missing or SQLite cannot read it (exit 1); any other exception is a code bug and propagates. */
class KovoWhyDbUnreadableError extends Error {
  constructor(dbCode: string) { super(`kovo-why: cannot read database (${dbCode})`); this.name = 'KovoWhyDbUnreadableError' }
}
/** `--help`: this file's full header doc (the one source of the CLI's documentation). */
function helpText(): string {
  const src = readFileSync(fileURLToPath(import.meta.url), 'utf8')
  const doc = /\/\*\*\n([\s\S]*?)\n \*\//.exec(src)?.[1] ?? ''
  return doc.split('\n').map(l => l.replace(/^ \* ?/, '').replace(/^ \*$/, '')).join('\n')
}
export interface KovoWhyOptions {
  readonly db: string; readonly json: boolean; readonly top: number; readonly runId?: string
  /** Bound on rejected snapshots counterfactually analyzed per invocation (`--max-snapshots`; skipped ones are counted). */
  readonly maxSnapshots?: number
}

export function parseArgs(argv: readonly string[]): KovoWhyOptions & { help: boolean } {
  let db: string | undefined, json = false, top = DEFAULT_TOP, runId: string | undefined, help = false
  let maxSnapshots: number | undefined
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!
    const value = (): string => {
      const v = argv[++i]
      if (v === undefined || v.startsWith('--')) throw new KovoWhyUsageError(`${a} requires a value`)
      return v
    }
    if (a === '-h' || a === '--help') help = true
    else if (a === '--json') json = true
    else if (a === '--db') db = value()
    else if (a === '--run') runId = value()
    else if (a === '--top') {
      const raw = value()
      if (!/^\d+$/.test(raw) || Number(raw) < 1) throw new KovoWhyUsageError('--top must be a positive integer')
      top = Number(raw)
    } else if (a === '--max-snapshots') {
      const raw = value()
      if (!/^\d+$/.test(raw) || Number(raw) < 1) throw new KovoWhyUsageError('--max-snapshots must be a positive integer')
      maxSnapshots = Number(raw)
    } else throw new KovoWhyUsageError(`unknown argument: ${a}`)
  }
  if (!help && !db) throw new KovoWhyUsageError('--db <path/to/kovo.sqlite> is required')
  return { db: db ?? '', json, top, ...(runId ? { runId } : {}), ...(maxSnapshots ? { maxSnapshots } : {}), help }
}

// ------------------------------------------------------------------------------------------------
// Secret-free shaping
// ------------------------------------------------------------------------------------------------

const CODE_RE = /^[A-Za-z][A-Za-z0-9_.:-]{0,79}$/
const OPAQUE_SEGMENT_RE = /^(?:[A-Za-z0-9_-]{24,}|\d{6,}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/i
const OP_METHOD_RE = /^[A-Z]{3,10}$/

/** Run ids are opaque identifiers (uuid / slug); anything else collapses to `redacted`. */
const safeRunId = (v: string): string => (/^[A-Za-z0-9_.:-]{1,80}$/.test(v) ? v : 'redacted')
/** Identifier-shaped enum codes only; credential tokens and anything else collapse to `redacted`. */
export function safeCode(v: unknown): string {
  if (v === undefined || v === null || v === '') return 'unknown'
  return typeof v === 'string' && CODE_RE.test(v) && !isCredentialShapedCode(v) ? v : 'redacted'
}
/** `METHOD /templated/path[#op]` only: no query, no origin, opaque segments folded to `:opaque`. */
export function safeOpId(v: unknown): string {
  if (typeof v !== 'string' || !v.trim()) return 'unknown'
  const m = /^([A-Za-z]+) (\/[^\s?]*)(?:#([A-Za-z0-9_.:-]{1,80}))?$/.exec(v.trim().split('?')[0]!)
  if (!m || !OP_METHOD_RE.test(m[1]!.toUpperCase())) return 'redacted'
  const path = m[2]!.split('/').map(seg => (OPAQUE_SEGMENT_RE.test(seg) || /[@=]/.test(seg) ? ':opaque' : seg)).join('/').slice(0, 160)
  return `${m[1]!.toUpperCase()} ${path}${m[3] ? `#${m[3]}` : ''}`
}

// ------------------------------------------------------------------------------------------------
// SQLite helpers (read-only)
// ------------------------------------------------------------------------------------------------

const hasTable = (db: DatabaseSync, name: string): boolean =>
  Boolean(db.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = ?").get(name))
/** Column names of `t` (empty for a missing table: `PRAGMA table_info` returns no rows). */
const tableCols = (db: DatabaseSync, t: string): Set<string> =>
  new Set((db.prepare(`PRAGMA table_info(${t})`).all() as Array<{ name: string }>).map(c => c.name))
const countOf = (db: DatabaseSync, sql: string, ...args: Array<string | number>): number =>
  Number((db.prepare(sql).get(...args) as { c?: number } | undefined)?.c ?? 0)
const runScope = (runId?: string) => ({
  filters: runId === undefined ? [] : ['run_id = ?'],
  args: runId === undefined ? [] : [runId],
})
const whereSql = (filters: readonly string[]): string => filters.length ? `WHERE ${filters.join(' AND ')} ` : ''

const HERE = dirname(fileURLToPath(import.meta.url))
const { COUNTED_FINDING_FILTER, LIVE_LEAD_FILTER, sanitizeCode } = await import(
  pathToFileURL(resolve(HERE, 'lib/sqlite-funnel-reader.mjs')).href
) as {
  COUNTED_FINDING_FILTER: string
  LIVE_LEAD_FILTER: string
  sanitizeCode(value: unknown): string | null
}

const compareCodes = (a: string, b: string): number => a < b ? -1 : a > b ? 1 : 0
const compareRejectTuples = (a: KisRejectTuple, b: KisRejectTuple): number =>
  b.count - a.count || compareCodes(a.reasonCode, b.reasonCode) || compareCodes(a.oracle, b.oracle)
  || compareCodes(a.opId, b.opId) || compareCodes(a.failedStage, b.failedStage)

// ------------------------------------------------------------------------------------------------
// Native KIS mode
// ------------------------------------------------------------------------------------------------

export interface KisModeReport {
  readonly snapshots: number
  readonly invalidSnapshots: number
  readonly truncated: boolean
  readonly analysis: CounterfactualStats
  readonly topUnlocks: readonly CounterfactualUnlockSummary[]
  readonly topRejectTuples: readonly KisRejectTuple[]
}
/**
 * Every snapshot in scope in `(run_id, attempt_index)` order, decoded per run by the session-query core
 * (`readKisSnapshots`); the scan stops at `MAX_SNAPSHOTS` rows and a clipped run or skipped run reports `truncated`.
 */
function readSnapshots(db: DatabaseSync, runId: string | undefined): { snapshots: KernelInputSnapshotV1[]; invalid: number; truncated: boolean } {
  const runIds = runId !== undefined ? [runId]
    : (db.prepare('SELECT DISTINCT run_id AS r FROM kernel_input_snapshots ORDER BY run_id').all() as Array<{ r: string }>).map(x => x.r)
  const snapshots: KernelInputSnapshotV1[] = []
  let invalid = 0, remaining = MAX_SNAPSHOTS
  for (const id of runIds) {
    const read = readKisSnapshots(db, id, { oracle: null, opSubstring: null, limit: remaining })
    snapshots.push(...read.snapshots)
    invalid += read.invalid
    remaining -= read.snapshots.length + read.invalid
    if (read.matchedRows > read.snapshots.length + read.invalid) return { snapshots, invalid, truncated: true }
  }
  return { snapshots, invalid, truncated: false }
}
export function kisModeReport(
  snapshots: readonly KernelInputSnapshotV1[], top: number, extra: { invalid?: number; truncated?: boolean; maxSnapshots?: number } = {},
): KisModeReport {
  let analysis: CounterfactualStats | undefined
  const summaries = analyzeCounterfactuals(snapshots, s => { analysis = s }, extra.maxSnapshots ? { maxSnapshots: extra.maxSnapshots } : {})
  const scrub = (s: KernelInputSnapshotV1): KernelInputSnapshotV1 =>
    ({ ...s, oracle: safeCode(s.oracle), opId: safeOpId(s.opId), reasonCode: safeCode(s.reasonCode),
      failedStage: s.failedStage ? safeCode(s.failedStage) : null })
  return {
    snapshots: snapshots.length, invalidSnapshots: extra.invalid ?? 0, truncated: extra.truncated ?? false, analysis: analysis!,
    topUnlocks: summaries.slice(0, top).map(u => ({
      ...u, sampleOpIds: u.sampleOpIds.map(safeOpId),
      byOriginalReason: Object.fromEntries(Object.entries(u.byOriginalReason).map(([k, n]) => [safeCode(k), n])),
    })),
    topRejectTuples: rejectTuplesFromSnapshots(snapshots.map(scrub)).sort(compareRejectTuples).slice(0, top),
  }
}

// ------------------------------------------------------------------------------------------------
// Events projection (both modes)
// ------------------------------------------------------------------------------------------------

interface RecallFactoryApi {
  readonly VERIFY_RESULT_KIND: string
  readonly SUBMIT_VERIFY_SCRIPT_KIND: string
  readEventRows(path: string, dbIndex: number, maxEvents?: number, runId?: string): Promise<{
    truncated: boolean
    rows: Array<{ kind: string; detail: string }>
  }>
  projectEvent(kind: string, detail: string): null | {
    outcome: string; reasonCode?: string; failedStage?: string; oracle?: string; rejectedBy?: string
  }
}
async function recallFactory(): Promise<RecallFactoryApi> {
  return await import(pathToFileURL(resolve(HERE, 'recall-factory.mjs')).href) as RecallFactoryApi
}

export interface RemediationBucket { readonly edit: CounterfactualEdit; readonly count: number; readonly reasonCodes: Readonly<Record<string, number>> }
interface EventProjection {
  readonly rejected: number
  readonly confirmed: number
  readonly verifyResultRejects: number
  readonly submitVerifyScriptRejects: number
  readonly truncated: boolean
  readonly topRejectTuples: readonly KisRejectTuple[]
  readonly remediationBuckets: readonly RemediationBucket[]
  readonly unmappedRejected: number
}
export interface LegacyModeReport extends EventProjection {
  readonly findings: { readonly total: number; readonly byVerificationClass: Readonly<Record<string, number>> }
  readonly exchanges: { readonly total: number; readonly withRequestBodyArtifact: number | null }
}

function parseEventDetail(raw: unknown): Record<string, unknown> | null {
  if (typeof raw !== 'string') return null
  try {
    const value: unknown = JSON.parse(raw)
    return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : null
  } catch (err) {
    if (!(err instanceof SyntaxError)) throw err
    return null
  }
}

function opIdFromDetail(
  rawDetail: string, exchangeStmt: ReturnType<DatabaseSync['prepare']> | null, scopeArgs: readonly string[],
): string {
  const d = parseEventDetail(rawDetail)
  if (!d) return 'unknown'
  for (const k of ['opId', 'operationKey']) if (typeof d[k] === 'string' && safeOpId(d[k]) !== 'redacted') return safeOpId(d[k])
  const exId = d.terminalExchangeId ?? d.probeExchangeId ?? d.exchangeId
  if (typeof exId !== 'string' || !exchangeStmt) return 'unknown'
  const ex = exchangeStmt.get(exId, ...scopeArgs) as
    { method?: string; path_and_query?: string; origin?: string } | undefined
  if (!ex?.method || typeof ex.path_and_query !== 'string') return 'unknown'
  return safeOpId(decodeProtocolRequest({ origin: ex.origin ?? '', method: ex.method, path: ex.path_and_query }).operationKey)
}

async function projectEvents(dbPath: string, db: DatabaseSync, top: number, runId?: string): Promise<EventProjection> {
  const rf = await recallFactory()
  const ev = hasTable(db, 'events') ? await rf.readEventRows(dbPath, 1, undefined, runId) : { truncated: false, rows: [] }
  const scope = runScope(runId)
  const exchangeCols = tableCols(db, 'broker_exchanges')
  const exchangeStmt = ['id', 'method', 'path_and_query', 'origin', ...(scope.args.length ? ['run_id'] : [])]
    .every(col => exchangeCols.has(col))
    ? db.prepare(`SELECT method, path_and_query, origin FROM broker_exchanges ${whereSql(['id = ?', ...scope.filters])}`)
    : null
  const tuples = new Map<string, KisRejectTuple>()
  const buckets = new Map<CounterfactualEdit, { count: number; reasons: Map<string, number> }>()
  let rejected = 0, confirmed = 0, unmapped = 0
  let verifyResultRejects = 0, submitVerifyScriptRejects = 0
  for (const row of ev.rows) {
    const a = rf.projectEvent(row.kind, row.detail)
    if (a?.outcome === 'confirmed') confirmed++
    if (a?.outcome !== 'rejected') continue
    rejected++
    if (row.kind === rf.VERIFY_RESULT_KIND) verifyResultRejects++
    if (row.kind === rf.SUBMIT_VERIFY_SCRIPT_KIND) submitVerifyScriptRejects++
    const t = {
      oracle: safeCode(a.oracle), opId: opIdFromDetail(row.detail, exchangeStmt, scope.args), failedStage: safeCode(a.failedStage),
      reasonCode: safeCode(a.reasonCode),
    }
    const key = `${t.oracle}|${t.opId}|${t.failedStage}|${t.reasonCode}`
    tuples.set(key, { ...t, count: (tuples.get(key)?.count ?? 0) + 1 })
    const edit = REASON_REMEDIATION_HINTS[t.reasonCode] ?? REASON_REMEDIATION_HINTS[safeCode(a.rejectedBy)]
    if (!edit) { unmapped++; continue }
    const b = buckets.get(edit) ?? { count: 0, reasons: new Map<string, number>() }
    buckets.set(edit, b)
    b.count++
    b.reasons.set(t.reasonCode, (b.reasons.get(t.reasonCode) ?? 0) + 1)
  }
  return {
    rejected, confirmed, verifyResultRejects, submitVerifyScriptRejects, truncated: ev.truncated,
    topRejectTuples: [...tuples.values()].sort(compareRejectTuples).slice(0, top),
    remediationBuckets: [...buckets].map(([edit, b]) => ({
      edit, count: b.count,
      reasonCodes: Object.fromEntries([...b.reasons].sort(([a, x], [b, y]) => y - x || compareCodes(a, b))),
    })).sort((x, y) => y.count - x.count || compareCodes(x.edit, y.edit)),
    unmappedRejected: unmapped,
  }
}

export async function legacyModeReport(dbPath: string, db: DatabaseSync, top: number, runId?: string): Promise<LegacyModeReport> {
  const events = await projectEvents(dbPath, db, top, runId)
  const byClass = new Map<string, number>()
  let findingsTotal = 0
  const findings = tableCols(db, 'findings')
  // A run-scoped report over a table without `run_id` cannot attribute rows to the run: count none (like events/leads).
  if (findings.has('verification_class') && (!runId || findings.has('run_id'))) {
    const { filters, args } = runScope(runId)
    if (findings.has('superseded_by_finding_id') && findings.has('triage_status')) filters.push(COUNTED_FINDING_FILTER)
    const sql = `SELECT verification_class AS k, count(*) AS c FROM findings ${whereSql(filters)}GROUP BY verification_class`
    for (const r of db.prepare(sql).all(...args) as Array<{ k: unknown; c: number }>) {
      const key = safeCode(r.k)
      byClass.set(key, (byClass.get(key) ?? 0) + Number(r.c))
      findingsTotal += Number(r.c)
    }
  }
  const exCols = tableCols(db, 'broker_exchanges')
  const ex = runScope(runId)
  const exchanges = exCols.size > 0 && (!runId || exCols.has('run_id')) ? {
    total: countOf(db, `SELECT count(*) AS c FROM broker_exchanges ${whereSql(ex.filters)}`, ...ex.args),
    withRequestBodyArtifact: exCols.has('req_body_artifact_id')
      ? countOf(db, `SELECT count(*) AS c FROM broker_exchanges ${whereSql(['req_body_artifact_id IS NOT NULL', ...ex.filters])}`,
        ...ex.args)
      : null,
  } : { total: 0, withRequestBodyArtifact: null }
  return { ...events, findings: { total: findingsTotal, byVerificationClass: Object.fromEntries(byClass) }, exchanges }
}

// ------------------------------------------------------------------------------------------------
// Unverified-leads oracle-gap join (both modes)
// ------------------------------------------------------------------------------------------------

/** Finite lead scan ceiling (OOM guard); hitting it is reported as `truncated`. */
const MAX_LEADS = 200_000
export interface OracleGapRow {
  readonly admitClass: string; readonly oracle: string; readonly rejectCode: string; readonly missingFact: string; readonly count: number
}
export interface UnverifiedLeadsOracleGaps {
  /** `false` until the `verification_leads` table exists (pre-migration DBs). */
  readonly present: boolean
  readonly leads: number
  /** Leads that joined a Kernel-Input Snapshot (link column, else same run + op, else same run + attempt). */
  readonly joinedSnapshots: number
  readonly truncated: boolean
  readonly rows: readonly OracleGapRow[]
}
const EMPTY_GAPS: UnverifiedLeadsOracleGaps = { present: false, leads: 0, joinedSnapshots: 0, truncated: false, rows: [] }
const firstCol = (cols: ReadonlySet<string>, names: readonly string[]): string | undefined => names.find(n => cols.has(n))

/** Use the explicit snapshot link where present, otherwise find the latest KIS row for the lead. */
function snapshotJoinSql(lead: ReadonlySet<string>, kis: ReadonlySet<string>): string {
  const link = firstCol(lead, ['kis_snapshot_id', 'kis_id', 'snapshot_id', 'kernel_input_snapshot_id', 'kernel_snapshot_id'])
  const linkSql = link ? `l."${link}"` : 'NULL'
  if (!lead.has('run_id') || !kis.has('run_id') || !kis.has('attempt_index')) return linkSql
  const opCol = firstCol(lead, ['op_id', 'operation_key'])
  const on = opCol && kis.has('op_id') ? `k.op_id = l."${opCol}"` : lead.has('attempt_index') ? 'k.attempt_index = l.attempt_index' : ''
  if (!on) return linkSql
  const inferred = `(SELECT k.id FROM kernel_input_snapshots k WHERE k.run_id = l.run_id AND ${on}
    ORDER BY k.attempt_index DESC, k.id LIMIT 1)`
  return link ? `coalesce(${linkSql}, ${inferred})` : inferred
}

function snapshotMissingFact(json: string | null | undefined, exchanges: KisExchangeResolver): string | undefined {
  if (!json) return undefined
  const read = readKernelInputSnapshot(json, exchanges)
  return read.ok ? (read.snapshot.verdict.missingFact ?? read.snapshot.failedStage ?? undefined) : undefined
}

/** Group `verification_leads` x `kernel_input_snapshots` into `{ admitClass, oracle, rejectCode, missingFact, count }`. */
export function unverifiedLeadsOracleGaps(db: DatabaseSync, top: number, runId?: string): UnverifiedLeadsOracleGaps {
  if (!hasTable(db, 'verification_leads')) return EMPTY_GAPS
  const lead = tableCols(db, 'verification_leads')
  const kisPresent = hasTable(db, 'kernel_input_snapshots')
  const kis = kisPresent ? tableCols(db, 'kernel_input_snapshots') : new Set<string>()
  const col = (names: readonly string[]): string => { const c = firstCol(lead, names); return c ? `l."${c}"` : 'NULL' }
  const { filters, args } = runScope(runId)
  if (args.length && !lead.has('run_id')) return { ...EMPTY_GAPS, present: true }
  if (lead.has('superseded_by_finding_id') && lead.has('operator_disposition')) filters.push(LIVE_LEAD_FILTER)
  const sql = `SELECT ${col(['admit_class', 'admission_class', 'lead_class'])} AS admitClass, ${col(['oracle'])} AS oracle, `
    + `${col(['reject_code', 'reason_code'])} AS rejectCode, ${col(['missing_fact'])} AS missingFact, `
    + `${kisPresent ? snapshotJoinSql(lead, kis) : 'NULL'} AS kisId FROM verification_leads l ${whereSql(filters)}`
    + `ORDER BY l.${lead.has('id') ? 'id' : 'rowid'} LIMIT ?`
  const rows = db.prepare(sql).all(...args, MAX_LEADS + 1)
  const kisScope = kis.has('run_id') ? runScope(runId) : runScope()
  const kisStmt = kisPresent
    ? db.prepare(`SELECT ${kis.has('run_id') ? 'run_id' : 'NULL'} AS runId, oracle, reason_code AS reasonCode,
        snapshot_json AS j FROM kernel_input_snapshots
        ${whereSql(['id = ?', ...kisScope.filters])}`) : null
  const exchangesOf = sqliteKisExchangeResolvers(db)
  const groups = new Map<string, OracleGapRow>()
  const gapKey = (x: OracleGapRow): string => `${x.admitClass}|${x.oracle}|${x.rejectCode}|${x.missingFact}`
  let joined = 0
  for (const r of rows.slice(0, MAX_LEADS)) {
    const k = kisStmt && typeof r.kisId === 'string'
      ? kisStmt.get(r.kisId, ...kisScope.args) as
        { runId?: string | null; oracle?: string; reasonCode?: string | null; j?: string } | undefined
      : undefined
    if (k) joined++
    const g = {
      admitClass: safeCode(r.admitClass), oracle: safeCode(r.oracle ?? k?.oracle), rejectCode: safeCode(r.rejectCode ?? k?.reasonCode),
      missingFact: safeCode(r.missingFact ?? snapshotMissingFact(k?.j, exchangesOf(String(k?.runId ?? '')))),
    }
    const key = gapKey({ ...g, count: 0 })
    groups.set(key, { ...g, count: (groups.get(key)?.count ?? 0) + 1 })
  }
  const sorted = [...groups.values()].sort((x, y) => y.count - x.count || compareCodes(gapKey(x), gapKey(y)))
  return {
    present: true, leads: Math.min(rows.length, MAX_LEADS), joinedSnapshots: joined, truncated: rows.length > MAX_LEADS,
    rows: sorted.slice(0, top),
  }
}

// ------------------------------------------------------------------------------------------------
// Run health (both modes)
// ------------------------------------------------------------------------------------------------

const RUN_HEALTH_KINDS = {
  completed: 'v9.option7.completed',
  failed: 'v9.option7.failed',
  countersCheckpoints: 'v9.option7.counters_checkpoint',
  personaAuthDegraded: 'broker.persona_auth.degraded',
  personaAuthHealed: 'broker.persona_auth.healed',
  kisPersistFailed: 'v11.kis.persist_failed',
  leadSettled: 'v9.lead.settled',
  leadPersistFailed: 'v9.lead.persist_failed',
} as const

const numericCounter = (value: unknown): number | null =>
  typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : null

function readRunHealth(db: DatabaseSync, runId?: string) {
  const kinds = Object.values(RUN_HEALTH_KINDS)
  const scope = runScope(runId)
  const cols = tableCols(db, 'events')
  const hasEvents = cols.has('kind') && cols.has('id') && (!scope.args.length || cols.has('run_id'))
  const groups = new Map<string, { count: number; latestId: number }>()
  if (hasEvents) {
    const where = whereSql([...scope.filters, `kind IN (${kinds.map(() => '?').join(', ')})`])
    const sql = `SELECT kind, count(*) AS count, max(id) AS latestId FROM events ${where}GROUP BY kind`
    for (const row of db.prepare(sql).all(...scope.args, ...kinds)) {
      groups.set(String(row.kind), { count: Number(row.count), latestId: Number(row.latestId) })
    }
  }
  const count = (kind: string): number => groups.get(kind)?.count ?? 0
  const latest = (kind: string): number | undefined => groups.get(kind)?.latestId
  const detailStmt = hasEvents && cols.has('detail') ? db.prepare('SELECT detail FROM events WHERE id = ?') : null
  const detail = (id: number | undefined) => id === undefined ? null : parseEventDetail(detailStmt?.get(id)?.detail)
  const k = RUN_HEALTH_KINDS
  const completed = latest(k.completed)
  const failed = latest(k.failed)
  const terminalId = Math.max(completed ?? -Infinity, failed ?? -Infinity)
  const terminal = detail(Number.isFinite(terminalId) ? terminalId : undefined)
  const checkpoint = detail(latest(k.countersCheckpoints))
  const settlement = detail(latest(k.leadSettled))
  return {
    completed: count(k.completed), failed: count(k.failed), countersCheckpoints: count(k.countersCheckpoints),
    personaAuthDegraded: count(k.personaAuthDegraded), personaAuthHealed: count(k.personaAuthHealed),
    kisPersistFailed: count(k.kisPersistFailed), leadSettled: count(k.leadSettled), leadPersistFailed: count(k.leadPersistFailed),
    terminal: Number.isFinite(terminalId) ? {
      outcome: terminalId === completed ? 'completed' : 'failed',
      terminationReason: sanitizeCode(terminal?.terminationReason), errorName: sanitizeCode(terminal?.errorName),
      probes: numericCounter(terminal?.probes), confirmedCount: numericCounter(terminal?.confirmedCount),
    } : null,
    lastCheckpoint: checkpoint ? {
      probes: numericCounter(checkpoint.probes),
      turnsExecuted: numericCounter(checkpoint.turnsExecuted) ?? numericCounter(checkpoint.engineTurnsUsed),
    } : null,
    lastLeadSettlement: settlement ? {
      evaluated: numericCounter(settlement.evaluated), admitted: numericCounter(settlement.admitted),
      persisted: numericCounter(settlement.persisted), failed: numericCounter(settlement.failed),
      suppressedByConfirmed: numericCounter(settlement.suppressedByConfirmed),
    } : null,
  }
}

// ------------------------------------------------------------------------------------------------
// Entry
// ------------------------------------------------------------------------------------------------

/** Why `kovoWhy` picked its mode (emitted in the JSON report and the text header). */
export type KovoWhyModeReason =
  | 'kernel_input_snapshots_present'
  | 'no_kernel_input_snapshots_table'
  | 'no_kernel_input_snapshots_rows'
  | 'no_kernel_input_snapshots_rows_for_run'

interface KovoWhyReportBase {
  readonly schema: typeof KOVO_WHY_SCHEMA
  readonly modeReason: KovoWhyModeReason
  readonly db: string
  readonly elapsedMs: number
  readonly kisCoverage: number | null
  readonly runHealth: ReturnType<typeof readRunHealth>
  readonly contractTrips: ContractTripSummary
  readonly unverifiedLeadsOracleGaps: UnverifiedLeadsOracleGaps
}

export type KovoWhyReport = KovoWhyReportBase & (
  | { readonly mode: 'kis'; readonly kis: KisModeReport; readonly events: EventProjection; readonly legacy?: never }
  | { readonly mode: 'legacy'; readonly legacy: LegacyModeReport; readonly kis?: never; readonly events?: never }
)

/** Fail closed when `runId` has no `events` rows either (the KIS table already matched none). */
function assertRunHasEvents(db: DatabaseSync, runId: string): void {
  const runTables = ['kernel_input_snapshots', 'events'].filter(t => tableCols(db, t).has('run_id'))
  if (runTables.includes('events') && db.prepare('SELECT 1 FROM events WHERE run_id = ? LIMIT 1').get(runId)) return
  const union = runTables.map(t => `SELECT run_id FROM ${t} WHERE run_id IS NOT NULL`).join(' UNION ')
  const available = union ? countOf(db, `SELECT count(*) AS c FROM (${union})`) : 0
  // Latest = the most recently inserted row's run (events first: every run writes events; else the newest snapshot).
  const latestOf = (t: string): string | undefined => runTables.includes(t)
    ? (db.prepare(`SELECT run_id AS r FROM ${t} WHERE run_id IS NOT NULL ORDER BY rowid DESC LIMIT 1`).get() as
      { r?: string } | undefined)?.r
    : undefined
  throw new KovoWhyUnknownRunError(runId, available, latestOf('events') ?? latestOf('kernel_input_snapshots') ?? null)
}

/** node:sqlite failures (`ERR_SQLITE_ERROR` + numeric `errcode`) -> a secret-free unreadable-DB error; anything else as-is. */
function asDbUnreadable(err: unknown): unknown {
  if (!(err instanceof Error)) return err
  const { code, errcode } = err as Error & { code?: unknown; errcode?: unknown }
  if (code !== 'ERR_SQLITE_ERROR') return err
  return new KovoWhyDbUnreadableError(`${code}${typeof errcode === 'number' ? `:${errcode}` : ''}`)
}

function kisCoverage(events: EventProjection, kis?: KisModeReport): number | null {
  if (!events.verifyResultRejects || events.truncated || kis?.truncated) return null
  return (kis?.analysis.totalRejected ?? 0) / events.verifyResultRejects
}

export async function kovoWhy(opts: KovoWhyOptions): Promise<KovoWhyReport> {
  if (!existsSync(opts.db)) throw new KovoWhyDbUnreadableError('sqlite_not_found')
  const t0 = performance.now()
  const db = new DatabaseSync(opts.db, { readOnly: true })
  try {
    const kisTable = hasTable(db, 'kernel_input_snapshots')
    const scope = runScope(opts.runId)
    const hasSnapshots = kisTable && db.prepare(`SELECT 1 FROM kernel_input_snapshots ${whereSql(scope.filters)}LIMIT 1`)
      .get(...scope.args) !== undefined
    if (opts.runId && !hasSnapshots) assertRunHasEvents(db, opts.runId)
    const modeReason: KovoWhyModeReason = !kisTable ? 'no_kernel_input_snapshots_table'
      : hasSnapshots ? 'kernel_input_snapshots_present'
        : opts.runId ? 'no_kernel_input_snapshots_rows_for_run' : 'no_kernel_input_snapshots_rows'
    const base = {
      schema: KOVO_WHY_SCHEMA, db: basename(opts.db), modeReason,
      runHealth: readRunHealth(db, opts.runId),
      contractTrips: contractTripSummary(db, opts.runId),
      unverifiedLeadsOracleGaps: unverifiedLeadsOracleGaps(db, opts.top, opts.runId),
    } as const
    if (hasSnapshots) {
      const { snapshots, invalid, truncated } = readSnapshots(db, opts.runId)
      const kis = kisModeReport(snapshots, opts.top,
        { invalid, truncated, ...(opts.maxSnapshots ? { maxSnapshots: opts.maxSnapshots } : {}) })
      const events = await projectEvents(opts.db, db, opts.top, opts.runId)
      return { ...base, mode: 'kis', elapsedMs: Math.round(performance.now() - t0), kis, events, kisCoverage: kisCoverage(events, kis) }
    }
    const legacy = await legacyModeReport(opts.db, db, opts.top, opts.runId)
    return { ...base, mode: 'legacy', elapsedMs: Math.round(performance.now() - t0), legacy, kisCoverage: kisCoverage(legacy) }
  } finally {
    db.close()
  }
}

const tupleLine = (t: KisRejectTuple): string => `  ${String(t.count).padStart(6)}  ${t.oracle}  ${t.opId}  ${t.failedStage}  ${t.reasonCode}`
export function renderText(r: KovoWhyReport): string {
  const modeLabel = r.mode === 'kis' ? 'native KIS mode' : 'legacy mode'
  const out: string[] = [`kovo-why ${modeLabel} (${r.modeReason}) — ${r.db} (${r.elapsedMs}ms)`]
  if (r.kis) {
    const a = r.kis.analysis
    out.push(`snapshots ${r.kis.snapshots} (invalid ${r.kis.invalidSnapshots}${r.kis.truncated ? ', TRUNCATED' : ''}) | rejected ${a.totalRejected}`
      + ` | unexplained ${a.unexplained} | unsupported ${a.unsupported} | replayDrift ${a.replayDrift} | nowConfirmed ${a.nowConfirmed}`
      + (a.skippedOverBudget ? ` | skippedOverBudget ${a.skippedOverBudget}` : '')
      + ` | ${a.kernelEvaluations} kernel evals in ${a.elapsedMs}ms`)
    out.push('', 'TOP COUNTERFACTUAL UNLOCKS (kernel-verified, offline, $0):')
    if (r.kis.topUnlocks.length === 0) out.push('  (none: no single/pair edit converts any rejected snapshot)')
    for (const u of r.kis.topUnlocks) {
      out.push(`  [${u.editSet.join(' + ')}] unlocks ${u.unlockedCount}/${u.totalRejected}  reasons ${JSON.stringify(u.byOriginalReason)}`)
      if (u.sampleOpIds.length) out.push(`      ops: ${u.sampleOpIds.join(' | ')}`)
      const pins = u.candidateBypassPins.map(p => `drop ${p.droppedEdit} from [${p.editSet.join('+')}] => confirmed:false`)
      out.push(`      FP pin candidates: ${pins.join('; ')}`)
    }
    out.push('', 'TOP REJECT TUPLES (count oracle opId failedStage reasonCode):', ...r.kis.topRejectTuples.map(tupleLine))
  }
  if (r.legacy) {
    const l = r.legacy
    out.push(`findings ${l.findings.total}`
      + ` | exchanges ${l.exchanges.total} (with request-body artifact: ${l.exchanges.withRequestBodyArtifact ?? 'n/a'})`)
  }
  const events = r.mode === 'kis' ? r.events : r.legacy
  out.push('', 'EVENT REJECTIONS')
  out.push(`  rejected ${events.rejected} | confirmed ${events.confirmed}${events.truncated ? ' | TRUNCATED' : ''}`
    + ` | verify_result rejects ${events.verifyResultRejects} | submit_verify_script rejects ${events.submitVerifyScriptRejects}`)
  const kisRejects = r.kis?.analysis.totalRejected ?? 0
  const ratio = r.kisCoverage === null ? 'n/a' : `${(r.kisCoverage * 100).toFixed(1)}%`
  out.push(`  KIS coverage ${ratio} (${kisRejects}/${events.verifyResultRejects})`)
  out.push('  Top event reject tuples (count oracle opId failedStage reasonCode)', ...events.topRejectTuples.map(tupleLine))
  out.push('', 'REMEDIATION BUCKETS (reason to edit hints)')
  for (const b of events.remediationBuckets) out.push(`  ${String(b.count).padStart(6)}  ${b.edit}  ${JSON.stringify(b.reasonCodes)}`)
  out.push(`  ${String(events.unmappedRejected).padStart(6)}  (no lattice edit maps to these reason codes)`)

  const h = r.runHealth
  out.push('', 'RUN HEALTH')
  out.push(`  completed ${h.completed} | failed ${h.failed} | counters checkpoints ${h.countersCheckpoints}`)
  out.push(`  persona auth degraded ${h.personaAuthDegraded} | healed ${h.personaAuthHealed} | KIS persist failed ${h.kisPersistFailed}`)
  out.push(`  lead settled ${h.leadSettled} | lead persist failed ${h.leadPersistFailed}`)
  if (h.terminal) out.push(`  latest terminal ${JSON.stringify(h.terminal)}`)
  if (h.lastCheckpoint) out.push(`  latest checkpoint ${JSON.stringify(h.lastCheckpoint)}`)
  if (h.lastLeadSettlement) out.push(`  latest lead settlement ${JSON.stringify(h.lastLeadSettlement)}`)
  out.push('', ...renderContractTrips(r.contractTrips))

  const g = r.unverifiedLeadsOracleGaps
  if (g.present) {
    out.push('', `UNVERIFIED LEADS ORACLE GAPS (leads ${g.leads}, joined to KIS ${g.joinedSnapshots}${g.truncated ? ', TRUNCATED' : ''}):`)
    out.push('  (count admitClass oracle rejectCode missingFact)')
    if (g.rows.length === 0) out.push('  (none)')
    for (const x of g.rows) out.push(`  ${String(x.count).padStart(6)}  ${x.admitClass}  ${x.oracle}  ${x.rejectCode}  ${x.missingFact}`)
  }
  return out.join('\n')
}

export async function main(argv: readonly string[], io = { stdout: process.stdout, stderr: process.stderr }): Promise<number> {
  let opts: ReturnType<typeof parseArgs>
  try { opts = parseArgs(argv) } catch (err) {
    if (!(err instanceof KovoWhyUsageError)) throw err
    io.stderr.write(`${err.message}\n${USAGE}\n`)
    return 2
  }
  if (opts.help) { io.stdout.write(`${helpText()}\n${USAGE}\n`); return 0 }
  let report: KovoWhyReport
  try { report = await kovoWhy(opts) } catch (err) {
    if (err instanceof KovoWhyUnknownRunError) { io.stderr.write(`${err.message}\n`); return 2 }
    const unreadable = asDbUnreadable(err)
    if (!(unreadable instanceof KovoWhyDbUnreadableError)) throw err // a code bug, not an unreadable DB
    io.stderr.write(`${unreadable.message}\n`)
    return 1
  }
  io.stdout.write(`${opts.json ? JSON.stringify(report, null, 2) : renderText(report)}\n`)
  return 0
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  process.exitCode = await main(process.argv.slice(2))
}
