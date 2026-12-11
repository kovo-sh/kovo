#!/usr/bin/env node
/**
 * Bench trajectory digest (`$0` LLM, deterministic post-sweep extractor for trajectory-closeness lenses).
 *
 *   node scripts/bench-trajectory-digest.mts --runs-dir <dir> [--out-dir <dir>] [--json]
 *   node scripts/bench-trajectory-digest.mts --db <kovo.sqlite> [--out-dir <dir>] [--json]
 *
 * Opens every retained `kovo.sqlite` and its sibling `agent-sessions/*.sqlite` durable transcripts READ-ONLY and
 * projects a compact, secret-free per-run trajectory: Root vs worker turns, `spawn_worker` modes (verify / audit),
 * `kovo-run` / `kovo-run --prove` calls with the kernel verdict code, `kovo-board` subcommands and their non-zero exits,
 * `finish_scan` dispositions, the host stop summary, host kernel settlements per `source` (`floor` differential vs
 * `agent_prove` proof script, reconciled against `--prove` commands in `settlementCensus`) and confirmed findings.
 * It writes `<out-dir>/overview.json` (all runs) and `<out-dir>/<app>-timeline.md` (one chronological timeline per
 * app label, readable by shell-less `--mode research` lenses).
 *
 * Secret-free contract: only counts, timestamps and sanitized codes leave this module (`sanitizeCode` /
 * `sanitizeLabel` of `scripts/lib/sqlite-funnel-reader.mjs`). Tool arguments, briefs, areas, HTTP traces, bodies,
 * headers and event `message` text are parsed in-process and never emitted.
 *
 * Sources (one authoritative reader each, never re-derived):
 *   - findings provenance + verify-stage rejection histogram: `readFunnel` (`sqlite-funnel-reader.mjs`); a missing or
 *     unknown `findings` schema is `findingsStatus: 'unavailable'`, never a silent `0`;
 *   - `bash` builtin parsing: the host's own `parseCodingSwarmCommand` (transcript mode);
 *   - Root identity: the coordinator conversation id (`SWARM_COORDINATOR_CONVERSATION_ID`) in `data.branchId`;
 *   - worker spawns: the host's `spawned <id> mode=<mode>` acknowledgement (refusals never count as workers);
 *   - pair role: `classifyPairMember` (`scripts/lib/arena-pair-eligibility.mts`) over the run label plus the explicit
 *     markers of a sibling `scorecard.json`.
 * A run without durable transcripts reports `transcript.status: 'missing'` and `null` trajectory counters (never `0`);
 * `outcome` is the run's terminal host event: `completed`, `failed` (`v9.option7.failed`: concrete stop reason, error
 * class, failure settlement; never `runs.status` `complete`) or `missing` (killed before either: `hostSummary:
 * 'missing'`); `report` is the latest `report.complete` / `report.partial` kind. Verdict rows written before the
 * `source` tag are attributed by their host settlement `mode` (`scripts/lib/bench-trajectory-classify.mts`).
 * `sdkFriction` (per run + overview aggregate, `scripts/lib/bench-trajectory-friction.mts`) tallies builtin refusals,
 * script errors, SDK misuse, usage errors, unread / dry-run prove results and transport refusals as reason classes
 * with sample turn ids (never bodies); the overview adds the `failedRuns` stop-reason tally.
 * Milestones are bounded by the run's own durable transcript rows (the run's turn budget); the directory walk is
 * bounded by `WALK_DEPTH` and a hit is reported as `truncated`.
 */
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { basename, dirname, join, relative, resolve, sep } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import { parseCodingSwarmCommand } from '../src/server/engine/coding-swarm/builtin-command-parser.ts'
import {
  ROOT_WORKER_MODES,
  type RootWorkerMode,
} from '../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import {
  VERIFY_SETTLEMENT_SOURCES,
  type VerifySettlementSource,
} from '../src/server/engine/coding-swarm/swarm-floor.ts'
import { SWARM_COORDINATOR_CONVERSATION_ID } from '../src/server/engine/coding-swarm/types.ts'
import { classifyPairMember, PAIR_ROLES, type PairRole } from './lib/arena-pair-eligibility.mts'
import {
  classifyKovoRunCall,
  type HostEventRef,
  type OutcomeFields,
  outcomeFields,
  REPORT_EVENT_KINDS,
  type ReportKind,
  reportKindOf,
  runOutcomeOf,
  settlementSourceOf,
} from './lib/bench-trajectory-classify.mts'
import {
  bucketOf,
  createSdkFrictionCollector,
  type FrictionBucket,
  mergeSdkFriction,
  renderSdkFriction,
  type SdkFrictionSummary,
} from './lib/bench-trajectory-friction.mts'

export const SCHEMA = 'kovo.bench-trajectory-digest/v1'
export const SQLITE_NAME = 'kovo.sqlite'
const SESSIONS_DIR = 'agent-sessions'
/** Directory-walk depth ceiling (physical); a hit is reported as `truncated`, never silent. */
export const WALK_DEPTH = 12
/** Directory names that hold a run's data, never its label. */
const DATA_DIR_NAMES: ReadonlySet<string> = new Set(['data', 'kovo-data'])
/** Warm-farm run-stamp segment / suffix (`20261204T080347Z`, `<app>-20261204T080347Z`). */
const RUN_STAMP_RE = /^\d{8}T\d{6}Z$/
const RUN_STAMP_SUFFIX_RE = /-\d{8}T\d{6}Z$/
/** Host tool-result framing: first line `exit=<code>`. */
const EXIT_LINE_RE = /^exit=(-?\d+)(?:\n|$)/
/** Host `spawn_worker` acknowledgement (`root-orchestration.ts`). */
const SPAWNED_RE = /^spawned (\S+) mode=(\S+)/

export const USAGE = `Usage:
  node scripts/bench-trajectory-digest.mts --runs-dir <dir> [--out-dir <dir>] [--json]
  node scripts/bench-trajectory-digest.mts --db <kovo.sqlite> [--out-dir <dir>] [--json]
(default stdout: Markdown overview; --json prints overview.json)`

class UsageError extends Error {}

// ---------------------------------------------------------------------------------------------
// Shared funnel reader (legacy untyped .mjs: typed lazy dynamic import)
// ---------------------------------------------------------------------------------------------

interface FunnelRejection {
  readonly stage: string
  readonly oracle: string | null
  readonly reasonCode: string
  readonly count: number
}
type FindingsRead =
  | { readonly status: 'ok'; readonly confirmed: number }
  | { readonly status: 'unavailable'; readonly reason: string }
interface FunnelReader {
  readFunnel(path: string): Promise<{
    readonly findings: FindingsRead
    readonly rejections: readonly FunnelRejection[]
    readonly lifecycle: { readonly terminationReason: string | null }
  }>
  sanitizeCode(value: unknown): string | null
  sanitizeLabel(value: unknown): string
  readonly REJECTION_STAGES: { readonly verify: string }
}

let funnelReader: Promise<FunnelReader> | undefined
const loadFunnelReader = (): Promise<FunnelReader> =>
  (funnelReader ??= import(
    pathToFileURL(resolve(dirname(fileURLToPath(import.meta.url)), 'lib/sqlite-funnel-reader.mjs'))
      .href
  ) as Promise<FunnelReader>)

// ---------------------------------------------------------------------------------------------
// Output contract
// ---------------------------------------------------------------------------------------------

export type MilestoneKind =
  | 'spawn'
  | 'spawn_refused'
  | 'prove'
  | 'board'
  | 'builtin_refused'
  | 'finish_scan'
  | 'stop'
  | 'failed'

export interface Milestone {
  readonly ts: number | null
  readonly atSec: number | null
  readonly actor: string
  readonly turn: number | null
  readonly kind: MilestoneKind
  readonly code: string | null
  readonly exit: number | null
  readonly worker?: string
  readonly mode?: RootWorkerMode
  readonly oracle?: string | null
  readonly confirmed?: boolean
}

export interface BoardCommandCount {
  readonly subcommand: string
  readonly count: number
  readonly errors: number
}

export interface TrajectoryCounts {
  readonly rootTurns: number
  readonly workerTurns: number
  readonly workers: { readonly total: number; readonly verify: number; readonly audit: number }
  readonly spawnRefused: number
  readonly kovoRunCalls: number
  readonly kovoRunErrors: number
  readonly proveCalls: number
  readonly proveConfirmed: number
  readonly builtinRefused: number
  readonly finishScanCalls: number
  readonly boardCommands: {
    readonly total: number
    readonly errors: number
    readonly bySubcommand: readonly BoardCommandCount[]
  }
}

/** Host verdict counts over `v9.option7.verify_result` rows. */
export interface SettlementTally {
  readonly total: number
  readonly confirmed: number
  readonly rejected: number
}
export type SettlementSourceKey = VerifySettlementSource | 'untagged'
const SETTLEMENT_SOURCE_KEYS: readonly SettlementSourceKey[] = [
  ...VERIFY_SETTLEMENT_SOURCES,
  'untagged',
]
type MutableTally = { -readonly [K in keyof SettlementTally]: number }
const tallies = (): Record<SettlementSourceKey, MutableTally> =>
  Object.fromEntries(
    SETTLEMENT_SOURCE_KEYS.map(k => [k, { total: 0, confirmed: 0, rejected: 0 }]),
  ) as Record<SettlementSourceKey, MutableTally>

export interface HostSettlements extends SettlementTally {
  /** Per settlement `source` tag; `untagged` = rows written before the tag (never inferred). */
  readonly bySource: Readonly<Record<SettlementSourceKey, SettlementTally>>
}

export interface RunTrajectoryDigest extends OutcomeFields {
  readonly app: string
  readonly runDir: string
  readonly runId: string | null
  readonly runsInDb: number
  readonly pairRole: PairRole
  readonly readError: string | null
  readonly status: string | null
  readonly report: ReportKind | null
  readonly terminalDisposition: string | null
  readonly spentUsd: number | null
  readonly durationSec: number | null
  readonly hostSettlements: HostSettlements | null
  readonly confirmedCount: number | null
  readonly findingsStatus: 'ok' | 'unavailable'
  readonly findingsUnavailableReason: string | null
  readonly topRejectReasons: readonly { readonly reasonCode: string; readonly count: number }[]
  readonly transcript: {
    readonly status: 'ok' | 'missing' | 'unreadable'
    readonly sessions: number
    readonly rows: number
  }
  /** `null` when the run has no readable durable transcript (unknown, never `0`). */
  readonly trajectory: TrajectoryCounts | null
  /** SDK / builtin friction classes with sample turn ids (`bench-trajectory-friction.mts`); `null` = no transcript. */
  readonly sdkFriction: SdkFrictionSummary | null
  readonly milestones: readonly Milestone[]
}

// ---------------------------------------------------------------------------------------------
// SQLite helpers (read-only, schema-probed)
// ---------------------------------------------------------------------------------------------

type Row = Record<string, unknown>
const num = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? v : null)
/** USD rounded to 1/10000 (sub-cent spend stays visible). */
const usd = (v: number | null): number | null => (v === null ? null : Math.round(v * 1e4) / 1e4)
const str = (v: unknown): string | null => (typeof v === 'string' ? v : null)
const openReadOnly = (path: string): DatabaseSync => new DatabaseSync(path, { readOnly: true })

function tableColumns(db: DatabaseSync, table: string): Set<string> | null {
  const exists = db
    .prepare(`SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = ?`)
    .get(table)
  if (!exists) return null
  return new Set(
    (db.prepare(`PRAGMA table_info(${table})`).all() as Row[]).map(c => String(c.name)),
  )
}

function parseObject(raw: unknown): Row | null {
  if (typeof raw !== 'string' || raw.length === 0) return null
  try {
    const v: unknown = JSON.parse(raw)
    return v && typeof v === 'object' && !Array.isArray(v) ? (v as Row) : null
  } catch (err) {
    if (err instanceof SyntaxError) return null
    throw err
  }
}

const isSqliteError = (err: unknown): boolean =>
  !!err && typeof err === 'object' && (err as { code?: unknown }).code === 'ERR_SQLITE_ERROR'

// ---------------------------------------------------------------------------------------------
// Host run summary (kovo.sqlite)
// ---------------------------------------------------------------------------------------------

interface HostRun {
  readonly runId: string | null
  readonly runsInDb: number
  readonly status: string | null
  readonly spentUsd: number | null
  readonly startedAt: number | null
  readonly lastEventAt: number | null
  readonly completed: HostEventRef | null
  readonly failed: HostEventRef | null
  readonly report: ReportKind | null
  readonly settlements: HostSettlements | null
}

function readHostRun(db: DatabaseSync): HostRun {
  const runCols = tableColumns(db, 'runs')
  const run =
    runCols?.has('id') && runCols.has('created_at')
      ? ((db.prepare('SELECT * FROM runs ORDER BY created_at DESC LIMIT 1').get() as Row) ?? null)
      : null
  const runsInDb = runCols
    ? Number((db.prepare('SELECT COUNT(*) AS n FROM runs').get() as Row).n)
    : 0
  const runId = str(run?.id)
  const evCols = tableColumns(db, 'events')
  const scoped = evCols?.has('run_id') && runId !== null
  const where = scoped ? 'AND run_id = ?' : ''
  const args = scoped ? [runId] : []
  const lastOf = (...kinds: string[]): (HostEventRef & { kind: string }) | null => {
    if (!evCols?.has('kind') || !evCols.has('detail')) return null
    const sql = `SELECT id, kind, detail, created_at FROM events WHERE kind IN (${kinds.map(() => '?')}) ${where}`
    const r = db.prepare(`${sql} ORDER BY id DESC LIMIT 1`).get(...kinds, ...args) as
      | Row
      | undefined
    if (!r) return null
    const detail = parseObject(r.detail) ?? {}
    return { kind: String(r.kind), detail, at: num(r.created_at), id: Number(r.id) }
  }
  let settlements: HostRun['settlements'] = null
  let lastEventAt: number | null = null
  if (evCols?.has('kind') && evCols.has('detail')) {
    const all: MutableTally = { total: 0, confirmed: 0, rejected: 0 }
    const bySource = tallies()
    const sql = `SELECT detail FROM events WHERE kind = 'v9.option7.verify_result' ${where} ORDER BY id`
    for (const r of db.prepare(sql).iterate(...args) as Iterable<Row>) {
      const d = parseObject(r.detail) ?? {}
      const verdict =
        d.verified === true || d.confirmed === true || d.outcome === 'confirmed'
          ? 'confirmed'
          : 'rejected'
      for (const t of [all, bySource[settlementSourceOf(d)]]) {
        t.total += 1
        t[verdict] += 1
      }
    }
    settlements = { ...all, bySource }
    if (evCols.has('created_at'))
      lastEventAt = num(
        (
          db
            .prepare(`SELECT MAX(created_at) AS t FROM events WHERE 1 = 1 ${where}`)
            .get(...args) as Row
        ).t,
      )
  }
  return {
    runId,
    runsInDb,
    status: str(run?.status),
    spentUsd: num(run?.spent_usd),
    startedAt: num(run?.created_at),
    lastEventAt,
    completed: lastOf('v9.option7.completed'),
    failed: lastOf('v9.option7.failed'),
    report: reportKindOf(lastOf(...REPORT_EVENT_KINDS)?.kind),
    settlements,
  }
}

// ---------------------------------------------------------------------------------------------
// Durable transcripts (agent-sessions/*.sqlite)
// ---------------------------------------------------------------------------------------------

interface TurnRow {
  readonly actor: string
  readonly root: boolean
  readonly turn: number | null
  readonly ts: number | null
  readonly order: number
  readonly calls: readonly { name: string; args: Row; result: ToolResult | null }[]
}
interface ToolResult {
  readonly exit: number | null
  readonly isError: boolean
  readonly body: string
}

/** Branch actor: the conversation id after the run-scoped prefix (`<runId>:coordinator`, `<runId>:w3`). */
function branchActor(branchId: unknown): { actor: string; root: boolean } {
  const b = typeof branchId === 'string' ? branchId : ''
  const actor = b.slice(b.lastIndexOf(':') + 1)
  return { actor, root: actor === SWARM_COORDINATOR_CONVERSATION_ID }
}

function resultOf(msg: Row): ToolResult {
  const content = Array.isArray(msg.content) ? (msg.content as Row[]) : []
  const text = content
    .filter(c => c?.type === 'text' && typeof c.text === 'string')
    .map(c => String(c.text))
    .join('\n')
  const m = EXIT_LINE_RE.exec(text)
  return {
    exit: m ? Number(m[1]) : null,
    isError: msg.isError === true,
    body: m ? text.slice(m[0].length) : text,
  }
}

function turnRowOf(record: Row, order: number): TurnRow | null {
  const model = record.model
  const data = (record.data && typeof record.data === 'object' ? record.data : {}) as Row
  if (!Array.isArray(model)) return null
  const results = new Map<string, ToolResult>()
  for (const msg of model as Row[])
    if (msg?.role === 'toolResult' && typeof msg.toolCallId === 'string')
      results.set(msg.toolCallId, resultOf(msg))
  const calls: TurnRow['calls'][number][] = []
  let ts: number | null = null
  for (const msg of model as Row[]) {
    if (msg?.role !== 'assistant') continue
    ts ??= num(msg.timestamp)
    for (const block of Array.isArray(msg.content) ? (msg.content as Row[]) : []) {
      if (block?.type !== 'toolCall' || typeof block.name !== 'string') continue
      const args =
        block.arguments && typeof block.arguments === 'object' ? (block.arguments as Row) : {}
      calls.push({ name: block.name, args, result: results.get(String(block.id)) ?? null })
    }
  }
  return { ...branchActor(data.branchId), turn: num(data.turn), ts, order, calls }
}

type TranscriptRead =
  | { readonly status: 'ok'; readonly sessions: number; readonly rows: readonly TurnRow[] }
  | {
      readonly status: 'missing' | 'unreadable'
      readonly sessions: number
      readonly rows: readonly []
    }

function readTranscripts(dataDir: string): TranscriptRead {
  const dir = join(dataDir, SESSIONS_DIR)
  if (!existsSync(dir)) return { status: 'missing', sessions: 0, rows: [] }
  const rows: TurnRow[] = []
  let sessions = 0
  for (const name of readdirSync(dir).sort()) {
    if (!name.endsWith('.sqlite')) continue
    let db: DatabaseSync | null = null
    try {
      db = openReadOnly(join(dir, name))
      const cols = tableColumns(db, 'entries')
      if (!cols?.has('record')) continue
      sessions += 1
      const order = cols.has('commit_seq') ? 'commit_seq' : 'id'
      for (const r of db
        .prepare(`SELECT record FROM entries ORDER BY ${order}`)
        .iterate() as Iterable<Row>) {
        const rec = parseObject(r.record)
        const row = rec ? turnRowOf(rec, rows.length) : null
        if (row) rows.push(row)
      }
    } catch (err) {
      if (!isSqliteError(err)) throw err
      return { status: 'unreadable', sessions, rows: [] }
    } finally {
      db?.close()
    }
  }
  if (sessions === 0) return { status: 'missing', sessions: 0, rows: [] }
  rows.sort((a, b) => (a.ts ?? 0) - (b.ts ?? 0) || a.order - b.order)
  return { status: 'ok', sessions, rows }
}

// ---------------------------------------------------------------------------------------------
// Trajectory fold
// ---------------------------------------------------------------------------------------------

const isWorkerMode = (v: unknown): v is RootWorkerMode => ROOT_WORKER_MODES.some(m => m === v)

function foldTrajectory(
  rows: readonly TurnRow[],
  code: FunnelReader['sanitizeCode'],
  startedAt: number | null,
): { counts: TrajectoryCounts; milestones: Milestone[]; friction: SdkFrictionSummary } {
  const friction = createSdkFrictionCollector(code)
  const workers = { total: 0, verify: 0, audit: 0 }
  const board = new Map<string, { count: number; errors: number }>()
  const c = {
    rootTurns: 0,
    workerTurns: 0,
    spawnRefused: 0,
    kovoRunCalls: 0,
    kovoRunErrors: 0,
    proveCalls: 0,
    proveConfirmed: 0,
    builtinRefused: 0,
    finishScanCalls: 0,
  }
  const milestones: Milestone[] = []
  const t0 = startedAt ?? rows.find(r => r.ts !== null)?.ts ?? null
  for (const row of rows) {
    if (row.root) c.rootTurns += 1
    else c.workerTurns += 1
    const base = {
      ts: row.ts,
      atSec: row.ts !== null && t0 !== null ? Math.round((row.ts - t0) / 1000) : null,
      actor: code(row.actor) ?? 'unknown',
      turn: row.turn,
    }
    for (const call of row.calls) {
      const exit = call.result?.exit ?? null
      const failed = call.result === null || call.result.isError || exit !== 0
      if (call.name === 'spawn_worker') {
        const m = call.result ? SPAWNED_RE.exec(call.result.body) : null
        if (m && isWorkerMode(m[2])) {
          workers.total += 1
          workers[m[2]] += 1
          milestones.push({
            ...base,
            kind: 'spawn',
            code: null,
            exit,
            worker: code(m[1]) ?? 'unknown',
            mode: m[2],
          })
        } else {
          c.spawnRefused += 1
          milestones.push({ ...base, kind: 'spawn_refused', code: null, exit })
        }
      } else if (call.name === 'finish_scan') {
        c.finishScanCalls += 1
        milestones.push({ ...base, kind: 'finish_scan', code: code(call.args.disposition), exit })
      } else if (call.name === 'bash' && typeof call.args.command === 'string') {
        const stdin = typeof call.args.stdin === 'string' ? call.args.stdin : undefined
        const parsed = parseCodingSwarmCommand(call.args.command, stdin, 'transcript')
        const v =
          parsed.kind === 'builtin' && parsed.builtin === 'kovo-run'
            ? classifyKovoRunCall(parsed.argv, parsed.pipeTail !== undefined, call.result)
            : null
        const turnId = `${base.actor}#${fmt(row.turn)}`
        friction.observe({
          turnId,
          command: call.args.command,
          parsed,
          kovoRun: v,
          result: call.result,
        })
        if (parsed.kind === 'error') {
          c.builtinRefused += 1
          milestones.push({ ...base, kind: 'builtin_refused', code: null, exit })
        } else if (v !== null && parsed.kind === 'builtin') {
          c.kovoRunCalls += 1
          if (v.kind !== 'prove') {
            if (failed) c.kovoRunErrors += 1
            continue
          }
          c.proveCalls += 1
          if (v.confirmed) c.proveConfirmed += 1
          const argvOracle = parsed.argv[parsed.argv.indexOf('--prove') + 1]
          milestones.push({
            ...base,
            kind: 'prove',
            code: code(v.reasonCode),
            exit,
            oracle: code(v.oracle ?? argvOracle ?? null),
            confirmed: v.confirmed,
          })
        } else if (parsed.kind === 'builtin' && parsed.builtin === 'kovo-board') {
          const sub = code(parsed.argv[0] ?? 'none') ?? 'none'
          const cell = board.get(sub) ?? { count: 0, errors: 0 }
          cell.count += 1
          if (failed) cell.errors += 1
          board.set(sub, cell)
          milestones.push({ ...base, kind: 'board', code: sub, exit })
        }
      }
    }
  }
  const bySubcommand = [...board.entries()]
    .map(([subcommand, v]) => ({ subcommand, ...v }))
    .sort((a, b) => b.count - a.count || (a.subcommand < b.subcommand ? -1 : 1))
  return {
    counts: {
      ...c,
      workers,
      boardCommands: {
        total: bySubcommand.reduce((n, s) => n + s.count, 0),
        errors: bySubcommand.reduce((n, s) => n + s.errors, 0),
        bySubcommand,
      },
    },
    milestones,
    friction: friction.summary(),
  }
}

// ---------------------------------------------------------------------------------------------
// Labels + pair role
// ---------------------------------------------------------------------------------------------

/** The run directory: the data dir itself, or its parent when the data dir is a `data` / `kovo-data` holder. */
export function runDirOf(dbPath: string): string {
  const dataDir = dirname(resolve(dbPath))
  return DATA_DIR_NAMES.has(basename(dataDir)) ? dirname(dataDir) : dataDir
}

/** Run label: the nearest path segment that is neither a data holder nor a run stamp (stamp suffix stripped). */
export function runLabelOf(runDir: string, root: string | null): string {
  const rel = root ? relative(root, runDir) : runDir
  const segments = rel.split(sep).filter(s => s && !DATA_DIR_NAMES.has(s) && !RUN_STAMP_RE.test(s))
  const label = segments.at(-1) ?? basename(runDir)
  return label.replace(RUN_STAMP_SUFFIX_RE, '') || label
}

/** Explicit pair-role markers from the run's sibling `scorecard.json` (absent / unreadable => none). */
function scorecardMarkers(runDir: string): Row {
  const path = join(runDir, 'scorecard.json')
  if (!existsSync(path)) return {}
  return parseObject(readFileSync(path, 'utf8')) ?? {}
}

// ---------------------------------------------------------------------------------------------
// Public library
// ---------------------------------------------------------------------------------------------

export interface ExtractOptions {
  /** Walk root used to derive the label (`null` = absolute path segments). */
  readonly runsRoot?: string | null
  /** Explicit label override. */
  readonly label?: string
}

export async function extractRunTrajectoryDigest(
  dbPath: string,
  opts: ExtractOptions = {},
): Promise<RunTrajectoryDigest> {
  const reader = await loadFunnelReader()
  const code = reader.sanitizeCode
  const runDir = runDirOf(dbPath)
  const root = opts.runsRoot ?? null
  const app = reader.sanitizeLabel(opts.label ?? runLabelOf(runDir, root))
  const sc = scorecardMarkers(runDir)
  const pairRole = classifyPairMember({
    target: app,
    cohort: str(sc.cohort),
    role: str(sc.role),
    kind: str(sc.kind),
    variant: str(sc.variant),
    cleanTwin: typeof sc.cleanTwin === 'boolean' ? sc.cleanTwin : null,
  })
  const runDirLabel = root ? relative(root, runDir) || '.' : basename(runDir)
  const transcript = readTranscripts(dirname(resolve(dbPath)))
  const read = await readHostAndFunnel(dbPath, reader)
  const host = read?.host ?? null
  const completed = host?.completed?.detail ?? null
  const outcome = runOutcomeOf(host?.completed ?? null, host?.failed ?? null)
  const startedAt = host?.startedAt ?? null
  const fold = transcript.status === 'ok' ? foldTrajectory(transcript.rows, code, startedAt) : null
  const milestones = fold ? fold.milestones : []
  const t0 = startedAt ?? milestones.find(m => m.ts !== null)?.ts ?? null
  const hostEvents = [
    ['stop', host?.completed, completed?.stopReason ?? completed?.terminationReason],
    ['failed', host?.failed, outcome.kind === 'failed' ? outcome.stopReason : null],
  ] as const
  for (const [kind, ev, c] of hostEvents)
    if (ev) {
      const atSec = ev.at !== null && t0 !== null ? Math.round((ev.at - t0) / 1000) : null
      milestones.push({
        ts: ev.at,
        atSec,
        actor: 'host',
        turn: null,
        kind,
        code: code(c),
        exit: null,
      })
    }
  const elapsedMs = num(outcome.kind === 'missing' ? null : outcome.event.detail.elapsedMs)
  const findings: FindingsRead = read?.funnel.findings ?? {
    status: 'unavailable',
    reason: UNREADABLE,
  }
  const rejects = new Map<string, number>()
  for (const t of read?.funnel.rejections ?? [])
    if (t.stage === reader.REJECTION_STAGES.verify)
      rejects.set(t.reasonCode, (rejects.get(t.reasonCode) ?? 0) + t.count)
  return {
    app,
    runDir: reader.sanitizeLabel(runDirLabel),
    runId: code(host?.runId),
    runsInDb: host?.runsInDb ?? 0,
    pairRole,
    readError: read ? null : UNREADABLE,
    status: code(host?.status),
    ...outcomeFields(outcome, code),
    report: host?.report ?? null,
    terminalDisposition: code(completed?.terminalDisposition ?? null),
    spentUsd: usd(host?.spentUsd ?? num(completed?.costUsd)),
    durationSec:
      elapsedMs !== null
        ? Math.round(elapsedMs / 1000)
        : startedAt !== null && host !== null && host.lastEventAt !== null
          ? Math.round((host.lastEventAt - startedAt) / 1000)
          : null,
    hostSettlements: host?.settlements ?? null,
    confirmedCount: findings.status === 'ok' ? findings.confirmed : null,
    findingsStatus: findings.status,
    findingsUnavailableReason: findings.status === 'ok' ? null : findings.reason,
    topRejectReasons: [...rejects.entries()]
      .sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1))
      .map(([reasonCode, count]) => ({ reasonCode, count })),
    transcript: {
      status: transcript.status,
      sessions: transcript.sessions,
      rows: transcript.rows.length,
    },
    trajectory: fold ? fold.counts : null,
    sdkFriction: fold ? fold.friction : null,
    milestones: milestones.sort((a, b) => (a.ts ?? Infinity) - (b.ts ?? Infinity)),
  }
}

/** A `kovo.sqlite` that SQLite cannot open / read (corrupt, not a DB): reported, never a silent `0`. */
const UNREADABLE = 'kovo_sqlite_unreadable'

async function readHostAndFunnel(
  dbPath: string,
  reader: FunnelReader,
): Promise<{ host: HostRun; funnel: Awaited<ReturnType<FunnelReader['readFunnel']>> } | null> {
  try {
    const db = openReadOnly(dbPath)
    try {
      return { host: readHostRun(db), funnel: await reader.readFunnel(dbPath) }
    } finally {
      db.close()
    }
  } catch (err) {
    if (!isSqliteError(err)) throw err
    return null
  }
}

/**
 * Reconciled settlement denominators. `host` sums every run with readable host settlements per `source`: floor
 * differentials (host-only, no agent command), agent proof scripts and pre-tag `untagged` rows. `agentProve` compares
 * transcript `kovo-run --prove` commands with host `agent_prove` settlements over the reconciled runs only (readable
 * transcript + host settlements + zero untagged rows), so floor rejections never enter the agent's denominator.
 */
export interface SettlementCensus {
  readonly host: { readonly runs: number } & Readonly<Record<SettlementSourceKey, SettlementTally>>
  readonly agentProve: {
    readonly runs: number
    readonly commands: number
    readonly commandsConfirmed: number
    readonly settled: SettlementTally
    /** `commands - settled.total`: >0 = commands with no host verdict (dry run, preflight); <0 = untranscribed. */
    readonly commandSettlementGap: number
  }
}

export function buildSettlementCensus(digests: readonly RunTrajectoryDigest[]): SettlementCensus {
  const host = tallies()
  const agent = {
    runs: 0,
    commands: 0,
    commandsConfirmed: 0,
    settled: { total: 0, confirmed: 0, rejected: 0 },
  }
  const add = (into: MutableTally, t: SettlementTally): void => {
    into.total += t.total
    into.confirmed += t.confirmed
    into.rejected += t.rejected
  }
  let hostRuns = 0
  for (const d of digests) {
    const s = d.hostSettlements
    if (!s) continue
    hostRuns += 1
    for (const k of SETTLEMENT_SOURCE_KEYS) add(host[k], s.bySource[k])
    if (!d.trajectory || d.transcript.status !== 'ok' || s.bySource.untagged.total > 0) continue
    agent.runs += 1
    agent.commands += d.trajectory.proveCalls
    agent.commandsConfirmed += d.trajectory.proveConfirmed
    add(agent.settled, s.bySource.agent_prove)
  }
  return {
    host: { runs: hostRuns, ...host },
    agentProve: { ...agent, commandSettlementGap: agent.commands - agent.settled.total },
  }
}

export interface TrajectoryOverview {
  readonly schema: typeof SCHEMA
  readonly truncated: boolean
  readonly runCount: number
  readonly pairRoles: Readonly<Record<PairRole, number>>
  readonly findingsUnavailable: number
  readonly hostSummaryMissing: number
  readonly transcriptsMissing: number
  readonly settlementCensus: SettlementCensus
  /** Friction classes over every run with a transcript, plus `failedRuns` (`v9.option7.failed` stop reasons). */
  readonly sdkFriction: SdkFrictionSummary & { readonly failedRuns: FrictionBucket }
  readonly runs: readonly (Omit<RunTrajectoryDigest, 'milestones'> & {
    readonly milestoneCount: number
  })[]
}

export function buildTrajectoryOverview(
  digests: readonly RunTrajectoryDigest[],
  opts: { readonly truncated?: boolean } = {},
): TrajectoryOverview {
  const pairRoles = { [PAIR_ROLES.target]: 0, [PAIR_ROLES.cleanTwin]: 0, [PAIR_ROLES.unknown]: 0 }
  for (const d of digests) pairRoles[d.pairRole] += 1
  return {
    schema: SCHEMA,
    truncated: opts.truncated ?? false,
    runCount: digests.length,
    pairRoles,
    findingsUnavailable: digests.filter(d => d.findingsStatus === 'unavailable').length,
    hostSummaryMissing: digests.filter(d => d.hostSummary === 'missing').length,
    transcriptsMissing: digests.filter(d => d.transcript.status !== 'ok').length,
    settlementCensus: buildSettlementCensus(digests),
    sdkFriction: {
      ...mergeSdkFriction(digests),
      failedRuns: bucketOf(
        digests.flatMap(d =>
          d.outcome === 'failed' ? [{ reason: d.stopReason ?? 'uncoded', sample: d.runDir }] : [],
        ),
      ),
    },
    runs: digests.map(({ milestones, ...rest }) => ({
      ...rest,
      milestoneCount: milestones.length,
    })),
  }
}

// ---------------------------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------------------------

const fmt = (v: unknown): string => (v === null || v === undefined ? '-' : String(v))

function milestoneLine(m: Milestone): string {
  const when = `${fmt(m.atSec)}s`
  const who = `${m.actor}${m.turn !== null ? `#${m.turn}` : ''}`
  const exit = m.exit !== null && m.exit !== 0 ? ` exit=${m.exit}` : ''
  switch (m.kind) {
    case 'spawn':
      return `- ${when} ${who} spawn ${m.worker} mode=${m.mode}`
    case 'prove':
      return `- ${when} ${who} prove ${fmt(m.oracle)} -> ${m.confirmed ? 'CONFIRMED' : `rejected:${fmt(m.code)}`}${exit}`
    case 'board':
      return `- ${when} ${who} board ${fmt(m.code)}${exit}`
    case 'finish_scan':
      return `- ${when} ${who} finish_scan ${fmt(m.code)}${exit}`
    case 'stop':
    case 'failed':
      return `- ${when} host ${m.kind} ${fmt(m.code)}`
    case 'spawn_refused':
    case 'builtin_refused':
      return `- ${when} ${who} ${m.kind}${exit}`
  }
}

const tallyLine = (t: SettlementTally): string => `${t.total}/${t.confirmed}c`

function settlementsLine(s: HostSettlements | null): string {
  if (!s) return '-'
  const parts = SETTLEMENT_SOURCE_KEYS.map(k => `${k} ${tallyLine(s.bySource[k])}`)
  return `${s.total} (confirmed ${s.confirmed}; ${parts.join(', ')})`
}

function runSection(d: RunTrajectoryDigest): string[] {
  const t = d.trajectory
  const lines = [
    `## ${d.runDir} (${d.pairRole})`,
    '',
    `- outcome=${d.outcome} status=${fmt(d.status)} stop=${fmt(d.stopReason)} ` +
      `disposition=${fmt(d.terminalDisposition)} report=${fmt(d.report)} hostSummary=${d.hostSummary} ` +
      `spent=$${fmt(d.spentUsd)} duration=${fmt(d.durationSec)}s` +
      (d.failure
        ? ` error=${fmt(d.failure.errorName)} settlement=${fmt(d.failure.settlement)}`
        : ''),
    `- confirmed=${fmt(d.confirmedCount)} findings=${d.findingsStatus}` +
      `${d.findingsUnavailableReason ? `(${d.findingsUnavailableReason})` : ''} ` +
      `settlements=${settlementsLine(d.hostSettlements)}`,
    `- transcript=${d.transcript.status} sessions=${d.transcript.sessions} rows=${d.transcript.rows}` +
      (d.readError ? ` readError=${d.readError}` : ''),
  ]
  if (t)
    lines.push(
      `- rootTurns=${t.rootTurns} workerTurns=${t.workerTurns} workers=${t.workers.total} ` +
        `(verify ${t.workers.verify} / audit ${t.workers.audit}, refused ${t.spawnRefused})`,
      `- kovo-run=${t.kovoRunCalls} (errors ${t.kovoRunErrors}) prove=${t.proveCalls} ` +
        `(confirmed ${t.proveConfirmed}) builtinRefused=${t.builtinRefused} finish_scan=${t.finishScanCalls}`,
      `- board=${t.boardCommands.total} (errors ${t.boardCommands.errors}): ` +
        (t.boardCommands.bySubcommand
          .map(s => `${s.subcommand}:${s.count}/${s.errors}err`)
          .join(' ') || '-'),
    )
  lines.push(
    `- topRejectReasons: ${d.topRejectReasons.map(r => `${r.reasonCode}:${r.count}`).join(' ') || '-'}`,
    '',
    '### Milestones',
    '',
    ...(d.milestones.length ? d.milestones.map(milestoneLine) : ['- none']),
    '',
    ...renderSdkFriction(d.sdkFriction),
  )
  return lines
}

export function renderAppTimeline(app: string, digests: readonly RunTrajectoryDigest[]): string {
  return [
    `# Trajectory timeline: ${app} (${digests.length} run(s), $0 LLM)`,
    '',
    ...digests.flatMap(runSection),
  ].join('\n')
}

export function renderOverviewMarkdown(o: TrajectoryOverview): string {
  const lines = [
    `### Trajectory digest (${o.runCount} runs, $0 LLM)`,
    '',
    '| app | run | role | status | stop | conf | root turns | workers v/a | prove | board err | top reject |',
    '|---|---|---|---|---|---|---|---|---|---|---|',
  ]
  for (const r of o.runs) {
    const t = r.trajectory
    const stop = `${fmt(r.stopReason)}${r.hostSummary === 'missing' ? ' (no host summary)' : ''}`
    const status = r.outcome === 'failed' ? `failed (${fmt(r.status)})` : fmt(r.status)
    const workers = t ? `${t.workers.verify}/${t.workers.audit}` : '-'
    const top = r.topRejectReasons[0]
    lines.push(
      `| ${r.app} | ${r.runDir} | ${r.pairRole} | ${status} | ${stop} | ` +
        `${fmt(r.confirmedCount)} | ${fmt(t?.rootTurns)} | ${workers} | ${fmt(t?.proveCalls)} | ` +
        `${fmt(t?.boardCommands.errors)} | ${top ? `${top.reasonCode}:${top.count}` : '-'} |`,
    )
  }
  const { host, agentProve: a } = o.settlementCensus
  lines.push(
    '',
    `- host settlements (${host.runs} runs): ` +
      SETTLEMENT_SOURCE_KEYS.map(k => `${k} ${tallyLine(host[k])}`).join(', '),
    `- agent --prove (${a.runs} reconciled runs): commands ${a.commands} (confirmed ${a.commandsConfirmed}) vs ` +
      `agent_prove settlements ${tallyLine(a.settled)}, gap ${a.commandSettlementGap}`,
  )
  const { failedRuns, ...friction } = o.sdkFriction
  lines.push('', ...renderSdkFriction(friction, { failedRuns }))
  if (o.truncated) lines.push('', '- note: discovery truncated (walk depth hit)')
  return lines.join('\n')
}

// ---------------------------------------------------------------------------------------------
// Discovery + CLI
// ---------------------------------------------------------------------------------------------

/** `kovo.sqlite` files under `root`; a run's data dir is a leaf (its `repos/`, `artifacts/` are never walked). */
export function discoverRunDbs(root: string): { found: string[]; truncated: boolean } {
  const found: string[] = []
  let truncated = false
  const walk = (dir: string, depth: number): void => {
    const db = join(dir, SQLITE_NAME)
    if (existsSync(db) && statSync(db).isFile()) {
      found.push(db)
      return
    }
    if (depth >= WALK_DEPTH) {
      truncated = true
      return
    }
    let entries
    try {
      entries = readdirSync(dir, { withFileTypes: true })
    } catch (err) {
      const errCode = (err as { code?: unknown }).code
      if (errCode === 'EACCES' || errCode === 'ENOENT') return
      throw err
    }
    for (const e of entries.sort((a, b) => (a.name < b.name ? -1 : 1)))
      if (
        e.isDirectory() &&
        e.name !== 'node_modules' &&
        e.name !== SESSIONS_DIR &&
        !e.name.startsWith('.')
      )
        walk(join(dir, e.name), depth + 1)
  }
  walk(root, 0)
  return { found, truncated }
}

export async function buildDigests(p: {
  readonly runsDir?: string | undefined
  readonly db?: string | undefined
}): Promise<{ digests: RunTrajectoryDigest[]; truncated: boolean }> {
  if (p.runsDir) {
    const root = resolve(p.runsDir)
    if (!existsSync(root) || !statSync(root).isDirectory())
      throw new UsageError('runs_dir_not_found')
    const { found, truncated } = discoverRunDbs(root)
    if (!found.length) throw new UsageError(`no ${SQLITE_NAME} found under --runs-dir`)
    const digests: RunTrajectoryDigest[] = []
    for (const path of found)
      digests.push(await extractRunTrajectoryDigest(path, { runsRoot: root }))
    return { digests, truncated }
  }
  if (p.db) {
    const path = resolve(p.db)
    if (!existsSync(path) || !statSync(path).isFile()) throw new UsageError('db_not_found')
    return { digests: [await extractRunTrajectoryDigest(path)], truncated: false }
  }
  throw new UsageError('pass --runs-dir <dir> or --db <kovo.sqlite>')
}

/** Write `overview.json` + one `<app>-timeline.md` per app label; returns the written file names. */
export function writeDigestOutputs(
  outDir: string,
  overview: TrajectoryOverview,
  digests: readonly RunTrajectoryDigest[],
): string[] {
  mkdirSync(outDir, { recursive: true })
  writeFileSync(join(outDir, 'overview.json'), `${JSON.stringify(overview, null, 2)}\n`)
  const byApp = new Map<string, RunTrajectoryDigest[]>()
  for (const d of digests) byApp.set(d.app, [...(byApp.get(d.app) ?? []), d])
  const written = ['overview.json']
  for (const [app, runs] of [...byApp.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
    const name = `${app}-timeline.md`
    writeFileSync(join(outDir, name), `${renderAppTimeline(app, runs)}\n`)
    written.push(name)
  }
  return written
}

export async function main(
  argv: readonly string[] = process.argv.slice(2),
  write: (s: string) => void = s => void process.stdout.write(s),
): Promise<number> {
  try {
    const { values } = parseArgs({
      args: [...argv],
      options: {
        'runs-dir': { type: 'string' },
        db: { type: 'string' },
        'out-dir': { type: 'string' },
        json: { type: 'boolean' },
        help: { type: 'boolean', short: 'h' },
      },
      strict: true,
    })
    if (values.help) {
      write(`${USAGE}\n`)
      return 0
    }
    if (values['runs-dir'] && values.db) throw new UsageError('--runs-dir and --db are exclusive')
    const { digests, truncated } = await buildDigests({
      runsDir: values['runs-dir'],
      db: values.db,
    })
    const overview = buildTrajectoryOverview(digests, { truncated })
    if (values['out-dir']) writeDigestOutputs(resolve(values['out-dir']), overview, digests)
    write(values.json ? `${JSON.stringify(overview)}\n` : `${renderOverviewMarkdown(overview)}\n`)
    return 0
  } catch (error) {
    const errCode = (error as { code?: unknown } | null)?.code
    if (error instanceof UsageError || errCode === 'ERR_PARSE_ARGS_UNKNOWN_OPTION') {
      process.stderr.write(`bench-trajectory-digest: ${(error as Error).message}\n${USAGE}\n`)
      return 2
    }
    throw error
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  void main().then(code => {
    process.exitCode = code
  })
}
