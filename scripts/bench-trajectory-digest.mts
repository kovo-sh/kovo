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
 * It writes owner-only `<out-dir>/overview.json` and one chronological `<app>-timeline.md` per app.
 *
 * Secret-free contract: only counts, timestamps and sanitized codes leave this module (`sanitizeCode` /
 * `sanitizeLabel` of `scripts/lib/sqlite-funnel-reader.mjs`). Tool arguments, briefs, areas, HTTP traces, bodies,
 * headers and event `message` text are parsed in-process and never emitted.
 *
 * Sources:
 *   - findings provenance + verify-stage rejection histogram: `readFunnel` (`sqlite-funnel-reader.mjs`); a missing or
 *     unknown `findings` schema is `findingsStatus: 'unavailable'`, never a silent `0`;
 *   - `bash` builtin parsing + typed `dispatch` outcomes: the host's own `parseCodingSwarmCommand` (transcript mode)
 *     and the relay's execution-time `workspace.relay.dispatch.*` counters (`scripts/lib/bench-trajectory-dispatch.mts`);
 *   - stored rejected leads by probe status: `bench-trajectory-kernel-gaps.mts` (database-wide counts).
 * A run without durable transcripts reports `transcript.status: 'missing'` and `null` trajectory counters (never `0`);
 * `outcome` is the run's terminal host event: `completed`, `failed` (`v9.option7.failed`: concrete stop reason, error
 * class, failure settlement; never `runs.status` `complete`) or `missing` (killed before either: `hostSummary:
 * 'missing'`); `report` is the latest `report.complete` / `report.partial` kind. Verdict rows written before the
 * `source` tag are attributed by their host settlement `mode` (`scripts/lib/bench-trajectory-classify.mts`).
 * `sdkFriction` (per run + overview aggregate, `scripts/lib/bench-trajectory-friction.mts`) tallies builtin refusals,
 * script errors, SDK misuse, usage errors, unread / dry-run prove results and transport refusals as reason classes
 * with sample turn ids (never bodies); the overview adds the `failedRuns` stop-reason tally. `proveTransitions` (per
 * run) pairs consecutive same-`(oracle, mode, opKey)` proves from the staged `exchanges/p<N>.json` records under the
 * run's scratch root (`scripts/lib/bench-trajectory-prove-runs.mts`), never from rendered hint prose.
 * Milestones are bounded by the run's own durable transcript rows (the run's turn budget); the directory walk is
 * bounded by `WALK_DEPTH` and a hit is reported as `truncated`.
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { basename, dirname, join, relative, resolve, sep } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import {
  ROOT_WORKER_MODES,
  type RootWorkerMode,
} from '../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import { SWARM_COORDINATOR_CONVERSATION_ID } from '../src/server/engine/coding-swarm/types.ts'
import { classifyPairMember } from './lib/arena-pair-eligibility.mts'
import {
  type HostEventRef,
  outcomeFields,
  REPORT_EVENT_KINDS,
  type ReportKind,
  reportKindOf,
  runOutcomeOf,
  settlementSourceOf,
} from './lib/bench-trajectory-classify.mts'
import * as dispatch from './lib/bench-trajectory-dispatch.mts'
import {
  createSdkFrictionCollector,
  type SdkFrictionSummary,
} from './lib/bench-trajectory-friction.mts'
import {
  proveRunScratchParents,
  proveTransitionsOf,
  readProveRuns,
  type ProveRunsRead,
} from './lib/bench-trajectory-prove-runs.mts'
import {
  readStoredLeadRejections,
  type StoredLeadRejections,
} from './lib/bench-trajectory-kernel-gaps.mts'
import {
  buildSettlementCensus,
  isRoutedSettlement,
  type HostSettlements,
  type MutableTally,
  type SettlementCensus,
  type SettlementTally,
  tallies,
} from './lib/bench-trajectory-settlement.mts'
import {
  buildTrajectoryOverview,
  type Milestone,
  renderOverviewMarkdown,
  type RunTrajectoryDigest,
  type TrajectoryCounts,
  writeDigestOutputs,
} from './lib/bench-trajectory-render.mts'

export type {
  BoardCommandCount,
  Milestone,
  MilestoneKind,
  RunTrajectoryDigest,
  TrajectoryCounts,
  TrajectoryOverview,
} from './lib/bench-trajectory-render.mts'
export {
  buildTrajectoryOverview,
  renderAppTimeline,
  renderOverviewMarkdown,
  SCHEMA,
  writeDigestOutputs,
} from './lib/bench-trajectory-render.mts'
export type { HostSettlements, SettlementCensus, SettlementTally }
export { buildSettlementCensus }

export const SQLITE_NAME = 'kovo.sqlite'
const SESSIONS_DIR = 'agent-sessions'
/** Directory-walk depth ceiling (physical); a hit is reported as `truncated`, never silent. */
export const WALK_DEPTH = 12
/** Directory names that hold a run's data, never its label. */
const DATA_DIR_NAMES: ReadonlySet<string> = new Set(['data', 'kovo-data'])
/** Warm-farm run-stamp segment / suffix (`20261204T080347Z`, `<app>-20261204T080347Z`). */
const RUN_STAMP_RE = /^\d{8}T\d{6}Z$/
const RUN_STAMP_SUFFIX_RE = /-\d{8}T\d{6}Z$/
/** Host `spawn_worker` acknowledgement (`root-orchestration.ts`). */
const SPAWNED_RE = /^spawned (\S+) mode=(\S+)/

export const USAGE = `Usage:
  node scripts/bench-trajectory-digest.mts --runs-dir <dir> [--out-dir <dir>] [--json]
  node scripts/bench-trajectory-digest.mts --db <kovo.sqlite> [--out-dir <dir>] [--json]
(default stdout: Markdown overview; --json prints overview.json)`

class UsageError extends Error {}

// Shared funnel reader (legacy untyped .mjs: typed lazy dynamic import)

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

// SQLite helpers (read-only, schema-probed)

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

// Host run summary (kovo.sqlite)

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
  readonly relayDispatch: dispatch.DispatchTally | null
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
    let routed = 0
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
      if (isRoutedSettlement(d)) routed += 1
    }
    settlements = { ...all, bySource, routed }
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
    relayDispatch: dispatch.relayDispatchOf(
      lastOf(...dispatch.COUNTER_SNAPSHOT_EVENT_KINDS)?.detail.engineCounters,
    ),
  }
}

// Durable transcripts (agent-sessions/*.sqlite)

interface TurnRow {
  readonly actor: string
  readonly root: boolean
  readonly turn: number | null
  readonly ts: number | null
  readonly order: number
  readonly calls: readonly { name: string; args: Row; result: dispatch.ToolResult | null }[]
}

/** Branch actor: the conversation id after the run-scoped prefix (`<runId>:coordinator`, `<runId>:w3`). */
function branchActor(branchId: unknown): { actor: string; root: boolean } {
  const b = typeof branchId === 'string' ? branchId : ''
  const actor = b.slice(b.lastIndexOf(':') + 1)
  return { actor, root: actor === SWARM_COORDINATOR_CONVERSATION_ID }
}

function turnRowOf(record: Row, order: number): TurnRow | null {
  const model = record.model
  const data = (record.data && typeof record.data === 'object' ? record.data : {}) as Row
  if (!Array.isArray(model)) return null
  const results = new Map<string, dispatch.ToolResult>()
  for (const msg of model as Row[])
    if (msg?.role === 'toolResult' && typeof msg.toolCallId === 'string')
      results.set(msg.toolCallId, dispatch.toolResultOf(msg))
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

// Trajectory fold

const isWorkerMode = (v: unknown): v is RootWorkerMode => ROOT_WORKER_MODES.some(m => m === v)

function foldTrajectory(
  rows: readonly TurnRow[],
  code: FunnelReader['sanitizeCode'],
  startedAt: number | null,
  proveRuns: ProveRunsRead,
): {
  counts: TrajectoryCounts
  milestones: Milestone[]
  friction: SdkFrictionSummary
  calls: dispatch.DispatchTally
} {
  const friction = createSdkFrictionCollector(code)
  friction.observeProveRuns(proveRuns)
  const calls = dispatch.createDispatchCollector()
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
    proveNonSettling: 0,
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
        const routed = dispatch.classifyBashCall(call.args.command, call.args.stdin, call.result)
        const { parsed, kovoRun: v, relayed } = routed
        calls.observe(routed.outcome)
        const turnId = `${base.actor}#${row.turn ?? '-'}`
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
        } else if (relayed !== null) {
          dispatch.tallyRelayedKovoRuns(c, relayed) // confirmed only from a rendered `"confirmed": true` document
        } else if (v !== null && parsed.kind === 'builtin') {
          c.kovoRunCalls += 1
          if (v.kind !== 'prove') {
            if (failed) c.kovoRunErrors += 1
            continue
          }
          c.proveCalls += 1
          if (v.confirmed) c.proveConfirmed += 1
          if (!v.settles) c.proveNonSettling += 1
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
    calls: calls.tally(),
  }
}

// Labels + pair role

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
  const scratchParents = proveRunScratchParents(dirname(resolve(dbPath)), runDir, process.env)
  const proveRuns = readProveRuns(scratchParents, host?.runId ?? null)
  const fold =
    transcript.status === 'ok' ? foldTrajectory(transcript.rows, code, startedAt, proveRuns) : null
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
    storedLeadRejections: read?.storedLeadRejections ?? null,
    transcript: {
      status: transcript.status,
      sessions: transcript.sessions,
      rows: transcript.rows.length,
    },
    trajectory: fold ? fold.counts : null,
    sdkFriction: fold ? fold.friction : null,
    dispatch: { calls: fold ? fold.calls : null, relay: host?.relayDispatch ?? null },
    proveTransitions: proveTransitionsOf(proveRuns, code),
    milestones: milestones.sort((a, b) => (a.ts ?? Infinity) - (b.ts ?? Infinity)),
  }
}

/** A `kovo.sqlite` that SQLite cannot open / read (corrupt, not a DB): reported, never a silent `0`. */
const UNREADABLE = 'kovo_sqlite_unreadable'

async function readHostAndFunnel(
  dbPath: string,
  reader: FunnelReader,
): Promise<{
  host: HostRun
  funnel: Awaited<ReturnType<FunnelReader['readFunnel']>>
  storedLeadRejections: StoredLeadRejections | null
} | null> {
  try {
    const db = openReadOnly(dbPath)
    try {
      return {
        host: readHostRun(db),
        funnel: await reader.readFunnel(dbPath),
        storedLeadRejections: readStoredLeadRejections(db),
      }
    } finally {
      db.close()
    }
  } catch (err) {
    if (!isSqliteError(err)) throw err
    return null
  }
}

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
