#!/usr/bin/env node
// @coord-callable: run strategic meta-loop check
/**
 * strategic-meta-pulse (Strategic Meta-Loop, option a): a `$0`, `<3s`, zero-LLM, zero-network, read-only hourly
 * telemetry pulse for SECOND-order engineering leverage (where the fleet keeps paying a recurring tax), as opposed
 * to the first-order CPU / queue ops dashboards. It never mutates the git repo: it only runs `git log` / `git show` /
 * `git diff` / `git rev-list` reads.
 *
 * Triggers (pure `evaluateStrategicTriggers(inputs)`; each tripped trigger carries its evidence + a recommendation):
 *   CONTENTION_HUB_DETECTED     merge-train queue entries settled in the window: median enqueue->land latency
 *                               > 15m, OR one file named by >= 2 conflict deferrals (`CONFLICT_DEFERRED` / a
 *                               "conflicts with ..." reason) -> Law 8 generation or leaf decomposition of that hub.
 *   REPEAT_BUG_CLASS_ESCALATE   non-merge fix commits in the window (`fix(` / `fix:` subject, `Fixes:` /
 *                               `Fixes-post-merge:` trailer): a source file fixed >= 2 times while no window commit
 *                               touching it also touched a gate (`scripts/check-*.ts|mts`) or a branded ADT
 *                               (`src/server/kernel/support/**`) -> branded ADT + `<2s` CI gate.
 *   LEGACY_COMPLEXITY_DRIFT     HEAD vs the last commit >= 24h old: `scripts/unwired-baseline.json` keep-unwired
 *                               ticket count grew, `scripts/legacy-oracle-freeze.json` frozen LOC grew (retired:
 *                               absent at HEAD reads as null and never trips), or `src/server/kernel/oracles/` net LOC grew with no oracle file deleted
 *                               and no unwired ticket retired.
 *   AUTOMATE_GLUE_LOOP          >= 4 single-job dispatch runs (`<state>/dag-runs/<id>/meta.json` with exactly one
 *                               node) started in the last hour: every one is an unbatched, hand-woken dispatch.
 *   HARVEST_SPRINT_PRACTICES    a dispatch run with >= 3 nodes, every node `ok`, closed in the last hour and not yet
 *                               cued (`<state>/strategic-meta-pulse-state.json` marker; written unless --no-write).
 *
 * Output: `--write-md` (default `$KOVO_META_REVIEW_PATH`, else `~/runs/strategic-meta-review.md`) is rewritten
 * atomically (tmp + rename) on every run. Exit 0 = ALL_CLEAR (silent on stdout); exit 10 = >= 1 trigger tripped
 * (a <= 15-line digest on stdout); exit 2 = bad flag / unreadable repo. `--json` prints the full result instead.
 *
 * CLI: node scripts/strategic-meta-pulse.mts [--json] [--write-md [path]] [--window-hours <n>] [--state-dir <dir>]
 *        [--repo <dir>] [--no-write]
 * State: `--state-dir`, else `$KOVO_STATE_DIR`, else `~/.config/kovo` (scripts/lib/kovo-state-dir.mts).
 */
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { basename, dirname, join, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { ownerAlive } from './lib/boot-safe-lock.mts'
import { readDagRuns } from './lib/dag-run-dir-reap.mts'
import { dagRunsDir } from './lib/kovo-dispatch-dag-inbox.mts'
import { resolveKovoStateDir } from './lib/kovo-state-dir.mts'
import { queuePath } from './lib/merge-train-queue.mjs'
import './lib/script-beacon.mts' // [stale-watch]

const TAG = 'strategic-meta-pulse'
export const EXIT_ALL_CLEAR = 0
export const EXIT_TRIPPED = 10
const EXIT_USAGE = 2
const DIGEST_LINES = 15
const HOUR_MS = 3_600_000
const LEGACY_LOOKBACK_MS = 24 * HOUR_MS
const DISPATCH_LOOKBACK_MS = HOUR_MS
const MARKER_RETENTION_MS = 7 * 24 * HOUR_MS
const MARKER_FILE = 'strategic-meta-pulse-state.json'
const UNWIRED_BASELINE = 'scripts/unwired-baseline.json'
/** Retired manifest: absent at HEAD, `showJson` yields null and the frozen-LOC delta never trips. */
const LEGACY_FREEZE = 'scripts/legacy-oracle-freeze.json'
const ORACLES_DIR = 'src/server/kernel/oracles/'

/** Trip thresholds (they only decide what the pulse reports; nothing is truncated or blocked). */
export const THRESHOLDS = {
  mergeLatencyMedianMs: 15 * 60_000,
  conflictsPerFile: 2,
  fixesPerFile: 2,
  singleJobDispatches: 4,
  harvestRunNodes: 3,
} as const

export type TriggerId =
  | 'CONTENTION_HUB_DETECTED'
  | 'REPEAT_BUG_CLASS_ESCALATE'
  | 'LEGACY_COMPLEXITY_DRIFT'
  | 'AUTOMATE_GLUE_LOOP'
  | 'HARVEST_SPRINT_PRACTICES'

export const TRIGGER_IDS: readonly TriggerId[] = [
  'CONTENTION_HUB_DETECTED',
  'REPEAT_BUG_CLASS_ESCALATE',
  'LEGACY_COMPLEXITY_DRIFT',
  'AUTOMATE_GLUE_LOOP',
  'HARVEST_SPRINT_PRACTICES',
]

export interface Trigger {
  id: TriggerId
  /** One-line evidence (names the exact file / hub / run). */
  detail: string
  recommendation: string
  /** Run ids a HARVEST cue covers (the marker records them); [] for every other trigger. */
  runIds: string[]
}

/** A merge-train queue entry as the pulse reads it (merge-train-queue.mjs entries carry all of these). */
export interface QueueEntryFacts {
  branch: string
  status: string | null
  reason: string
  enqueuedAtMs: number | null
  updatedAtMs: number | null
}

export interface CommitFacts {
  sha: string
  committedMs: number
  isFix: boolean
  files: string[]
}

/** A numeric fact at the 24h-old base and at HEAD; null = not present at that revision. */
export interface Delta {
  base: number | null
  head: number | null
}

export interface LegacyFacts {
  /** null = no commit >= 24h old (fresh / shallow clone): the check is reported as skipped. */
  baseSha: string | null
  unwiredTickets: Delta
  frozenLoc: Delta
  oracleNetLoc: number
  oracleFilesDeleted: number
}

export interface DagRunFacts {
  runId: string
  startTs: number
  closedTs: number | null
  closed: boolean
  nodes: { id: string; stream: string | null; status: string }[]
}

export interface PulseInputs {
  nowMs: number
  windowHours: number
  /** null = no merge-train queue file (latency / conflict facts unavailable). */
  queue: QueueEntryFacts[] | null
  commits: CommitFacts[]
  legacy: LegacyFacts
  dagRuns: DagRunFacts[]
  harvestedRunIds: ReadonlySet<string>
}

export type PulseStatus = 'ALL_CLEAR' | 'TRIPPED'

export interface PulseResult {
  status: PulseStatus
  exitCode: typeof EXIT_ALL_CLEAR | typeof EXIT_TRIPPED
  generatedAt: string
  windowHours: number
  triggers: Trigger[]
  /** Per-trigger notes for the markdown (what was measured, including skipped checks). */
  notes: Record<TriggerId, string>
}

const median = (xs: readonly number[]): number => {
  const s = [...xs].sort((a, b) => a - b)
  const mid = s.length >> 1
  return s.length % 2 ? s[mid] : (s[mid - 1] + s[mid]) / 2
}

const minutes = (ms: number): string => `${(ms / 60_000).toFixed(1)}m`

/** Render-only: name the top entries in a one-line detail, counting the rest (the JSON notes keep the totals). */
const RENDER_TOP = 5
const topList = (items: readonly string[]): string =>
  items.length > RENDER_TOP
    ? `${items.slice(0, RENDER_TOP).join(', ')} (+${items.length - RENDER_TOP} more)` // kovo-cap: render:digest
    : items.join(', ')

/** Repo paths a conflict reason names (`conflicts with main <sha>: a.ts, b.ts` / `... in plans/X.md`). */
export function conflictFiles(reason: string): string[] {
  const at = reason.indexOf('conflicts with')
  if (at < 0) return []
  const tail = reason.slice(at + 'conflicts with'.length)
  return [...new Set(tail.match(/[A-Za-z0-9_.@-]+(?:\/[A-Za-z0-9_.@*-]+)+/g) ?? [])]
}

const isConflict = (e: QueueEntryFacts): boolean =>
  e.status === 'CONFLICT_DEFERRED' || e.reason.includes('conflicts with')

function contention(
  inputs: PulseInputs,
  windowStartMs: number,
): { trigger: Trigger | null; note: string } {
  if (inputs.queue === null)
    return { trigger: null, note: 'merge-train queue absent: contention unmeasured' }
  const inWindow = inputs.queue.filter(
    e => e.updatedAtMs !== null && e.updatedAtMs >= windowStartMs,
  )
  const latencies = inWindow
    .filter(e => e.status === 'MERGED' && e.enqueuedAtMs !== null && e.updatedAtMs !== null)
    .map(e => (e.updatedAtMs as number) - (e.enqueuedAtMs as number))
    .filter(ms => ms >= 0)
  const perFile = new Map<string, string[]>()
  for (const e of inWindow.filter(isConflict))
    for (const f of conflictFiles(e.reason)) perFile.set(f, [...(perFile.get(f) ?? []), e.branch])
  const hubs = [...perFile].filter(([, bs]) => bs.length >= THRESHOLDS.conflictsPerFile)
  hubs.sort((a, b) => b[1].length - a[1].length || a[0].localeCompare(b[0]))
  const med = latencies.length ? median(latencies) : null
  const note =
    `${latencies.length} merged in window` +
    (med === null ? ' (no latency timestamps)' : `, median latency ${minutes(med)}`) +
    `, ${inWindow.filter(isConflict).length} conflict deferral(s)`
  const slow = med !== null && med > THRESHOLDS.mergeLatencyMedianMs
  if (!slow && hubs.length === 0) return { trigger: null, note }
  const parts: string[] = []
  if (slow)
    parts.push(
      `median merge latency ${minutes(med as number)} > ${minutes(THRESHOLDS.mergeLatencyMedianMs)}`,
    )
  if (hubs.length)
    parts.push(`hub ${topList(hubs.map(([f, bs]) => `${f} (${bs.length} conflict deferrals)`))}`)
  const hub = hubs.length ? hubs[0][0] : 'the slowest shared lane'
  return {
    note,
    trigger: {
      id: 'CONTENTION_HUB_DETECTED',
      detail: parts.join('; '),
      recommendation: `Law 8: generate ${hub} at train time or decompose it into per-item leaf files`,
      runIds: [],
    },
  }
}

/** A companion gate or branded ADT path (the mechanical conversion the escalation asks for). */
export const isGatePath = (f: string): boolean =>
  /^scripts\/check-[^/]+\.m?ts$/.test(f) || f.startsWith('src/server/kernel/support/')

/** Source files a repeat-fix count is about (tests, plans, ledgers and docs are collateral, not the bug site). */
const isRepeatSubject = (f: string): boolean =>
  !isGatePath(f) &&
  !f.startsWith('tests/') &&
  !f.startsWith('plans/') &&
  !/\.(json|jsonl|md)$/.test(f)

function repeatBugClass(inputs: PulseInputs): { trigger: Trigger | null; note: string } {
  const fixes = inputs.commits.filter(c => c.isFix)
  const perFile = new Map<string, Set<string>>()
  for (const c of fixes)
    for (const f of c.files.filter(isRepeatSubject))
      perFile.set(f, (perFile.get(f) ?? new Set()).add(c.sha))
  const gated = (f: string): boolean =>
    inputs.commits.some(c => c.files.includes(f) && c.files.some(isGatePath))
  const repeats = [...perFile]
    .filter(([f, shas]) => shas.size >= THRESHOLDS.fixesPerFile && !gated(f))
    .sort((a, b) => b[1].size - a[1].size || a[0].localeCompare(b[0]))
  const note = `${fixes.length} fix commit(s) in window across ${perFile.size} source file(s)`
  if (!repeats.length) return { trigger: null, note }
  const named = repeats.map(([f, s]) => `${f} (${s.size} fixes, subsystem ${dirname(f)}/)`)
  return {
    note,
    trigger: {
      id: 'REPEAT_BUG_CLASS_ESCALATE',
      detail: `repeat fixes without a companion gate/ADT: ${topList(named)}`,
      recommendation: `convert the ${basename(repeats[0][0])} bug class into a branded ADT + <2s CI gate`,
      runIds: [],
    },
  }
}

const grew = (d: Delta): boolean => d.base !== null && d.head !== null && d.head > d.base

function legacyDrift(inputs: PulseInputs): { trigger: Trigger | null; note: string } {
  const l = inputs.legacy
  if (l.baseSha === null)
    return { trigger: null, note: 'no commit >= 24h old: legacy drift unmeasured' }
  const fmt = (d: Delta) => `${d.base ?? 'absent'} -> ${d.head ?? 'absent'}`
  const note =
    `vs ${l.baseSha.slice(0, 12)}: unwired tickets ${fmt(l.unwiredTickets)}, frozen legacy LOC ` +
    `${fmt(l.frozenLoc)}, oracle net LOC ${l.oracleNetLoc >= 0 ? '+' : ''}${l.oracleNetLoc} ` +
    `(${l.oracleFilesDeleted} file(s) deleted)`
  const retired =
    l.oracleFilesDeleted > 0 ||
    (l.unwiredTickets.base !== null &&
      l.unwiredTickets.head !== null &&
      l.unwiredTickets.head < l.unwiredTickets.base)
  const parts: string[] = []
  if (grew(l.unwiredTickets)) parts.push(`${UNWIRED_BASELINE} tickets ${fmt(l.unwiredTickets)}`)
  if (grew(l.frozenLoc)) parts.push(`${LEGACY_FREEZE} frozen LOC ${fmt(l.frozenLoc)}`)
  if (l.oracleNetLoc > 0 && !retired)
    parts.push(`${ORACLES_DIR} +${l.oracleNetLoc} net LOC, no path retired`)
  if (!parts.length) return { trigger: null, note }
  return {
    note,
    trigger: {
      id: 'LEGACY_COMPLEXITY_DRIFT',
      detail: `legacy surface grew in 24h: ${parts.join('; ')}`,
      recommendation:
        'retire an old path (delete a legacy oracle or wire/drop an unwired ticket) before adding more',
      runIds: [],
    },
  }
}

const startedWithin = (r: DagRunFacts, sinceMs: number) => r.startTs >= sinceMs

function glueLoop(inputs: PulseInputs): { trigger: Trigger | null; note: string } {
  const since = inputs.nowMs - DISPATCH_LOOKBACK_MS
  const single = inputs.dagRuns.filter(r => startedWithin(r, since) && r.nodes.length === 1)
  const note = `${single.length} single-job dispatch run(s) in the last hour`
  if (single.length < THRESHOLDS.singleJobDispatches) return { trigger: null, note }
  const streams = single.map(r => r.nodes[0].stream ?? r.nodes[0].id)
  return {
    note,
    trigger: {
      id: 'AUTOMATE_GLUE_LOOP',
      detail: `${single.length} single-job dispatches in 1h: ${streams.join(', ')}`,
      recommendation: 'batch these into one DAG wave or automate the recurring glue step',
      runIds: [],
    },
  }
}

function harvest(inputs: PulseInputs): { trigger: Trigger | null; note: string } {
  const since = inputs.nowMs - DISPATCH_LOOKBACK_MS
  const clean = inputs.dagRuns.filter(
    r =>
      r.closed &&
      r.closedTs !== null &&
      r.closedTs >= since &&
      r.nodes.length >= THRESHOLDS.harvestRunNodes &&
      r.nodes.every(n => n.status === 'ok'),
  )
  const fresh = clean.filter(r => !inputs.harvestedRunIds.has(r.runId))
  const note = `${clean.length} clean multi-job DAG run(s) closed in the last hour (${fresh.length} not yet cued)`
  if (!fresh.length) return { trigger: null, note }
  return {
    note,
    trigger: {
      id: 'HARVEST_SPRINT_PRACTICES',
      detail: `clean DAG wave(s): ${fresh.map(r => `${r.runId} (${r.nodes.length} jobs, 0 failed)`).join(', ')}`,
      recommendation: 'harvest stopwatch-proven speedups from this wave into permanent rules/gates',
      runIds: fresh.map(r => r.runId),
    },
  }
}

/** Pure evaluator: same inputs -> same result (no I/O, no clock reads beyond `inputs.nowMs`). */
export function evaluateStrategicTriggers(inputs: PulseInputs): PulseResult {
  const windowStartMs = inputs.nowMs - inputs.windowHours * HOUR_MS
  const evaluated: Record<TriggerId, { trigger: Trigger | null; note: string }> = {
    CONTENTION_HUB_DETECTED: contention(inputs, windowStartMs),
    REPEAT_BUG_CLASS_ESCALATE: repeatBugClass(inputs),
    LEGACY_COMPLEXITY_DRIFT: legacyDrift(inputs),
    AUTOMATE_GLUE_LOOP: glueLoop(inputs),
    HARVEST_SPRINT_PRACTICES: harvest(inputs),
  }
  const triggers = TRIGGER_IDS.flatMap(id => evaluated[id].trigger ?? [])
  const notes = Object.fromEntries(TRIGGER_IDS.map(id => [id, evaluated[id].note])) as Record<
    TriggerId,
    string
  >
  return {
    status: triggers.length ? 'TRIPPED' : 'ALL_CLEAR',
    exitCode: triggers.length ? EXIT_TRIPPED : EXIT_ALL_CLEAR,
    generatedAt: new Date(inputs.nowMs).toISOString(),
    windowHours: inputs.windowHours,
    triggers,
    notes,
  }
}

/** The <= 15-line stdout digest for a tripped pulse (cron / coordinator wakeup input; never raw logs). */
export function renderDigest(r: PulseResult, mdPath: string | null): string {
  const lines = [
    `${TAG}: ${r.triggers.length} strategic trigger(s) tripped (window ${r.windowHours}h)`,
  ]
  for (const t of r.triggers) lines.push(`- ${t.id}: ${t.detail}`, `  -> ${t.recommendation}`)
  if (mdPath) lines.push(`report: ${mdPath}`)
  const kept =
    lines.length > DIGEST_LINES
      ? [...lines.slice(0, DIGEST_LINES - 1), '- ... (see report)']
      : lines
  return `${kept.map(l => (l.length > 300 ? `${l.slice(0, 297)}...` : l)).join('\n')}\n`
}

export function renderMarkdown(r: PulseResult): string {
  const tripped = new Map(r.triggers.map(t => [t.id, t]))
  const out = [
    '# Strategic meta review',
    '',
    `Generated ${r.generatedAt} by \`scripts/${TAG}.mts\` (window ${r.windowHours}h). Status: **${r.status}**.`,
    '',
  ]
  for (const id of TRIGGER_IDS) {
    const t = tripped.get(id)
    out.push(`## ${t ? 'TRIPPED' : 'clear'}: ${id}`, '', `- measured: ${r.notes[id]}`)
    if (t) out.push(`- evidence: ${t.detail}`, `- recommendation: ${t.recommendation}`)
    out.push('')
  }
  return out.join('\n')
}

export function writeAtomic(path: string, text: string): void {
  mkdirSync(dirname(path), { recursive: true })
  const tmp = `${path}.${process.pid}.tmp`
  writeFileSync(tmp, text)
  renameSync(tmp, path)
}

// ---------------------------------------------------------------------------------------------------------------
// Collection (read-only I/O)
// ---------------------------------------------------------------------------------------------------------------

class PulseError extends Error {}

function git(repo: string, args: string[], allowFail = false): string | null {
  const r = spawnSync('git', ['-C', repo, ...args], {
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  })
  if (r.status === 0) return r.stdout
  if (allowFail) return null
  throw new PulseError(
    `git ${args[0]} failed (exit ${r.status}): ${(r.stderr || '').trim().split('\n')[0]}`,
  )
}

const FIX_SUBJECT = /^fix(\(|!|:)/
const FIX_TRAILER = /^Fixes(-post-merge)?:/m

export function collectCommits(repo: string, sinceMs: number): CommitFacts[] {
  const out = git(repo, [
    'log',
    `--since=@${Math.floor(sinceMs / 1000)}`,
    '--no-merges',
    '--format=%x1e%H%x1f%ct%x1f%s%x1f%b%x1f',
    '--name-only',
  ]) as string
  return out
    .split('\x1e')
    .filter(chunk => chunk.trim())
    .map(chunk => {
      const [sha, ct, subject, body, names] = chunk.split('\x1f')
      return {
        sha,
        committedMs: Number(ct) * 1000,
        isFix: FIX_SUBJECT.test(subject) || FIX_TRAILER.test(body),
        files: (names ?? '').split('\n').filter(Boolean),
      }
    })
}

function showJson(repo: string, rev: string, path: string): unknown {
  const text = git(repo, ['show', `${rev}:${path}`], true)
  if (text === null) return null
  try {
    return JSON.parse(text)
  } catch (err) {
    throw new PulseError(`${rev}:${path} is not JSON: ${(err as Error).message}`)
  }
}

/** Distinct keep-unwired tickets in an unwired-baseline.json document (null = absent). */
export function unwiredTicketCount(doc: unknown): number | null {
  if (!doc || typeof doc !== 'object') return null
  const keep = (doc as { keepUnwired?: unknown }).keepUnwired
  if (!Array.isArray(keep)) return null
  return new Set(
    keep.map(e => (e && typeof e === 'object' ? (e as { ticket?: unknown }).ticket : null)),
  ).size
}

/**
 * Frozen legacy LOC in a legacy-oracle-freeze.json document (null = absent): a top-level numeric `totalLoc` /
 * `total`, else the sum of every numeric `loc` leaf.
 */
export function frozenLegacyLoc(doc: unknown): number | null {
  if (!doc || typeof doc !== 'object') return null
  const top = doc as Record<string, unknown>
  for (const k of ['totalLoc', 'total']) if (typeof top[k] === 'number') return top[k] as number
  let sum = 0
  const walk = (v: unknown): void => {
    if (Array.isArray(v)) v.forEach(walk)
    else if (v && typeof v === 'object')
      for (const [k, x] of Object.entries(v))
        typeof x === 'number' && k === 'loc' ? (sum += x) : walk(x)
  }
  walk(doc)
  return sum
}

function collectLegacy(repo: string, nowMs: number): LegacyFacts {
  const before = Math.floor((nowMs - LEGACY_LOOKBACK_MS) / 1000)
  const baseSha =
    (git(repo, ['rev-list', '-1', `--before=@${before}`, 'HEAD']) as string).trim() || null
  const none: Delta = { base: null, head: null }
  if (baseSha === null)
    return {
      baseSha,
      unwiredTickets: none,
      frozenLoc: none,
      oracleNetLoc: 0,
      oracleFilesDeleted: 0,
    }
  let net = 0
  for (const line of (
    git(repo, ['diff', '--numstat', baseSha, 'HEAD', '--', ORACLES_DIR]) as string
  ).split('\n')) {
    const [a, d] = line.split('\t')
    if (/^\d+$/.test(a ?? '') && /^\d+$/.test(d ?? '')) net += Number(a) - Number(d)
  }
  const deleted = (
    git(repo, [
      'diff',
      '--name-only',
      '--diff-filter=D',
      baseSha,
      'HEAD',
      '--',
      ORACLES_DIR,
    ]) as string
  )
    .split('\n')
    .filter(Boolean).length
  return {
    baseSha,
    unwiredTickets: {
      base: unwiredTicketCount(showJson(repo, baseSha, UNWIRED_BASELINE)),
      head: unwiredTicketCount(showJson(repo, 'HEAD', UNWIRED_BASELINE)),
    },
    frozenLoc: {
      base: frozenLegacyLoc(showJson(repo, baseSha, LEGACY_FREEZE)),
      head: frozenLegacyLoc(showJson(repo, 'HEAD', LEGACY_FREEZE)),
    },
    oracleNetLoc: net,
    oracleFilesDeleted: deleted,
  }
}

const isoMs = (v: unknown): number | null => {
  if (typeof v !== 'string') return null
  const t = Date.parse(v)
  return Number.isFinite(t) ? t : null
}

function collectQueue(env: NodeJS.ProcessEnv): QueueEntryFacts[] | null {
  const path = queuePath(env)
  if (!existsSync(path)) return null
  let doc: { entries?: unknown }
  try {
    doc = JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    throw new PulseError(`${path} is not JSON: ${(err as Error).message}`)
  }
  if (!Array.isArray(doc.entries)) throw new PulseError(`${path} has no entries[]`)
  return (doc.entries as Record<string, unknown>[]).map(e => ({
    branch: String(e.branch ?? ''),
    status: typeof e.status === 'string' ? e.status : null,
    reason: typeof e.reason === 'string' ? e.reason : '',
    enqueuedAtMs: isoMs(e.enqueuedAt),
    updatedAtMs: isoMs(e.updatedAt),
  }))
}

function collectDagRuns(env: NodeJS.ProcessEnv): { runs: DagRunFacts[]; garbled: string[] } {
  const runs: DagRunFacts[] = []
  const garbled: string[] = []
  // An abandoned run dir (unreadable, owner dead) is skipped; one whose owner may be live is reported.
  for (const e of readDagRuns(dagRunsDir(env), ownerAlive)) {
    if (e.kind === 'unjudgeable') garbled.push(`${e.name}: ${e.why}`)
    if (e.kind !== 'readable') continue
    const m = e.meta
    runs.push({
      runId: m.runId,
      startTs: m.startTs,
      closedTs: m.closedTs,
      closed: m.closed,
      nodes: m.nodes.map(n => ({ id: n.id, stream: n.stream, status: n.status })),
    })
  }
  return { runs, garbled }
}

interface MarkerDoc {
  version: 1
  harvested: Record<string, number>
}

function readMarker(path: string): MarkerDoc {
  if (!existsSync(path)) return { version: 1, harvested: {} }
  try {
    const doc = JSON.parse(readFileSync(path, 'utf8')) as MarkerDoc
    if (doc?.version === 1 && doc.harvested && typeof doc.harvested === 'object') return doc
  } catch (err) {
    throw new PulseError(`${path} is not JSON: ${(err as Error).message}`)
  }
  throw new PulseError(`${path} is malformed (expected {version:1, harvested:{}})`)
}

/** `--write-md` takes an optional value: a bare flag (or one followed by another flag) means the default path. */
function normalizeArgv(argv: readonly string[]): string[] {
  const out: string[] = []
  argv.forEach((a, i) => {
    out.push(a)
    if (a === '--write-md' && (i + 1 >= argv.length || argv[i + 1].startsWith('--'))) out.push('')
  })
  return out
}

export async function main(argv: readonly string[]): Promise<number> {
  let values
  try {
    ;({ values } = parseArgs({
      args: normalizeArgv(argv),
      options: {
        json: { type: 'boolean', default: false },
        'write-md': { type: 'string' },
        'window-hours': { type: 'string', default: '4' },
        'state-dir': { type: 'string' },
        repo: { type: 'string', default: process.cwd() },
        'no-write': { type: 'boolean', default: false },
      },
      strict: true,
      allowPositionals: false,
    }))
  } catch (err) {
    process.stderr.write(`${TAG}: ${(err as Error).message}\n`)
    return EXIT_USAGE
  }
  const windowHours = Number(values['window-hours'])
  if (!Number.isFinite(windowHours) || windowHours <= 0) {
    process.stderr.write(
      `${TAG}: --window-hours must be a positive number (got ${values['window-hours']})\n`,
    )
    return EXIT_USAGE
  }
  const stateDir = values['state-dir']
  const env: NodeJS.ProcessEnv = stateDir
    ? { ...process.env, KOVO_STATE_DIR: resolve(stateDir), KOVO_GATE_STATE_DIR: resolve(stateDir) }
    : process.env
  const mdPath = resolve(
    values['write-md'] ||
      env.KOVO_META_REVIEW_PATH?.trim() ||
      join(homedir(), 'runs', 'strategic-meta-review.md'),
  )
  const markerPath = join(resolveKovoStateDir(env), MARKER_FILE)
  const repo = resolve(values.repo)
  const nowMs = Date.now()
  let result: PulseResult
  let garbled: string[]
  let marker: MarkerDoc
  try {
    marker = readMarker(markerPath)
    const dag = collectDagRuns(env)
    garbled = dag.garbled
    result = evaluateStrategicTriggers({
      nowMs,
      windowHours,
      queue: collectQueue(env),
      commits: collectCommits(repo, nowMs - windowHours * HOUR_MS),
      legacy: collectLegacy(repo, nowMs),
      dagRuns: dag.runs,
      harvestedRunIds: new Set(Object.keys(marker.harvested)),
    })
  } catch (err) {
    if (!(err instanceof PulseError)) throw err
    process.stderr.write(`${TAG}: ${err.message}\n`)
    return EXIT_USAGE
  }
  for (const g of garbled) process.stderr.write(`${TAG}: warning: skipped dag run ${g}\n`)
  if (!values['no-write']) {
    writeAtomic(mdPath, renderMarkdown(result))
    const cued = result.triggers.flatMap(t => t.runIds)
    const kept = Object.entries(marker.harvested).filter(
      ([, ts]) => nowMs - ts < MARKER_RETENTION_MS,
    )
    if (cued.length || kept.length !== Object.keys(marker.harvested).length)
      writeAtomic(
        markerPath,
        `${JSON.stringify({ version: 1, harvested: Object.fromEntries([...kept, ...cued.map(id => [id, nowMs])]) }, null, 2)}\n`,
      )
  }
  if (values.json) process.stdout.write(`${JSON.stringify(result, null, 2)}\n`)
  else if (result.exitCode === EXIT_TRIPPED)
    process.stdout.write(renderDigest(result, values['no-write'] ? null : mdPath))
  return result.exitCode
}

if (import.meta.main) process.exitCode = await main(process.argv.slice(2))
