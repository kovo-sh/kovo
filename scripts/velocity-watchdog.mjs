#!/usr/bin/env node
/**
 * velocity-watchdog: `$0`-when-green active SLA & bottleneck watchdog (coordinator Reflex #11) so a silent stall is
 * never waited on blindly. CLI flags: see USAGE below.
 *
 * Layer 1 ($0, `scanClusterVelocity`) reads structured telemetry ONLY (merge-lock owner JSON, registry rows,
 * `[kovo-dispatch]` / `[cell-tick]` markers, JSONL tool-use events); Bash commands are classified in memory and
 * never echoed. Signals: `merge_lock_starvation` (MERGE_WAIT behind a dead / AUTO_REPAIR / idle lock holder),
 * `worker_thrash` (same-file edit loop, whole-repo `npm test` / full worker-gate, `git worktree add`, commit-less
 * implement turns), `benchmark_zero_progress` (`classifyCellTick` from run-babysitter.mjs on a live cell's latest
 * tick), `wrong_tier_delegation` (ops/diagnostic work outside `--mode ops` / Codex `sol`), `hung_test_process`
 * (`node --test` alive >= hungTestSec per one `ps` snapshot, self/ancestors exempt), `critical_path_straggler`
 * (code CRITICAL_PATH_STRAGGLER: a live DAG job >= stragglerSec since start/last commit with >= 2 waiters). No signal -> silent
 * `ALL_HEALTHY`, exit 0, zero LLM calls.
 * Layer 2 (`--triage`): `selectTriageModel` picks `sol` (gpt-6.2-sol, standard tier) while the newest Codex rollout's
 * `rate_limits.primary.used_percent` < 95 and `codex` works, else `opus`; one read-only `kovo-dispatch.mjs --mode
 * research` session returns `{ verdict, rootCause, recommendedAction }`, any sol failure falls back to opus.
 * Layer 3 (`recordWalltimeIncident`): one secret-free JSONL record per triaged signal (verdict TRIAGE_FAILED when
 * triage threw; the daemon loop logs LOOP_ERROR and keeps scanning instead of exiting).
 * Without --scan-once the scan repeats every --interval-sec and triages each new signal once.
 * Exit: 0 healthy (or triage HEALTHY_PROGRESS), 3 signals detected, 1 scan/triage error, 2 usage.
 */

import { spawnSync as nodeSpawnSync } from 'node:child_process'
import * as fs from 'node:fs'
import { writeGeneratedBrief } from './lib/log-redact.mts'
import { homedir, hostname } from 'node:os'
import { dirname, isAbsolute, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { MERGE_LOCK_NAME } from './lib/kovo-dispatch-results.mjs'
import { resolveKovoTmpDir } from './lib/kovo-tmpdir.mjs'
import { defaultPsProbe, scanHungTestProcesses } from './lib/velocity-watchdog-hung.mts'
import { scanCriticalPathStragglers } from './lib/velocity-watchdog-straggler.mts'
import { parseTriageReport, redactFields, triageThrew } from './lib/velocity-watchdog-triage.mts'
import { CELL_TICK_THRESHOLDS, classifyCellTick, redactLine } from './run-babysitter.mjs'
import { ownerAlive, parseBootIdentity } from './lib/boot-safe-lock.mts'
import { kovoStateDir, reconcileRegistry } from './sync-priorities.mjs'

export const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
export const SCAN_SCHEMA = 'kovo.velocity-watchdog/v1'
/**
 * Signal trip points (overridable via scanClusterVelocity({ thresholds })). They only decide when the $0 scan escalates to triage;
 * nothing is truncated or dropped by them. Cell-tick points come from run-babysitter.mjs (one authoritative table).
 */
export const WATCHDOG_THRESHOLDS = Object.freeze({
  recentSec: 1800,
  lockIdleSec: 900,
  sameFileEdits: 12,
  noCommitTurns: 80,
  hungTestSec: 600,
  stragglerSec: 1500,
  ...CELL_TICK_THRESHOLDS,
})
const PATH_FLAGS = Object.freeze({
  '--state-dir': 'stateDir',
  '--git-dir': 'gitDir',
  '--incidents': 'incidents',
  '--worker-log-dir': 'workerLogDir',
  '--codex-session-dir': 'codexSessionDir',
})
/** Tail of each telemetry log the scanner reads (physical read bound; older bytes are history, not live state). */
export const LOG_TAIL_BYTES = 1024 * 1024 // kovo-cap: physical:LOG_TAIL_BYTES
/** Codex 5h-window usage at/above which `sol` is treated as exhausted. */
export const CODEX_EXHAUSTED_PERCENT = 95
export const SOL_MODEL_ID = 'gpt-6.2-sol'
export const SIGNALS_EXIT_CODE = 3
export const ERROR_EXIT_CODE = 1
export const USAGE_EXIT_CODE = 2
/** Per-triage wall clock + output ceiling (a hung dispatch never freezes the loop); failed-triage retry backoff. */
export const TRIAGE_TIMEOUT_MS = 30 * 60_000
const TRIAGE_MAX_BUFFER_BYTES = 64 * 1024 * 1024
export const TRIAGE_RETRY_BACKOFF_MS = 2 * 3_600_000
/** Clip for LLM-authored free text persisted to the incident log (render bound, not a data cap). */
const TEXT_CLIP_CHARS = 600
const QUOTA_ERROR_RE =
  /rate[\s_-]?limit|quota|usage[\s_-]?limit|insufficient[\s_-]?credit|\b429\b|exhausted/i
const SOL_MODEL_RE = /^(?:sol(?:-6\d)?|gpt-6\.\d+-sol)$/
const MERGE_MARKER_RE =
  /^\[kovo-dispatch\] (MERGE_WAIT|MERGE_START|MERGE_BATCH_START|MERGE_DONE|MERGE_BATCH_DONE|AUTO_REPAIR_STOP|AUTO_REPAIR|DONE)\b(.*)$/
const MERGE_STATE = { MERGE_WAIT: 'waiting', MERGE_START: 'merging', MERGE_BATCH_START: 'merging' }
const CELL_TICK_LINE_RE = /^\s*\[cell-tick\]\s+(\S+)\s/
const CELL_DONE_RE = /(?:\[cell-done\]|\bcell-done\b)/
const EDIT_TOOLS = new Set(['Edit', 'Write', 'MultiEdit', 'NotebookEdit', 'edit', 'write', 'patch'])
const BASH_TOOLS = new Set(['Bash', 'bash', 'shell', 'exec_command'])
/** Shell-segment start: a mention inside quoted text, a heredoc, or a grep pattern is not an invocation. */
const BASH_RULES = Object.freeze({
  commits: /(?:^|[;&|(]\s*)git\s+(?:-C\s+\S+\s+)?commit\b/m,
  worktreeAdds: /(?:^|[;&|(]\s*)git\s+(?:-C\s+\S+\s+)?worktree\s+add\b/m,
  wholeRepoTests:
    /(?:^|[;&|(]\s*)(?:npm\s+(?:run\s+)?test\s*(?:$|[;&|)])|(?:bash\s+)?\S*worker-gate\.sh(?![^;&|\n]*--preflight))/m,
  opsCommands: /(?:^|[;&|(]\s*)(?:ssh|sqlite3|docker\s+(?:exec|compose))\s/m,
})
/** Command text minus heredoc bodies and quoted strings (prose, patterns, and inline bodies never count as runs). */
const shellCode = cmd =>
  cmd
    .replace(/<<-?\s*(['"]?)(\w+)\1[^\n]*\n[\s\S]*?(?:\n\s*\2\s*(?=\n|$)|$)/g, '')
    .replace(/'[^']*'|"(?:\\.|[^"\\])*"/g, "''")
const OPS_TASK_KINDS = new Set(['ops', 'diagnostic'])

export class WatchdogUsageError extends Error {}

const USAGE = `Usage:
  node scripts/velocity-watchdog.mjs [--scan-once] [--json] [--triage] [--state-dir <dir>] [--git-dir <.git>]
    [--incidents <path>] [--triage-cmd <shell-cmd>] [--log-dir <dir>]... [--worker-log-dir <dir>]
    [--codex-session-dir <dir>] [--interval-sec <s>]
Exit: 0 healthy, 3 signals detected, 1 scan/triage error, 2 usage.`

const isMissing = err => err?.code === 'ENOENT' || err?.code === 'ENOTDIR'
const errText = err => err?.code ?? err?.message ?? String(err)

/** `fn()`, or `fallback` when the path is absent; every other error propagates (never swallowed). */
function unlessMissing(fn, fallback) {
  try {
    return fn()
  } catch (err) {
    if (isMissing(err)) return fallback
    throw err
  }
}

/** `fn()`, recording any non-missing error as `<label>: <code>` in `errors` (scan continues, fails closed later). */
function collecting(errors, label, fn, fallback) {
  try {
    return unlessMissing(fn, fallback)
  } catch (err) {
    errors.push(`${label}: ${err instanceof SyntaxError ? 'malformed JSON' : errText(err)}`)
    return fallback
  }
}

/** Last `bytes` of a file as UTF-8 (a cut first line is dropped so every returned line is whole). */
export function readTail(path, bytes = LOG_TAIL_BYTES) {
  const fd = fs.openSync(path, 'r')
  try {
    const size = fs.fstatSync(fd).size
    const start = Math.max(0, size - bytes)
    const buf = Buffer.alloc(size - start)
    fs.readSync(fd, buf, 0, buf.length, start)
    const text = buf.toString('utf8')
    return start > 0 ? text.slice(text.indexOf('\n') + 1) : text
  } finally {
    fs.closeSync(fd)
  }
}

/** Recent `*.log` files (plus `run-babysitter-*` / `arena-*` run dirs' `run.log`) in each dir, newest first. */
export function listRecentLogs(dirs, { now = Date.now(), recentSec, errors = [] } = {}) {
  const found = []
  const consider = path => {
    const st = collecting(errors, `stat ${path}`, () => fs.statSync(path), null)
    if (st?.isFile() && now - st.mtimeMs <= (recentSec ?? WATCHDOG_THRESHOLDS.recentSec) * 1000) {
      found.push({ path, mtimeMs: st.mtimeMs })
    }
  }
  for (const dir of new Set(dirs)) {
    const ls = () => fs.readdirSync(dir, { withFileTypes: true })
    for (const e of collecting(errors, `readdir ${dir}`, ls, [])) {
      if (e.isFile() && e.name.endsWith('.log')) consider(join(dir, e.name))
      else if (e.isDirectory() && /^(?:run-babysitter|arena)-/.test(e.name)) {
        consider(join(dir, e.name, 'run.log'))
      }
    }
  }
  return found.sort((a, b) => b.mtimeMs - a.mtimeMs)
}

/** Shared git dir: a worktree `.git` file -> its `gitdir:` -> `commondir`; a plain dir is itself. */
export function resolveGitCommonDir(gitDir) {
  let dir = resolve(gitDir)
  if (fs.statSync(dir).isFile()) {
    const m = /^gitdir:\s*(.+)$/m.exec(fs.readFileSync(dir, 'utf8'))
    if (!m) throw new Error(`unrecognized .git file: ${dir}`)
    dir = resolve(dirname(dir), m[1].trim())
  }
  const common = unlessMissing(() => fs.readFileSync(join(dir, 'commondir'), 'utf8').trim(), null)
  return common == null ? dir : isAbsolute(common) ? common : resolve(dir, common)
}

/** A record's owner PID is live on the boot it recorded with the same start time (boot-safe-lock.mts). */
const recordOwnerAlive = (pid, owner) => ownerAlive(pid, parseBootIdentity(owner))

/** Merge-lock holder from `owner.json` (`{ pid, host, at, bootId, pidStart }`); null when the lock is free. */
export function readMergeLock(
  lockDir,
  { now = Date.now(), isAlive = recordOwnerAlive, host = hostname() } = {},
) {
  const st = unlessMissing(() => fs.statSync(lockDir), null)
  if (!st) return null
  let owner = null
  try {
    owner = unlessMissing(
      () => JSON.parse(fs.readFileSync(join(lockDir, 'owner.json'), 'utf8')),
      null,
    )
  } catch (err) {
    if (!(err instanceof SyntaxError)) throw err // a torn owner file = orphan lock, aged by the dir mtime
  }
  const pid = Number.isInteger(owner?.pid) ? owner.pid : null
  const at = Date.parse(owner?.at ?? '')
  return {
    ownerPid: pid,
    ownerHost: typeof owner?.host === 'string' ? owner.host : null,
    ageSec: Math.max(0, Math.round((now - (Number.isFinite(at) ? at : st.mtimeMs)) / 1000)),
    ownerAlive: pid != null && owner?.host === host ? isAlive(pid, owner) : null,
  }
}

/** Last merge-relevant `[kovo-dispatch]` marker of one log: `waiting | merging | auto_repair | settled | null`. */
export function dispatchMergeState(text) {
  let state = null
  let lock = null
  for (const line of String(text ?? '').split('\n')) {
    const m = MERGE_MARKER_RE.exec(line)
    if (!m) continue
    state = MERGE_STATE[m[1]] ?? (m[1] === 'AUTO_REPAIR' ? 'auto_repair' : 'settled')
    lock = m[1] === 'MERGE_WAIT' ? (/\block=(\S+)/.exec(m[2])?.[1] ?? null) : null
  }
  return { state, lock }
}

/** Tool uses of one JSONL event: claude stream-json `assistant` blocks or opencode `tool_use` parts. */
function toolEventsOf(obj) {
  if (obj?.type === 'assistant' && Array.isArray(obj.message?.content)) {
    return obj.message.content.filter(b => b?.type === 'tool_use')
  }
  const part = obj?.type === 'tool_use' ? obj.part : null
  return typeof part?.tool === 'string' ? [{ name: part.tool, input: part.state?.input }] : []
}

/**
 * Structured counts from one worker's JSONL stream. Commands and file contents are inspected in memory only;
 * the summary carries counts plus the hottest edited path.
 */
export function summarizeWorkerTelemetry(text, { worktree = null } = {}) {
  const turnIds = new Set()
  const edits = new Map()
  const out = {
    turns: 0,
    toolUses: 0,
    commits: 0,
    wholeRepoTests: 0,
    worktreeAdds: 0,
    opsCommands: 0,
  }
  let malformedLines = 0
  for (const line of String(text ?? '').split('\n')) {
    if (!line.startsWith('{')) continue
    let obj
    try {
      obj = JSON.parse(line)
    } catch {
      malformedLines += 1 // counted and reported, never silently dropped
      continue
    }
    if (obj?.type === 'assistant') turnIds.add(obj.message?.id ?? `anon-${turnIds.size}`)
    for (const { name, input } of toolEventsOf(obj)) {
      out.toolUses += 1
      const file = input?.file_path ?? input?.filePath ?? input?.notebook_path ?? input?.path
      if (EDIT_TOOLS.has(name) && typeof file === 'string' && file) {
        edits.set(file, (edits.get(file) ?? 0) + 1)
      }
      if (!BASH_TOOLS.has(name)) continue
      const raw = typeof input?.command === 'string' ? input.command : [input?.cmd].flat().join(' ')
      const code = shellCode(raw)
      for (const [key, re] of Object.entries(BASH_RULES)) if (re.test(code)) out[key] += 1
    }
  }
  out.turns = turnIds.size
  let [hotFile, maxSameFileEdits] = [null, 0]
  for (const [file, n] of edits) if (n > maxSameFileEdits) [hotFile, maxSameFileEdits] = [file, n]
  if (hotFile && worktree && hotFile.startsWith(`${worktree}/`)) {
    hotFile = hotFile.slice(worktree.length + 1)
  }
  return { ...out, maxSameFileEdits, hotFile, malformedLines }
}

/** Newest `*-<pid>-*.log` in the worker-log dir (dispatch-worker names logs `<label>-<ts>-<pid>-<salt>.log`). */
export function findWorkerLog(workerLogDir, pid) {
  if (!Number.isInteger(pid)) return null
  let best = null
  for (const name of unlessMissing(() => fs.readdirSync(workerLogDir), [])) {
    if (!name.endsWith('.log') || !name.includes(`-${pid}-`)) continue
    const path = join(workerLogDir, name)
    const mtimeMs = fs.statSync(path).mtimeMs
    if (!best || mtimeMs > best.mtimeMs) best = { path, mtimeMs }
  }
  return best?.path ?? null
}

function tickFields(line) {
  const kv = Object.fromEntries([...line.matchAll(/(\w+)=(\S+)/g)].map(m => [m[1], m[2]]))
  const n = k => (/^\d+s?$/.test(kv[k] ?? '') ? Number.parseInt(kv[k], 10) : null)
  const keys = ['t', 'turns', 'prove', 'conf', 'fp', 'rej', 'exit127']
  return Object.fromEntries(keys.map(k => [k, n(k)]))
}

/** Latest `[cell-tick]` per still-running cell in one log (a later `cell-done` naming the cell retires it). */
export function activeCellTicks(text) {
  const cells = new Map()
  for (const line of String(text ?? '').split('\n')) {
    const tick = CELL_TICK_LINE_RE.exec(line)
    if (tick) cells.set(tick[1], line)
    else if (CELL_DONE_RE.test(line)) {
      for (const cell of cells.keys()) if (line.includes(cell)) cells.delete(cell)
    }
  }
  return cells
}

// ---------- Layer 1: scanner ----------

const SIGNAL_FIELDS = ['signal', 'job', 'code', 'elapsedSec', 'turns', 'detail']
const signalOf = (...values) => Object.fromEntries(SIGNAL_FIELDS.map((k, i) => [k, values[i]]))

function scanMergeLock({ lockDir, logs, thresholds, now, isAlive, host }) {
  const lock = readMergeLock(lockDir, { now, isAlive, host })
  if (!lock) return []
  const states = logs.map(l => dispatchMergeState(l.text))
  const ours = s => !s.lock || resolve(s.lock) === resolve(lockDir)
  const waiters = states.filter(s => s.state === 'waiting' && ours(s)).length
  const merging = states.some(s => s.state === 'merging')
  let holderState = null
  if (lock.ownerAlive === false) holderState = 'dead'
  else if (!merging && states.some(s => s.state === 'auto_repair')) holderState = 'auto_repair'
  else if (!merging && lock.ageSec >= thresholds.lockIdleSec) holderState = 'idle'
  if (waiters === 0 || !holderState) return []
  const { ownerPid, ownerAlive, ageSec } = lock
  const detail = { holderState, ownerPid, ownerAlive, waiters }
  return [
    signalOf('merge_lock_starvation', 'merge-lock', `holder_${holderState}`, ageSec, null, detail),
  ]
}

function thrashReasons(row, tel, thresholds) {
  const reasons = []
  if (tel.maxSameFileEdits >= thresholds.sameFileEdits) reasons.push('same_file_edits')
  if (tel.wholeRepoTests > 0) reasons.push('whole_repo_test')
  if (tel.worktreeAdds > 0) reasons.push('worktree_add')
  const idleImplement = row.mode === 'implement' && tel.commits === 0
  if (idleImplement && tel.turns >= thresholds.noCommitTurns) reasons.push('no_commit_turns')
  return reasons
}

function scanWorkers({ registryPath, workerLogDir, thresholds, now, isAlive, errors }) {
  const readReg = () => JSON.parse(fs.readFileSync(registryPath, 'utf8'))
  const raw = collecting(errors, `registry ${registryPath}`, readReg, null)
  const rows = Object.values(reconcileRegistry(raw, { now, isAlive }).workers).filter(
    w => w.status === 'running',
  )
  const signals = []
  for (const row of rows) {
    const job = String(row.stream ?? row.branch ?? `pid-${row.pid}`)
    const elapsedSec = Math.max(
      0,
      Math.round((now - (Date.parse(row.startedAt ?? '') || now)) / 1000),
    )
    const tel = collecting(errors, `worker ${job} log`, () => {
      const logPath = findWorkerLog(workerLogDir, row.pid)
      return logPath
        ? summarizeWorkerTelemetry(readTail(logPath), { worktree: row.worktree })
        : null
    })
    const reasons = tel ? thrashReasons(row, tel, thresholds) : []
    if (reasons.length > 0) {
      const { commits, maxSameFileEdits, hotFile, wholeRepoTests, worktreeAdds, malformedLines } =
        tel
      const detail = { mode: row.mode ?? null, reasons, commits, maxSameFileEdits, hotFile }
      Object.assign(detail, { wholeRepoTests, worktreeAdds, malformedLines })
      signals.push(signalOf('worker_thrash', job, reasons.join('+'), elapsedSec, tel.turns, detail))
    }
    const opsCommands = tel?.opsCommands ?? 0
    const opsTask = OPS_TASK_KINDS.has(row.taskKind) || opsCommands > 0
    if (opsTask && row.mode !== 'ops' && !SOL_MODEL_RE.test(String(row.model ?? ''))) {
      const { mode = null, model = null, taskKind = null } = row
      const detail = { mode, model, taskKind, opsCommands }
      const code = 'ops_task_not_ops_tier'
      signals.push(
        signalOf('wrong_tier_delegation', job, code, elapsedSec, tel?.turns ?? null, detail),
      )
    }
  }
  return { signals, workers: rows.length, rows }
}

function scanCellTicks({ logs, thresholds }) {
  const signals = []
  for (const { path, text } of logs) {
    for (const [cell, line] of activeCellTicks(text)) {
      const hit = classifyCellTick(line, thresholds)
      if (!hit) continue
      const { t, turns, ...counts } = tickFields(line)
      const detail = { log: path, ...counts }
      signals.push(signalOf('benchmark_zero_progress', cell, hit.code, t, turns, detail))
    }
  }
  return signals
}

/**
 * Layer 1 ($0): one structured pass over the merge lock, worker registry + worker JSONL logs, and recent
 * dispatch / babysitter / arena logs. Returns `{ schema, verdict, signals, inputs, errors }` with verdict
 * `ALL_HEALTHY` | `SIGNALS_DETECTED` | `SCAN_ERROR` (unreadable telemetry and no signal: fail closed).
 */
export function scanClusterVelocity(opts = {}) {
  const env = opts.env ?? process.env
  const { now = Date.now(), isAlive = recordOwnerAlive, host = hostname() } = opts
  const thresholds = { ...WATCHDOG_THRESHOLDS, ...opts.thresholds }
  const stateDir = opts.stateDir ?? kovoStateDir(env)
  const workerLogDir =
    opts.workerLogDir ?? (env.KOVO_DISPATCH_LOG_DIR?.trim() || join(stateDir, 'worker-logs'))
  const logDirs = opts.logDirs ?? [resolveKovoTmpDir(env), workerLogDir]
  const registryPath = join(stateDir, 'worker-registry.json')
  const errors = []
  const gitDir = opts.gitDir ?? join(REPO_ROOT, '.git')
  const commonDir = collecting(errors, 'git dir', () => resolveGitCommonDir(gitDir), null)
  const lockDir = commonDir ? join(commonDir, MERGE_LOCK_NAME) : null
  const logs = []
  for (const { path } of listRecentLogs(logDirs, {
    now,
    recentSec: thresholds.recentSec,
    errors,
  })) {
    const text = collecting(errors, `read ${path}`, () => readTail(path), null)
    if (text != null) logs.push({ path, text })
  }
  const lockCtx = { lockDir, logs, thresholds, now, isAlive, host }
  const signals = lockDir ? collecting(errors, 'merge lock', () => scanMergeLock(lockCtx), []) : []
  const workers = scanWorkers({ registryPath, workerLogDir, thresholds, now, isAlive, errors })
  signals.push(...workers.signals, ...scanCellTicks({ logs, thresholds }))
  const hungOpts = { hungTestSec: thresholds.hungTestSec, selfPid: process.pid }
  const psProbe = opts.psProbe ?? defaultPsProbe
  signals.push(
    ...collecting(errors, 'ps', () => scanHungTestProcesses({ ...hungOpts, psProbe }), []),
  )
  const dagRunsDir = join(stateDir, 'dag-runs')
  const stragglerOpts = { dagRunsDir, registryRows: workers.rows, nowMs: now, isAlive }
  Object.assign(stragglerOpts, { stragglerThresholdMs: thresholds.stragglerSec * 1000 })
  if (opts.commitProbe) stragglerOpts.commitProbe = opts.commitProbe
  const dagScan = () => scanCriticalPathStragglers(stragglerOpts)
  signals.push(...collecting(errors, 'dag runs', dagScan, []))
  const verdict =
    signals.length > 0 ? 'SIGNALS_DETECTED' : errors.length > 0 ? 'SCAN_ERROR' : 'ALL_HEALTHY'
  const inputs = { lockDir, registryPath, workerLogDir, dagRunsDir, logsScanned: logs.length }
  inputs.runningWorkers = workers.workers
  return {
    schema: SCAN_SCHEMA,
    verdict,
    scannedAt: new Date(now).toISOString(),
    signals,
    inputs,
    errors,
  }
}

// ---------- Layer 2: triage ----------

function findUsedPercent(node) {
  if (!node || typeof node !== 'object') return null
  const p = node.rate_limits?.primary?.used_percent
  if (typeof p === 'number' && Number.isFinite(p)) return p
  for (const v of Object.values(node)) {
    const hit = findUsedPercent(v)
    if (hit != null) return hit
  }
  return null
}

const lsDesc = dir =>
  unlessMissing(() => fs.readdirSync(dir), [])
    .filter(n => /^\d+$/.test(n))
    .sort((a, b) => Number(b) - Number(a))
    .map(n => join(dir, n))

/** Newest rollout under `<dir>/YYYY/MM/DD/rollout-*.jsonl` and its latest `rate_limits.primary.used_percent`. */
export function readCodexUsage(codexSessionDir) {
  const days = lsDesc(codexSessionDir).flatMap(lsDesc).flatMap(lsDesc)
  for (const day of days) {
    const rollouts = fs.readdirSync(day).filter(n => /^rollout-.*\.jsonl$/.test(n))
    if (rollouts.length === 0) continue
    const rollout = join(day, rollouts.sort().at(-1))
    const lines = readTail(rollout)
      .split('\n')
      .filter(l => l.includes('"rate_limits"'))
    for (const line of lines.reverse()) {
      try {
        const used = findUsedPercent(JSON.parse(line))
        if (used != null) return { usedPercent: used, rollout }
      } catch {
        continue // torn tail line: an earlier event still carries the window
      }
    }
    return { usedPercent: null, rollout }
  }
  return { usedPercent: null, rollout: null }
}

export function defaultCodexProbe() {
  return nodeSpawnSync('codex', ['--version'], { encoding: 'utf8', timeout: 10_000 }).status === 0
}

/**
 * Pick the triage tier: `sol` (gpt-6.2-sol, standard tier) while Codex has headroom, else `opus`.
 * Returns `{ model, modelId, fallbackReason, usedPercent }`.
 */
export function selectTriageModel({ codexSessionDir, codexProbe = defaultCodexProbe } = {}) {
  const sessions = codexSessionDir ?? join(homedir(), '.codex', 'sessions')
  const opus = (fallbackReason, usedPercent = null) => {
    return { model: 'opus', modelId: 'claude-opus-5-6', fallbackReason, usedPercent }
  }
  let usage
  try {
    usage = readCodexUsage(sessions)
  } catch (err) {
    return opus(`codex_sessions_unreadable:${errText(err)}`)
  }
  const used = usage.usedPercent
  if (used != null && used >= CODEX_EXHAUSTED_PERCENT)
    return opus(`codex_quota_exhausted:${used}%`, used)
  let available = false
  try {
    available = codexProbe() === true
  } catch {
    available = false // a throwing probe = no usable codex binary; surfaced as the fallback reason below
  }
  if (!available) return opus('codex_unavailable', used)
  return { model: 'sol', modelId: SOL_MODEL_ID, fallbackReason: null, usedPercent: used }
}

export function buildTriageBrief(scan) {
  // Redact the parsed leaves, never the serialized JSON (a `<key>=\S+` mask would eat its quotes and braces).
  const signals = scan.signals.map(s => ({ ...s, detail: redactFields(s.detail, redactLine) }))
  const payload = JSON.stringify(
    { scannedAt: scan.scannedAt, signals, inputs: scan.inputs },
    null,
    2,
  )
  return `# Velocity watchdog triage (read-only)

The $0 velocity scanner (\`scripts/velocity-watchdog.mjs\`) flagged a possible stall in the Kovo coding cluster.
Diagnose ONLY from structured telemetry: worker-registry rows, \`[kovo-dispatch]\` marker lines, \`[cell-tick]\`
counters, JSONL tool-use counts, git state, structured \`kovo.sqlite\` queries. Never print raw HTTP bodies, probe
strings, prompts, tool results, credentials, or tokens. Do not edit files, kill processes, or merge.

## Flagged signals (structured)
\`\`\`json
${payload}
\`\`\`

## Answer
End with exactly ONE JSON object:
{"verdict":"HEALTHY_PROGRESS|ABORT_AND_FIX|SPLIT_WORKER|LOCK_BUG",
 "rootCause":"<one sentence>","recommendedAction":"<one concrete next step>"}
`
}

function runTriageAttempt(
  model,
  { briefPath, workDir, triageCmd, repoRoot, env, spawnSync, stamp },
) {
  const out = join(workDir, `report-${model}.md`)
  const stream = `watchdog-triage-${stamp}-${model}`
  const dispatchArgs = ['--stream', stream, '--model', model, '--mode', 'research']
  dispatchArgs.push('--prompt-file', briefPath, '--out', out)
  const stubEnv = {
    KOVO_WATCHDOG_MODEL: model,
    KOVO_WATCHDOG_BRIEF: briefPath,
    KOVO_WATCHDOG_OUT: out,
  }
  const limits = { cwd: repoRoot, encoding: 'utf8', timeout: TRIAGE_TIMEOUT_MS }
  Object.assign(limits, { killSignal: 'SIGKILL', maxBuffer: TRIAGE_MAX_BUFFER_BYTES })
  const dispatchJs = join(repoRoot, 'scripts', 'kovo-dispatch.mjs')
  const r = triageCmd
    ? spawnSync('bash', ['-c', triageCmd], { ...limits, env: { ...env, ...stubEnv } })
    : spawnSync(process.execPath, [dispatchJs, ...dispatchArgs], { ...limits, env })
  const report = unlessMissing(() => fs.readFileSync(out, 'utf8'), '')
  const parsed = r.status === 0 ? parseTriageReport(report) : null
  const exit = r.status ?? r.error?.code ?? r.signal // ETIMEDOUT / ENOBUFS / spawn errors stay visible
  return { exit, parsed, failureText: `${r.stdout ?? ''}\n${r.stderr ?? ''}\n${report}` }
}

/**
 * Layer 2: one read-only triage session (sol first when selected, automatic opus fallback on any sol failure).
 * Returns `{ verdict, modelUsed, fallbackReason, rootCause, recommendedAction, error? }`; verdict null = failed.
 */
export function runTriage(scan, deps = {}) {
  const env = deps.env ?? process.env
  const selection = deps.selection ?? selectTriageModel(deps)
  const stamp = new Date(deps.now ?? Date.now()).toISOString().replace(/\D/g, '').slice(0, 14)
  const scratch = deps.scratchDir ?? resolveKovoTmpDir(env)
  const workDir = join(scratch, `velocity-watchdog-${stamp}-${process.pid}`)
  fs.mkdirSync(workDir, { recursive: true, mode: 0o700 })
  const briefPath = join(workDir, 'brief.md')
  writeGeneratedBrief(briefPath, buildTriageBrief(scan))
  const ctx = { briefPath, workDir, stamp, env, triageCmd: deps.triageCmd }
  Object.assign(ctx, {
    repoRoot: deps.repoRoot ?? REPO_ROOT,
    spawnSync: deps.spawnSync ?? nodeSpawnSync,
  })
  let fallbackReason = selection.fallbackReason
  if (selection.model === 'sol') {
    const sol = runTriageAttempt('sol', ctx)
    if (sol.parsed) return { ...sol.parsed, modelUsed: 'sol', fallbackReason: null }
    if (QUOTA_ERROR_RE.test(sol.failureText)) fallbackReason = 'codex_quota_error'
    else fallbackReason = sol.exit === 0 ? 'codex_invalid_report' : `codex_failed:exit=${sol.exit}`
  }
  const opus = runTriageAttempt('opus', ctx)
  if (opus.parsed) return { ...opus.parsed, modelUsed: 'opus', fallbackReason }
  const error =
    opus.exit === 0
      ? 'triage report carried no valid verdict JSON'
      : `triage dispatch exit=${opus.exit}`
  return {
    verdict: null,
    modelUsed: 'opus',
    fallbackReason,
    rootCause: '',
    recommendedAction: '',
    error,
  }
}

// ---------- Layer 3: wall-time incident log ----------

const clip = v =>
  typeof v === 'string' ? redactLine(v).replace(/\s+/g, ' ').trim().slice(0, TEXT_CLIP_CHARS) : null
const numOrNull = v => (typeof v === 'number' && Number.isFinite(v) ? v : null)
const INCIDENT_TEXT_KEYS = ['verdict', 'modelUsed', 'rootCause', 'recommendedAction']

/** Append one compact secret-free JSONL incident record; returns the record written. */
export function recordWalltimeIncident(path, incident, { now = Date.now() } = {}) {
  const rec = {
    ts: typeof incident.ts === 'string' ? incident.ts : new Date(now).toISOString(),
    job: clip(String(incident.job ?? '')),
    signal: clip(String(incident.signal ?? '')),
    elapsedSec: numOrNull(incident.elapsedSec),
    turns: numOrNull(incident.turns),
  }
  for (const k of INCIDENT_TEXT_KEYS) rec[k] = clip(incident[k] ?? null)
  fs.mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
  fs.appendFileSync(path, `${JSON.stringify(rec)}\n`, { mode: 0o600 })
  return rec
}

// ---------- CLI ----------

export function parseArgs(argv) {
  const opts = { scanOnce: false, json: false, triage: false, logDirs: [] }
  opts.intervalSec = 600
  const bools = {
    '--scan-once': 'scanOnce',
    '--json': 'json',
    '--triage': 'triage',
    '--help': 'help',
  }
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i]
    if (bools[flag]) {
      opts[bools[flag]] = true
      continue
    }
    const v = argv[++i]
    if (v === undefined || v.startsWith('--')) {
      throw new WatchdogUsageError(`${flag}: unknown flag or missing value`)
    }
    const int = () => {
      if (!/^\d+$/.test(v)) throw new WatchdogUsageError(`${flag} must be a non-negative integer`)
      return Number.parseInt(v, 10)
    }
    if (flag === '--log-dir') opts.logDirs.push(resolve(v))
    else if (flag === '--triage-cmd') opts.triageCmd = v
    else if (flag === '--interval-sec') opts.intervalSec = Math.max(1, int())
    else if (PATH_FLAGS[flag]) opts[PATH_FLAGS[flag]] = resolve(v)
    else throw new WatchdogUsageError(`unknown argument: ${flag}`)
  }
  return opts
}

const signalKey = s => `${s.signal}:${s.job}:${s.code}`
/** `seen`: signal key -> ms until which it is not re-triaged (Infinity once triaged, backoff after a failure). */
const isSeen = (seen, s, now) => (seen?.get(signalKey(s)) ?? -Infinity) > now

/**
 * One scan, then (with --triage) triage + incident log for the signals not yet (or no longer) in `seen`.
 * Returns `{ exitCode, scan, triage }`.
 */
export function runOnce(opts, deps = {}) {
  const env = deps.env ?? process.env
  const stateDir = opts.stateDir ?? kovoStateDir(env)
  const logDirs = opts.logDirs?.length ? opts.logDirs : undefined
  const { gitDir, workerLogDir, thresholds } = opts
  const scanOpts = { env, stateDir, gitDir, logDirs, workerLogDir, thresholds }
  const scan = scanClusterVelocity({ ...scanOpts, now: deps.now, isAlive: deps.isAlive })
  if (scan.verdict !== 'SIGNALS_DETECTED') {
    return { exitCode: scan.verdict === 'ALL_HEALTHY' ? 0 : ERROR_EXIT_CODE, scan, triage: null }
  }
  const now = deps.now ?? Date.now()
  const fresh = scan.signals.filter(s => !isSeen(deps.seen, s, now))
  if (!opts.triage || fresh.length === 0) return { exitCode: SIGNALS_EXIT_CODE, scan, triage: null }
  const { triageCmd, codexSessionDir } = opts
  const incidents = opts.incidents ?? join(stateDir, 'walltime-incidents.jsonl')
  let triage
  try {
    triage = runTriage({ ...scan, signals: fresh }, { ...deps, env, triageCmd, codexSessionDir })
  } catch (err) {
    // One bad item never kills the daemon: back off, ledger TRIAGE_FAILED, report() logs the error.
    triage = triageThrew(err, redactLine)
    const failed = { ...triage, verdict: 'TRIAGE_FAILED', ts: scan.scannedAt }
    for (const s of fresh) recordWalltimeIncident(incidents, { ...s, ...failed })
  }
  const until = triage.verdict ? Infinity : now + TRIAGE_RETRY_BACKOFF_MS
  for (const s of fresh) deps.seen?.set(signalKey(s), until)
  if (!triage.verdict) return { exitCode: ERROR_EXIT_CODE, scan, triage }
  for (const s of fresh) recordWalltimeIncident(incidents, { ...s, ...triage, ts: scan.scannedAt })
  return { exitCode: triage.verdict === 'HEALTHY_PROGRESS' ? 0 : SIGNALS_EXIT_CODE, scan, triage }
}

function report(result, { json, stdout, stderr }) {
  if (json)
    return void stdout.write(
      `${JSON.stringify({ ...result.scan, triage: result.triage }, null, 2)}\n`,
    )
  for (const e of result.scan.errors) stderr.write(`[velocity-watchdog] SCAN_ERROR ${e}\n`)
  for (const s of result.scan.signals) {
    const turns = s.turns ?? '-'
    const cmd = s.detail?.command ? ` cmd=${JSON.stringify(s.detail.command)}` : ''
    const blocked = s.detail?.blockedIds
      ? ` blocked=${s.detail.blockedIds.join(',')} hint=${JSON.stringify(s.detail.hint)}`
      : ''
    const line = `SIGNAL ${s.signal} job=${s.job} code=${s.code} elapsed=${s.elapsedSec ?? '-'}s turns=${turns}${cmd}${blocked}`
    stdout.write(`[velocity-watchdog] ${line}\n`)
  }
  const t = result.triage
  if (!t) return
  const err = t.error ? ` error=${t.error}` : ''
  const line = `TRIAGE verdict=${t.verdict ?? 'FAILED'} model=${t.modelUsed} fallback=${t.fallbackReason ?? '-'}`
  stdout.write(`[velocity-watchdog] ${line}${err}\n`)
  if (t.recommendedAction) stdout.write(`[velocity-watchdog] ACTION ${clip(t.recommendedAction)}\n`)
}

export async function main(argv = process.argv.slice(2), deps = {}) {
  const stdout = deps.stdout ?? process.stdout
  const stderr = deps.stderr ?? process.stderr
  let opts
  try {
    opts = parseArgs(argv)
  } catch (err) {
    if (!(err instanceof WatchdogUsageError)) throw err
    stderr.write(`velocity-watchdog: ${err.message}\n${USAGE}\n`)
    return USAGE_EXIT_CODE
  }
  if (opts.help) {
    stdout.write(`${USAGE}\n`)
    return 0
  }
  const io = { json: opts.json, stdout, stderr }
  if (opts.scanOnce) {
    const result = runOnce(opts, deps)
    if (opts.json || result.scan.verdict !== 'ALL_HEALTHY') report(result, io)
    return result.exitCode
  }
  const seen = new Map()
  for (;;) {
    try {
      const result = runOnce(opts, { ...deps, seen })
      const fresh = result.scan.signals.some(s => !isSeen(seen, s, Date.now()))
      if (opts.json || result.triage || fresh || result.scan.verdict === 'SCAN_ERROR') {
        report(result, io)
      }
      if (!opts.triage) for (const s of result.scan.signals) seen.set(signalKey(s), Infinity)
    } catch (err) {
      stderr.write(`[velocity-watchdog] LOOP_ERROR ${redactLine(String(err?.stack ?? err))}\n`)
    }
    await new Promise(r => setTimeout(r, opts.intervalSec * 1000))
  }
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  main().then(
    code => process.exit(code),
    err => {
      process.stderr.write(`velocity-watchdog: ${err?.stack ?? err}\n`)
      process.exit(ERROR_EXIT_CODE)
    },
  )
}
