#!/usr/bin/env node
/**
 * velocity-gate.mjs — `$0` 5-tripwire developer-velocity gate (zero LLM, zero network unless gh is used).
 *
 * Reads ONLY structured local telemetry over a trailing window and never prints raw log bodies:
 *   1. merge_overhead_median_sec  median non-gate seconds per merge-train landing (>= 3 samples, > 60s): claim->land
 *                            minus every gate run, from the `LANDING_TIMING` lines of the landing groups' gate logs
 *                            (gate time has its own target; with it included this tripped on every run)
 *   2. merge_bounce_rate     BOUNCE_STATUSES / (those + landings) over decided attempts (>= 4 samples, > 0.20), with a
 *                            `byStatus` breakdown and, for GATE_FAILED, a `byReason` from classifyGatePhases on its log
 *   3. red_lock_stall_min    minutes main-red.lock has been held (+ GHA timed_out minutes unless --skip-gh) (> 10)
 *   4. pool_saturation_rate  worker logs showing POOL_WAIT|POOL_FLOOR / worker logs (>= 4 samples, > 0.30)
 *   5. slow_fast_test_sec    max per-file seconds in fast-test-timings.json, minus `// @isolated` files,
 *                            the always-isolated `tests/ui/` tier, and any `allowSlow` list (> 15)
 * Bounce samples come from the merge-train queue (merge-train-queue.json: one settled verdict per ticket, the train's
 * authoritative record) plus any legacy `merge-stream: <STATUS> ... elapsed=` lines; a legacy line for a stream the
 * queue already settled with the same outcome is a duplicate and counts once. The queue keeps only a ticket's LAST
 * verdict: retried attempts behind a landing are reported as `retriedAttempts` (their statuses are not recorded).
 * Missing dirs/files yield `sampleCount: 0` (green); the gate never crashes on absent telemetry.
 * Usage: node scripts/velocity-gate.mjs --json [--window-hours 6] [--merge-logs-dir <dir>]
 *          [--worker-logs-dir <dir>] [--timings-file <path>] [--red-lock <path>] [--skip-gh]
 * Output: { action: "GREEN"|"TRIPPED", windowHours, tripped: [{ id, value, threshold, detail }], metrics }
 * Always exits 0 (callers branch on `action`); exits 2 only on a malformed CLI flag. */
import { execFileSync } from 'node:child_process'
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { basename, join, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { resolveKovoStateDir, resolveKovoStatePath } from './lib/kovo-state-dir.mts'
import { landingOverheads } from './lib/merge-batch-landing-timing.mts'
import { classifyGatePhases } from './lib/merge-gate-phases.mts'
import { BOUNCE_STATUSES, isMergeStatus, MERGE_STATUS } from './lib/merge-status.mts'
import { queuePath, readQueue } from './lib/merge-train-queue-store.mts'

export const THRESHOLDS = Object.freeze({
  merge_overhead_median_sec: 60,
  merge_bounce_rate: 0.2,
  red_lock_stall_min: 10,
  pool_saturation_rate: 0.3,
  slow_fast_test_sec: 15,
})
const MIN_SAMPLES = Object.freeze({
  merge_overhead_median_sec: 3,
  merge_bounce_rate: 4,
  pool_saturation_rate: 4,
})
const STATUS_RE = /^merge-stream: ([A-Z_]+)\b.*\belapsed=\d+s/
const STREAM_RE = /\bstream=([^,)\s]+)/
/** Statuses that land a branch through a gate (NOOP lands nothing new, so it is not a decided gate attempt). */
const PASS_STATUSES = Object.freeze([MERGE_STATUS.PASS, MERGE_STATUS.MERGED])
const OVERHEAD_DEFINITION =
  'non-gate seconds per landing: LANDING_TIMING total minus gate, spec_gate, split_gate and regate'
const POOL_RE = /\bPOOL_(?:WAIT|FLOOR)\b/
const ISOLATED_RE = /^\s*\/\/\s*@isolated\b/m

/**
 * Each input is read where its writer puts it: main-red.lock under the gate dir (never follows KOVO_STATE_DIR);
 * merge logs in both writers' dirs, merge-batch's `<gate dir>/merge-logs` (landing timings) and merge-stream.sh's
 * `${KOVO_STATE_DIR:-<gate dir>}/merge-logs`; worker logs where
 * dispatch-worker writes them (`$KOVO_DISPATCH_LOG_DIR`, else `<state root>/worker-logs`).
 */
const mergeLogDirs = env => {
  const roots = [resolveKovoStatePath('gate', env)]
  if (env.KOVO_STATE_DIR?.trim()) roots.push(resolveKovoStateDir(env))
  return [...new Set(roots.map(root => join(root, 'merge-logs')))]
}

/** Files in `dir` modified at/after `since` (ms). Missing/unreadable dir → []. */
function recentFiles(dir, since) {
  if (!dir || !existsSync(dir)) return []
  let names
  try {
    names = readdirSync(dir).map(name => join(dir, name))
  } catch {
    return []
  }
  return names.filter(path => {
    try {
      const st = statSync(path)
      return st.isFile() && st.mtimeMs >= since
    } catch {
      return false // raced with log GC
    }
  })
}

function readText(path) {
  try {
    return readFileSync(path, 'utf8')
  } catch {
    return ''
  }
}

function median(values) {
  const s = [...values].sort((a, b) => a - b)
  const mid = Math.floor(s.length / 2)
  return !s.length ? 0 : s.length % 2 ? s[mid] : (s[mid - 1] + s[mid]) / 2
}

const round = (n, d = 3) => Number(n.toFixed(d))

const streamKey = name => String(name ?? '').replace(/^agents\//, '')
const outcomeOf = status =>
  PASS_STATUSES.includes(status) ? 'pass' : BOUNCE_STATUSES.includes(status) ? 'bounce' : 'other'

/** Last `merge-stream: STATUS (... elapsed=Ns)` line per legacy merge log (only structured fields). */
function mergeStreamSamples(logs) {
  const samples = []
  for (const file of logs) {
    const lines = readText(file).split('\n')
    const line = lines.map(l => l.trim()).findLast(l => STATUS_RE.test(l))
    const m = line && STATUS_RE.exec(line)
    if (m && isMergeStatus(m[1]) && m[1] !== MERGE_STATUS.LOCKED_RED)
      samples.push({
        source: 'merge-stream',
        stream: streamKey(STREAM_RE.exec(line)?.[1]),
        status: m[1],
        retried: 0,
        logPath: file,
      })
  }
  return samples
}

/**
 * Non-gate seconds of every landing in the window. The line carries no clock, so its landing group's own gate log dates
 * it (appended as it lands); the daemon's standing log, which echoes every line, is never read.
 */
function landingOverheadSec(logs) {
  const bySha = new Map()
  for (const file of logs.filter(f => basename(f).startsWith('merge-batch-')))
    for (const l of landingOverheads(readText(file))) bySha.set(l.sha, l.overheadSec)
  return [...bySha.values()]
}

/** One sample per merge-train ticket settled (landed | failed) inside the window. */
function trainSamples(file, since) {
  let queue
  try {
    queue = readQueue(file)
  } catch (err) {
    return { samples: [], error: err.message } // surfaced in the metric, never a crash
  }
  const samples = []
  for (const e of queue.entries) {
    const settledAt = Date.parse(e.updatedAt)
    if ((e.state !== 'landed' && e.state !== 'failed') || !(settledAt >= since)) continue
    samples.push({
      source: 'train',
      stream: streamKey(e.stream || e.branch),
      status: String(e.status),
      retried: e.state === 'landed' ? Math.max(0, (e.attempts || 0) - 1) : 0,
      logPath: e.failure?.logPath || e.logPath || null,
    })
  }
  return { samples, error: null }
}

/** Train samples + legacy lines; a legacy line duplicating a settled ticket (same stream + outcome) counts once. */
function mergeSamples(logs, queueFile, since) {
  const train = trainSamples(queueFile, since)
  const seen = new Set(train.samples.map(s => `${s.stream}|${outcomeOf(s.status)}`))
  const legacy = mergeStreamSamples(logs)
  const unique = legacy.filter(s => !s.stream || !seen.has(`${s.stream}|${outcomeOf(s.status)}`))
  return {
    samples: [...train.samples, ...unique],
    sources: {
      train: train.samples.length,
      mergeStream: unique.length,
      duplicates: legacy.length - unique.length,
      queueFile,
      ...(train.error ? { queueError: train.error } : {}),
    },
  }
}

/** GATE_FAILED bounce -> gate failure class from its log (kernel scope unknown here: fail closed, KernelScope). */
function gateReason(sample) {
  const text = sample.logPath ? readText(sample.logPath) : ''
  return classifyGatePhases(text, { touchesKernel: true })?.reason ?? 'unclassified'
}

const countBy = (items, key) =>
  Object.fromEntries(
    Object.entries(Object.groupBy(items, key))
      .map(([k, v]) => [k, v.length])
      .sort(([a], [b]) => a.localeCompare(b)),
  )

function ghTimeoutStallMin(since) {
  try {
    const raw = execFileSync(
      'gh',
      ['run', 'list', '--limit', '30', '--json', 'conclusion,createdAt,updatedAt'],
      { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 10_000 },
    )
    let minutes = 0
    let runs = 0
    for (const r of JSON.parse(raw)) {
      const start = Date.parse(r.createdAt)
      if (r.conclusion !== 'timed_out' || !(start >= since)) continue
      runs++
      minutes += Math.max(0, (Date.parse(r.updatedAt) - start) / 60_000)
    }
    return { available: true, timedOutRuns: runs, minutes: round(minutes, 1) }
  } catch {
    return { available: false, timedOutRuns: 0, minutes: 0 }
  }
}

function slowTests(timingsFile, repoRoot) {
  if (!timingsFile || !existsSync(timingsFile))
    return { sampleCount: 0, maxSec: 0, top: [], excluded: 0, stale: 0 }
  let parsed
  try {
    parsed = JSON.parse(readText(timingsFile))
  } catch {
    return {
      sampleCount: 0,
      maxSec: 0,
      top: [],
      excluded: 0,
      stale: 0,
      error: 'unparseable timings file',
    }
  }
  const files = parsed && typeof parsed.files === 'object' && parsed.files ? parsed.files : {}
  const allow = new Set(Array.isArray(parsed?.allowSlow) ? parsed.allowSlow : [])
  const rows = []
  let excluded = 0
  let stale = 0
  for (const [file, ms] of Object.entries(files)) {
    if (typeof ms !== 'number' || !Number.isFinite(ms)) continue
    // A timing entry for a deleted test file is stale data, not a slow test.
    if (!existsSync(resolve(repoRoot, file))) {
      stale++
      continue
    }
    const sec = ms / 1000
    if (sec > THRESHOLDS.slow_fast_test_sec) {
      const head = readText(resolve(repoRoot, file)).slice(0, 2048)
      if (allow.has(file) || file.startsWith('tests/ui/') || ISOLATED_RE.test(head)) {
        excluded++
        continue
      }
    }
    rows.push({ file, sec: round(sec, 1) })
  }
  rows.sort((a, b) => b.sec - a.sec)
  return {
    sampleCount: rows.length,
    maxSec: rows[0]?.sec ?? 0,
    top: rows.filter(r => r.sec > THRESHOLDS.slow_fast_test_sec).slice(0, 3),
    excluded,
    stale,
  }
}

/** Pure-ish core: computes all 5 metrics + verdict. `now` is injectable for tests. */
export function computeVelocity(opts = {}) {
  const env = opts.env || process.env
  const now = opts.now ?? Date.now()
  const windowHours = opts.windowHours ?? 6
  const since = now - windowHours * 3_600_000
  const repoRoot = opts.repoRoot || process.cwd()
  const mergeDir = opts.mergeLogsDir || env.KOVO_MERGE_LOG_DIR
  const mergeLogs = (mergeDir ? [mergeDir] : mergeLogDirs(env)).flatMap(d => recentFiles(d, since))
  const workerDir =
    opts.workerLogsDir ||
    env.KOVO_DISPATCH_LOG_DIR?.trim() ||
    join(resolveKovoStateDir(env), 'worker-logs')
  const timingsFile = opts.timingsFile || join(repoRoot, 'scripts', 'fast-test-timings.json')
  const redLock = opts.redLock || join(resolveKovoStatePath('gate', env), 'main-red.lock')

  const merges = mergeSamples(mergeLogs, queuePath(env), since)
  const passes = merges.samples.filter(s => outcomeOf(s.status) === 'pass')
  const overheads = landingOverheadSec(mergeLogs)
  const decided = merges.samples.filter(s => outcomeOf(s.status) !== 'other')
  const bounced = decided.filter(s => outcomeOf(s.status) === 'bounce')
  const bounces = bounced.length
  const byReason = countBy(
    bounced.filter(s => s.status === MERGE_STATUS.GATE_FAILED),
    gateReason,
  )
  const breakdown = counts =>
    Object.entries(counts)
      .map(([k, n]) => `${k}=${n}`)
      .join(' ')

  let lockMin = 0
  let lockHeld = false
  try {
    if (existsSync(redLock)) {
      lockHeld = true
      lockMin = Math.max(0, (now - statSync(redLock).mtimeMs) / 60_000)
    }
  } catch {} // unreadable lock → treat as absent
  const gh = opts.skipGh
    ? { available: false, skipped: true, timedOutRuns: 0, minutes: 0 }
    : ghTimeoutStallMin(since)

  const workerLogs = recentFiles(workerDir, since)
  const saturated = workerLogs.filter(f => POOL_RE.test(readText(f))).length
  const tests = slowTests(timingsFile, repoRoot)

  const metrics = {
    merge_overhead_median_sec: {
      value: round(median(overheads), 1),
      sampleCount: overheads.length,
      definition: OVERHEAD_DEFINITION,
    },
    merge_bounce_rate: {
      value: decided.length ? round(bounces / decided.length) : 0,
      sampleCount: decided.length,
      sources: merges.sources,
      bounces,
      byStatus: countBy(merges.samples, s => s.status),
      byReason,
      firstTryLandings: passes.filter(s => s.retried === 0).length,
      retriedAttempts: merges.samples.reduce((n, s) => n + s.retried, 0),
    },
    red_lock_stall_min: {
      value: round(lockMin + gh.minutes, 1),
      sampleCount: (lockHeld ? 1 : 0) + gh.timedOutRuns,
      lockHeld,
      lockMin: round(lockMin, 1),
      gh,
    },
    pool_saturation_rate: {
      value: workerLogs.length ? round(saturated / workerLogs.length) : 0,
      sampleCount: workerLogs.length,
      saturated,
    },
    slow_fast_test_sec: { value: tests.maxSec, ...tests },
  }

  const details = {
    merge_overhead_median_sec: () =>
      `median non-gate claim->land over ${overheads.length} landings`,
    merge_bounce_rate: () =>
      `${bounces}/${decided.length} merges bounced (${breakdown(countBy(bounced, s => s.status))}` +
      `${Object.keys(byReason).length ? `; GATE_FAILED by reason: ${breakdown(byReason)}` : ''})`,
    red_lock_stall_min: () =>
      `main-red.lock held ${round(lockMin, 1)}m; GHA timed_out ${gh.minutes}m`,
    pool_saturation_rate: () => `${saturated}/${workerLogs.length} worker logs hit POOL_WAIT/FLOOR`,
    slow_fast_test_sec: () => `slowest: ${tests.top.map(t => `${t.file}=${t.sec}s`).join(', ')}`,
  }
  const tripped = Object.keys(THRESHOLDS)
    .filter(id => metrics[id].sampleCount >= (MIN_SAMPLES[id] ?? 1))
    .filter(id => metrics[id].value > THRESHOLDS[id])
    .map(id => ({ id, value: metrics[id].value, threshold: THRESHOLDS[id], detail: details[id]() }))
  return { action: tripped.length ? 'TRIPPED' : 'GREEN', windowHours, tripped, metrics }
}

function main(argv) {
  let values
  try {
    ;({ values } = parseArgs({
      args: argv,
      options: {
        json: { type: 'boolean', default: false },
        'window-hours': { type: 'string', default: '6' },
        'merge-logs-dir': { type: 'string' },
        'worker-logs-dir': { type: 'string' },
        'timings-file': { type: 'string' },
        'red-lock': { type: 'string' },
        'skip-gh': { type: 'boolean', default: false },
      },
    }))
  } catch (err) {
    process.stderr.write(`velocity-gate: ${err.message}\n`)
    return 2
  }
  const windowHours = Number(values['window-hours'])
  if (!(windowHours > 0)) {
    process.stderr.write('velocity-gate: --window-hours must be a positive number\n')
    return 2
  }
  const result = computeVelocity({
    windowHours,
    mergeLogsDir: values['merge-logs-dir'],
    workerLogsDir: values['worker-logs-dir'],
    timingsFile: values['timings-file'],
    redLock: values['red-lock'],
    skipGh: values['skip-gh'],
  })
  const lines = values.json
    ? [JSON.stringify(result)]
    : [`velocity-gate: ${result.action} (window=${windowHours}h)`].concat(
        result.tripped.map(t => `  TRIPPED ${t.id}=${t.value} > ${t.threshold} — ${t.detail}`),
      )
  process.stdout.write(`${lines.join('\n')}\n`)
  return 0
}

if (process.argv[1] && resolve(process.argv[1]) === resolve(new URL(import.meta.url).pathname)) {
  process.exitCode = main(process.argv.slice(2))
}
