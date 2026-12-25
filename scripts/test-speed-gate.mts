#!/usr/bin/env node
/**
 * Merge-gate & test-speed audit `$0` diff-gate. Decides, with zero LLM calls, whether the daily test-speed audit
 * runs (`RUN_AUDIT`), has nothing to look at (`GREEN`), or yields (`YIELD_RED_MAIN`), from structured telemetry only:
 * `scripts/fast-test-timings.json` at two commits, the `GATE_TIMING` lines of recent `merge-batch-*.log` merge logs,
 * and the names + added lines of changed test files. It never prints log bodies or test output.
 *
 * Ledger `${KOVO_STATE_DIR:-~/.config/kovo}/test-speed-audit-ledger.json` (atomic writes):
 *   { lastAuditedSha, auditedAt, timings: <fast-test-timings files at that sha>, gate: { logs, medians } }
 * `main-red.lock` and `merge-logs/` live in the gate state dir (lib/kovo-state-dir.mts `gate`, where merge-batch writes).
 *
 * Signals over `lastAuditedSha..origin/main` (after `git fetch origin main`); any signal -> RUN_AUDIT:
 *   newSlowTests           test files absent from the audited timings that now take >= 5 s
 *   grownTests             audited test files that grew >= 2 s AND >= 25 % (and now take >= 5 s)
 *   addedSleepFiles        changed test files with an added real-clock sleep line
 *   addedSpawnFiles        changed test files with an added node-script subprocess spawn line
 *   gatePhaseRegressions   merge-gate phase medians (last 24 h) that grew >= 5 s AND >= 20 % vs the audited medians
 * The thresholds are audit-trigger tunables (they only decide whether a human-readable audit runs), not runtime caps.
 *
 * Usage: node scripts/test-speed-gate.mts [--json] [--repo p] [--ledger p]
 *        | --init <sha> | --mark-audited <sha>
 * Exit: 0 ok (GREEN / RUN_AUDIT / YIELD_RED_MAIN / INIT / MARKED_AUDITED) | 1 bad input
 *       | 2 NO_LEDGER, corrupt ledger, or git / timings failure.
 */
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { resolveKovoStateDir, resolveKovoStatePath } from './lib/kovo-state-dir.mts'
import './lib/script-beacon.mts' // [stale-watch]

type Json = Record<string, unknown>
type Timings = Record<string, number>
interface GateMedians {
  logs: number
  medians: Record<string, number>
}
interface Ledger {
  lastAuditedSha: string
  auditedAt: string
  timings: Timings
  gate: GateMedians
}
interface LedgerLib {
  fail: (message: string, exitCode?: number) => Error & { exitCode: number }
  git: (repo: string, args: string[], soft?: boolean) => string | null
  atomicWriteFile: (path: string, text: string) => void
}

// Computed specifier: the untyped `.mjs` sibling is loaded at runtime and typed by the interface above.
const sibling = (rel: string): string => new URL(rel, import.meta.url).href
const lib = (await import(sibling('./lib/fingerprint-ledger.mjs'))) as LedgerLib
const { fail } = lib

/** Audit-trigger tunables (decide whether the daily audit runs; they never bound or truncate any work). */
const SLOW_TEST_MS = 5000
const TEST_GROWTH_MS = 2000
const TEST_GROWTH_RATIO = 1.25
const PHASE_GROWTH_S = 5
const PHASE_GROWTH_RATIO = 1.2
const GATE_WINDOW_MS = 24 * 3600 * 1000

const TIMINGS_FILE = 'scripts/fast-test-timings.json'
/** Path prefixes whose changes can move merge-gate / test wall time (reported as `changedGateScopeFiles`). */
const GATE_SCOPE = [
  'tests/',
  'scripts/run-fast-tests',
  'scripts/worker-gate.sh',
  'scripts/merge-batch',
  'scripts/lib/pre-enqueue',
  'scripts/lib/merge-train-',
  'scripts/run-static-checks',
  'package.json',
]
const STATE_DIR = resolveKovoStateDir()
// The red lock + merge logs live where merge-batch writes them (`gate` never follows KOVO_STATE_DIR).
const GATE_DIR = resolveKovoStatePath('gate')

// Literal RegExps only: an added real-clock sleep (>= 100 ms literal) / a spawned node-script subprocess.
const SLEEP_RE =
  /\b(?:delay|sleep|waitForTimeout)\(\s*\d{3,}|setTimeout\([^)]*,\s*\d{3,}\s*\)|networkidle/
const SPAWN_RE = /\bspawnSync\(|\bexecFileSync\(\s*(?:process\.execPath|['"]node['"])/
const GATE_TIMING_RE = /^GATE_TIMING phases=(\S+)/
const DIFF_FILE_RE = /^\+\+\+ b\/(.+)$/

const gitOut = (repo: string, args: string[]): string => lib.git(repo, args) as string

function isTimings(v: unknown): v is Timings {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return false
  return Object.values(v).every(ms => typeof ms === 'number' && Number.isFinite(ms))
}

/** `scripts/fast-test-timings.json` `files` at `sha` (fail closed: missing / malformed -> exit 2). */
function timingsAt(repo: string, sha: string): Timings {
  const raw = gitOut(repo, ['show', `${sha}:${TIMINGS_FILE}`])
  let files: unknown
  try {
    files = (JSON.parse(raw) as Json).files
  } catch (err) {
    throw fail(`${TIMINGS_FILE} at ${sha} is not JSON: ${(err as Error).message}`, 2)
  }
  if (!isTimings(files)) throw fail(`${TIMINGS_FILE} at ${sha} lacks a numeric \`files\` map`, 2)
  return files
}

/** Per-phase medians of the `GATE_TIMING` lines in `merge-batch-*` logs modified within the window. */
function gatePhaseMedians(nowMs: number): GateMedians {
  const dir = join(GATE_DIR, 'merge-logs')
  const per: Record<string, number[]> = {}
  let logs = 0
  for (const name of existsSync(dir) ? readdirSync(dir) : []) {
    if (!name.startsWith('merge-batch-')) continue
    const path = join(dir, name)
    const mtime = statSync(path).mtimeMs
    if (mtime < nowMs - GATE_WINDOW_MS || mtime > nowMs) continue
    for (const line of readFileSync(path, 'utf8').split('\n')) {
      const m = GATE_TIMING_RE.exec(line)
      if (!m) continue
      logs += 1
      for (const kv of m[1].split(',')) {
        const [phase, secs] = kv.split(':')
        const n = Number(secs)
        if (phase && secs !== undefined && Number.isFinite(n)) (per[phase] ??= []).push(n)
      }
    }
  }
  const median = (xs: number[]) => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)]
  const medians = Object.fromEntries(
    Object.entries(per).map(([phase, xs]) => [phase, Number(median(xs).toFixed(1))]),
  )
  return { logs, medians }
}

function loadLedger(path: string): Ledger | null {
  if (!existsSync(path)) return null
  let raw: Json
  try {
    raw = (JSON.parse(readFileSync(path, 'utf8')) ?? {}) as Json
  } catch (err) {
    throw fail(`corrupt ledger ${path}: ${(err as Error).message} (fix it or re-run --init)`, 2)
  }
  const { lastAuditedSha, auditedAt, timings, gate } = raw
  const { logs, medians } = (gate ?? {}) as Json // shape-checked below
  if (
    typeof lastAuditedSha !== 'string' ||
    !isTimings(timings) ||
    typeof logs !== 'number' ||
    !isTimings(medians)
  ) {
    throw fail(`corrupt ledger ${path}: needs lastAuditedSha, timings, gate (re-run --init)`, 2)
  }
  return { lastAuditedSha, auditedAt: String(auditedAt), timings, gate: { logs, medians } }
}

function snapshot(o: { repo: string; ledgerPath: string; sha: string; action: string }): Json {
  const resolved = lib.git(o.repo, ['rev-parse', '--verify', '--quiet', `${o.sha}^{commit}`], true)
  if (!resolved) throw fail(`not a commit in ${o.repo}: ${o.sha}`)
  const sha = resolved.trim()
  const nowMs = Date.now()
  const ledger: Ledger = {
    lastAuditedSha: sha,
    auditedAt: new Date(nowMs).toISOString(),
    timings: timingsAt(o.repo, sha),
    gate: gatePhaseMedians(nowMs),
  }
  lib.atomicWriteFile(o.ledgerPath, `${JSON.stringify(ledger, null, 1)}\n`)
  const files = Object.keys(ledger.timings).length
  return { action: o.action, lastAuditedSha: sha, files, gateLogs: ledger.gate.logs }
}

/** Changed test files whose ADDED diff lines match the sleep / spawn RegExps. */
function addedLineSignals(repo: string, range: string, testFiles: string[]) {
  const sleep = new Set<string>()
  const spawn = new Set<string>()
  if (testFiles.length === 0) return { sleep: [], spawn: [] }
  let cur: string | null = null
  for (const line of gitOut(repo, ['diff', '-U0', range, '--', ...testFiles]).split('\n')) {
    const header = DIFF_FILE_RE.exec(line)
    if (header) {
      cur = header[1]
      continue
    }
    if (!cur || !line.startsWith('+') || line.startsWith('+++')) continue
    if (SLEEP_RE.test(line)) sleep.add(cur)
    if (SPAWN_RE.test(line)) spawn.add(cur)
  }
  return { sleep: [...sleep].sort(), spawn: [...spawn].sort() }
}

function timingSignals(audited: Timings, now: Timings) {
  const newSlowTests: Array<{ file: string; ms: number }> = []
  const grownTests: Array<{ file: string; was: number; ms: number }> = []
  for (const [file, ms] of Object.entries(now)) {
    const was = audited[file]
    if (ms < SLOW_TEST_MS) continue
    if (was === undefined) newSlowTests.push({ file, ms })
    else if (ms - was >= TEST_GROWTH_MS && ms >= was * TEST_GROWTH_RATIO)
      grownTests.push({ file, was, ms })
  }
  newSlowTests.sort((a, b) => b.ms - a.ms || a.file.localeCompare(b.file))
  grownTests.sort((a, b) => b.ms - b.was - (a.ms - a.was) || a.file.localeCompare(b.file))
  return { newSlowTests, grownTests }
}

function evaluateGate(repo: string, ledgerPath: string): { result: Json; exitCode: number } {
  if (existsSync(join(GATE_DIR, 'main-red.lock'))) {
    return { result: { action: 'YIELD_RED_MAIN' }, exitCode: 0 }
  }
  const ledger = loadLedger(ledgerPath)
  if (!ledger) return { result: { action: 'NO_LEDGER', hint: 'run --init <sha>' }, exitCode: 2 }
  gitOut(repo, ['fetch', '-q', 'origin', 'main'])
  const headSha = gitOut(repo, ['rev-parse', 'origin/main']).trim()
  const range = `${ledger.lastAuditedSha}..${headSha}`
  const changed = gitOut(repo, ['diff', '--name-only', range]).split('\n').filter(Boolean)
  const scoped = changed.filter(f => GATE_SCOPE.some(prefix => f.startsWith(prefix)))
  const testFiles = scoped.filter(f => f.startsWith('tests/'))
  const { newSlowTests, grownTests } = timingSignals(ledger.timings, timingsAt(repo, headSha))
  const added = addedLineSignals(repo, range, testFiles)
  const gateNow = gatePhaseMedians(Date.now())
  const gatePhaseRegressions: Array<{ phase: string; was: number; now: number }> = []
  for (const [phase, now] of Object.entries(gateNow.medians)) {
    const was = ledger.gate.medians[phase]
    if (was !== undefined && now - was >= PHASE_GROWTH_S && now >= was * PHASE_GROWTH_RATIO) {
      gatePhaseRegressions.push({ phase, was, now })
    }
  }
  const signals =
    newSlowTests.length +
    grownTests.length +
    added.sleep.length +
    added.spawn.length +
    gatePhaseRegressions.length
  const result = {
    action: signals > 0 ? 'RUN_AUDIT' : 'GREEN',
    headSha,
    lastAuditedSha: ledger.lastAuditedSha,
    changedGateScopeFiles: scoped.length,
    newSlowTests,
    grownTests,
    addedSleepFiles: added.sleep,
    addedSpawnFiles: added.spawn,
    gatePhaseRegressions,
    gateLogs: { audited: ledger.gate.logs, last24h: gateNow.logs },
  }
  return { result, exitCode: 0 }
}

const OPTIONS = {
  json: { type: 'boolean', default: false },
  repo: { type: 'string', default: '.' },
  ledger: { type: 'string', default: join(STATE_DIR, 'test-speed-audit-ledger.json') },
  init: { type: 'string' },
  'mark-audited': { type: 'string' },
} as const

function main(argv: string[]): number {
  try {
    const { values } = parseArgs({ args: argv, options: OPTIONS, strict: true })
    const repo = resolve(values.repo)
    const ledgerPath = resolve(values.ledger)
    const { init, 'mark-audited': mark } = values
    let out: { result: Json; exitCode: number }
    if (init !== undefined && mark !== undefined) {
      throw fail('--init and --mark-audited are mutually exclusive')
    } else if (init !== undefined || mark !== undefined) {
      const action = init !== undefined ? 'INIT' : 'MARKED_AUDITED'
      const sha = (init ?? mark) as string
      if (!sha.trim()) throw fail(`${init !== undefined ? '--init' : '--mark-audited'} needs a sha`)
      out = { result: snapshot({ repo, ledgerPath, sha, action }), exitCode: 0 }
    } else {
      out = evaluateGate(repo, ledgerPath)
    }
    process.stdout.write(`${JSON.stringify(out.result, null, values.json ? 0 : 2)}\n`)
    return out.exitCode
  } catch (err) {
    const e = err as { message?: string; exitCode?: number; code?: unknown }
    process.stderr.write(`test-speed-gate: ${e.message}\n`)
    return e.exitCode ?? (String(e.code).startsWith('ERR_PARSE_ARGS') ? 1 : 2)
  }
}

process.exitCode = main(process.argv.slice(2))
