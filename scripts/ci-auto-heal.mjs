#!/usr/bin/env node
/**
 * ci-auto-heal: zero-ping autonomous CI self-healer for `verify.yml` on `main`.
 *
 * `$0` when green: one `gh run list` call, silent exit 0. On red it builds a bounded, structured
 * failure dossier (job names, failed steps, failing tests, <= 40 error lines, suspect commits;
 * never raw unbounded logs) and, under `--heal`, walks a bounded ladder:
 *
 *   a. transient infra flake (runner lost, 502/503, setup-step ETIMEDOUT, zero failing tests)
 *      -> `gh run rerun <id> --failed` at most once per runId (RERUN_TRANSIENT);
 *   a'. pure node:test timeout flake (`isPureTimeoutFlake`: only `test timed out after Nms` /
 *      `TIMEOUT (>`, zero assertion/compile/lint evidence) on runAttempt 1 -> rerun once
 *      (RERUN_TRANSIENT, reason `pure_timeout_flake`) WITHOUT writing `main-red.lock`; a timeout
 *      reproduced on attempt >= 2 locks and heals like any real failure;
 *   a''. pure timeout whose timed-out test files ALL PASS locally (`npx tsx --test <file>` at the local
 *      25000ms / 55s budgets, on a checkout whose tracked tree equals the run's headSha) -> LOCAL_GREEN_CI_TIMEOUT:
 *      never writes `main-red.lock` (clears one stamped for this exact runId), reruns failed jobs on
 *      runAttempt 1, exits 0, and records `runs[<id>].classification` for merge-stream's ci_check.
 *      A timed-out file that also fails/times out locally locks and heals like any real failure;
 *      an unverifiable timeout (no/missing/too many files, stale or dirty checkout) keeps the a' ladder;
 *   b. real failure -> Claude Opus 5.5 fix via `scripts/kovo-dispatch.mjs` on
 *      `agents/ci-heal-<runId>`; if the branch touches a confirmation-kernel file
 *      (`scripts/kernel-manifest.json`), a fresh Opus R3-05 review session adds a rejecting FP pin
 *      + `Reviewed-by:` trailer; then `scripts/merge-stream.sh --clear-red-lock` + `git push`;
 *      a dispatch infra exit (quota-gated / no pool node / unreachable) defers (HEAL_DEFERRED) without burning an attempt;
 *   c. after `--max-attempts` consecutive failed heals (or an unresolvable merge rejection such
 *      as a verdict flip), emit `COORDINATOR_ESCALATE` JSON and exit 2. `main-red.lock` stays
 *      intact; this script NEVER reverts, resets, or force-pushes `main`, and never pings the user.
 *
 * Green: only `--heal` retires a stale lock, and only a CI-sourced one (`source=ci_check|ci_auto_heal`) whose sha
 * the green run covers, re-checked byte-identical right before removal; manual `--set-red-lock` and
 * `merge_batch_main_red` locks are never removed here. A failure whose commit a newer cancelled/skipped push
 * descends from is NOOP_SUPERSEDED (no lock, no heal), matching merge-stream's stale-SHA rule.
 * So is a failure whose head is a strict ancestor of the fetched `origin/<branch>` tip (newer run not yet listed).
 *
 * Exit codes: 0 green / no-op / healed / rerun queued; 1 red (--check) or internal error;
 * 2 COORDINATOR_ESCALATE; 64 usage error.
 *
 * State (env `KOVO_CI_HEAL_STATE_DIR`, default `~/.config/kovo`): `ci-heal-state.json` (keyed by
 * failing runId + consecutive heal counter, reset on green), `ci-heal-log.jsonl` (structured
 * events), `ci-heal.pid` (single-healer lock). `main-red.lock` lives in `KOVO_GATE_STATE_DIR`
 * (default: the state dir), exactly where merge-stream.sh reads it. Prompt files go to
 * `KOVO_CI_HEAL_PROMPT_DIR` (default `/tmp`). Every side effect flows through the injectable
 * `exec` hook, so tests are hermetic (no real gh / git / SSH).
 */

import { spawnSync } from 'node:child_process'
import { appendFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { LANDING_GIT_TIMEOUT_MS } from './lib/merge-batch-publish.mts'
import { acquirePidLock, pidAlive, releasePidLock } from './lib/pid-claim.mts'
import { commitHealState, loadState, saveState, updateHealState, writeFileAtomic } from './lib/ci-heal-state.mts'
import { REMOTE_UNREACHABLE_EXIT_CODE, WAIT_EXIT_CODE } from './pool-scheduler.mjs'
import { POOL_UNAVAILABLE_EXIT_CODE } from './run-batch.mjs'

// Single-healer lock: the shared single-owner pid-file claim (also used by post-merge P0 dispatch).
export { acquirePidLock, pidAlive, releasePidLock }
// Every ci-heal-state.json write is a locked forward-only read-modify-write (lib/ci-heal-state.mts).
export { loadState, saveState, writeFileAtomic }

export const SELF = fileURLToPath(import.meta.url)
export const REPO_ROOT = resolve(dirname(SELF), '..')
export const EXIT = Object.freeze({ OK: 0, RED: 1, ESCALATE: 2, USAGE: 64 })
export const MAX_SNIPPET_LINES = 40
export const MAX_LINE_CHARS = 300
export const MAX_FAILING_TESTS = 25
export const MAX_SUSPECT_COMMITS = 20
export const MAX_LOG_BYTES = 16 * 1024 * 1024
export const HEAL_MODEL_ID = 'claude-opus-5-5'
const DISPATCH_USAGE_EXIT_CODE = 2
// Dispatch never ran a heal (quota-gated / no pool node / remote unreachable): defer, never burn an attempt.
const DISPATCH_INFRA_EXIT_CODES = new Set([WAIT_EXIT_CODE, POOL_UNAVAILABLE_EXIT_CODE, REMOTE_UNREACHABLE_EXIT_CODE])
const MAX_DISPATCH_STDERR_TAIL_CHARS = 16 * 1024 // kovo-cap: render:lane=stderr-diagnostic
const DISPATCH_EXEC_OPTIONS = { reportStderr: true, maxBuffer: 64 * 1024 * 1024 }
// Every origin / GitHub round-trip (`git fetch|push`, `gh`) is bounded by the registered landing-git budget: a
// stalled remote (half-open TCP, credential prompt) must never pin ci-heal.pid + main-red.lock forever.
export const REMOTE_EXEC_TIMEOUT_MS = LANDING_GIT_TIMEOUT_MS
// Local re-verification of GHA-only timeouts runs at the LOCAL fast budgets (never the 2x CI ones).
export const MAX_LOCAL_VERIFY_FILES = 8
export const LOCAL_CASE_TIMEOUT_MS = 25_000
export const LOCAL_FILE_TIMEOUT_MS = 55_000
const IGNORED_CONCLUSIONS = new Set(['cancelled', 'skipped'])
const FAILED_CONCLUSIONS = new Set(['failure', 'timed_out', 'startup_failure'])
const RUNNER_LOST_RE = /lost communication with the server|hosted runner encountered an error|runner has received a shutdown signal|The operation was canceled\.?$|job was not acquired by Runner/i
const INFRA_RE = /\b(?:502 Bad Gateway|503 Service Unavailable|504 Gateway|ETIMEDOUT|ECONNRESET|EAI_AGAIN|Could not resolve host|socket hang up|API rate limit exceeded)\b/i
const REGISTRY_5XX_RE = /\b(?:500 Internal Server Error|429 Too Many Requests|unexpected HTTP status: (?:5\d\d|429))\b/i
const SETUP_STEP_RE = /^(?:set up job|run actions\/checkout|run actions\/setup-node|run actions\/cache|post |run npm ci|npm ci|run npm run worker:install|initialize containers|set up docker buildx|.*install playwright)/i
// verify aggregator only reports other jobs' results: a derived failure, ignored by the setup-only check.
const AGGREGATOR_STEP_RE = /^require every verification job and matrix shard to succeed$/i
const ERROR_LINE_RE = /\b(?:error|failed|failure|not ok|assert(?:ion)?|exception|ERR_[A-Z_]+|exit code [1-9])\b|✖|^\s*FAIL\b/i
const SECRET_RE = /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{16,}|xox[abp]-[A-Za-z0-9-]{10,})\b|(?<=Bearer\s+)[A-Za-z0-9._~+/=-]{16,}/g
const ANSI_RE = /\x1b\[[0-9;]*[A-Za-z]/g
// ACCEL-V2: node:test per-case timeout (`--test-timeout=25000`) or run-fast-tests file-level kill.
const TIMEOUT_SIGNAL_RE = /\btest timed out after \d+\s*ms\b|\bTIMEOUT \(>\s*\d+/i
// Any of these means a real (assertion / compile / lint / crash) failure: never a pure timeout flake.
const NON_TIMEOUT_FAILURE_RE =
  /AssertionError|ERR_ASSERTION|!==|Expected values to be|\berror TS\d{3,5}\b|\btsc\b|\boxfmt\b|\blint\b|fmt:check|SyntaxError|TypeError|ReferenceError|RangeError|ERR_MODULE_NOT_FOUND|Cannot find module|unhandledRejection|uncaughtException|heap out of memory|SIGSEGV|<process-error>/i
// run-fast-tests failing-file line: `FAIL tests/x.test.ts (1 unlisted / 4 cases, 120ms) — <reason>`.
const FAIL_FILE_REASON_RE = /^\s*FAIL (?:\[[^\]]*\] )?tests\/\S+ \([^)]*\) — (.*)$/
const TEST_STEP_RE = /\b(?:test|tests|suites?|shard)\b/i
const TEST_FILE_PATH_RE = /\btests\/[\w./-]+?\.test\.tsx?(?![\w.])/g
const LOCK_RUN_ID_RE = /^reason=CI \S+ run #(\d+) concluded\b/m
// Lock writers whose locks a green CI run may retire (merge-stream red_lock_auto_clear parity).
const CI_LOCK_SOURCES = new Set(['ci_check', 'ci_auto_heal'])

const CI_WORKFLOW = 'verify.yml'
export const USAGE = `Usage: node scripts/ci-auto-heal.mjs [--check | --heal] [options]

  --check               Inspect only (default): classify the latest non-cancelled run, record state.
  --heal                Also run the healing ladder (rerun transient once / Opus fix / escalate).
  --repo <owner/name>   GitHub repo (default: kovo-sh/kovo)
  --branch <name>       Branch to watch (default: main)
  --max-attempts <n>    Consecutive Opus heal attempts before COORDINATOR_ESCALATE (default: 2)
  --root <dir>          Repository root (default: this checkout)
  --dry-run             Plan only: no dispatch, rerun, merge, push, lock, or state writes.
  --json                Emit one structured JSON object on stdout.
  -h, --help            Show this help.

Exit: 0 green/no-op/healed/rerun; 1 red (--check) or error; 2 COORDINATOR_ESCALATE; 64 usage.
Env: KOVO_CI_HEAL_STATE_DIR, KOVO_GATE_STATE_DIR, KOVO_CI_HEAL_PROMPT_DIR, KOVO_GH_BIN.
`

export class UsageError extends Error {}

export function parseArgs(argv) {
  const o = { mode: 'check', repo: 'kovo-sh/kovo', branch: 'main', maxAttempts: 2, root: REPO_ROOT }
  Object.assign(o, { dryRun: false, json: false, help: false })
  for (let i = 0; i < argv.length; i += 1) {
    let flag = argv[i]
    let inline
    if (flag.startsWith('--') && flag.includes('=')) [flag, inline] = [flag.slice(0, flag.indexOf('=')), flag.slice(flag.indexOf('=') + 1)]
    const val = () => {
      const v = inline ?? argv[++i]
      if (v === undefined || v === '') throw new UsageError(`${flag} requires a value`)
      return v
    }
    switch (flag) {
      case '-h': case '--help': o.help = true; break
      case '--check': o.mode = 'check'; break
      case '--heal': o.mode = 'heal'; break
      case '--dry-run': o.dryRun = true; break
      case '--json': o.json = true; break
      case '--repo': o.repo = val(); break
      case '--branch': o.branch = val(); break
      case '--root': o.root = resolve(val()); break
      case '--max-attempts': {
        const n = Number(val())
        if (!Number.isInteger(n) || n < 1 || n > 5) throw new UsageError('--max-attempts must be an integer in [1, 5]')
        o.maxAttempts = n
        break
      }
      default: throw new UsageError(`unknown argument '${argv[i]}'`)
    }
  }
  if (!/^[\w.-]+\/[\w.-]+$/.test(o.repo)) throw new UsageError(`invalid --repo '${o.repo}'`)
  if (!/^[\w./-]+$/.test(o.branch) || o.branch.startsWith('-')) throw new UsageError(`invalid --branch '${o.branch}'`)
  return o
}

export function resolvePaths(env = process.env) {
  const stateDir = env.KOVO_CI_HEAL_STATE_DIR || join(homedir(), '.config', 'kovo')
  const lockDir = env.KOVO_GATE_STATE_DIR || stateDir
  return {
    stateDir,
    stateFile: join(stateDir, 'ci-heal-state.json'),
    logFile: join(stateDir, 'ci-heal-log.jsonl'),
    pidFile: join(stateDir, 'ci-heal.pid'),
    lockFile: join(lockDir, 'main-red.lock'),
    promptDir: env.KOVO_CI_HEAL_PROMPT_DIR || '/tmp',
  }
}

export function defaultExec(cmd, args, opts = {}) {
  const stdio = ['ignore', 'pipe', 'pipe']
  const maxBuffer = opts.maxBuffer ?? MAX_LOG_BYTES
  // A timed exec runs in its own process group: spawnSync's timeout SIGTERMs only the direct child (`npx`), so the
  // group is reaped afterwards and `tsx` / `node --test` grandchildren never outlive the budget as orphans.
  const detached = opts.timeout !== undefined
  const r = spawnSync(cmd, args, { cwd: opts.cwd, encoding: 'utf8', maxBuffer, stdio, env: opts.env, timeout: opts.timeout, detached })
  if (detached && r.pid) killProcessGroup(r.pid)
  if (opts.reportStderr && r.stderr) process.stderr.write(redact(r.stderr))
  // A signal kill (incl. `timeout`) has status null: never report it as exit 0. A budget kill says so loudly.
  const timedOut = r.error?.code === 'ETIMEDOUT'
  const stderr = `${r.stderr ?? ''}${timedOut ? `\nci-auto-heal: ${cmd} ${args[0] ?? ''} timed out after ${opts.timeout}ms` : ''}`
  return { code: r.status ?? (r.error || r.signal ? 1 : 0), stdout: r.stdout ?? '', stderr, timedOut }
}

function killProcessGroup(pid) {
  try {
    process.kill(-pid, 'SIGKILL')
  } catch (err) {
    if (err?.code !== 'ESRCH') throw err
  }
}

/** Pick the newest non-cancelled run and classify it. Pure. */
export function classifyRuns(runs) {
  const live = (Array.isArray(runs) ? runs : []).filter((r) => r && !IGNORED_CONCLUSIONS.has(r.conclusion))
  live.sort((a, b) => String(b.createdAt ?? '').localeCompare(String(a.createdAt ?? '')))
  const run = live[0]
  if (!run) return { state: 'NO_RUNS', run: null, lastGreen: null }
  const lastGreen = live.find((r) => r.status === 'completed' && r.conclusion === 'success') ?? null
  if (run.status !== 'completed') {
    // Landings every few minutes keep the newest run in progress, so a red main behind it is judged from the newest
    // COMPLETED run: a failure acts (newer pushes have no verdict yet); green/unknown/no verdict keeps the NOOP.
    const done = live.find((r) => r.status === 'completed')
    if (!done || !FAILED_CONCLUSIONS.has(done.conclusion)) return { state: 'IN_PROGRESS', run, lastGreen }
    return { state: 'FAILED', run: done, lastGreen, newerSkipped: [], newerInProgress: run }
  }
  if (run.conclusion === 'success') return { state: 'GREEN', run, lastGreen }
  if (FAILED_CONCLUSIONS.has(run.conclusion)) {
    // Newer pushes whose runs were cancelled/skipped: candidates that supersede this failure's commit.
    const newerSkipped = runs.filter((r) => r && IGNORED_CONCLUSIONS.has(r.conclusion) && r.headSha && r.headSha !== run.headSha
      && String(r.createdAt ?? '') > String(run.createdAt ?? ''))
    return { state: 'FAILED', run, lastGreen, newerSkipped }
  }
  return { state: 'UNKNOWN', run, lastGreen }
}

const clip = (s, n = MAX_LINE_CHARS) => (s.length > n ? `${s.slice(0, n - 1)}…` : s)
export const redact = (s) => String(s).replace(ANSI_RE, '').replace(SECRET_RE, '[redacted]')

/** Split one `--log-failed` line (`<job>\t<step>\t<ts> <msg>`) into parts. */
function splitLogLine(line) {
  const parts = line.split('\t')
  if (parts.length < 3) return { job: '', step: '', msg: line }
  const rest = parts.slice(2).join('\t')
  return { job: parts[0], step: parts[1], msg: rest.replace(/^\d{4}-\d\d-\d\dT[\d:.]+Z\s?/, '') }
}

/** Extract failing test identities from a block of log messages. Pure, bounded. */
export function extractFailingTests(messages) {
  const out = new Set()
  let file = ''
  for (const raw of messages) {
    const m = redact(raw)
    let hit
    if ((hit = /^\s*FAIL (tests\/\S+\.test\.tsx?)\b/.exec(m))) { file = hit[1]; out.add(file) } else if ((hit = /^\s*- \[unlisted\] (.+?)(?: \([^()]*\))?$/.exec(m))) out.add(file ? `${file} :: ${hit[1]}` : hit[1])
    else if ((hit = /^\s*not ok \d+ - (.+?)(?:\s+#.*)?$/.exec(m))) out.add(hit[1])
    else if ((hit = /^\s*✖ (.+?)(?: \([\d.]+m?s\))?$/.exec(m))) out.add(hit[1])
    if (out.size >= MAX_FAILING_TESTS) break
  }
  // Prefer file::case tuples over the bare file line they refine.
  const list = [...out].map((t) => clip(t.trim(), 200)).filter(Boolean)
  return list.filter((t) => !list.some((u) => u !== t && u.startsWith(`${t} :: `)))
}

/** Pick <= maxLines error-signal lines (with one line of context after each). Pure. */
export function extractErrorSnippet(messages, maxLines = MAX_SNIPPET_LINES) {
  const out = []
  for (let i = 0; i < messages.length && out.length < maxLines; i += 1) {
    if (!ERROR_LINE_RE.test(messages[i])) continue
    for (const line of [messages[i], messages[i + 1]]) {
      if (line === undefined || out.length >= maxLines) continue
      const c = clip(redact(line).trimEnd())
      if (c.trim() && out[out.length - 1] !== c) out.push(c)
    }
    i += 1
  }
  return out
}

/** Build the structured failure dossier from `gh run view --json jobs` + filtered `--log-failed`. Pure. */
export function buildDossier({ run, jobsJson, logText, suspectCommits = [] }) {
  const jobs = Array.isArray(jobsJson?.jobs) ? jobsJson.jobs : []
  const failed = jobs.filter((j) => FAILED_CONCLUSIONS.has(j.conclusion))
  const byJob = new Map()
  for (const line of String(logText ?? '').split('\n')) {
    if (!line.trim()) continue
    const { job, step, msg } = splitLogLine(line)
    if (!byJob.has(job)) byJob.set(job, { msgs: [], steps: new Set() })
    byJob.get(job).msgs.push(msg)
    if (step) byJob.get(job).steps.add(step)
  }
  let budget = MAX_SNIPPET_LINES
  const failedJobs = failed.slice(0, 8).map((j) => {
    const logs = byJob.get(j.name) ?? { msgs: [], steps: new Set() }
    const failedSteps = (j.steps ?? []).filter((s) => FAILED_CONCLUSIONS.has(s.conclusion)).map((s) => clip(String(s.name), 160))
    const errorSnippet = extractErrorSnippet(logs.msgs, budget)
    budget -= errorSnippet.length
    return { jobName: clip(String(j.name), 160), failedSteps, failingTests: extractFailingTests(logs.msgs), errorSnippet }
  })
  const failingTests = [...new Set(failedJobs.flatMap((j) => j.failingTests))].slice(0, MAX_FAILING_TESTS)
  const allMsgs = [...byJob.values()].flatMap((v) => v.msgs)
  const allSteps = failedJobs.flatMap((j) => j.failedSteps)
  const setupSteps = allSteps.filter((s) => !AGGREGATOR_STEP_RE.test(s))
  let transientReason = null
  if (failingTests.length === 0) {
    if (allMsgs.some((m) => RUNNER_LOST_RE.test(m)) || (failed.length > 0 && allSteps.length === 0 && allMsgs.length === 0)) transientReason = 'runner_lost'
    else if (
      setupSteps.length > 0 &&
      setupSteps.every((s) => SETUP_STEP_RE.test(s)) &&
      allMsgs.some((m) => INFRA_RE.test(m) || REGISTRY_5XX_RE.test(m))
    )
      transientReason = 'infra_setup_flake'
  }
  return {
    runId: String(run.databaseId),
    headSha: String(run.headSha ?? ''),
    url: String(run.url ?? ''),
    failedJobs,
    failingTests,
    suspectCommits: suspectCommits.slice(0, MAX_SUSPECT_COMMITS),
    transient: transientReason !== null,
    transientReason,
  }
}

/**
 * True iff every failure signal in a failed run is a pure `node:test` timeout (`test timed out after
 * 25000ms` / run-fast-tests `TIMEOUT (>55s)`) with ZERO assertion / compile / lint / crash evidence.
 * Accepts raw `--log-failed` text, an array of lines, or `{ log, failedSteps }`. Fail-safe: anything
 * ambiguous returns false so the run is treated as a real red (lock + heal). Pure.
 */
export function isPureTimeoutFlake(failureSummary) {
  const isObj = failureSummary && typeof failureSummary === 'object' && !Array.isArray(failureSummary)
  const input = isObj ? failureSummary : { log: failureSummary }
  const raw = Array.isArray(input.log) ? input.log.join('\n') : String(input.log ?? '')
  const msgs = raw.split('\n').filter((l) => l.trim()).map((l) => splitLogLine(redact(l)).msg)
  if (!msgs.some((m) => TIMEOUT_SIGNAL_RE.test(m))) return false
  if (msgs.some((m) => NON_TIMEOUT_FAILURE_RE.test(m))) return false
  for (const m of msgs) {
    const hit = FAIL_FILE_REASON_RE.exec(m)
    if (hit && !TIMEOUT_SIGNAL_RE.test(hit[1])) return false
  }
  const steps = Array.isArray(input.failedSteps) ? input.failedSteps : []
  return steps.every((st) => TEST_STEP_RE.test(String(st)) && !NON_TIMEOUT_FAILURE_RE.test(String(st)))
}

/**
 * Timed-out test files (`tests/**\/*.test.ts[x]`) named in a pure-timeout failure log. Accepts the
 * same input shapes as `isPureTimeoutFlake`. Sorted, de-duplicated, traversal-free. Pure.
 */
export function extractTimedOutTestFiles(failureSummary) {
  const isObj = failureSummary && typeof failureSummary === 'object' && !Array.isArray(failureSummary)
  const log = isObj ? failureSummary.log : failureSummary
  const raw = redact(Array.isArray(log) ? log.join('\n') : String(log ?? ''))
  const files = new Set()
  for (const m of raw.matchAll(TEST_FILE_PATH_RE)) if (!m[0].split('/').includes('..')) files.add(m[0])
  return [...files].sort()
}

/**
 * Re-run GHA-timed-out test files locally at the fast local budgets. Verdicts: `local_green` (every
 * file passed), `local_fail` (any file failed or timed out locally: a real red), or `unverifiable`
 * (no files, too many, missing locally, or the checkout lacks the run's headSha). Never throws.
 */
export function verifyTimedOutFilesLocally({ exec, root, headSha, files }) {
  const out = (verdict, reason, extra = {}) => ({ verdict, reason, files, ...extra })
  if (files.length === 0) return out('unverifiable', 'no_timed_out_test_files')
  if (files.length > MAX_LOCAL_VERIFY_FILES) return out('unverifiable', 'too_many_timed_out_files')
  const missing = files.filter((f) => !existsSync(join(root, f)))
  if (missing.length > 0) return out('unverifiable', 'test_file_missing_locally', { missing })
  const localHead = gitLines(exec, root, ['rev-parse', 'HEAD'])[0] ?? ''
  if (!/^[0-9a-f]{7,40}$/.test(String(headSha)) || exec('git', ['-C', root, 'merge-base', '--is-ancestor', headSha, 'HEAD']).code !== 0) {
    return out('unverifiable', 'local_checkout_lacks_run_head', { localHead })
  }
  // The re-run executes THIS working tree: committed-ahead or uncommitted tracked changes make it a different program.
  if (exec('git', ['-C', root, 'diff', '--quiet', headSha, '--']).code !== 0) {
    return out('unverifiable', 'local_checkout_differs_from_run_head', { localHead })
  }
  const results = []
  for (const file of files) {
    const t0 = Date.now()
    const args = ['tsx', '--test', `--test-timeout=${LOCAL_CASE_TIMEOUT_MS}`, file]
    const r = exec('npx', args, { cwd: root, timeout: LOCAL_FILE_TIMEOUT_MS, maxBuffer: 32 * 1024 * 1024 })
    results.push({ file, code: r.code, ms: Date.now() - t0 })
  }
  const failed = results.filter((r) => r.code !== 0).map((r) => r.file)
  if (failed.length > 0) return out('local_fail', 'timed_out_file_fails_locally', { localHead, results, failedLocally: failed })
  return out('local_green', 'all_timed_out_files_pass_locally', { localHead, results })
}

function appendEvent(paths, now, event) {
  mkdirSync(paths.stateDir, { recursive: true })
  appendFileSync(paths.logFile, `${JSON.stringify({ at: now(), ...event })}\n`, { mode: 0o600 })
}

/**
 * main-red.lock snapshot: raw `text` (identity for the pre-remove re-check), `sha=`, `source=`, and the runId a
 * ci_check / ci_auto_heal lock was stamped for (`reason=CI <wf> run #<id> concluded ...`). `ciSourced` is false
 * for manual `--set-red-lock` and `merge_batch_main_red` locks, which this script never removes on its own.
 */
function readLock(lockFile) {
  if (!existsSync(lockFile)) return null
  const text = readFileSync(lockFile, 'utf8')
  const source = /^source=(\S+)$/m.exec(text)?.[1] ?? ''
  const sha = /^sha=([0-9a-f]{7,40})$/m.exec(text)?.[1] ?? ''
  return { text, sha, source, ciSourced: CI_LOCK_SOURCES.has(source), runId: LOCK_RUN_ID_RE.exec(text)?.[1] ?? null }
}

/** Remove main-red.lock only while it is byte-identical to `lock` (a lock rewritten since it was read stays). */
function removeLockIfUnchanged(lockFile, lock) {
  if (!lock || !existsSync(lockFile) || readFileSync(lockFile, 'utf8') !== lock.text) return false
  rmSync(lockFile, { force: true })
  return true
}

/** Defensive heal prompt: structured dossier with bounded CI log excerpts and strict guardrails. */
export function buildHealPrompt({ dossier, attempt, maxAttempts, branch, stream }) {
  const jobs = dossier.failedJobs.map((j) => [
    `### Job: ${j.jobName}`,
    `- Failed steps: ${j.failedSteps.join('; ') || '(none reported)'}`,
    `- Failing tests: ${j.failingTests.join('; ') || '(none parsed)'}`,
    '- Error snippet (bounded, redacted):',
    '```text',
    ...j.errorSnippet,
    '```',
  ].join('\n'))
  const pendingRun = dossier.newerInProgress
  return [
    `# CI auto-heal: verify.yml run ${dossier.runId} on ${branch} (attempt ${attempt}/${maxAttempts})`,
    '',
    `Defensive CI repair for the Kovo security scanner. The \`verify.yml\` run ${dossier.url || dossier.runId} failed at \`${dossier.headSha}\`.`,
    ...(pendingRun ? [`Newer run ${pendingRun.runId} at \`${pendingRun.headSha}\` is still pending; fix current main.`] : []),
    `Work on branch \`agents/${stream}\` (your worktree) and commit a clean, minimal fix there.`,
    '',
    '## Structured failure dossier',
    ...jobs,
    '',
    '## Suspect commits (since last green)',
    ...(dossier.suspectCommits.length ? dossier.suspectCommits.map((c) => `- ${c.sha.slice(0, 12)} ${c.subject}`) : ['- (unknown)']),
    '',
    '## Guardrails (binding)',
    '1. Reproduce first with the exact failing test file(s) (`node --test <file>`) before editing; start from the dossier above, never from raw logs.',
    '2. Fix the root cause in product or test code. NEVER skip, delete, `.todo`, quarantine, or weaken a test or assertion; NEVER raise a ratchet baseline, budget, or cap to get green.',
    '3. NEVER flip a `confirmed`/verdict assertion and never edit TP/FP parity fixtures. If the only fix requires that, stop and explain in your final message (the coordinator will take over).',
    '4. Do not revert other streams\' commits; do not touch `main`, push, or merge. Commit cleanly on your branch with a conventional `fix(ci): ...` subject.',
    '5. Validate with targeted `node --test` runs, `npx tsc --noEmit --incremental --tsBuildInfoFile .kovo/tsc.tsbuildinfo`, and `bash scripts/sim-gate.sh`.',
    '6. Never print secrets, tokens, or raw probe strings.',
    '',
  ].join('\n')
}

/** Fresh-session R3-05 review prompt for a heal branch that touched confirmation-kernel files. */
export function buildKernelReviewPrompt({ dossier, stream, kernelFiles, branch }) {
  return [
    `# Independent R3-05 kernel review: agents/${stream} (CI heal for run ${dossier.runId})`,
    '',
    `You are an independent, fresh Claude Opus 5.5 (\`${HEAL_MODEL_ID}\`) reviewer; you did not author this diff.`,
    `Kernel files touched: ${kernelFiles.join(', ')}.`,
    '',
    `1. Read the raw diff (\`git diff ${branch}...HEAD\`) and the binding spec of each affected oracle. Zero secrets, zero raw probe strings.`,
    '2. If the change is unsound or weakens the confirmation kernel, make NO commit and say so in your final message.',
    '3. Otherwise author at least one rejecting bypass-variant case under `tests/parity/corpus/*.json` with `"expected": { "confirmed": false }` and `"side": "fp"`, make sure the parity tests pass, and commit it.',
    `4. The commit message must end with \`Reviewed-by: ${HEAL_MODEL_ID} <bypass-case-id>\` (concrete corpus id) and \`Author-model: ${HEAL_MODEL_ID}\`.`,
    '5. Validate with `node scripts/check-kernel-review.ts --base ' + branch + ' --json` from your worktree. Do not push or merge.',
    '',
  ].join('\n')
}

/**
 * kovo-dispatch argv for a heal (or its R3-05 review) worker. `--allow-kernel` opts into the dispatch
 * kernel-manifest guard: a heal may legitimately touch the kernel, and this script gates such branches
 * itself (detectKernelFiles -> fresh Opus R3-05 review dispatch -> merge-stream check-kernel-review).
 * `--hold`: this script lands the branch itself, so the dispatcher's auto-merge default must not.
 */
function healDispatchArgv(stream, promptFile, { review = false } = {}) {
  return [
    'scripts/kovo-dispatch.mjs', '--stream', stream, '--prompt-file', promptFile,
    '--model', 'opus', '--mode', 'implement', '--pool', 'auto', '--allow-kernel', '--hold',
    '--merge-priority', 'critical', // heals fix main; critical lane if the branch ever rides the merge train
    // Only the heal brief quotes CI output. The review brief has no log excerpts.
    ...(review ? [] : ['--allow-raw-security-terms']),
  ]
}

function dispatchFailure({ code, stderr }) {
  if (code !== DISPATCH_USAGE_EXIT_CODE) return { exit: code }
  const reason = redact(stderr ?? '').trim().slice(-MAX_DISPATCH_STDERR_TAIL_CHARS).trimStart()
  return { exit: code, reason: reason || 'dispatcher exited 2 without stderr' }
}

/** Files a branch touches that are in the confirmation-kernel manifest. */
export function detectKernelFiles({ exec, root, base, head }) {
  let manifest
  try { manifest = JSON.parse(readFileSync(join(root, 'scripts', 'kernel-manifest.json'), 'utf8')) } catch { return { ok: false, files: [], reason: 'kernel_manifest_unreadable' } }
  const kernel = new Set(Array.isArray(manifest.files) ? manifest.files : [])
  const r = exec('git', ['-C', root, 'diff', '--name-only', `${base}...${head}`])
  if (r.code !== 0) return { ok: false, files: [], reason: 'branch_diff_failed' }
  return { ok: true, files: r.stdout.split('\n').map((s) => s.trim()).filter((f) => kernel.has(f)) }
}

function gitLines(exec, root, args) {
  const r = exec('git', ['-C', root, ...args])
  return r.code === 0 ? r.stdout.split('\n').filter(Boolean) : []
}

function collectSuspects(exec, root, headSha, lastGreenSha) {
  if (!/^[0-9a-f]{7,40}$/.test(headSha)) return []
  const range = lastGreenSha && /^[0-9a-f]{7,40}$/.test(lastGreenSha) ? [`${lastGreenSha}..${headSha}`] : ['-5', headSha]
  return gitLines(exec, root, ['log', `--max-count=${MAX_SUSPECT_COMMITS}`, '--format=%H%x09%s', ...range]).map((l) => {
    const [sha, ...s] = l.split('\t')
    return { sha, subject: clip(redact(s.join('\t')), 120) }
  })
}

export const VERDICT_FLIP_RE = /FAILED:\s*verdict[- ]flip|check-verdict-flip\b[^\n]*:\s*FAIL\b|verdict[- ]flip guard FAILED|(?:missing|without an?)\s+"?Verdict-flip\b[^\n]*trailer/

/** Bounded tail scan of merge-stream's own log for a verdict-flip rejection (never surfaced). */
function logMentionsVerdictFlip(logPath) {
  if (typeof logPath !== 'string' || !logPath || !existsSync(logPath)) return false
  try {
    const text = readFileSync(logPath, 'utf8')
    return VERDICT_FLIP_RE.test(text.slice(-256 * 1024))
  } catch { return false }
}

/**
 * Main entry. `deps` = { exec, env, now, stdout }. Returns { code, result }.
 */
export function runCiAutoHeal(opts, deps = {}) {
  const exec = deps.exec ?? defaultExec
  const env = deps.env ?? process.env
  const now = deps.now ?? (() => new Date().toISOString())
  const paths = resolvePaths(env)
  const gh = env.KOVO_GH_BIN || 'gh'
  const root = opts.root
  const dry = opts.dryRun
  const event = (e) => { if (!dry) appendEvent(paths, now, e) }
  const remote = (cmd, args, o = {}) => exec(cmd, args, { ...o, timeout: REMOTE_EXEC_TIMEOUT_MS })

  const fetched = dry ? null : remote('git', ['-C', root, 'fetch', '--quiet', 'origin', opts.branch])
  if (fetched && fetched.code !== 0) { // stale origin/<branch> below fails closed (locks); say why loudly
    const why = clip(redact(fetched.stderr.trim().split('\n').pop() || `exit ${fetched.code}`), 200)
    ;(deps.stderr ?? ((t) => process.stderr.write(t)))(`ci-auto-heal: git fetch origin ${opts.branch} failed: ${why}\n`)
    event({ type: 'origin_fetch_failed', timedOut: Boolean(fetched.timedOut), reason: why })
  }
  const listFields = 'databaseId,headSha,status,conclusion,createdAt,url,attempt'
  const listArgs = ['run', 'list', '--repo', opts.repo, '--workflow', CI_WORKFLOW, '--branch', opts.branch]
  const list = remote(gh, [...listArgs, '--event', 'push', '--limit', '20', '--json', listFields])
  let runs
  try { runs = JSON.parse(list.stdout) } catch { runs = null }
  if (list.code !== 0 || !Array.isArray(runs)) return { code: EXIT.RED, result: { status: 'ERROR', reason: 'gh_run_list_failed' } }
  const { state: ci, run, lastGreen, newerSkipped = [], newerInProgress: pending = null } = classifyRuns(runs)
  const state = loadState(paths)
  const newerInProgress = pending && { runId: String(pending.databaseId), headSha: pending.headSha, status: pending.status }
  const base = { runId: run ? String(run.databaseId) : null, headSha: run?.headSha ?? null, ...(pending ? { newerInProgress } : {}) }

  if (ci === 'NO_RUNS' || ci === 'UNKNOWN') return { code: EXIT.OK, result: { status: `NOOP_${ci}`, ...base, conclusion: run?.conclusion ?? null } }
  if (ci === 'IN_PROGRESS') return { code: EXIT.OK, result: { status: 'NOOP_IN_PROGRESS', ...base, runStatus: run.status } }

  if (ci === 'GREEN') {
    // Only a CI-sourced lock whose sha the green run covers is stale; only --heal retires it (--check inspects).
    const lock = readLock(paths.lockFile)
    const greenSha = String(run.headSha ?? '')
    const covers = (sha) => greenSha.startsWith(sha) || exec('git', ['-C', root, 'merge-base', '--is-ancestor', sha, greenSha]).code === 0
    const staleLock = Boolean(lock?.ciSourced && lock.sha && greenSha && covers(lock.sha))
    const lockCleared = staleLock && opts.mode === 'heal' && (dry || removeLockIfUnchanged(paths.lockFile, lock))
    const lastGreenNow = { runId: base.runId, sha: greenSha, at: now() }
    const resetOnGreen = (s) => { s.consecutive = 0; s.lastGreen = lastGreenNow }
    if (!dry && (state.consecutive !== 0 || state.lastGreen?.runId !== base.runId)) updateHealState(paths, resetOnGreen)
    if (state.consecutive !== 0 || lockCleared) event({ type: 'green', ...base, lockCleared, healAttemptsReset: state.consecutive })
    return { code: EXIT.OK, result: { status: 'GREEN', ...base, lockCleared, staleLock }, silent: true }
  }

  // A cancelled/skipped newer push descending from the failed head supersedes it (merge-stream's stale-SHA rule):
  // never lock main or dispatch a heal off a superseded commit's verdict; the next run decides.
  const isAncestor = (sha, of) => /^[0-9a-f]{7,40}$/.test(String(sha)) && /^[0-9a-f]{7,40}$/.test(String(of))
    && exec('git', ['-C', root, 'merge-base', '--is-ancestor', sha, of]).code === 0
  const superseding = newerSkipped.find((r) => isAncestor(run.headSha, r.headSha))
  if (superseding) {
    const supersededBy = { runId: String(superseding.databaseId), headSha: superseding.headSha }
    return { code: EXIT.OK, result: { status: 'NOOP_SUPERSEDED', ...base, supersededBy } }
  }
  // origin tip strictly ahead of the failed head (its CI run may not be listed yet): the failure is an ancestor's
  // stale verdict, so never (re-)write main-red.lock for it; a merged heal for this run awaits CI on that tip.
  // An unresolvable or diverged tip fails closed and locks below.
  const originHead = gitLines(exec, root, ['rev-parse', `origin/${opts.branch}`])[0] ?? ''
  const healMerged = Boolean(state.runs[base.runId]?.attempts?.some((a) => a.outcome === 'merged'))
  if (healMerged && originHead && originHead !== run.headSha) {
    return { code: EXIT.OK, result: { status: 'NOOP_AWAITING_CI', ...base, originHead } }
  }
  // A pending newer run means the tip has no verdict yet: the completed failure is the freshest, so it still locks.
  if (!pending && originHead && originHead !== run.headSha && isAncestor(run.headSha, originHead)) {
    return { code: EXIT.OK, result: { status: 'NOOP_SUPERSEDED', ...base, supersededBy: { runId: null, headSha: originHead } } }
  }

  // FAILED: structured dossier only.
  const runId = base.runId
  const jobsRes = remote(gh, ['run', 'view', runId, '--repo', opts.repo, '--json', 'jobs'])
  let jobsJson = null
  try { jobsJson = JSON.parse(jobsRes.stdout) } catch {}
  const logRes = remote(gh, ['run', 'view', runId, '--repo', opts.repo, '--log-failed'], { maxBuffer: MAX_LOG_BYTES })
  const dossier = buildDossier({ run, jobsJson, logText: logRes.stdout, suspectCommits: collectSuspects(exec, root, run.headSha, lastGreen?.headSha) })
  if (pending) dossier.newerInProgress = newerInProgress
  const rs = state.runs[runId] ?? { headSha: run.headSha, firstSeenAt: now(), rerunCount: 0, attempts: [] }
  state.runs[runId] = rs
  const summary = (d) => ({ failedJobs: d.failedJobs.map((j) => j.jobName), failingTests: d.failingTests })
  // ACCEL-V2: a pure node:test timeout on the first attempt is rerun once WITHOUT freezing main;
  // only a reproduced timeout (runAttempt >= 2) or any non-timeout failure takes the red lock.
  const runAttempt = Number.isInteger(Number(run.attempt)) && Number(run.attempt) >= 1 ? Number(run.attempt) : 1
  const failedSteps = dossier.failedJobs.flatMap((j) => j.failedSteps)
  const pureTimeout = !dossier.transient && isPureTimeoutFlake({ log: logRes.stdout, failedSteps })
  // A pure GHA timeout is re-run locally (cached per runId + attempt) before main is ever locked.
  let localVerify = null
  if (pureTimeout) {
    const cached = rs.localVerify
    const reusable = cached && cached.runAttempt === runAttempt && cached.headSha === run.headSha && cached.verdict !== 'unverifiable'
    const verifyLocally = () => {
      const files = extractTimedOutTestFiles(logRes.stdout)
      const verdict = verifyTimedOutFilesLocally({ exec, root, headSha: run.headSha, files })
      return { ...verdict, runAttempt, headSha: run.headSha, at: now() }
    }
    localVerify = reusable ? cached : verifyLocally()
    rs.localVerify = localVerify
  } else delete rs.localVerify
  const localGreen = localVerify?.verdict === 'local_green'
  const localRed = localVerify?.verdict === 'local_fail'
  // Unverifiable pure timeouts keep the attempt-1 rerun-without-lock ladder.
  const timeoutFlake = pureTimeout && !localGreen && !localRed && runAttempt < 2 && rs.rerunCount < 1
  const classificationStatus = localGreen ? 'LOCAL_GREEN_CI_TIMEOUT' : localRed ? 'LOCAL_RED_CI_TIMEOUT' : timeoutFlake ? 'PURE_TIMEOUT_UNVERIFIED' : 'RED'
  rs.classification = { status: classificationStatus, runAttempt, headSha: run.headSha, at: now() }
  const ensureLock = () => {
    if (dry || existsSync(paths.lockFile)) return
    const reason = `CI ${CI_WORKFLOW} run #${runId} concluded ${run.conclusion} on ${opts.branch}`
    const lockBody = `locked_at=${now()}\nbase=${opts.branch}\nsha=${run.headSha}\nreason=${reason}\nsource=ci_auto_heal\n`
    writeFileAtomic(paths.lockFile, lockBody, 0o644)
  }
  if (!timeoutFlake && !localGreen) ensureLock()
  let baseConsecutive = state.consecutive // forward-only merge onto the file as it is NOW (a lock-free --check races --heal)
  const persist = () => { if (!dry) state.consecutive = baseConsecutive = commitHealState(paths, state, baseConsecutive) }
  if (localGreen) return localGreenCiTimeout()
  if (opts.mode === 'check') {
    persist()
    const flakeTag = timeoutFlake ? { pureTimeoutFlake: true, runAttempt } : {}
    event({ type: 'failed', ...base, transient: dossier.transient, ...flakeTag, ...summary(dossier) })
    return { code: EXIT.RED, result: { status: 'FAILED', ...base, dossier } }
  }

  // (a'') GHA-only timeout that passes locally: never lock main; clear a lock stamped for this run,
  // rerun failed jobs once on attempt 1 (--heal only), and exit 0.
  function localGreenCiTimeout() {
    const lock = readLock(paths.lockFile)
    const lockCleared = Boolean(lock?.ciSourced && lock.runId === runId) && (dry || removeLockIfUnchanged(paths.lockFile, lock))
    let rerunQueued = false
    let rerunError = null
    if (opts.mode === 'heal' && runAttempt === 1 && rs.rerunCount < 1 && !dry) {
      const rr = remote(gh, ['run', 'rerun', runId, '--repo', opts.repo, '--failed'])
      if (rr.code === 0) {
        rs.rerunCount += 1
        rerunQueued = true
      } else rerunError = 'rerun_failed'
    }
    persist()
    const localVerifiedFiles = localVerify.files
    const localHead = localVerify.localHead ?? null
    const out = { status: 'LOCAL_GREEN_CI_TIMEOUT', ...base, runAttempt, localVerifiedFiles, localHead }
    Object.assign(out, { rerunQueued, lockCleared, dryRun: dry })
    if (rerunError) out.rerunError = rerunError
    event({ type: 'local_green_ci_timeout', ...out })
    return { code: EXIT.OK, result: out }
  }

  const escalate = (reason) => {
    const repeat = Boolean(rs.escalatedAt)
    rs.escalatedAt = rs.escalatedAt ?? now()
    persist()
    const out = { status: 'COORDINATOR_ESCALATE', runId, headSha: run.headSha, attempts: state.consecutive, reason, repeat, summary: `verify.yml run ${runId} on ${opts.branch} still red after ${state.consecutive} heal attempt(s): ${reason}`, ...summary(dossier) }
    event({ type: 'escalate', ...out })
    return { code: EXIT.ESCALATE, result: out, forceJson: true }
  }

  // (a) transient infra flake: rerun failed jobs once per runId.
  if (dossier.transient) {
    if (rs.rerunCount >= 1) return escalate(`transient_persisted:${dossier.transientReason}`)
    if (!dry) {
      const rr = remote(gh, ['run', 'rerun', runId, '--repo', opts.repo, '--failed'])
      if (rr.code !== 0) return escalate('rerun_failed')
      rs.rerunCount += 1
      persist()
      event({ type: 'rerun_transient', ...base, reason: dossier.transientReason })
    }
    return { code: EXIT.OK, result: { status: 'RERUN_TRANSIENT', ...base, reason: dossier.transientReason, dryRun: dry } }
  }

  // (a') pure node:test timeout flake on attempt 1: rerun failed jobs once, no main-red.lock.
  if (timeoutFlake) {
    if (!dry) {
      const rr = remote(gh, ['run', 'rerun', runId, '--repo', opts.repo, '--failed'])
      if (rr.code !== 0) {
        ensureLock()
        return escalate('rerun_failed')
      }
      rs.rerunCount += 1
      persist()
      event({ type: 'rerun_transient', ...base, reason: 'pure_timeout_flake', runAttempt })
    }
    return { code: EXIT.OK, result: { status: 'RERUN_TRANSIENT', ...base, reason: 'pure_timeout_flake', dryRun: dry } }
  }

  // (b) bounded Opus heal attempts; (c) escalate.
  if (!dry && !acquirePidLock(paths)) return { code: EXIT.OK, result: { status: 'NOOP_HEAL_IN_PROGRESS', ...base } }
  try {
    // The lock observed before dispatch is the one a landed fix clears; a lock rewritten meanwhile stays.
    const healLock = readLock(paths.lockFile)
    const stream = `ci-heal-${runId}`
    const healBranch = `agents/${stream}`
    while (state.consecutive < opts.maxAttempts) {
      const attempt = state.consecutive + 1
      const promptFile = join(paths.promptDir, `ci-heal-${runId}-attempt${attempt}.prompt.md`)
      mkdirSync(paths.promptDir, { recursive: true })
      writeFileSync(promptFile, buildHealPrompt({ dossier, attempt, maxAttempts: opts.maxAttempts, branch: opts.branch, stream }))
      const dispatchArgv = healDispatchArgv(stream, promptFile)
      const mergeArgv = ['scripts/merge-stream.sh', healBranch, '--base', opts.branch, '--clear-red-lock', '--remote-gate', 'auto', '--json']
      const pushArgv = ['-C', root, 'push', 'origin', opts.branch]
      if (dry) {
        const branchExists = exec('git', ['-C', root, 'rev-parse', '--verify', '--quiet', `refs/heads/${healBranch}`]).code === 0
        const kernel = branchExists ? detectKernelFiles({ exec, root, base: opts.branch, head: healBranch }) : null
        return { code: EXIT.OK, result: { status: 'HEAL_OPUS', ...base, dryRun: true, attempt, maxAttempts: opts.maxAttempts, promptFile, plan: { dispatch: ['node', ...dispatchArgv], kernelReview: kernel ? kernel.files.length > 0 : 'after_dispatch', kernelFiles: kernel?.files ?? [], merge: ['bash', ...mergeArgv], push: ['git', ...pushArgv] }, ...summary(dossier) } }
      }
      state.consecutive = attempt
      const rec = { n: attempt, at: now(), stream, outcome: 'dispatching' }
      rs.attempts.push(rec)
      persist()
      event({ type: 'heal_dispatch', ...base, attempt, promptFile })
      const finish = (outcome, extra = {}) => { rec.outcome = outcome; Object.assign(rec, extra); persist(); event({ type: 'heal_attempt', ...base, attempt, outcome, ...extra }) }

      const dispatchOpts = { ...DISPATCH_EXEC_OPTIONS, cwd: root }
      const d = exec('node', dispatchArgv, dispatchOpts)
      if (DISPATCH_INFRA_EXIT_CODES.has(d.code)) { // no heal ran: refund the attempt; the next scheduled tick retries
        state.consecutive = attempt - 1
        finish('dispatch_deferred', dispatchFailure(d))
        return { code: EXIT.OK, result: { status: 'HEAL_DEFERRED', ...base, attempt, reason: `dispatch_infra_exit_${d.code}` } }
      }
      if (d.code !== 0) { finish('dispatch_failed', dispatchFailure(d)); continue }
      const kernel = detectKernelFiles({ exec, root, base: opts.branch, head: healBranch })
      if (!kernel.ok) { finish('kernel_check_failed', { reason: kernel.reason }); continue }
      if (kernel.files.length > 0) {
        const reviewFile = join(paths.promptDir, `ci-heal-${runId}-attempt${attempt}-kernel-review.prompt.md`)
        writeFileSync(reviewFile, buildKernelReviewPrompt({ dossier, stream, kernelFiles: kernel.files, branch: opts.branch }))
        const rv = exec('node', healDispatchArgv(stream, reviewFile, { review: true }), dispatchOpts)
        if (rv.code !== 0) { finish('kernel_review_failed', { ...dispatchFailure(rv), kernelFiles: kernel.files }); continue }
      }
      // KOVO_DEFER_RED_LOCK_CLEAR: merge-stream bypasses main-red.lock but leaves it in place; it is
      // cleared below ONLY after `git push` succeeds (a failed push keeps main locked red).
      const mergeEnv = { ...process.env, ...env, KOVO_DEFER_RED_LOCK_CLEAR: '1' }
      const m = exec('bash', mergeArgv, { cwd: root, maxBuffer: 8 * 1024 * 1024, env: mergeEnv })
      if (m.code !== 0) {
        let mj = {}
        try { mj = JSON.parse(m.stdout.trim().split('\n').pop() || '{}') } catch {}
        const reason = clip(redact(String(mj.reason ?? mj.status ?? `exit ${m.code}`)), 200)
        finish('merge_rejected', { mergeStatus: mj.status ?? null, reason })
        if (VERDICT_FLIP_RE.test(reason) || logMentionsVerdictFlip(mj.log)) return escalate('merge_rejected_verdict_flip')
        continue
      }
      const p = remote('git', pushArgv, { cwd: root })
      if (p.code !== 0) {
        finish('push_failed', { timedOut: Boolean(p.timedOut), reason: clip(redact(p.stderr.trim().split('\n').pop() ?? ''), 200) })
        return escalate(p.timedOut ? 'push_timed_out_after_local_merge' : 'push_failed_after_local_merge')
      }
      const lockCleared = removeLockIfUnchanged(paths.lockFile, healLock)
      finish('merged', { kernelFiles: kernel.files, lockCleared })
      return { code: EXIT.OK, result: { status: 'HEALED', ...base, attempt, branch: healBranch, kernelReviewed: kernel.files.length > 0 } }
    }
    return escalate(`max_attempts_exhausted(${opts.maxAttempts})`)
  } finally {
    if (!dry) releasePidLock(paths)
  }
}

export function main(argv = process.argv.slice(2), deps = {}) {
  const stdout = deps.stdout ?? ((s) => process.stdout.write(s))
  let opts
  try { opts = parseArgs(argv) } catch (err) {
    if (!(err instanceof UsageError)) throw err
    ;(deps.stderr ?? ((t) => process.stderr.write(t)))(`ci-auto-heal: ${err.message}\n${USAGE}`)
    return EXIT.USAGE
  }
  if (opts.help) { stdout(USAGE); return EXIT.OK }
  let out
  try { out = runCiAutoHeal(opts, deps) } catch (err) {
    out = { code: EXIT.RED, result: { status: 'ERROR', reason: clip(redact(err?.message ?? String(err)), 200) } }
  }
  if (opts.json || out.forceJson) stdout(`${JSON.stringify(out.result)}\n`)
  else if (!out.silent) stdout(`ci-auto-heal: ${out.result.status}${out.result.runId ? ` run=${out.result.runId}` : ''}${out.result.reason ? ` (${out.result.reason})` : ''}\n`)
  return out.code
}

const invokedPath = process.argv[1] ? pathToFileURL(resolve(process.argv[1])).href : ''
if (invokedPath === import.meta.url) process.exitCode = main()
