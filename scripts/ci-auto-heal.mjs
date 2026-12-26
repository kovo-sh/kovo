#!/usr/bin/env node
/**
 * ci-auto-heal: zero-ping autonomous CI self-healer for `verify.yml` on `main`.
 *
 * GitHub red never locks main (12-18 policy): only our own gates (merge_batch_main_red, the post-landing sweep, the
 * red-revert path, a manual `--set-red-lock`) write `main-red.lock`. A red verify.yml run is logged as ONE
 * `ci_red_no_lock` ledger row per run attempt (merge-queue-daemon --status reports it) and healed / escalated; a
 * legacy CI-sourced lock (`source=ci_check|ci_auto_heal`) still on disk is retired on the next --heal tick
 * (`ci_lock_retired_policy`, compare-and-clear on an unchanged lock). An incomplete `--log-failed` read (non-zero
 * exit, empty, MAX_LOG_BYTES hit, a failed job absent: lib/ci-log-readability.mts) skips rungs a/a'/a''/a''' (no
 * flake verdict from a partial log), logs ONE `ci_log_unreadable` row per run attempt and heals as a real red.
 *
 * Every tick first settles the owed post-merge full sweeps the newest completed run covers (lib/ci-heal-sweep-settle.mts;
 * one `gh run view --json jobs` per run, only while the sweep ledger has rows).
 *
 * A --heal tick with no red to heal also refreshes a stale fast-test timing seed from the green runs' shard logs, through the merge train
 * (lib/ci-heal-timings-refresh.mts; no GitHub read while the seed on main is fresh).
 *
 * `$0` when green: one `gh run list` call, silent exit 0. On red it builds a bounded, structured
 * failure dossier (job names, failed steps, failing tests, <= 40 error lines, suspect commits;
 * never raw unbounded logs) and, under `--heal`, walks a bounded ladder:
 *
 *   a. transient infra flake (runner lost, 502/503, setup-step ETIMEDOUT, zero failing tests)
 *      -> `gh run rerun <id> --failed` at most once per runId (RERUN_TRANSIENT);
 *   a'. pure node:test timeout flake (`isPureTimeoutFlake`: only `test timed out after Nms` /
 *      `TIMEOUT (>`, zero assertion/compile/lint evidence) on runAttempt 1 -> rerun once
 *      (RERUN_TRANSIENT, reason `pure_timeout_flake`) before any heal; a timeout
 *      reproduced on attempt >= 2 heals like any real failure;
 *   a''. pure timeout whose timed-out test files ALL PASS locally (`npx tsx --test <file>` at the local
 *      25000ms / 55s budgets, on a checkout whose tracked tree equals the run's headSha) -> LOCAL_GREEN_CI_TIMEOUT:
 *      reruns failed jobs on runAttempt 1, exits 0, and records `runs[<id>].classification`.
 *      A conclusive local failure (incl. a hang past the local file budget) is red and heals. A local process fault,
 *      a zero-test run or an unusable checkout is no local evidence: it keeps the a' ladder (never a silent exit 0);
 *   a'''. any other failure whose failed jobs ran only test steps: the failing test files (run-fast-tests FAIL lines,
 *      count-checked against its summary) are re-run 3x on this worker through the merge gate's runner, on a checkout
 *      whose tree equals headSha, each a counted pass in the toolchain the failing CI jobs attested (node/ts, never the
 *      dependency install: lib/gate-toolchain-attestation.mts). All 3 green -> CI_ONLY: logs
 *      `CI_ONLY_NO_LOCK run=<id> files=<...>`, and --heal runs rung b. A worker failure, a
 *      zero-test / inconclusive re-run, an unattested / mismatched environment or a non-test job failure is red.
 *      Never writes QUARANTINE.json or main;
 *   Placement of a'' / a''' (lib/ci-heal-local-verify.mts `healVerifyPlacement`): when the pool registry disables this
 *      host's `local` node, the test commands run on a pool remote (`pool-scheduler.mjs pick --exclude-node local` +
 *      `remote-exec` at the run's headSha, same budgets, same toolchain attestation), never here. With no remote
 *      available the verification is `unplaced`: VERIFY_UNPLACED, nothing cached, the next tick retries;
 *   b. real failure -> Claude Opus 5.5 fix (normal merge priority) via `scripts/kovo-dispatch.mjs` on
 *      `agents/ci-heal-<runId>`; if the branch touches a confirmation-kernel file
 *      (`scripts/kernel-manifest.json`), a fresh Opus R3-05 review session adds a rejecting FP pin
 *      + `Reviewed-by:` trailer; then, over a waivable lock, `scripts/merge-stream.sh --clear-red-lock-if <lockId>` (only
 *      a merge_batch_main_red lock this heal observed before dispatch is waived, never cleared; a lock replaced
 *      meanwhile blocks the landing) + `git push`; with no lock on disk the branch is enqueued on the merge train
 *      (lib/ci-heal-enqueue.mts; the train lands + pushes; HEAL_ENQUEUED, never waiting on merge-queue.lock);
 *      a dispatch infra exit (quota-gated / no pool node / unreachable) defers (HEAL_DEFERRED) without burning an attempt;
 *      a landing CONFLICT merges main into the heal branch (lib/ci-heal-land.mts) and lands once more, same attempt;
 *   c. after `--max-attempts` consecutive failed heals: ONE owned fix job (`agents/ci-heal-<runId>-owned`, critical,
 *      same dispatch + landing path), its owner recorded as `runs[<id>].ownedFix`; OWNED_FIX_IN_PROGRESS while that
 *      owner lives. Once it failed or its owner died (or on an unresolvable merge rejection such
 *      as a verdict flip), emit `COORDINATOR_ESCALATE` JSON and exit 2. This script NEVER reverts, resets, or
 *      force-pushes `main`, and never pings the user.
 *
 * Lock ownership (lib/main-red-lock-ownership.mts): the only lock this script removes is a legacy CI-sourced one
 * (`retireCiRedLock`); manual `--set-red-lock` and `merge_batch_main_red` locks are never removed here. A heal lands
 * only over a lock `ciHealMayWaiveRedLock` admits (CI / merge-train signal); the gate (lib/ci-heal-red-lock-gate.mts) runs
 * before EVERY dispatch (each attempt, the owned fix): over a manual / operator / unknown freeze it dispatches nothing more,
 * logs HEAL_BLOCKED_OPERATOR_LOCK and exits 3 (non-final: the next tick retries). A merge-stream BLOCKED_RED_MAIN landing
 * stops the loop the same way (HEAL_STOPPED_RED_MAIN, exit 3); both are ONE `heal_stopped_red_lock` ledger row.
 * A failure whose commit a newer cancelled/skipped push
 * descends from is NOOP_SUPERSEDED (no heal), matching merge-stream's stale-SHA rule.
 * So is a failure whose head is a strict ancestor of the fetched `origin/<branch>` tip (newer run not yet listed).
 * A failure with a newer descendant run in_progress is NOOP_AWAITING_NEWER_RUN (once per red streak, no heal).
 * A failure whose every failing test file a heal of another run, still in the merge train, was dispatched for is
 * NOOP_FIX_QUEUED; a partly covered one heals only its other jobs (lib/ci-heal-train-fate.mts `uncoveredJobs`).
 * Another run's fix that already landed covers nothing: a red that outlives it is healed again.
 * A person's fix counts the same way: a queued / in-flight ticket, or a commit past the failed head, that changes a
 * failing test file covers it until a run on that commit is red (`handFixedFiles`).
 * A failure a COMPLETED green run on a descendant sha covers is NOOP_SUPERSEDED too (re-listed right before the red is
 * ledgered and before escalating).
 *
 * Exit codes: 0 green / no-op / healed / rerun queued; 1 red (--check) or internal error; 2 COORDINATOR_ESCALATE;
 * 3 HEAL_BLOCKED_OPERATOR_LOCK; 75 a gh read fault (no verdict, the next tick retries); 64 usage error.
 *
 * State (kovo-state-dir `ciHeal`: `KOVO_CI_HEAL_STATE_DIR`, else `KOVO_STATE_DIR`, else `~/.config/kovo`):
 * `ci-heal-state.json` (keyed by failing runId + consecutive heal counter, reset on green), `ci-heal-log.jsonl`
 * (structured events), `ci-heal.pid` (single-healer lock). `main-red.lock` lives in the `gate` location
 * (lib/kovo-state-dir.mts `resolveKovoStatePath('gate')`), exactly where merge-stream.sh / merge-batch write it.
 * Prompt files go to `KOVO_CI_HEAL_PROMPT_DIR` (default `/tmp`). Every side effect flows through the injectable
 * `exec` hook, so tests are hermetic (no real gh / git / SSH).
 */

import { spawnSync } from 'node:child_process'
import { appendFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { hostname } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { AGGREGATOR_STEP_RE, FAILED_CONCLUSIONS, TEST_STEP_RE, splitLogLine, verifyLocalFiles } from './lib/ci-heal-local-verify.mts'
import { ciLockVerdict, execVerdict, healVerifyPlacement, reusableWorkerVerdict, verifyCiOnlyFailure } from './lib/ci-heal-local-verify.mts'
import { INFRA_FAULT_EXIT, closeExit, inconclusive, verdictExits } from './lib/merge-infra-verdict.mts'
import { readRedLock, retireCiRedLock } from './lib/main-red-lock-ownership.mts'
import { CI_HEAL_LOG_FILE, CI_LOCK_RETIRED_POLICY_EVENT, CI_LOG_UNREADABLE_EVENT, CI_RED_NO_LOCK_EVENT,
  HEAL_STOPPED_RED_LOCK_EVENT } from './lib/ci-red-status.mts'
import { healLockGate, mergeBlockedRedMain } from './lib/ci-heal-red-lock-gate.mts'
import { classifyFailedLogRead, keepsRunnerLost, readJobsJson } from './lib/ci-log-readability.mts'
import { settleSweepsFromGithub } from './lib/ci-heal-sweep-settle.mts'
import { refreshTimingsSeedFromGithub } from './lib/ci-heal-timings-refresh.mts'
import { LANDING_GIT_TIMEOUT_MS } from './lib/merge-batch-publish.mts'
import { currentOwner, ownerAlive } from './lib/boot-safe-lock.mts'
import { acquirePidLock, releasePidLock } from './lib/pid-claim.mts'
import { commitHealState, loadState, ownedFixOwnerAlive, saveState, updateHealState, writeFileAtomic } from './lib/ci-heal-state.mts'
import { VERDICT_FLIP_RE, logMentionsVerdictFlip, mergeBaseIntoHealBranch } from './lib/ci-heal-land.mts'
import { enqueueArgv, enqueueHealBranch, healLandingFor } from './lib/ci-heal-enqueue.mts'
import { failingFilesOf, handFixedFiles, healHandoffFate, uncoveredJobs } from './lib/ci-heal-train-fate.mts'
import { REMOTE_UNREACHABLE_EXIT_CODE, WAIT_EXIT_CODE } from './pool-scheduler.mjs'
import { POOL_UNAVAILABLE_EXIT_CODE } from './run-batch.mjs'
import { resolveKovoStatePath } from './lib/kovo-state-dir.mts'
import { changedPathsArgv, changedPathsOf } from './lib/git-branch-cas.mts'
import { generatedBriefRawTerms, rawTermsArgv } from './lib/generated-brief-raw-terms.mts'
import { buildHealPrompt, buildKernelReviewPrompt } from './lib/ci-heal-prompt.mts'
import { redact, writeGeneratedBrief } from './lib/log-redact.mts'

export { LOCAL_CASE_TIMEOUT_MS, LOCAL_FILE_TIMEOUT_MS } from './lib/ci-heal-local-verify.mts'
// Heal / R3-05 review briefs live in lib/ci-heal-prompt.mts (re-exported for existing importers).
export { HEAL_MODEL_ID, buildHealPrompt, buildKernelReviewPrompt } from './lib/ci-heal-prompt.mts'

// Every ci-heal-state.json write is a locked forward-only read-modify-write (lib/ci-heal-state.mts).
export { loadState, saveState, writeFileAtomic }
export { redact }
export { VERDICT_FLIP_RE }

export const SELF = fileURLToPath(import.meta.url)
export const REPO_ROOT = resolve(dirname(SELF), '..')
// FAULT: a GitHub read (gh run list / run view) gave no answer: no verdict on main, nothing recorded, the next tick retries.
export const EXIT = Object.freeze({ OK: 0, RED: 1, ESCALATE: 2, BLOCKED: 3, FAULT: INFRA_FAULT_EXIT, USAGE: 64 })
export const MAX_SNIPPET_LINES = 40
export const MAX_LINE_CHARS = 300
export const MAX_FAILING_TESTS = 25
export const MAX_SUSPECT_COMMITS = 20
export const MAX_LOG_BYTES = 16 * 1024 * 1024
const DISPATCH_USAGE_EXIT_CODE = 2
// Dispatch never ran a heal (quota-gated / no pool node / remote unreachable): defer, never burn an attempt.
const DISPATCH_INFRA_EXIT_CODES = new Set([WAIT_EXIT_CODE, POOL_UNAVAILABLE_EXIT_CODE, REMOTE_UNREACHABLE_EXIT_CODE])
/** kovo-dispatch.mjs's job verdict exits: 0 ok, 1 failed, 2 usage refusal, 42 handoff; any other exit names none. */
const DISPATCH_EXITS = verdictExits({ 0: 0, 1: 1, 2: 2, 42: 42 })
/** merge-stream.sh's verdict exits: 0 landed, 1 rejected (conflict / red main / gate FAIL), 2 FAIL / usage, 3 precheck
 *  conflict (merge-train-land.mts); 75 GATE_UNAVAILABLE and every crash / kill exit name none. */
const MERGE_STREAM_EXITS = verdictExits({ 0: 0, 1: 1, 2: 2, 3: 3 })
const MAX_DISPATCH_STDERR_TAIL_CHARS = 16 * 1024 // kovo-cap: render:lane=stderr-diagnostic
const DISPATCH_EXEC_OPTIONS = { reportStderr: true, maxBuffer: 64 * 1024 * 1024 }
// Every origin / GitHub round-trip (`git fetch|push`, `gh`) is bounded by the registered landing-git budget: a
// stalled remote (half-open TCP, credential prompt) must never pin ci-heal.pid forever.
export const REMOTE_EXEC_TIMEOUT_MS = LANDING_GIT_TIMEOUT_MS
export const MAX_LOCAL_VERIFY_FILES = 8
const IGNORED_CONCLUSIONS = new Set(['cancelled', 'skipped'])
const RUNNER_LOST_RE = /lost communication with the server|hosted runner encountered an error|runner has received a shutdown signal|The operation was canceled\.?$|job was not acquired by Runner/i
const INFRA_RE = /\b(?:502 Bad Gateway|503 Service Unavailable|504 Gateway|ETIMEDOUT|ECONNRESET|EAI_AGAIN|Could not resolve host|socket hang up|API rate limit exceeded)\b/i
const REGISTRY_5XX_RE = /\b(?:500 Internal Server Error|429 Too Many Requests|unexpected HTTP status: (?:5\d\d|429))\b/i
const SETUP_STEP_RE = /^(?:set up job|run actions\/checkout|run actions\/setup-node|run actions\/cache|post |run npm ci|npm ci|run npm run worker:install|initialize containers|set up docker buildx|.*install playwright)/i
const ERROR_LINE_RE = /\b(?:error|failed|failure|not ok|assert(?:ion)?|exception|ERR_[A-Z_]+|exit code [1-9])\b|✖|^\s*FAIL\b/i
// ACCEL-V2: node:test per-case timeout (`--test-timeout=25000`) or run-fast-tests file-level kill.
const TIMEOUT_SIGNAL_RE = /\btest timed out after \d+\s*ms\b|\bTIMEOUT \(>\s*\d+/i
// Any of these means a real (assertion / compile / lint / crash) failure: never a pure timeout flake.
const NON_TIMEOUT_FAILURE_RE =
  /AssertionError|ERR_ASSERTION|!==|Expected values to be|\berror TS\d{3,5}\b|\btsc\b|\boxfmt\b|\blint\b|fmt:check|SyntaxError|TypeError|ReferenceError|RangeError|ERR_MODULE_NOT_FOUND|Cannot find module|unhandledRejection|uncaughtException|heap out of memory|SIGSEGV|<process-error>/i
// run-fast-tests failing-file line: `FAIL tests/x.test.ts (1 unlisted / 4 cases, 120ms) — <reason>`.
const FAIL_FILE_REASON_RE = /^\s*FAIL (?:\[[^\]]*\] )?tests\/\S+ \([^)]*\) — (.*)$/
const TEST_FILE_PATH_RE = /\btests\/[\w./-]+?\.test\.tsx?(?![\w.])/g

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

Exit: 0 green/no-op/healed/rerun/deferred; 1 red (--check) or error; 2 COORDINATOR_ESCALATE;
      3 HEAL_BLOCKED_OPERATOR_LOCK (an operator freeze a heal never waives);
      75 FAULT (a gh read gave no answer: nothing recorded, the next tick retries); 64 usage.
Env: KOVO_CI_HEAL_STATE_DIR, KOVO_STATE_DIR (state dirs: scripts/lib/kovo-state-dir.mts), KOVO_CI_HEAL_PROMPT_DIR, KOVO_GH_BIN.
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

/** The callers' one resolver (kovo-state-dir.mts): `ciHeal` for own files, `gate` for main-red.lock (QA 36471066e). */
export function resolvePaths(env = process.env) {
  const stateDir = resolveKovoStatePath('ciHeal', env)
  const lockDir = resolveKovoStatePath('gate', env)
  return {
    stateDir,
    stateFile: join(stateDir, 'ci-heal-state.json'),
    logFile: join(stateDir, CI_HEAL_LOG_FILE),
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
  const childExit = r.error && !timedOut
    ? { kind: 'spawn_error', message: r.error.message }
    : closeExit(r.status, r.signal, timedOut ? `${opts.timeout}ms` : '')
  const bufferExceeded = r.error?.code === 'ENOBUFS' // stdout was cut at maxBuffer
  return { code: r.status ?? 1, stdout: r.stdout ?? '', stderr, timedOut, childExit, bufferExceeded }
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
    // A green newest verdict (`settledGreen`) still resets the heal streak while the newer run is in flight.
    const settledGreen = done?.conclusion === 'success' ? done : null
    if (!done || !FAILED_CONCLUSIONS.has(done.conclusion)) return { state: 'IN_PROGRESS', run, lastGreen, settledGreen }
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

/** Outcomes that hand a heal off (landed / on the train); `healHandoffFate` reads back whether it actually landed. */
const HANDED_OFF = new Set(['merged', 'enqueued'])

const clip = (s, n = MAX_LINE_CHARS) => (s.length > n ? `${s.slice(0, n - 1)}…` : s)

/** The first MAX_FAILING_TESTS failing tests in log messages; exactly that many = there may be more. Pure. */
export function extractFailingTests(messages) {
  const out = new Set()
  const refined = new Set() // files with a listed case: `file :: case` replaces the bare file line
  let file = ''
  for (const raw of messages) {
    const m = redact(raw)
    let hit
    if ((hit = /^\s*FAIL (tests\/\S+\.test\.tsx?)\b/.exec(m))) { file = hit[1]; out.add(file) }
    else if ((hit = /^\s*- \[unlisted\] (.+?)(?: \([^()]*\))?$/.exec(m))) {
      out.add(file ? `${file} :: ${hit[1]}` : hit[1])
      refined.add(file)
    }
    else if ((hit = /^\s*not ok \d+ - (.+?)(?:\s+#.*)?$/.exec(m))) out.add(hit[1])
    else if ((hit = /^\s*✖ (.+?)(?: \([\d.]+m?s\))?$/.exec(m))) out.add(hit[1])
  }
  // Cap last: dropping a refined bare file after the cap made a truncated list look complete.
  return [...out].filter((t) => !refined.has(t)).map((t) => clip(t.trim(), 200)).filter(Boolean).slice(0, MAX_FAILING_TESTS)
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
 * ambiguous returns false so the run is treated as a real red (heal); no readable failed step
 * (absent, empty or unparsed jobs JSON) is ambiguous, never a vacuous every-step pass. Pure.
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
  return steps.length > 0 && steps.every((st) => TEST_STEP_RE.test(String(st)) && !NON_TIMEOUT_FAILURE_RE.test(String(st)))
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

export function verifyTimedOutFilesLocally(input) {
  return verifyLocalFiles({ ...input, maxFiles: MAX_LOCAL_VERIFY_FILES })
}

/** Name the train's rejection on each rejected `enqueued` record (the next heal prompt lists prior outcomes). */
function noteTrainRejections(rs, tickets) {
  const why = (t) => `train ${t.state ?? 'no_ticket'}${t.status ? `:${t.status}` : ''}`
  for (const t of tickets) {
    const owns = (r) => `agents/${r.stream}` === t.branch && (t.sha === null || r.sha === t.sha)
    for (const a of rs.attempts) if (a.outcome === 'enqueued' && owns(a)) a.reason = why(t)
    const fix = rs.ownedFix
    if (fix?.status === 'enqueued' && owns(fix) && !fix.detail.includes(why(t))) fix.detail = clip(`${fix.detail}; ${why(t)}`, 200)
  }
}

function appendEvent(paths, now, event) {
  mkdirSync(paths.stateDir, { recursive: true })
  appendFileSync(paths.logFile, `${JSON.stringify({ at: now(), ...event })}\n`, { mode: 0o600 })
}

/**
 * kovo-dispatch argv for a heal (or its R3-05 review) worker. `--allow-kernel` opts into the dispatch
 * kernel-manifest guard: a heal may legitimately touch the kernel, and this script gates such branches
 * itself (detectKernelFiles -> fresh Opus R3-05 review dispatch -> merge-stream check-kernel-review).
 * `--hold`: this script lands the branch itself, so the dispatcher's auto-merge default must not.
 * The review brief has no log excerpts, so it never takes `--allow-raw-security-terms`.
 */
function healDispatchArgv(stream, promptFile, { review = false, priority }) {
  // The shared raw-terms rule (generated-brief-raw-terms.mts): flag only for a verbatim span that still trips the lint.
  const rawTerms = review ? [] : rawTermsArgv(generatedBriefRawTerms(readFileSync(promptFile, 'utf8'), { stream }))
  return [
    'scripts/kovo-dispatch.mjs', '--stream', stream, '--prompt-file', promptFile,
    '--model', 'opus', '--mode', 'implement', '--pool', 'auto', '--allow-kernel', '--hold',
    // GitHub red never locks main: a bounded heal attempt rides the normal lane; the owned fix (escalation) is critical.
    '--merge-priority', priority,
    ...rawTerms,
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
  const r = exec('git', ['-C', root, ...changedPathsArgv(`${base}...${head}`)])
  if (r.code !== 0) return { ok: false, files: [], reason: 'branch_diff_failed' }
  return { ok: true, files: changedPathsOf(r.stdout).filter((f) => kernel.has(f)) }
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

/** merge-stream.sh `--json` result (its last stdout line); `{}` when it printed none, so the reason falls back to the exit. */
function mergeStreamJson(stdout) {
  const last = String(stdout ?? '').trim().split('\n').pop() || '{}'
  try { return JSON.parse(last) ?? {} } catch { return { reason: `unparsed merge-stream output: ${clip(redact(last), 120)}` } }
}

/**
 * Main entry. `deps` = { exec, env, now, stdout }. Returns { code, result }.
 */
export function runCiAutoHeal(opts, deps = {}) {
  const exec = deps.exec ?? defaultExec
  const env = deps.env ?? process.env
  const now = deps.now ?? (() => new Date().toISOString())
  const { paths } = deps
  if (!paths) throw new TypeError('runCiAutoHeal: deps.paths (resolvePaths of the caller env) is required')
  const gh = env.KOVO_GH_BIN || 'gh'
  const root = opts.root
  const dry = opts.dryRun
  const event = (e) => { if (!dry) appendEvent(paths, now, e) }
  const remote = (cmd, args, o = {}) => exec(cmd, args, { ...o, timeout: REMOTE_EXEC_TIMEOUT_MS })

  // GitHub red never locks main: a legacy CI-sourced lock (ci_check | ci_auto_heal) is retired on the first --heal
  // tick, before any gh call (a GitHub outage never keeps it), re-checked unchanged inside the atomic take.
  const retired = opts.mode === 'heal' ? retireCiRedLock(paths.lockFile, dry) : null
  if (retired) {
    ;(deps.stderr ?? ((t) => process.stderr.write(t)))(`CI_LOCK_RETIRED_POLICY lock=${retired.token} source=${retired.source}\n`)
    event({ type: CI_LOCK_RETIRED_POLICY_EVENT, lockToken: retired.token, lockSource: retired.source, lockSha: retired.sha })
  }
  const fetched = dry ? null : remote('git', ['-C', root, 'fetch', '--quiet', 'origin', opts.branch])
  if (fetched && fetched.code !== 0) { // stale origin/<branch> below fails closed (heals); say why loudly
    const why = clip(redact(fetched.stderr.trim().split('\n').pop() || `exit ${fetched.code}`), 200)
    ;(deps.stderr ?? ((t) => process.stderr.write(t)))(`ci-auto-heal: git fetch origin ${opts.branch} failed: ${why}\n`)
    event({ type: 'origin_fetch_failed', timedOut: Boolean(fetched.timedOut), reason: why })
  }
  const listFields = 'databaseId,headSha,status,conclusion,createdAt,url,attempt'
  const listArgs = ['run', 'list', '--repo', opts.repo, '--workflow', CI_WORKFLOW, '--branch', opts.branch]
  // null = unlistable (gh failed / non-array JSON): callers fail closed (ERROR at entry; keep the escalation later).
  const listRuns = () => {
    const list = remote(gh, [...listArgs, '--event', 'push', '--limit', '20', '--json', listFields])
    let parsed
    try { parsed = JSON.parse(list.stdout) } catch { parsed = null }
    return list.code === 0 && Array.isArray(parsed) ? parsed : null
  }
  const runs = listRuns()
  if (!runs) return { code: EXIT.FAULT, result: { status: 'FAULT', reason: 'gh_run_list_failed' } }
  const readJobs = (id) => readJobsJson(remote(gh, ['run', 'view', id, '--repo', opts.repo, '--json', 'jobs']))
  const say = (l) => (deps.stderr ?? ((t) => process.stderr.write(t)))(`${l}\n`)
  if (!dry) settleSweepsFromGithub({ repo: root, stateDir: dirname(paths.lockFile), runs, readJobs, event, say })
  const { state: ci, run, lastGreen, settledGreen = null, newerSkipped = [], newerInProgress: pending = null } = classifyRuns(runs)
  const state = loadState(paths)
  const newerInProgress = pending && { runId: String(pending.databaseId), headSha: pending.headSha, status: pending.status }
  const base = { runId: run ? String(run.databaseId) : null, headSha: run?.headSha ?? null, ...(pending ? { newerInProgress } : {}) }

  if (ci === 'NO_RUNS' || ci === 'UNKNOWN') return { code: EXIT.OK, result: { status: `NOOP_${ci}`, ...base, conclusion: run?.conclusion ?? null } }
  // A completed green verdict (newest run, newest completed run behind an in-flight one, or a descendant of a failed
  // head) resets the heal streak.
  function settleGreen(green) {
    const greenRunId = String(green.databaseId)
    const greenSha = String(green.headSha ?? '')
    const lastGreenNow = { runId: greenRunId, sha: greenSha, at: now() }
    const resetOnGreen = (s) => { s.consecutive = 0; s.lastGreen = lastGreenNow }
    if (!dry && (state.consecutive !== 0 || state.lastGreen?.runId !== greenRunId)) updateHealState(paths, resetOnGreen)
    const healAttemptsReset = state.consecutive
    if (healAttemptsReset !== 0) event({ type: 'green', runId: greenRunId, headSha: greenSha, healAttemptsReset })
  }

  // Only with no red to heal: the enqueue's pre-enqueue check must never delay a heal.
  const refreshTimingsSeed = () => {
    if (!dry && opts.mode === 'heal') refreshTimingsSeedFromGithub({ root, branch: opts.branch, runs, exec, env, event, say,
      readLog: (id) => remote(gh, ['run', 'view', id, '--repo', opts.repo, '--log']) })
  }

  if (ci === 'IN_PROGRESS') {
    if (settledGreen) { settleGreen(settledGreen); refreshTimingsSeed() }
    const green = settledGreen ? { greenRunId: String(settledGreen.databaseId) } : {}
    return { code: EXIT.OK, result: { status: 'NOOP_IN_PROGRESS', ...base, runStatus: run.status, ...green } }
  }
  if (ci === 'GREEN') {
    settleGreen(run)
    refreshTimingsSeed()
    return { code: EXIT.OK, result: { status: 'GREEN', ...base }, silent: true }
  }

  // A cancelled/skipped newer push descending from the failed head supersedes it (merge-stream's stale-SHA rule):
  // never dispatch a heal off a superseded commit's verdict; the next run decides.
  const isAncestor = (sha, of) => /^[0-9a-f]{7,40}$/.test(String(sha)) && /^[0-9a-f]{7,40}$/.test(String(of))
    && exec('git', ['-C', root, 'merge-base', '--is-ancestor', sha, of]).code === 0
  // A completed green run on a descendant of the failed head already carries the fix: the red is NOOP_SUPERSEDED (no
  // heal, no escalation). Judged on the tick's listing and re-listed fresh right before the red is ledgered and before
  // escalating (slow verification / heal attempts run in between).
  const supersededByGreen = (list) => {
    const green = list?.find((r) => r?.status === 'completed' && r.conclusion === 'success' && r.headSha !== run.headSha
      && String(r.createdAt ?? '') > String(run.createdAt ?? '') && isAncestor(run.headSha, r.headSha))
    if (!green) return null
    const supersededBy = { runId: String(green.databaseId), headSha: green.headSha, conclusion: green.conclusion }
    settleGreen(green)
    event({ type: 'superseded_by_green', ...base, supersededBy })
    return { code: EXIT.OK, result: { status: 'NOOP_SUPERSEDED', ...base, supersededBy } }
  }
  const greenSuperseded = supersededByGreen(runs)
  if (greenSuperseded) return greenSuperseded
  const superseding = newerSkipped.find((r) => isAncestor(run.headSha, r.headSha))
  if (superseding) {
    const supersededBy = { runId: String(superseding.databaseId), headSha: superseding.headSha }
    return { code: EXIT.OK, result: { status: 'NOOP_SUPERSEDED', ...base, supersededBy } }
  }
  // origin tip strictly ahead of the failed head (its CI run may not be listed yet): the failure is an ancestor's
  // stale verdict, so never heal it; a merged heal attempt or owned fix awaits CI on that tip.
  // An unresolvable or diverged tip fails closed and heals below.
  const originHead = gitLines(exec, root, ['rev-parse', `origin/${opts.branch}`])[0] ?? ''
  // A handed-off heal landed only once its fix sha is on origin; a live train ticket waits; a rejected one heals on.
  const handoffOf = (rec) => healHandoffFate({ exec, root, branch: opts.branch, failedHead: run.headSha, rs: rec })
  const handoffStop = (f) => f.kind === 'fault'
    ? { code: EXIT.FAULT, result: { status: 'FAULT', ...base, reason: 'merge_train_status_failed', detail: clip(redact(f.detail), 200) } }
    : f.kind === 'in_train' ? { code: EXIT.OK, result: { status: 'NOOP_HEAL_ENQUEUED', ...base, ticket: f.ticket } } : null
  const handoff = handoffOf(state.runs[base.runId])
  if (handoff.kind === 'rejected') event({ type: 'heal_train_rejected', ...base, tickets: handoff.tickets })
  const handoffWait = handoffStop(handoff)
  if (handoffWait) return handoffWait
  if (handoff.kind === 'landed' && originHead && originHead !== run.headSha) {
    return { code: EXIT.OK, result: { status: 'NOOP_AWAITING_CI', ...base, originHead } }
  }
  // A newer run on a descendant sha is in progress (it may hold the fix; verify.yml never cancels a running push run):
  // record the failure and wait, never dispatch. Once per red streak: the awaited run's own failure heals.
  const awaited = Object.values(state.runs).some((r) => r?.awaitingNewerRun?.runId === base.runId)
  const running = !awaited && runs.find((r) => r?.status === 'in_progress' && r.headSha !== run.headSha
    && String(r.createdAt ?? '') > String(run.createdAt ?? '') && isAncestor(run.headSha, r.headSha))
  if (running) {
    const awaitingNewerRun = { runId: String(running.databaseId), headSha: running.headSha }
    const fresh = { headSha: run.headSha, firstSeenAt: now(), rerunCount: 0, attempts: [] }
    if (!dry) updateHealState(paths, (s) => { s.runs[base.runId] = { ...(s.runs[base.runId] ?? fresh), awaitingNewerRun } })
    event({ type: 'awaiting_newer_run', ...base, awaitingNewerRun })
    const code = opts.mode === 'check' ? EXIT.RED : EXIT.OK
    return { code, result: { status: 'NOOP_AWAITING_NEWER_RUN', ...base, awaitingNewerRun } }
  }
  // A pending newer run whose failure was already awaited (or a queued one) leaves this failure the freshest: it heals.
  if (!pending && originHead && originHead !== run.headSha && isAncestor(run.headSha, originHead)) {
    return { code: EXIT.OK, result: { status: 'NOOP_SUPERSEDED', ...base, supersededBy: { runId: null, headSha: originHead } } }
  }

  // FAILED: structured dossier only.
  const runId = base.runId
  const jobsRead = readJobs(runId)
  if (jobsRead.kind === 'fault') {
    // No jobs list is no dossier: a vacuous one would pass the job_missing check. A fault, retried on the next tick.
    ;(deps.stderr ?? ((t) => process.stderr.write(t)))(`CI_GH_RUN_VIEW_FAULT run=${runId} ${jobsRead.detail}\n`)
    event({ type: 'gh_run_view_fault', ...base, detail: jobsRead.detail })
    const result = { status: 'FAULT', ...base, reason: 'gh_run_view_failed', detail: jobsRead.detail }
    return { code: EXIT.FAULT, result }
  }
  const jobsJson = jobsRead.value
  const logRes = remote(gh, ['run', 'view', runId, '--repo', opts.repo, '--log-failed'], { maxBuffer: MAX_LOG_BYTES })
  const dossier = buildDossier({ run, jobsJson, logText: logRes.stdout, suspectCommits: collectSuspects(exec, root, run.headSha, lastGreen?.headSha) })
  if (pending) dossier.newerInProgress = newerInProgress
  const rs = state.runs[runId] ?? { headSha: run.headSha, firstSeenAt: now(), rerunCount: 0, attempts: [] }
  state.runs[runId] = rs
  const summary = (d) => ({ failedJobs: d.failedJobs.map((j) => j.jobName), failingTests: d.failingTests })
  // ACCEL-V2: a pure node:test timeout on the first attempt is rerun once before any heal dispatch;
  // only a reproduced timeout (runAttempt >= 2) or any non-timeout failure is a red verdict.
  const runAttempt = Number.isInteger(Number(run.attempt)) && Number(run.attempt) >= 1 ? Number(run.attempt) : 1
  const failedSteps = dossier.failedJobs.flatMap((j) => j.failedSteps)
  // An incomplete --log-failed read (exit / empty / truncated / a failed job missing) never yields a flake verdict or a
  // green re-run proof: one ci_log_unreadable row per run attempt, then the real-failure path (heal, escalation).
  const logReadIn = { ...logRes, bufferExceeded: Boolean(logRes.bufferExceeded) }
  const read = classifyFailedLogRead({ logRes: logReadIn, jobsJson, maxBytes: MAX_LOG_BYTES })
  // An empty log of a lost runner is its signature, not an unreadable read: the runner_lost dossier stands (alert-only).
  const logRead = keepsRunnerLost(read, dossier.transientReason) ? { kind: 'readable' } : read
  if (logRead.kind === 'unreadable') {
    const { reason, missingJobs } = logRead
    Object.assign(dossier, { transient: false, transientReason: null, logUnreadable: reason })
    if (!dry && rs.logUnreadable?.runAttempt !== runAttempt) {
      rs.logUnreadable = { runAttempt, reason, at: now() }
      const line = `CI_LOG_UNREADABLE run=${runId} attempt=${runAttempt} reason=${reason} missing=${missingJobs.join(',')}\n`
      ;(deps.stderr ?? ((t) => process.stderr.write(t)))(line)
      event({ type: CI_LOG_UNREADABLE_EVENT, ...base, runAttempt, reason, missingJobs, logExit: logRes.code })
    }
  }
  const logReadable = logRead.kind === 'readable'
  const pureTimeout = logReadable && !dossier.transient && isPureTimeoutFlake({ log: logRes.stdout, failedSteps })
  // Where a'' / a''' run their test commands: decided once per tick, only when a verification actually runs.
  let placement = null
  const healPlacement = () => (placement ??= healVerifyPlacement(env, REMOTE_EXEC_TIMEOUT_MS))
  // A pure GHA timeout is re-run locally (cached per runId + attempt) before it is ever judged red.
  let localVerify = null
  if (pureTimeout) {
    const cached = rs.localVerify
    // Older state stored only raw codes and could record a spawn error or kill as local red.
    const reusable =
      cached?.runAttempt === runAttempt &&
      cached.headSha === run.headSha &&
      (cached.verdict === 'local_green' || cached.verdict === 'local_fail') &&
      Array.isArray(cached.results) &&
      cached.results.length > 0 &&
      cached.results.every(r => r.kind === 'conclusive')
    const verifyLocally = () => {
      const files = extractTimedOutTestFiles(logRes.stdout)
      const verdict = verifyTimedOutFilesLocally({ exec, root, headSha: run.headSha, files, placement: healPlacement() })
      return { ...verdict, runAttempt, headSha: run.headSha, at: now() }
    }
    localVerify = reusable ? cached : verifyLocally()
    if (localVerify.verdict === 'unplaced') return verifyUnplaced(localVerify)
    rs.localVerify = localVerify
  } else delete rs.localVerify
  // CI_ONLY: a test-only failure whose failing files pass CI_ONLY_RERUNS merge-gate re-runs here.
  const workerVerify = logReadable && !dossier.transient && !pureTimeout ? ciOnlyVerify() : null
  if (workerVerify?.verdict === 'unplaced') return verifyUnplaced(workerVerify)
  if (workerVerify) rs.workerVerify = workerVerify
  else delete rs.workerVerify
  function ciOnlyVerify() {
    const c = rs.workerVerify
    if (c?.runAttempt === runAttempt && c.headSha === run.headSha && reusableWorkerVerdict(c)) return c // env-proven only
    const v = verifyCiOnlyFailure({ exec, root, headSha: run.headSha, jobsJson, logText: logRes.stdout,
      maxFiles: MAX_LOCAL_VERIFY_FILES, placement: healPlacement() })
    return { ...v, runAttempt, headSha: run.headSha, at: now() }
  }
  // `local` disabled and no pool remote to verify on: no evidence and no executor. Never cache or heal on it.
  function verifyUnplaced(v) {
    const unplaced = { files: v.files, detail: v.detail ?? v.reason }
    ;(deps.stderr ?? ((t) => process.stderr.write(t)))(`VERIFY_UNPLACED run=${runId} detail=${unplaced.detail}\n`)
    event({ type: 'verify_unplaced', ...base, runAttempt, ...unplaced })
    const code = opts.mode === 'check' ? EXIT.RED : EXIT.OK
    return { code, result: { status: 'VERIFY_UNPLACED', ...base, runAttempt, ...unplaced } }
  }
  const verdict = (localVerify ?? workerVerify)?.verdict ?? null // the worker re-run at the run head, if any
  const lockVerdict = ciLockVerdict({ jobsJson, logText: logRes.stdout, verdict }) // red unless a proven green
  const ciOnly = lockVerdict.verify === 'ci_only'
  const localGreen = lockVerdict.verify === 'local_green'
  let baseConsecutive = state.consecutive // forward-only merge onto the file as it is NOW (a lock-free --check races --heal)
  const persist = () => { if (!dry) state.consecutive = baseConsecutive = commitHealState(paths, state, baseConsecutive) }
  // An unreproduced pure timeout on attempt 1 reruns its failed jobs once before any heal dispatch.
  const timeoutRerun = pureTimeout && !localGreen && verdict !== 'local_fail' && runAttempt < 2 && rs.rerunCount < 1
  rs.classification = { status: lockVerdict.status, runAttempt, headSha: run.headSha, at: now() }
  // GitHub red never locks main (only our own gates do): a red verdict is ONE `ci_red_no_lock` ledger row per run
  // attempt (merge-queue-daemon --status reports it) plus a warning line; the heal / escalation below own the fix.
  const ledgerRedNoLock = () => {
    if (dry || rs.redNoLock?.runAttempt === runAttempt) return
    rs.redNoLock = { runAttempt, at: now() }
    ;(deps.stderr ?? ((t) => process.stderr.write(t)))(`CI_RED_NO_LOCK run=${runId} reason=${lockVerdict.reason}\n`)
    event({ type: CI_RED_NO_LOCK_EVENT, ...base, runAttempt, reason: lockVerdict.reason, ...summary(dossier) })
  }
  // An unproven pure timeout on attempt 1 defers its red verdict to the rerun below (a failed rerun is red).
  if (lockVerdict.kind === 'lock' && !timeoutRerun) {
    const fresh = supersededByGreen(listRuns())
    if (fresh) return fresh
    ledgerRedNoLock()
  }
  if (ciOnly) { // --heal repairs it at normal merge priority below
    const { files } = lockVerdict
    ;(deps.stderr ?? ((t) => process.stderr.write(t)))(`CI_ONLY_NO_LOCK run=${runId} files=${files.join(',')}\n`)
    event({ type: 'ci_only_no_lock', ...base, runAttempt, files })
    persist()
    if (opts.mode === 'check') return { code: EXIT.OK, result: { status: 'CI_ONLY_NO_LOCK', ...base, files } }
  }
  if (localGreen) return localGreenCiTimeout()
  if (opts.mode === 'check') {
    persist()
    const flakeTag = timeoutRerun ? { pureTimeoutFlake: true, runAttempt } : {}
    event({ type: 'failed', ...base, transient: dossier.transient, ...flakeTag, ...summary(dossier) })
    return { code: EXIT.RED, result: { status: 'FAILED', ...base, dossier } }
  }

  // (a'') GHA-only timeout that passes locally: rerun failed jobs once on attempt 1 (--heal only), and exit 0.
  function localGreenCiTimeout() {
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
    Object.assign(out, { rerunQueued, dryRun: dry })
    if (rerunError) out.rerunError = rerunError
    event({ type: 'local_green_ci_timeout', ...out })
    return { code: EXIT.OK, result: out }
  }

  const escalate = (reason) => {
    const fresh = supersededByGreen(listRuns()) // a green descendant landed while this tick healed: nothing to escalate
    if (fresh) return fresh
    const repeat = Boolean(rs.escalatedAt)
    rs.escalatedAt = rs.escalatedAt ?? now()
    persist()
    const out = { status: 'COORDINATOR_ESCALATE', runId, headSha: run.headSha, attempts: state.consecutive, reason, repeat, summary: `verify.yml run ${runId} on ${opts.branch} still red after ${state.consecutive} heal attempt(s): ${reason}`, ...summary(dossier) }
    event({ type: 'escalate', ...out })
    return { code: EXIT.ESCALATE, result: out, forceJson: true }
  }

  // Another run's fix still in the merge train, or a person's, owns the test files it fixes: heal only the rest of this red.
  if (logReadable && !dossier.transient && !timeoutRerun) {
    const others = Object.entries(state.runs).filter(([id, r]) => id !== runId && r?.failingFiles?.length)
    const fates = others.map(([, r]) => ({ fate: handoffOf(r), files: r.failingFiles }))
    const fault = fates.find((f) => f.fate.kind === 'fault')
    if (fault) return handoffStop(fault.fate) // an unreadable train may hold this red's fix: no second dispatch
    // A `landed` ticket is no pending fix here: this red's head may already contain it, so the red is healed again.
    const pendingFix = ({ fate }) => fate.kind === 'in_train' && fate.ticket.state !== 'landed'
    const byHand = handFixedFiles({ exec, root, branch: opts.branch, failedHead: run.headSha, files: failingFilesOf(dossier.failedJobs) })
    if (byHand.kind === 'fault') return handoffStop(byHand)
    const queued = new Set([...byHand.files, ...fates.flatMap((f) => (pendingFix(f) ? f.files : []))])
    const aggregates = (j) => j.failingTests.length === 0 && j.failedSteps.length > 0
      && j.failedSteps.every((s) => AGGREGATOR_STEP_RE.test(s))
    const open = queued.size ? uncoveredJobs(dossier.failedJobs, queued, { aggregates, maxTests: MAX_FAILING_TESTS }) : dossier.failedJobs
    if (!open.length) {
      persist()
      const out = { status: 'NOOP_FIX_QUEUED', ...base, files: [...queued].sort() }
      event({ type: 'fix_queued', ...out })
      return { code: EXIT.OK, result: out }
    }
    dossier.failedJobs = open
    dossier.failingTests = dossier.failingTests.filter((t) => open.some((j) => j.failingTests.includes(t)))
    rs.failingFiles = failingFilesOf(open)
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

  // (a') unreproduced pure node:test timeout on attempt 1: rerun failed jobs once before any heal dispatch.
  if (timeoutRerun) {
    if (!dry) {
      const rr = remote(gh, ['run', 'rerun', runId, '--repo', opts.repo, '--failed'])
      if (rr.code !== 0) {
        if (lockVerdict.kind === 'lock') ledgerRedNoLock()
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
  // run / attempts / consecutive were read before this process won the single-healer lock: a healer that held it
  // meanwhile may have landed this run's fix or spent attempts. Commit, reload, re-list; act only on the fresh state.
  const reloadHealInputs = () => {
    persist()
    const disk = loadState(paths)
    Object.assign(rs, disk.runs[runId] ?? {})
    state.consecutive = baseConsecutive = disk.consecutive
    const fate = handoffOf(rs)
    const wait = handoffStop(fate)
    if (wait) return wait
    if (fate.kind === 'rejected') noteTrainRejections(rs, fate.tickets)
    if (fate.kind === 'landed') {
      const out = { status: 'NOOP_HEAL_LANDED', ...base }
      event({ type: 'heal_landed_concurrently', ...out })
      return { code: EXIT.OK, result: out }
    }
    const list = listRuns()
    if (!list) return { code: EXIT.FAULT, result: { status: 'FAULT', ...base, reason: 'gh_run_list_failed' } }
    const green = supersededByGreen(list)
    if (green) return green
    const cur = classifyRuns(list)
    const same = cur.state === 'FAILED' && String(cur.run.databaseId) === runId && cur.run.headSha === run.headSha
      && String(cur.run.attempt ?? '') === String(run.attempt ?? '')
    if (same) return null
    const current = cur.run ? { runId: String(cur.run.databaseId), headSha: cur.run.headSha, state: cur.state } : null
    event({ type: 'heal_input_stale', ...base, current })
    return { code: EXIT.OK, result: { status: 'NOOP_STALE_HEAL_INPUT', ...base, current } }
  }
  try {
    const stale = dry ? null : reloadHealInputs()
    if (stale) return stale
    // The red-lock gate runs before EVERY dispatch (each attempt and the owned fix): a lock written mid-run stops the
    // loop before the next one. Only a heal-waivable lock is waived, by the token observed before that dispatch; a lock
    // replaced meanwhile blocks merge-stream's landing (`--clear-red-lock-if`), stays, and stops the loop too.
    let waiveLock = 'none'
    const stopOnRedLock = (status, attempt, stage, lockToken, extra = {}) => {
      const out = { status, ...base, attempt, stage, lockToken, ...extra, dryRun: dry }
      const src = extra.lockSource ? ` source=${extra.lockSource}` : ''
      const line = `${status} run=${runId} attempt=${attempt} stage=${stage}${src} lock=${lockToken}\n`
      ;(deps.stderr ?? ((t) => process.stderr.write(t)))(line)
      persist()
      event({ type: HEAL_STOPPED_RED_LOCK_EVENT, ...out })
      return { code: EXIT.BLOCKED, result: out }
    }
    const lockGateStop = (attempt) => {
      const gate = healLockGate(paths.lockFile)
      if (gate.kind === 'open') { waiveLock = gate.waiveLock; return null }
      return stopOnRedLock('HEAL_BLOCKED_OPERATOR_LOCK', attempt, 'lock_gate', gate.lockToken, { lockSource: gate.lockSource })
    }
    const stream = `ci-heal-${runId}`
    const priority = 'normal' // GitHub red never locks main: the bounded heal attempts land at normal merge priority
    const mergeArgvFor = (branch) =>
      ['scripts/merge-stream.sh', branch, '--base', opts.branch, '--clear-red-lock-if', waiveLock, '--remote-gate', 'auto', '--json']
    const pushArgv = ['-C', root, 'push', 'origin', opts.branch]
    const dispatchOpts = { ...DISPATCH_EXEC_OPTIONS, cwd: root }
    const dispatch = (r, label) => DISPATCH_INFRA_EXIT_CODES.has(r.code)
      ? inconclusive('setup', `${label}: exit ${r.code} (dispatch unavailable)`)
      : execVerdict(r, label, DISPATCH_EXITS)
    // KOVO_DEFER_RED_LOCK_CLEAR: merge-stream skips the waived main-red.lock but leaves it in place: a
    // merge_batch_main_red lock is retired by our own gates, never by a GitHub-run heal.
    const mergeEnv = { ...process.env, ...env, KOVO_DEFER_RED_LOCK_CLEAR: '1' }
    // One heal job (a bounded attempt or the owned fix): dispatch -> R3-05 kernel review -> land -> push. Returns the
    // tick's result, or null once the job failed (settled through `job.finish`).
    const runHealJob = (job) => {
      const healBranch = `agents/${job.stream}`
      const d = exec('node', healDispatchArgv(job.stream, job.promptFile, { priority: job.priority }), dispatchOpts)
      const dv = dispatch(d, 'heal dispatch')
      if (dv.kind === 'inconclusive') {
        const reason = DISPATCH_INFRA_EXIT_CODES.has(d.code) ? `dispatch_infra_exit_${d.code}` : dv.detail
        return job.defer('dispatch', d, dv, reason)
      }
      if (dv.value !== 0) return job.finish('dispatch_failed', dispatchFailure(d))
      const kernel = detectKernelFiles({ exec, root, base: opts.branch, head: healBranch })
      if (!kernel.ok) return job.finish('kernel_check_failed', { reason: kernel.reason })
      if (kernel.files.length > 0) {
        const reviewFile = job.promptFile.replace(/\.prompt\.md$/, '-kernel-review.prompt.md')
        writeFileSync(reviewFile, buildKernelReviewPrompt({ dossier, stream: job.stream, kernelFiles: kernel.files, branch: opts.branch }))
        const rv = exec('node', healDispatchArgv(job.stream, reviewFile, { review: true, priority: job.priority }), dispatchOpts)
        const review = dispatch(rv, 'kernel review')
        if (review.kind === 'inconclusive') return job.defer('kernel_review', rv, review)
        if (review.value !== 0) return job.finish('kernel_review_failed', { ...dispatchFailure(rv), kernelFiles: kernel.files })
      }
      // Green main (no lock to waive): the merge train lands and pushes it; never wait on its merge-queue.lock.
      if (healLandingFor(waiveLock).kind === 'enqueue') {
        const q = enqueueHealBranch({ exec, root, branch: healBranch, priority: job.priority, placementLane: 'critical' })
        if (q.kind === 'failed') {
          const reason = redact(q.output).slice(-MAX_DISPATCH_STDERR_TAIL_CHARS)
          return job.finish('enqueue_failed', { step: q.step, exitCode: q.code, reason })
        }
        job.finish('enqueued', { sha: q.sha, ticket: q.ticket, kernelFiles: kernel.files })
        const say = deps.stderr ?? ((t) => process.stderr.write(t))
        say(`HEAL_ENQUEUED run=${runId} branch=${healBranch} sha=${q.sha}\n`)
        const kernelReviewed = kernel.files.length > 0
        const result = { status: 'HEAL_ENQUEUED', ...base, attempt: job.attempt, branch: healBranch, sha: q.sha, kernelReviewed }
        return { code: EXIT.OK, result }
      }
      const land = () => exec('bash', mergeArgvFor(healBranch), { cwd: root, maxBuffer: 8 * 1024 * 1024, env: mergeEnv })
      let m = land()
      // CONFLICT: main moved while the heal ran. Merge main into the heal branch and land once more in the same attempt
      // (never a new one); a conflict with the heal's own change stays a rejection.
      if (m.code !== 0 && mergeStreamJson(m.stdout).status === 'CONFLICT') {
        const sync = mergeBaseIntoHealBranch({ exec, root, base: opts.branch, branch: healBranch })
        event({ type: 'heal_landing_conflict_sync', ...base, attempt: job.attempt, sync })
        if (sync.kind === 'merged') m = land()
      }
      const merged = execVerdict(m, 'heal merge', MERGE_STREAM_EXITS)
      if (merged.kind === 'inconclusive') return job.defer('merge', m, merged)
      if (merged.value !== 0) {
        const mj = mergeStreamJson(m.stdout)
        const reason = clip(redact(String(mj.reason ?? mj.status ?? `exit ${m.code}`)), 200)
        if (mergeBlockedRedMain(mj.status)) { // main locked red while the gate ran: an operator freeze, not a rejection
          job.stopRedMain({ mergeStatus: mj.status, reason })
          const lockToken = readRedLock(paths.lockFile)?.token ?? null
          return stopOnRedLock('HEAL_STOPPED_RED_MAIN', job.attempt, 'merge_blocked_red_main', lockToken, { reason })
        }
        job.finish('merge_rejected', { mergeStatus: mj.status ?? null, reason })
        return VERDICT_FLIP_RE.test(reason) || logMentionsVerdictFlip(mj.log) ? escalate('merge_rejected_verdict_flip') : null
      }
      const p = remote('git', pushArgv, { cwd: root })
      if (p.code !== 0) {
        job.finish('push_failed', { timedOut: Boolean(p.timedOut), reason: clip(redact(p.stderr.trim().split('\n').pop() ?? ''), 200) })
        return escalate(p.timedOut ? 'push_timed_out_after_local_merge' : 'push_failed_after_local_merge')
      }
      job.finish('merged', { kernelFiles: kernel.files })
      const kernelReviewed = kernel.files.length > 0
      return { code: EXIT.OK, result: { status: 'HEALED', ...base, attempt: job.attempt, branch: healBranch, kernelReviewed } }
    }
    while (state.consecutive < opts.maxAttempts) {
      const attempt = state.consecutive + 1
      const blocked = lockGateStop(attempt)
      if (blocked) return blocked
      const promptFile = join(paths.promptDir, `ci-heal-${runId}-attempt${attempt}.prompt.md`)
      mkdirSync(paths.promptDir, { recursive: true })
      writeGeneratedBrief(
        promptFile,
        buildHealPrompt({ dossier, attempt, maxAttempts: opts.maxAttempts, branch: opts.branch, stream, ciOnly }),
      )
      if (dry) {
        const healBranch = `agents/${stream}`
        const branchExists = exec('git', ['-C', root, 'rev-parse', '--verify', '--quiet', `refs/heads/${healBranch}`]).code === 0
        const kernel = branchExists ? detectKernelFiles({ exec, root, base: opts.branch, head: healBranch }) : null
        const dispatchArgv = healDispatchArgv(stream, promptFile, { priority })
        const plan = {
          dispatch: ['node', ...dispatchArgv],
          kernelReview: kernel ? kernel.files.length > 0 : 'after_dispatch',
          kernelFiles: kernel?.files ?? [],
          ...(healLandingFor(waiveLock).kind === 'enqueue'
            ? { enqueue: ['node', ...enqueueArgv(healBranch, '<head sha>', priority)] }
            : { merge: ['bash', ...mergeArgvFor(healBranch)], push: ['git', ...pushArgv] }),
        }
        const result = { status: 'HEAL_OPUS', ...base, dryRun: true, attempt, maxAttempts: opts.maxAttempts, promptFile, plan }
        return { code: EXIT.OK, result: { ...result, ...summary(dossier) } }
      }
      state.consecutive = attempt
      const rec = { n: attempt, at: now(), stream, outcome: 'dispatching' }
      rs.attempts.push(rec)
      persist()
      event({ type: 'heal_dispatch', ...base, attempt, promptFile })
      const finish = (outcome, extra = {}) => {
        rec.outcome = outcome
        Object.assign(rec, extra)
        persist()
        event({ type: 'heal_attempt', ...base, attempt, outcome, ...extra })
        return null
      }
      // An infra deferral refunds the attempt ONCE per (run, attempt) ledger record; a repeat consumes it (-> escalate).
      const refunded = rs.attempts.some((a) => a !== rec && a.n === attempt && String(a.outcome).endsWith('_deferred'))
      const defer = (stage, r, verdict, reason = verdict.detail) => {
        if (!refunded) state.consecutive = Math.max(0, state.consecutive - 1)
        finish(`${stage}_deferred`, { ...dispatchFailure(r), fault: verdict.fault, detail: verdict.detail })
        return { code: EXIT.OK, result: { status: 'HEAL_DEFERRED', ...base, attempt, fault: verdict.fault, reason } }
      }
      const stopRedMain = (extra) => finish('merge_blocked_red_main', extra)
      const done = runHealJob({ stream, attempt, promptFile, priority, finish, defer, stopRedMain })
      if (done) return done
    }
    return ownedFixOrEscalate()

    // (c) attempts exhausted: ONE owned fix job per run (critical, same dispatch path), its owner recorded in
    // ci-heal-state. Escalate only once that job failed or its owner died; never while the owner is alive.
    function ownedFixOrEscalate() {
      const blocked = lockGateStop('owned')
      if (blocked) return blocked
      const exhausted = `max_attempts_exhausted(${opts.maxAttempts})`
      const prior = rs.ownedFix
      if (prior?.status === 'running' && ownedFixOwnerAlive(prior, { host: hostname(), isAlive: ownerAlive }))
        return { code: EXIT.OK, result: { status: 'OWNED_FIX_IN_PROGRESS', ...base, owner: prior } }
      if (prior && prior.status !== 'deferred') {
        const fate = prior.status === 'running' ? 'owner_died' : `${prior.status}:${prior.detail}`
        return escalate(`${exhausted};owned_fix=${prior.stream}:${fate}`)
      }
      const ownedStream = `${stream}-owned`
      const promptFile = join(paths.promptDir, `${ownedStream}.prompt.md`)
      mkdirSync(paths.promptDir, { recursive: true })
      const owned = { maxAttempts: opts.maxAttempts, attempts: rs.attempts }
      writeGeneratedBrief(
        promptFile,
        buildHealPrompt({ dossier, attempt: 'owned', branch: opts.branch, stream: ownedStream, ciOnly, owned }),
      )
      if (dry) {
        const plan = { dispatch: ['node', ...healDispatchArgv(ownedStream, promptFile, { priority: 'critical' })] }
        return { code: EXIT.OK, result: { status: 'OWNED_FIX', ...base, dryRun: true, promptFile, plan } }
      }
      const owner = { stream: ownedStream, host: hostname(), pid: process.pid, owner: currentOwner(), startedAt: now() }
      rs.ownedFix = { ...owner, status: 'running' }
      persist()
      event({ type: 'owned_fix_start', ...base, owner, promptFile })
      const settle = (status, outcome, extra) => {
        const detail = [outcome, extra.reason].filter(Boolean).join(': ')
        const sha = status === 'enqueued' ? { sha: extra.sha } : {} // healHandoffFate reads the train ticket back
        rs.ownedFix = { ...owner, status, endedAt: now(), detail: clip(String(detail), 200), ...sha }
        persist()
        event({ type: 'owned_fix', ...base, status, outcome, ...extra })
        return null
      }
      const finish = (outcome, extra = {}) => settle(HANDED_OFF.has(outcome) ? outcome : 'failed', outcome, extra)
      // A dispatch-infra deferral restarts the owned job next tick ONCE; a repeat settles it failed (-> escalate).
      const defer = (stage, r, verdict, reason = verdict.detail) => {
        const extra = { ...dispatchFailure(r), fault: verdict.fault, reason }
        if (prior?.status === 'deferred') return settle('failed', `${stage}_deferred_twice`, extra)
        settle('deferred', `${stage}_deferred`, extra)
        return { code: EXIT.OK, result: { status: 'HEAL_DEFERRED', ...base, attempt: 'owned', fault: verdict.fault, reason } }
      }
      const stopRedMain = (extra) => settle('deferred', 'merge_blocked_red_main', extra) // re-run once the freeze lifts
      const ownedJob = { stream: ownedStream, attempt: 'owned', promptFile, priority: 'critical', finish, defer, stopRedMain }
      const done = runHealJob(ownedJob)
      return done ?? escalate(`${exhausted};owned_fix=${ownedStream}:failed:${rs.ownedFix.detail}`)
    }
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
  try { out = runCiAutoHeal(opts, { ...deps, paths: resolvePaths(deps.env ?? process.env) }) } catch (err) {
    out = { code: EXIT.RED, result: { status: 'ERROR', reason: clip(redact(err?.message ?? String(err)), 200) } }
  }
  if (opts.json || out.forceJson) stdout(`${JSON.stringify(out.result)}\n`)
  else if (!out.silent) stdout(`ci-auto-heal: ${out.result.status}${out.result.runId ? ` run=${out.result.runId}` : ''}${out.result.reason ? ` (${out.result.reason})` : ''}\n`)
  return out.code
}

const invokedPath = process.argv[1] ? pathToFileURL(resolve(process.argv[1])).href : ''
if (invokedPath === import.meta.url) process.exitCode = main()
