/**
 * ci-auto-heal's reading of CI: which verify.yml run counts (`classifyRuns`) and the bounded, redacted failure dossier
 * built from its jobs list and `--log-failed` text. Pure; no gh / git call here.
 */
import {
  AGGREGATOR_STEP_RE,
  FAILED_CONCLUSIONS,
  TEST_STEP_RE,
  splitLogLine,
} from './ci-heal-local-verify.mts'
import { redact } from './log-redact.mts'

const MAX_SNIPPET_LINES = 40
const MAX_LINE_CHARS = 300
export const MAX_FAILING_TESTS = 25
export const MAX_SUSPECT_COMMITS = 20
const IGNORED_CONCLUSIONS = new Set(['cancelled', 'skipped'])
const RUNNER_LOST_RE =
  /lost communication with the server|hosted runner encountered an error|runner has received a shutdown signal|The operation was canceled\.?$|job was not acquired by Runner/i
const INFRA_RE =
  /\b(?:502 Bad Gateway|503 Service Unavailable|504 Gateway|ETIMEDOUT|ECONNRESET|EAI_AGAIN|Could not resolve host|socket hang up|API rate limit exceeded)\b/i
const REGISTRY_5XX_RE =
  /\b(?:500 Internal Server Error|429 Too Many Requests|unexpected HTTP status: (?:5\d\d|429))\b/i
const SETUP_STEP_RE =
  /^(?:set up job|run actions\/checkout|run actions\/setup-node|run actions\/cache|post |run npm ci|npm ci|run npm run worker:install|initialize containers|set up docker buildx|.*install playwright)/i
const ERROR_LINE_RE =
  /\b(?:error|failed|failure|not ok|assert(?:ion)?|exception|ERR_[A-Z_]+|exit code [1-9])\b|✖|^\s*FAIL\b/i
// ACCEL-V2: node:test per-case timeout (`--test-timeout=25000`) or run-fast-tests file-level kill.
const TIMEOUT_SIGNAL_RE = /\btest timed out after \d+\s*ms\b|\bTIMEOUT \(>\s*\d+/i
// Any of these means a real (assertion / compile / lint / crash) failure: never a pure timeout flake.
const NON_TIMEOUT_FAILURE_RE =
  /AssertionError|ERR_ASSERTION|!==|Expected values to be|\berror TS\d{3,5}\b|\btsc\b|\boxfmt\b|\blint\b|fmt:check|SyntaxError|TypeError|ReferenceError|RangeError|ERR_MODULE_NOT_FOUND|Cannot find module|unhandledRejection|uncaughtException|heap out of memory|SIGSEGV|<process-error>/i
// run-fast-tests failing-file line: `FAIL tests/x.test.ts (1 unlisted / 4 cases, 120ms) — <reason>`.
const FAIL_FILE_REASON_RE = /^\s*FAIL (?:\[[^\]]*\] )?tests\/\S+ \([^)]*\) — (.*)$/
const TEST_FILE_PATH_RE = /\btests\/[\w./-]+?\.test\.tsx?(?![\w.])/g

/** One `gh run list` row. */
export interface GhRun {
  readonly databaseId: number | string
  readonly headSha: string
  readonly status: string
  readonly conclusion: string
  readonly createdAt?: string
  readonly url?: string
  readonly attempt?: number
}

type RunsVerdict =
  | { state: 'NO_RUNS'; run: null; lastGreen: null }
  | { state: 'IN_PROGRESS'; run: GhRun; lastGreen: GhRun | null; settledGreen: GhRun | null }
  | {
      state: 'FAILED'
      run: GhRun
      lastGreen: GhRun | null
      newerSkipped: GhRun[]
      newerInProgress?: GhRun
    }
  | { state: 'GREEN' | 'UNKNOWN'; run: GhRun; lastGreen: GhRun | null }

/** The parsed `gh run view --json jobs` document. */
interface GhJobsJson {
  readonly jobs?: {
    readonly name: string
    readonly conclusion: string
    readonly steps?: { readonly name: string; readonly conclusion: string }[]
  }[]
}

interface DossierJob {
  readonly jobName: string
  readonly failedSteps: string[]
  readonly failingTests: string[]
  readonly errorSnippet: string[]
}
export interface Dossier {
  runId: string
  headSha: string
  url: string
  failedJobs: readonly DossierJob[]
  failingTests: string[]
  suspectCommits: readonly { readonly sha: string; readonly subject: string }[]
  transient: boolean
  transientReason: string | null
  /** Set by the caller while a newer run is still pending. */
  newerInProgress?: { readonly runId: string; readonly headSha: string; readonly status: string }
  /** Set by the caller when the `--log-failed` read was incomplete. */
  logUnreadable?: string
}

/** Pick the newest non-cancelled run and classify it. Pure. */
export function classifyRuns(runs: readonly GhRun[]): RunsVerdict {
  const live = (Array.isArray(runs) ? runs : []).filter(
    r => r && !IGNORED_CONCLUSIONS.has(r.conclusion),
  )
  live.sort((a, b) => String(b.createdAt ?? '').localeCompare(String(a.createdAt ?? '')))
  const run = live[0]
  if (!run) return { state: 'NO_RUNS', run: null, lastGreen: null }
  const lastGreen = live.find(r => r.status === 'completed' && r.conclusion === 'success') ?? null
  if (run.status !== 'completed') {
    // Landings every few minutes keep the newest run in progress, so a red main behind it is judged from the newest
    // COMPLETED run: a failure acts (newer pushes have no verdict yet); green/unknown/no verdict keeps the NOOP.
    const done = live.find(r => r.status === 'completed')
    // A green newest verdict (`settledGreen`) still resets the heal streak while the newer run is in flight.
    const settledGreen = done?.conclusion === 'success' ? done : null
    if (!done || !FAILED_CONCLUSIONS.has(done.conclusion))
      return { state: 'IN_PROGRESS', run, lastGreen, settledGreen }
    return { state: 'FAILED', run: done, lastGreen, newerSkipped: [], newerInProgress: run }
  }
  if (run.conclusion === 'success') return { state: 'GREEN', run, lastGreen }
  if (FAILED_CONCLUSIONS.has(run.conclusion)) {
    // Newer pushes whose runs were cancelled/skipped: candidates that supersede this failure's commit.
    const newerSkipped = runs.filter(
      r =>
        r &&
        IGNORED_CONCLUSIONS.has(r.conclusion) &&
        r.headSha &&
        r.headSha !== run.headSha &&
        String(r.createdAt ?? '') > String(run.createdAt ?? ''),
    )
    return { state: 'FAILED', run, lastGreen, newerSkipped }
  }
  return { state: 'UNKNOWN', run, lastGreen }
}

export const clip = (s: string, n: number = MAX_LINE_CHARS): string =>
  s.length > n ? `${s.slice(0, n - 1)}…` : s

/** The first MAX_FAILING_TESTS failing tests in log messages; exactly that many = there may be more. Pure. */
export function extractFailingTests(messages: readonly string[]): string[] {
  const out = new Set<string>()
  const refined = new Set<string>() // files with a listed case: `file :: case` replaces the bare file line
  let file = ''
  for (const raw of messages) {
    const m = redact(raw)
    let hit: RegExpExecArray | null
    if ((hit = /^\s*FAIL (tests\/\S+\.test\.tsx?)\b/.exec(m))) {
      file = hit[1]
      out.add(file)
    } else if ((hit = /^\s*- \[unlisted\] (.+?)(?: \([^()]*\))?$/.exec(m))) {
      out.add(file ? `${file} :: ${hit[1]}` : hit[1])
      refined.add(file)
    } else if ((hit = /^\s*not ok \d+ - (.+?)(?:\s+#.*)?$/.exec(m))) out.add(hit[1])
    else if ((hit = /^\s*✖ (.+?)(?: \([\d.]+m?s\))?$/.exec(m))) out.add(hit[1])
  }
  // Cap last: dropping a refined bare file after the cap made a truncated list look complete.
  return [...out]
    .filter(t => !refined.has(t))
    .map(t => clip(t.trim(), 200))
    .filter(Boolean)
    .slice(0, MAX_FAILING_TESTS)
}

/** Pick <= maxLines error-signal lines (with one line of context after each). Pure. */
function extractErrorSnippet(
  messages: readonly string[],
  maxLines: number = MAX_SNIPPET_LINES,
): string[] {
  const out: string[] = []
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
export function buildDossier({
  run,
  jobsJson,
  logText,
  suspectCommits = [],
}: {
  run: GhRun
  jobsJson: GhJobsJson | null
  logText: string
  suspectCommits?: Dossier['suspectCommits']
}): Dossier {
  const jobs = Array.isArray(jobsJson?.jobs) ? jobsJson.jobs : []
  const failed = jobs.filter(j => FAILED_CONCLUSIONS.has(j.conclusion))
  const byJob = new Map<string, { msgs: string[]; steps: Set<string> }>()
  for (const line of String(logText ?? '').split('\n')) {
    if (!line.trim()) continue
    const { job, step, msg } = splitLogLine(line)
    if (!byJob.has(job)) byJob.set(job, { msgs: [], steps: new Set() })
    byJob.get(job)!.msgs.push(msg)
    if (step) byJob.get(job)!.steps.add(step)
  }
  let budget = MAX_SNIPPET_LINES
  const failedJobs = failed.slice(0, 8).map(j => {
    const logs = byJob.get(j.name) ?? { msgs: [], steps: new Set<string>() }
    const failedSteps = (j.steps ?? [])
      .filter(s => FAILED_CONCLUSIONS.has(s.conclusion))
      .map(s => clip(String(s.name), 160))
    const errorSnippet = extractErrorSnippet(logs.msgs, budget)
    budget -= errorSnippet.length
    return {
      jobName: clip(String(j.name), 160),
      failedSteps,
      failingTests: extractFailingTests(logs.msgs),
      errorSnippet,
    }
  })
  const failingTests = [...new Set(failedJobs.flatMap(j => j.failingTests))].slice(
    0,
    MAX_FAILING_TESTS,
  )
  const allMsgs = [...byJob.values()].flatMap(v => v.msgs)
  const allSteps = failedJobs.flatMap(j => j.failedSteps)
  const setupSteps = allSteps.filter(s => !AGGREGATOR_STEP_RE.test(s))
  let transientReason: string | null = null
  if (failingTests.length === 0) {
    if (
      allMsgs.some(m => RUNNER_LOST_RE.test(m)) ||
      (failed.length > 0 && allSteps.length === 0 && allMsgs.length === 0)
    )
      transientReason = 'runner_lost'
    else if (
      setupSteps.length > 0 &&
      setupSteps.every(s => SETUP_STEP_RE.test(s)) &&
      allMsgs.some(m => INFRA_RE.test(m) || REGISTRY_5XX_RE.test(m))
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

/** Raw `--log-failed` text, its lines, or the log with the run's failed step names. */
type FailureSummary =
  | string
  | string[]
  | { readonly log?: string | string[]; readonly failedSteps?: string[] }

/**
 * True iff every failure signal in a failed run is a pure `node:test` timeout (`test timed out after
 * 25000ms` / run-fast-tests `TIMEOUT (>55s)`) with ZERO assertion / compile / lint / crash evidence.
 * Accepts raw `--log-failed` text, an array of lines, or `{ log, failedSteps }`. Fail-safe: anything
 * ambiguous returns false so the run is treated as a real red (heal); no readable failed step
 * (absent, empty or unparsed jobs JSON) is ambiguous, never a vacuous every-step pass. Pure.
 */
export function isPureTimeoutFlake(failureSummary: FailureSummary): boolean {
  const isObj =
    failureSummary && typeof failureSummary === 'object' && !Array.isArray(failureSummary)
  const input = isObj ? failureSummary : { log: failureSummary }
  const raw = Array.isArray(input.log) ? input.log.join('\n') : String(input.log ?? '')
  const msgs = raw
    .split('\n')
    .filter(l => l.trim())
    .map(l => splitLogLine(redact(l)).msg)
  if (!msgs.some(m => TIMEOUT_SIGNAL_RE.test(m))) return false
  if (msgs.some(m => NON_TIMEOUT_FAILURE_RE.test(m))) return false
  for (const m of msgs) {
    const hit = FAIL_FILE_REASON_RE.exec(m)
    if (hit && !TIMEOUT_SIGNAL_RE.test(hit[1])) return false
  }
  const steps = Array.isArray(input.failedSteps) ? input.failedSteps : []
  return (
    steps.length > 0 &&
    steps.every(st => TEST_STEP_RE.test(String(st)) && !NON_TIMEOUT_FAILURE_RE.test(String(st)))
  )
}

/**
 * Timed-out test files (`tests/**\/*.test.ts[x]`) named in a pure-timeout failure log. Accepts the
 * same input shapes as `isPureTimeoutFlake`. Sorted, de-duplicated, traversal-free. Pure.
 */
export function extractTimedOutTestFiles(failureSummary: FailureSummary): string[] {
  const isObj =
    failureSummary && typeof failureSummary === 'object' && !Array.isArray(failureSummary)
  const log = isObj ? failureSummary.log : failureSummary
  const raw = redact(Array.isArray(log) ? log.join('\n') : String(log ?? ''))
  const files = new Set<string>()
  for (const m of raw.matchAll(TEST_FILE_PATH_RE))
    if (!m[0].split('/').includes('..')) files.add(m[0])
  return [...files].sort()
}
