import { randomBytes } from 'node:crypto'
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  childVerdict,
  conclusive,
  gateVerdict,
  shellExit,
  type ChildExit,
  type VerdictExits,
  verdictExits,
  verdictExitsReading,
} from './merge-infra-verdict.mts'
import { holdLeaseForWork, type PoolLeaseHold } from './pool-lease-hold.mts'
import { underTestRunner } from './pool-leases.mjs'
import { shellQuote } from './pool-remote-run.mts'
import { isLocalNodeDisabled } from './post-job-remote-offload.mts'
import {
  parseToolchainAttestationLine,
  reportToolchain,
  toolchainMismatch,
  type RunnerToolchain,
} from './gate-toolchain-attestation.mts'
import { GATE_SUMMARY_RE, gateFailFile } from './merge-train-red-lock.mts'
import { withScratchWorktree } from './with-scratch-worktree.mts'

// Local re-verification of GHA-only timeouts runs at the LOCAL fast budgets (never the 2x CI ones).
export const LOCAL_CASE_TIMEOUT_MS = 25_000
export const LOCAL_FILE_TIMEOUT_MS = 55_000

export interface ExecResult {
  code: number
  stdout: string
  stderr?: string
  childExit?: ChildExit
  timedOut?: boolean
}

export type Exec = (
  cmd: string,
  args: string[],
  opts?: { cwd: string; timeout: number; maxBuffer: number },
) => ExecResult

/**
 * Real exec observations keep their fault type. Injected exec responses can carry shell status. Only an exit `exits`
 * lists (the child's own verdict exits) is a verdict.
 */
export function execVerdict<T>(
  { childExit, code, timedOut }: ExecResult,
  label: string,
  exits: VerdictExits<T>,
) {
  if (childExit && childExit.kind !== 'exited') return childVerdict<T>(childExit, label, () => null)
  if (timedOut)
    return childVerdict<T>({ kind: 'timed_out', detail: 'wall clock expired' }, label, () => null)
  return gateVerdict(code, label, exits)
}
/** A git query whose own answer is 0 / 1 (`merge-base --is-ancestor`, `diff --quiet`); 128 (fatal) names none. */
const GIT_YES_NO_EXITS = verdictExits({ 0: 0, 1: 1 })
/** `git cat-file -e <sha>^{commit}`: 0 present, 1 / 128 absent or not a commit (unverifiable, fail closed). */
const CAT_FILE_EXITS = verdictExits({ 0: 0, 1: 1, 128: 128 })

/** Passing-case count from a node:test summary (`ℹ pass N` spec / `# pass N` TAP); null when no summary printed. */
function passedTestCount(stdout: string): number | null {
  const counts = [...String(stdout).matchAll(/^\s*(?:ℹ|#)\s*pass\s+(\d+)\s*$/gm)]
  return counts.length > 0 ? Number(counts.at(-1)![1]) : null
}

/** coreutils `timeout` status: the file hit the local per-file budget. */
const LOCAL_BUDGET_EXIT = 124

/**
 * One GHA-timed-out file re-run locally. Hitting the local file budget reproduces the GHA hang: a conclusive local
 * failure, never an `inconclusive` that defers every tick. Exit 0 passes only with >= 1 passing case in the node:test
 * summary: a zero-test or summary-less run is `no_verdict`, never green. The CI_ONLY rung holds the same rule
 * (`gateRunVerdict`): only a positive, counted pass in the CI job's attested environment is green.
 */
function fileRunVerdict(r: ExecResult, file: string) {
  // `node --test`: 0 pass (only with >= 1 counted passing case), 1 fail; any other exit names no verdict.
  const ran = verdictExitsReading([0, 1], code =>
    code !== 0 ? code : (passedTestCount(r.stdout) ?? 0) > 0 ? 0 : null,
  )
  const verdict = execVerdict(r, file, ran)
  if (verdict.kind === 'inconclusive' && verdict.fault === 'timeout')
    return { ...conclusive(LOCAL_BUDGET_EXIT), reproducedTimeout: true }
  return verdict
}

/**
 * The local checkout may verify `headSha` only when its tracked tree equals that sha. `ok` carries the local HEAD;
 * a git fault is `inconclusive`, a checkout without (or diverged from) the run head is `unverifiable`.
 */
function checkoutAtRunHead(
  exec: Exec,
  root: string,
  headSha: string,
):
  | { verdict: 'ok'; localHead: string }
  | { verdict: 'inconclusive' | 'unverifiable'; reason: string; extra: object } {
  const refuse = (verdict: 'inconclusive' | 'unverifiable', reason: string, extra: object = {}) =>
    ({ verdict, reason, extra }) as const
  if (!/^[0-9a-f]{7,40}$/.test(String(headSha)))
    return refuse('unverifiable', 'local_checkout_lacks_run_head')
  const head = exec('git', ['-C', root, 'rev-parse', 'HEAD'])
  const headVerdict = execVerdict(head, 'git rev-parse', verdictExits({ 0: 0 }))
  if (headVerdict.kind === 'inconclusive')
    return refuse('inconclusive', 'local_verify_infra_fault', headVerdict)
  const localHead = head.stdout.trim()
  for (const [args, reason] of [
    [['merge-base', '--is-ancestor', headSha, 'HEAD'], 'local_checkout_lacks_run_head'],
    [['diff', '--quiet', headSha, '--'], 'local_checkout_differs_from_run_head'],
  ] as const) {
    const verdict = execVerdict(
      exec('git', ['-C', root, ...args]),
      `git ${args[0]}`,
      GIT_YES_NO_EXITS,
    )
    if (verdict.kind === 'inconclusive')
      return refuse('inconclusive', 'local_verify_infra_fault', verdict)
    if (verdict.value !== 0) return refuse('unverifiable', reason, { localHead })
  }
  return { verdict: 'ok', localHead }
}

/**
 * Re-run GHA-timed-out test files at the fast local budgets, where `placement` puts them: this host (a checkout whose
 * tracked tree equals `headSha`) or a pool remote at `headSha`. Verdicts: `local_green` (every file ran >= 1 passing
 * case and exited 0), `local_fail` (a file failed or hung past the local budget), `inconclusive` (spawn / crash /
 * transport fault or a zero-test run: no evidence either way), `unverifiable` (this checkout cannot verify the run),
 * or `unplaced` (no executor: `local` disabled and no remote available; the caller retries next tick). Each file
 * runs on the pinned node (`onPinnedNode`, the placement's PREFER_MISE_NODE), never on whatever node PATH resolves.
 */
export function verifyLocalFiles({
  exec,
  root,
  headSha,
  files,
  maxFiles,
  placement,
}: {
  exec: Exec
  root: string
  headSha: string
  files: string[]
  maxFiles: number
  placement: HealPlacement
}) {
  const out = (verdict: LocalVerdict, reason: string, extra: object = {}) => ({
    verdict,
    reason,
    files,
    ...extra,
  })
  if (files.length === 0) return out('unverifiable', 'no_timed_out_test_files')
  if (files.length > maxFiles) return out('unverifiable', 'too_many_timed_out_files')
  if (placement.kind === 'unplaced') return out('unplaced', UNPLACED, { detail: placement.reason })
  const ready =
    placement.kind === 'local'
      ? localCheckoutReady(exec, root, headSha, files)
      : runHeadReady(exec, root, headSha, files)
  if (ready.verdict !== 'ok') return out(ready.verdict, ready.reason, ready.extra)
  const { localHead } = ready
  return withHealRunner({ exec, root, headSha, placement }, run => {
    const results = []
    for (const file of files) {
      const t0 = Date.now()
      const test = ['npx', 'tsx', '--test', `--test-timeout=${LOCAL_CASE_TIMEOUT_MS}`, file]
      const argv = onPinnedNode(test, PREFER_MISE_NODE[placement.kind])
      const r = run(argv, root, LOCAL_FILE_TIMEOUT_MS)
      if ('unplaced' in r) return out('unplaced', UNPLACED, { detail: r.unplaced })
      const verdict = fileRunVerdict(r, file)
      const result = { file, code: r.code, ms: Date.now() - t0, ...verdict }
      results.push(result)
      if (verdict.kind === 'inconclusive') {
        const { fault, detail } = verdict
        const reason =
          fault === 'no_verdict' ? 'local_run_named_no_verdict' : 'local_verify_infra_fault'
        return out('inconclusive', reason, { localHead, results, fault, detail })
      }
    }
    const failed = results.filter(r => r.kind === 'conclusive' && r.value !== 0).map(r => r.file)
    if (failed.length > 0)
      return out('local_fail', 'timed_out_file_fails_locally', {
        localHead,
        results,
        failedLocally: failed,
      })
    return out('local_green', 'all_timed_out_files_pass_locally', { localHead, results })
  })
}

type LocalVerdict = 'inconclusive' | 'local_fail' | 'local_green' | 'unplaced' | 'unverifiable'
type Refusal = { verdict: 'inconclusive' | 'unverifiable'; reason: string; extra: object }

/** Local placement: every file exists in this checkout, whose tracked tree equals `headSha`. */
function localCheckoutReady(
  exec: Exec,
  root: string,
  headSha: string,
  files: readonly string[],
): { verdict: 'ok'; localHead: string } | Refusal {
  const missing = files.filter(f => !existsSync(join(root, f)))
  if (missing.length > 0)
    return { verdict: 'unverifiable', reason: 'test_file_missing_locally', extra: { missing } }
  return checkoutAtRunHead(exec, root, headSha)
}

/** Remote placement: this repo holds the commit `headSha` (it is bundled to the node) and every file exists in it. */
function runHeadReady(
  exec: Exec,
  root: string,
  headSha: string,
  files: readonly string[],
): { verdict: 'ok'; localHead: string } | Refusal {
  const head = runHeadCommit(exec, root, headSha)
  if (head.verdict !== 'ok') return head
  const missing = files.filter(f => !commitHasFile(exec, root, headSha, f))
  if (missing.length > 0)
    return { verdict: 'unverifiable', reason: 'test_file_missing_locally', extra: { missing } }
  return { verdict: 'ok', localHead: headSha }
}

// ---------------------------------------------------------------------------------------------
// CI_ONLY: a failed main run whose failing test files all pass on our workers, re-run the merge-gate way.
// ---------------------------------------------------------------------------------------------

/** Consecutive merge-gate re-runs that must ALL pass before a CI failure counts as CI-only. */
export const CI_ONLY_RERUNS = 3
/** Wall budget of one merge-gate re-run of <= MAX_LOCAL_VERIFY_FILES files (run-fast-tests caps each file itself). */
export const CI_ONLY_RERUN_TIMEOUT_MS = 15 * 60_000
/**
 * The merge gate's own fast-test runner invocation (worker-gate.sh FAST_CMD), scoped to the failing files. As in CI, a case
 * that skips for want of a browser fails: its skip on a worker without one must not count as a pass of what CI ran.
 */
export const GATE_RUNNER = [
  'env',
  'KOVO_REQUIRE_BROWSER_TESTS=1',
  'bash',
  'scripts/run-fast-tests.sh',
  '--suites-only',
  '--quarantine',
  'tests/QUARANTINE.json',
]

/**
 * The gate runners' ONE node selection (`prefer_mise_node`: the mise.toml pin CI also runs), sourced before every
 * CI_ONLY re-run so its attested Node matches CI's. Local: this verifying checkout's copy; remote: the node's checkout
 * at the run head. A missing selector fails the re-run (inconclusive: red), never a run on whatever node PATH had.
 */
export const PREFER_MISE_NODE = {
  local: fileURLToPath(new URL('./prefer-mise-node.sh', import.meta.url)),
  remote: 'scripts/lib/prefer-mise-node.sh',
} as const
export const onPinnedNode = (argv: readonly string[], selector: string) => [
  'bash',
  '-c',
  '. "$1" && prefer_mise_node && shift && exec "$@"',
  'ci-heal-pinned-node',
  selector,
  ...argv,
]

/** A verify.yml step that runs test suites; the `verify` aggregator step only echoes other jobs' results. */
export const TEST_STEP_RE = /\b(?:test|tests|suites?|shard)\b/i
export const AGGREGATOR_STEP_RE = /^require every verification job and matrix shard to succeed$/i
/** A failed job that only reports other jobs' failures: no test of its own, every failed step the aggregator's. */
export const isAggregatorJob = (j: {
  readonly failingTests: readonly string[]
  readonly failedSteps: readonly string[]
}): boolean =>
  j.failingTests.length === 0 &&
  j.failedSteps.length > 0 &&
  j.failedSteps.every(s => AGGREGATOR_STEP_RE.test(s))

/** Split one `--log-failed` line (`<job>\t<step>\t<ts> <msg>`) into parts. */
export function splitLogLine(line: string) {
  const parts = line.split('\t')
  if (parts.length < 3) return { job: '', step: '', msg: line }
  const rest = parts.slice(2).join('\t')
  return { job: parts[0], step: parts[1], msg: rest.replace(/^\d{4}-\d\d-\d\dT[\d:.]+Z\s?/, '') }
}

/** GitHub job / step conclusions that fail a run. */
export const FAILED_CONCLUSIONS = new Set(['failure', 'timed_out', 'startup_failure'])

interface GhStep {
  name?: unknown
  conclusion?: unknown
}
interface GhJobs {
  jobs?: { name?: unknown; conclusion?: unknown; steps?: GhStep[] }[]
}

/** Every failed job of `gh run view --json jobs` with its failed step names (never the dossier's bounded slice). */
export function failedJobsOf(jobsJson: unknown) {
  const jobs = Array.isArray((jobsJson as GhJobs | null)?.jobs) ? (jobsJson as GhJobs).jobs! : []
  return jobs
    .filter(j => FAILED_CONCLUSIONS.has(String(j.conclusion)))
    .map(j => ({
      jobName: String(j.name),
      failedSteps: (Array.isArray(j.steps) ? j.steps : [])
        .filter(s => FAILED_CONCLUSIONS.has(String(s.conclusion)))
        .map(s => String(s.name)),
    }))
}

/**
 * Which test files a failed run's test jobs failed, or why the run is not a test-only failure. Every failed job
 * (bar the aggregator) must have failed only in test steps, and each one's run-fast-tests summary must name exactly
 * as many distinct failed files as its FAIL verdict lines (K >= 1): a non-test step, a step that never printed the
 * fast-test summary (a bare `node --test` step, a step killed by its job timeout) or a file-less failure
 * (quarantine / orphan / drift check) is never test-only. Pure.
 */
function testOnlyFailurePlan({
  jobsJson,
  logText,
}: {
  jobsJson: unknown
  logText: string
}): TestOnlyPlan {
  const msgsByJob = new Map<string, string[]>()
  for (const line of String(logText).split('\n')) {
    if (!line.trim()) continue
    const { job, msg } = splitLogLine(line)
    msgsByJob.set(job, [...(msgsByJob.get(job) ?? []), msg])
  }
  const files = new Set<string>()
  const attested = new Map<string, string>() // job -> its one attested toolchain (JSON), or why none
  let testJobs = 0
  for (const job of failedJobsOf(jobsJson)) {
    const steps = job.failedSteps.filter(s => !AGGREGATOR_STEP_RE.test(s))
    if (job.failedSteps.length > 0 && steps.length === 0) continue
    if (steps.length === 0 || !steps.every(s => TEST_STEP_RE.test(s)))
      return { kind: 'not_test_only', reason: `non_test_job_failed:${job.jobName}` }
    const msgs = msgsByJob.get(job.jobName) ?? []
    const named = new Set(msgs.flatMap(m => gateFailFile(m) ?? []))
    const reported = msgs.reduce((n, m) => n + Number(GATE_SUMMARY_RE.exec(m)?.[1] ?? 0), 0)
    if (!msgs.some(m => GATE_SUMMARY_RE.test(m)) || reported === 0 || named.size !== reported)
      return { kind: 'not_test_only', reason: `failing_files_unparsed:${job.jobName}` }
    for (const f of named) files.add(f)
    const own = new Set(
      msgs.flatMap(m => parseToolchainAttestationLine(m) ?? []).map(t => JSON.stringify(t)),
    )
    attested.set(job.jobName, own.size === 1 ? [...own][0]! : '')
    testJobs += 1
  }
  if (testJobs === 0) return { kind: 'not_test_only', reason: 'no_failed_test_job' }
  return { kind: 'test_files', files: [...files].sort(), ci: ciEnvironment(attested) }
}

type TestOnlyPlan =
  | { kind: 'test_files'; files: string[]; ci: CiEnvironment }
  | { kind: 'not_test_only'; reason: string }

/** The one toolchain every failed test job attested in its own log, or why the CI environment is unknown. */
type CiEnvironment =
  | { kind: 'attested'; toolchain: RunnerToolchain }
  | { kind: 'unattested'; reason: string; jobs: string[] }

function ciEnvironment(attested: ReadonlyMap<string, string>): CiEnvironment {
  const missing = [...attested].filter(([, t]) => !t).map(([job]) => job)
  if (missing.length > 0)
    return { kind: 'unattested', reason: 'ci_job_environment_unattested', jobs: missing }
  const distinct = new Set(attested.values())
  if (distinct.size !== 1)
    return { kind: 'unattested', reason: 'ci_jobs_environments_differ', jobs: [...attested.keys()] }
  return { kind: 'attested', toolchain: JSON.parse([...distinct][0]!) as RunnerToolchain }
}

interface GateRunReport {
  ok?: unknown
  toolchain?: unknown
  files?: { file: string; tests: number; pass: number; ok: boolean }[]
  failedFiles?: { file: string }[]
}

export function parseGateReport(stdout: string): GateRunReport | null {
  try {
    const report: unknown = JSON.parse(stdout)
    return typeof report === 'object' && report !== null ? (report as GateRunReport) : null
  } catch {
    return null // an unparsed report is no verdict (the caller's `inconclusive`), never a pass
  }
}

/**
 * One merge-gate re-run (`run-fast-tests.sh --json`): conclusive 0 only for a positive, counted pass (exit 0, report
 * `ok`, no failed file, and every requested file ran >= 1 case with >= 1 passing); conclusive 1 when it exited
 * non-zero naming a requested file as failed. Anything else (unparsed report, a file not run, zero tests, a file-less
 * failure, timeout, spawn error, crash) is inconclusive. `toolchain` is the re-run's own attested environment.
 */
function gateRunVerdict(r: ExecResult, files: readonly string[], label: string) {
  const report = parseGateReport(r.stdout)
  const parse = (code: number): number | null => {
    if (report === null) return null
    if (code !== 0) return (report.failedFiles ?? []).some(f => files.includes(f.file)) ? 1 : null
    if (report.ok !== true || (report.failedFiles ?? []).length > 0) return null
    const ran = new Map((report.files ?? []).map(f => [f.file, f]))
    const counted = (f: string) => {
      const row = ran.get(f)
      return row?.ok === true && Number(row.tests) > 0 && Number(row.pass) > 0
    }
    return files.every(counted) ? 0 : null
  }
  return {
    ...execVerdict(r, label, verdictExitsReading([0, 1], parse)),
    toolchain: reportToolchain(report?.toolchain),
  }
}

/** A cached worker verdict a later tick may reuse: a reproduction, or a CI_ONLY proven in an attested environment. */
export function reusableWorkerVerdict(
  c: { verdict?: unknown; environment?: unknown } | null | undefined,
) {
  if (c?.verdict === 'reproduced') return true
  return (
    c?.verdict === 'ci_only' &&
    reportToolchain({ kind: 'attested', toolchain: c.environment }) !== null
  )
}

/**
 * Re-run a failed main run's failing test files on a worker exactly as the merge gate runs them, CI_ONLY_RERUNS
 * times, at the run's head: on this host in a scratch worktree detached at it (never the live checkout, which landings
 * fast-forward mid-rerun), or on a pool remote that `remote-exec` checks out at it (`placement`). A head commit this
 * repo lacks, or a failing file absent from it, is `unverifiable`. Verdicts: `ci_only` (every re-run is a positive,
 * counted pass of every file in the environment the failing CI jobs attested), `reproduced` (a re-run failed a file),
 * `inconclusive` (fault / zero-test / unparsed: no evidence), `not_test_only` / `unverifiable` (a non-test failure,
 * files this checkout cannot verify, or a CI or worker environment that is unattested or differs), or `unplaced` (no
 * executor; the caller retries next tick). Only `ci_only` is a proven green (ciLockVerdict); `unplaced` records
 * nothing; every other outcome is red.
 */
export function verifyCiOnlyFailure({
  exec,
  root,
  headSha,
  jobsJson,
  logText,
  maxFiles,
  placement,
}: {
  exec: Exec
  root: string
  headSha: string
  jobsJson: unknown
  logText: string
  maxFiles: number
  placement: HealPlacement
}) {
  const plan = testOnlyFailurePlan({ jobsJson, logText })
  if (plan.kind === 'not_test_only')
    return { verdict: 'not_test_only' as const, reason: plan.reason, files: [] as string[] }
  const { files } = plan
  const out = (verdict: CiOnlyVerdict, reason: string, extra: object = {}) => ({
    verdict,
    reason,
    files,
    ...extra,
  })
  if (files.length > maxFiles) return out('unverifiable', 'too_many_failed_files')
  // An unknown CI environment can never be matched: no re-run can prove CI-only.
  if (plan.ci.kind !== 'attested')
    return out('unverifiable', plan.ci.reason, { ciJobs: plan.ci.jobs })
  const environment = plan.ci.toolchain
  if (placement.kind === 'unplaced') return out('unplaced', UNPLACED, { detail: placement.reason })
  const ready = runHeadReady(exec, root, headSha, files)
  if (ready.verdict !== 'ok') return out(ready.verdict, ready.reason, ready.extra)
  const rerun = (cwd: string) =>
    withHealRunner({ exec, root, headSha, placement }, run =>
      rerunAtRunHead(run, cwd, files, out, environment, headSha, PREFER_MISE_NODE[placement.kind]),
    )
  if (placement.kind === 'remote') return rerun(root) // remote-exec checks out headSha on the node
  const git = (cwd: string, args: string[]) => ({ code: exec('git', ['-C', cwd, ...args]).code })
  const pinned = withScratchWorktree(
    { repoRoot: root, sha: headSha, env: process.env, git, prefix: 'ci-heal-ci-only-' },
    rerun,
  )
  if ('failed' in pinned)
    return out('inconclusive', 'local_verify_infra_fault', { fault: 'worktree_add', headSha })
  return pinned
}

/** `headSha` must name a commit this repo has: anything else is unverifiable (fail closed), a git fault inconclusive. */
function runHeadCommit(exec: Exec, root: string, headSha: string): { verdict: 'ok' } | Refusal {
  if (!/^[0-9a-f]{7,40}$/.test(String(headSha)))
    return { verdict: 'unverifiable', reason: 'local_checkout_lacks_run_head', extra: {} }
  const probe = exec('git', ['-C', root, 'cat-file', '-e', `${headSha}^{commit}`])
  const verdict = execVerdict(probe, 'git cat-file', CAT_FILE_EXITS)
  if (verdict.kind === 'inconclusive')
    return { verdict: 'inconclusive', reason: 'local_verify_infra_fault', extra: verdict }
  if (verdict.value !== 0)
    return { verdict: 'unverifiable', reason: 'local_checkout_lacks_run_head', extra: {} }
  return { verdict: 'ok' }
}

const commitHasFile = (exec: Exec, root: string, sha: string, file: string) =>
  exec('git', ['-C', root, 'cat-file', '-e', `${sha}:${file}`]).code === 0

type CiOnlyVerdict = 'ci_only' | 'inconclusive' | 'reproduced' | 'unplaced' | 'unverifiable'

/**
 * Whether a failed main CI run is red. GitHub red never takes main-red.lock (only our own gates lock main): `lock`
 * means the red verdict ci-auto-heal ledgers as ONE `ci_red_no_lock` row and heals. Fail closed: only a positive
 * worker proof at the run head makes it a no-lock green (`local_green`: every timed-out file passed locally;
 * `ci_only`: every failing file passed CI_ONLY_RERUNS merge-gate re-runs in the attested CI environment). A
 * reproduction, a non-test failure and every no-evidence outcome (`inconclusive`, `unverifiable`, no re-run at all)
 * are red: a test-only CI failure can be a real main regression the merge gate never ran (FAST_IMPACT_P0 batches gate
 * only their reverse-import closure). `status` is the run's recorded `classification.status`.
 */
export type CiLockVerdict =
  | {
      readonly kind: 'lock'
      readonly reason: string
      readonly status: 'RED' | 'LOCAL_RED_CI_TIMEOUT'
    }
  | {
      readonly kind: 'no_lock_green'
      readonly files: readonly string[]
      readonly verify: 'local_green' | 'ci_only'
      readonly status: 'LOCAL_GREEN_CI_TIMEOUT' | 'CI_ONLY'
    }

/** `verdict`: the worker re-run's verdict at the run head (local timeout re-run or CI_ONLY re-runs), null if none ran. */
export function ciLockVerdict({
  jobsJson,
  logText,
  verdict,
}: {
  jobsJson: unknown
  logText: string
  verdict: LocalVerdict | CiOnlyVerdict | 'not_test_only' | null
}): CiLockVerdict {
  const plan = testOnlyFailurePlan({ jobsJson, logText })
  const files = plan.kind === 'test_files' ? plan.files : []
  if (verdict === 'local_green')
    return { kind: 'no_lock_green', files, verify: verdict, status: 'LOCAL_GREEN_CI_TIMEOUT' }
  if (verdict === 'ci_only')
    return { kind: 'no_lock_green', files, verify: verdict, status: 'CI_ONLY' }
  const status = verdict === 'local_fail' ? 'LOCAL_RED_CI_TIMEOUT' : 'RED'
  if (verdict === 'local_fail' || verdict === 'reproduced')
    return { kind: 'lock', reason: `reproduced_on_worker:${verdict}`, status }
  if (plan.kind === 'not_test_only') return { kind: 'lock', reason: plan.reason, status }
  return { kind: 'lock', reason: `unproven_test_only:${verdict ?? 'not_run'}`, status }
}

/**
 * The CI_ONLY_RERUNS merge-gate re-runs through `run`, in `worktree` (a detached checkout of the run head `localHead`),
 * each on the pinned node (`nodeSelector`: the PREFER_MISE_NODE of the placement).
 */
function rerunAtRunHead<R>(
  run: TestRun,
  worktree: string,
  files: string[],
  out: (verdict: CiOnlyVerdict, reason: string, extra?: object) => R,
  environment: RunnerToolchain,
  localHead: string,
  nodeSelector: string,
): R {
  const argv = onPinnedNode(
    [...GATE_RUNNER, '--json', ...files.flatMap(f => ['--file', f])],
    nodeSelector,
  )
  const reruns = []
  for (let n = 1; n <= CI_ONLY_RERUNS; n += 1) {
    const t0 = Date.now()
    const r = run(argv, worktree, CI_ONLY_RERUN_TIMEOUT_MS)
    if ('unplaced' in r) return out('unplaced', UNPLACED, { localHead, reruns, detail: r.unplaced })
    const verdict = gateRunVerdict(r, files, `merge-gate re-run ${n}/${CI_ONLY_RERUNS}`)
    reruns.push({ n, code: r.code, ms: Date.now() - t0, ...verdict })
    if (verdict.kind === 'inconclusive')
      return out('inconclusive', 'worker_rerun_named_no_verdict', { localHead, reruns })
    if (verdict.value !== 0)
      return out('reproduced', 'failed_file_fails_on_worker', { localHead, reruns })
    const env = { localHead, reruns, ciEnvironment: environment }
    if (verdict.toolchain === null) return out('unverifiable', 'worker_environment_unattested', env)
    const mismatch = toolchainMismatch(environment, verdict.toolchain)
    if (mismatch.length > 0)
      return out('unverifiable', 'worker_environment_differs_from_ci', { ...env, mismatch })
  }
  return out('ci_only', 'all_failed_files_pass_on_worker', { localHead, reruns, environment })
}

// ---------------------------------------------------------------------------------------------
// Placement: heal verification never runs on a host whose `local` node the pool registry disabled.
// ---------------------------------------------------------------------------------------------

/** `verdict: 'unplaced'` reason: no executor took the verification (the caller writes nothing, retries next tick). */
const UNPLACED = 'heal_verify_unplaced'
/** pool-profiles job kind a remote verification is billed as (a scoped merge-gate re-run). */
const HEAL_VERIFY_JOB_KIND = 'merge-gate'
/** The remote command's result line: `<marker> <nonce> rc=<n> stdout=<base64>`, printed after the command exits. */
const HEAL_VERIFY_RESULT_MARKER = 'KOVO_HEAL_VERIFY_RESULT'
/** The verifying checkout's scheduler (pick / remote-exec / release). */
const POOL_SCHEDULER = fileURLToPath(new URL('../pool-scheduler.mjs', import.meta.url))

/**
 * Where heal verification runs its test commands. `local`: this host (pool off, or the registry enables
 * `local`). `remote`: a pool node picked off `local` (`pick --exclude-node local`), each command run there at the run
 * head through `pool-scheduler.mjs remote-exec`; `transportTimeoutMs` bounds the bundle-ship / ssh round trip on top
 * of the command's own budget, and `env` is the scheduler env whose lease ledger holds the pick's lease.
 * `unplaced`: nothing may run it. With `local` disabled there is never a local fallback.
 */
export type HealPlacement =
  | { readonly kind: 'local' }
  | {
      readonly kind: 'remote'
      readonly transportTimeoutMs: number
      readonly env: Record<string, string | undefined>
    }
  | { readonly kind: 'unplaced'; readonly reason: string }
type Placed = Exclude<HealPlacement, { kind: 'unplaced' }>

/**
 * The pool registry alone decides (post-job-remote-offload `isLocalNodeDisabled`; `KOVO_POOL_OFF=1` keeps this
 * host). Under the `node --test` runner only an explicit KOVO_COMPUTE_POOL decides, so a test never reads the
 * operator's registry. A malformed registry is `unplaced`: fail closed, never a guessed local run.
 */
export function healVerifyPlacement(
  env: Record<string, string | undefined>,
  transportTimeoutMs: number,
): HealPlacement {
  if (underTestRunner() && !env.KOVO_COMPUTE_POOL?.trim()) return { kind: 'local' }
  try {
    const remote = isLocalNodeDisabled(undefined, env)
    return remote ? { kind: 'remote', transportTimeoutMs, env } : { kind: 'local' }
  } catch (err) {
    return { kind: 'unplaced', reason: `pool registry unreadable: ${(err as Error).message}` }
  }
}

/** One test command at the run head -> its exec observation, or `unplaced` (no pool remote could run it). */
type TestRun = (
  argv: readonly string[],
  cwd: string,
  budgetMs: number,
) => ExecResult | { readonly unplaced: string }
interface HealNode {
  readonly node: string
  readonly host: string
  readonly leaseId: string | null
}
interface RunCtx {
  readonly exec: Exec
  readonly root: string
  readonly headSha: string
  readonly placement: Placed
}

/**
 * Run `fn` with the placement's test runner. Remote: one node is picked up front (every caller runs >= 1 command) and
 * every command reuses it; the pick's lease is held across all of them (pool-lease-hold `blocking_steps`: renewed to
 * each command's budget + transport before it runs, so up to three 15-min re-runs never outlive the 5-min
 * `merge-gate` TTL), released when `fn` returns, and the result records where it ran (`ranOn`).
 */
export function withHealRunner<R extends object>(ctx: RunCtx, fn: (run: TestRun) => R): R {
  const { exec, root, placement } = ctx
  if (placement.kind === 'local') {
    const opts = (cwd: string, timeout: number) => ({ cwd, timeout, maxBuffer: 32 * 1024 * 1024 })
    return fn((argv, cwd, budgetMs) => exec(argv[0]!, argv.slice(1), opts(cwd, budgetMs)))
  }
  const transport = placement.transportTimeoutMs
  const node = pickHealNode(exec, root, transport)
  if ('unplaced' in node) return fn(() => ({ unplaced: node.unplaced }))
  let leaseReleased = true
  const hold: PoolLeaseHold = {
    leaseId: node.leaseId,
    jobKind: HEAL_VERIFY_JOB_KIND,
    env: placement.env,
    now: Date.now,
    tag: 'CI_HEAL_VERIFY',
    say: line => void process.stderr.write(`${line}\n`),
    release: () => (leaseReleased = releaseHealNode(exec, root, node, transport)),
  }
  const result = holdLeaseForWork(hold, {
    kind: 'blocking_steps',
    run: step =>
      fn((argv, _cwd, budgetMs) =>
        step(budgetMs + transport, () => remoteRun(ctx, transport, node, argv, budgetMs)),
      ),
  })
  return { ...result, ranOn: { node: node.node, host: node.host, leaseReleased } }
}

/** The scheduler's last stdout line as a JSON object, or null (an unparsed answer is no placement / no result). */
function lastJsonObject(stdout: unknown): Record<string, unknown> | null {
  const last =
    String(stdout ?? '')
      .trim()
      .split('\n')
      .at(-1) ?? ''
  if (!last.startsWith('{')) return null
  try {
    const v: unknown = JSON.parse(last)
    return v !== null && typeof v === 'object' && !Array.isArray(v)
      ? (v as Record<string, unknown>)
      : null
  } catch {
    return null // fail closed: the caller reports `unplaced` / a transport fault, never a verdict
  }
}

/** A lease-recording remote-only pick (`pool-scheduler.mjs pick --exclude-node local`). */
function pickHealNode(exec: Exec, root: string, timeout: number): HealNode | { unplaced: string } {
  const pid = String(process.pid)
  const args = [
    'pick',
    '--job',
    HEAL_VERIFY_JOB_KIND,
    '--exclude-node',
    'local',
    '--lease-pid',
    pid,
  ]
  const r = exec(process.execPath, [POOL_SCHEDULER, ...args, '--json'], {
    cwd: root,
    timeout,
    maxBuffer: 32 * 1024 * 1024,
  })
  const d = lastJsonObject(r.stdout)
  if (d?.action !== 'place' || typeof d.node !== 'string' || d.node === 'local') {
    const why = typeof d?.reason === 'string' ? d.reason : `no placement decision (exit ${r.code})`
    return { unplaced: `pick: ${why}` }
  }
  const host = typeof d.host === 'string' ? d.host : d.node
  return { node: d.node, host, leaseId: typeof d.leaseId === 'string' ? d.leaseId : null }
}

/** Release the pick's lease; false when the release failed (the lease then expires by its TTL). */
function releaseHealNode(exec: Exec, root: string, node: HealNode, timeout: number): boolean {
  if (node.leaseId === null) return true
  const args = [POOL_SCHEDULER, 'release', '--lease-id', node.leaseId, '--json']
  const r = exec(process.execPath, args, { cwd: root, timeout, maxBuffer: 32 * 1024 * 1024 })
  return lastJsonObject(r.stdout)?.released === true
}

/**
 * The node-side command: `argv` under coreutils `timeout` at `budgetMs` (124 = the budget expired, as a local
 * wall-clock kill), stdin closed, its stdout captured, then ONE result line carrying the exit status and the
 * base64 stdout. `remote-exec --json` sends the node's whole output to the scheduler's stderr, so the frame keeps
 * the command's stdout (a JSON report) apart from its stderr; the nonce ties the line to this call.
 */
function remoteTestCommand(argv: readonly string[], budgetMs: number, nonce: string): string {
  const sec = Math.max(1, Math.ceil(budgetMs / 1000))
  return [
    'o="$(mktemp)" || exit 0',
    `timeout -k 1 ${sec} ${argv.map(shellQuote).join(' ')} </dev/null >"$o"`,
    'rc=$?',
    `printf '%s %s rc=%s stdout=' ${HEAL_VERIFY_RESULT_MARKER} ${nonce} "$rc"`,
    'base64 -w0 "$o"',
    "printf '\\n'",
    'rm -f "$o"',
    'exit 0',
  ].join('; ')
}

/**
 * One test command on `node` at the run head. The result line is the command's own observation (`shellExit` of its
 * status); no line is a transport fault (`spawn_error`: inconclusive, never a verdict), unless the scheduler reports
 * the node unreachable before anything ran (`fallbackLocal`), which is `unplaced`.
 */
function remoteRun(
  { exec, root, headSha }: RunCtx,
  transportTimeoutMs: number,
  node: HealNode,
  argv: readonly string[],
  budgetMs: number,
): ExecResult | { unplaced: string } {
  const nonce = randomBytes(8).toString('hex')
  const job = ['--job-name', `ci-heal-verify-${headSha.slice(0, 12)}`]
  const args = [POOL_SCHEDULER, 'remote-exec', '--host', node.host, '--node-name', node.node]
  args.push('--repo', root, '--base-ref', headSha, ...job, '--job-kind', HEAL_VERIFY_JOB_KIND)
  args.push('--cmd', remoteTestCommand(argv, budgetMs, nonce), '--json')
  const r = exec(process.execPath, args, {
    cwd: root,
    timeout: budgetMs + transportTimeoutMs,
    maxBuffer: 64 * 1024 * 1024, // the base64 frame of a 32 MiB stdout + the node's stderr
  })
  const prefix = `${HEAL_VERIFY_RESULT_MARKER} ${nonce} `
  const line = String(r.stderr ?? '')
    .split('\n')
    .filter(l => l.startsWith(prefix))
    .at(-1)
  const m =
    line === undefined
      ? null
      : /^rc=(\d+) stdout=([A-Za-z0-9+/=]*)$/.exec(line.slice(prefix.length))
  if (m) {
    const rc = Number(m[1])
    return {
      code: rc,
      stdout: Buffer.from(m[2]!, 'base64').toString('utf8'),
      childExit: shellExit(rc),
    }
  }
  const res = lastJsonObject(r.stdout)
  if (res?.fallbackLocal === true)
    return { unplaced: `remote ${node.host} unreachable: ${String(res.reason ?? 'unknown')}` }
  const why = String(res?.reason ?? res?.error ?? `scheduler exit ${r.code}`)
  const message = `remote-exec @${node.host} returned no result line (${why})`
  return { code: 1, stdout: '', childExit: { kind: 'spawn_error', message } }
}
