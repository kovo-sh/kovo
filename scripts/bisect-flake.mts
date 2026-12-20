#!/usr/bin/env node
/**
 * bisect-flake.mts — deterministic `$0` flaky-test reproducer + first-bad-commit bisect driver.
 *
 *   node scripts/bisect-flake.mts --test <path> [--runs 10] [--concurrency 2]
 *     [--good <ref>] [--bad HEAD] [--timeout-ms <ms>] [--worktree-root <dir>] [--json]
 *
 * 1. Measure: runs `node --test --test-reporter=tap <path>` N times (optionally `--concurrency`
 *    at a time to surface timing/load flakes) and records pass/fail counts, elapsed times, and
 *    the first failing error line.
 * 2. Bisect (only with `--good`): inside a temporary detached `git worktree` (the caller's
 *    checkout is never touched) it measures `--bad`; if the flake reproduces and `--good` stays
 *    clean, it binary-searches the first-parent ancestry path `good..bad` (git-bisect semantics:
 *    a commit is bad when >= 1 of N runs fails) to the first bad commit.
 *
 * Every run is a `spawnDisposable` process group and the temp worktree removal is deferred on the
 * same `RunScope`, which is disposed in `finally` and on SIGINT/SIGTERM (LIFO: in-flight runs are
 * killed, then the worktree is removed).
 *
 * Exit: 0 not reproduced, 1 reproduced, 2 usage/runtime error, 75 inconclusive.
 */
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync } from 'node:fs'
import { homedir } from 'node:os'
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { RunScope, type TeardownHost } from '../src/server/core/fx/run-scope.ts'
import { spawnDisposable } from '../src/server/runtime/disposable-handles.ts'
import {
  INFRA_FAULT_EXIT,
  childVerdict,
  closeExit,
  conclusive,
  gateVerdict,
  type InfraVerdict,
  verdictExitsReading,
} from './lib/merge-infra-verdict.mts'

/** Untracked dependency dirs symlinked into the temp worktree so imports resolve at any commit. */
const LINKED_DEP_DIRS: readonly string[] = ['node_modules', 'worker/node_modules']

interface CompletedRun {
  exitCode: number | null
  signal: NodeJS.Signals | null
  stdout: string
  stderr: string
  elapsedMs: number
  timedOut: boolean
}

export type RawRun = CompletedRun | { spawnError: string; elapsedMs: number }
type RunFault = Extract<InfraVerdict<never>, { kind: 'inconclusive' }>

export type RunOnce = (index: number) => Promise<RawRun>

export type FlakeStatus = 'not_reproduced' | 'flaky' | 'always_fails' | 'inconclusive'

export interface FlakeMeasurement {
  test: string
  runs: number
  concurrency: number
  passes: number
  failures: number
  rate: number | null
  status: FlakeStatus
  firstErrorLine: string | null
  failingRuns: number[]
  inconclusiveRuns: Array<RunFault & { index: number }>
  elapsed: { wallMs: number; minMs: number; meanMs: number; maxMs: number }
}

export interface BisectPlan {
  good: string
  bad: string
  candidates: string[]
  maxSteps: number
}

export interface BisectStep {
  sha: string
  verdict: 'good' | 'bad'
  failures: number
  runs: number
}

interface BisectRefs {
  good: string
  goodSha: string
  bad: string
  badSha: string
}

export type BisectOutcome =
  | (BisectRefs & { status: 'bad_not_reproduced' })
  | (BisectRefs & { status: 'inconclusive'; sha: string; fault: RunFault })
  | (BisectRefs & { status: 'good_reproduces'; goodRuns: { failures: number; runs: number } })
  | (BisectRefs & {
      status: 'found'
      firstBad: string
      firstBadSubject: string
      candidates: number
      steps: BisectStep[]
    })

export interface WorktreeCleanup {
  dir: string
  removed: boolean
  error: string | null
}

export type FlakeReport = FlakeMeasurement & {
  ref: string
  sha: string | null
  bisect: BisectOutcome | null
  cleanup: WorktreeCleanup | null
}

/**
 * First failing error line of one run: TAP `error:` line, else the first `not ok` line, else
 * the first non-empty stderr line, else the exit code.
 */
export function extractFirstErrorLine(run: CompletedRun): string {
  const lines = `${run.stdout}\n${run.stderr}`.split('\n')
  const tapError = lines.find(l => /^\s*error:\s/.test(l))
  if (tapError) return tapError.trim()
  const notOk = lines.find(l => /^\s*not ok\b/.test(l))
  if (notOk) return notOk.trim()
  const errLine = run.stderr.split('\n').find(l => l.trim() !== '')
  if (errLine) return errLine.trim()
  return `exit code ${run.exitCode}`
}

/**
 * Real runner: each run is a `spawnDisposable` process group owned by `host` (`node --test` runs
 * files in grandchild processes). Strips NODE_TEST_CONTEXT so nested runners report TAP.
 */
export function nodeTestRunner(opts: {
  host: TeardownHost
  testPath: string
  cwd: string
  timeoutMs: number | null
}): RunOnce {
  const { host, testPath, cwd, timeoutMs } = opts
  return () =>
    new Promise<RawRun>((resolveRun, reject) => {
      const env = { ...process.env }
      delete env.NODE_TEST_CONTEXT
      const started = performance.now()
      const { child, killGroup } = spawnDisposable(
        host,
        process.execPath,
        ['--test', '--test-reporter=tap', testPath],
        { cwd, env, stdio: ['ignore', 'pipe', 'pipe'] },
      )
      let stdout = ''
      let stderr = ''
      let timedOut = false
      let killing: Promise<void> | undefined
      let killError: unknown = null
      const timer =
        timeoutMs === null
          ? null
          : setTimeout(() => {
              timedOut = true
              killing = killGroup('SIGTERM').catch((err: unknown) => {
                killError = err
              })
            }, timeoutMs)
      child.stdout?.setEncoding('utf8').on('data', (d: string) => (stdout += d))
      child.stderr?.setEncoding('utf8').on('data', (d: string) => (stderr += d))
      child.on('error', err => {
        if (timer) clearTimeout(timer)
        resolveRun({ spawnError: err.message, elapsedMs: performance.now() - started })
      })
      child.on('close', async (exitCode, signal) => {
        if (timer) clearTimeout(timer)
        await killing
        if (killError) return reject(killError)
        const elapsedMs = performance.now() - started
        resolveRun({ exitCode, signal, stdout, stderr, elapsedMs, timedOut })
      })
    })
}

function round1(n: number): number {
  return Math.round(n * 10) / 10
}

/** Runs `runOnce(index)` `runs` times with at most `concurrency` in flight. */
export async function measureFlakeRate(opts: {
  testPath: string
  runs: number
  concurrency: number
  runOnce: RunOnce
}): Promise<FlakeMeasurement> {
  const { testPath, runs, concurrency, runOnce } = opts
  if (!Number.isInteger(runs) || runs < 1) throw new Error(`runs must be a positive integer`)
  if (!Number.isInteger(concurrency) || concurrency < 1) {
    throw new Error(`concurrency must be a positive integer`)
  }
  type Result = { verdict: InfraVerdict<{ errorLine: string | null }>; elapsedMs: number }
  const results: Result[] = []
  let next = 0
  const wallStart = performance.now()
  const worker = async (): Promise<void> => {
    while (next < runs) {
      const index = next++
      const raw = await runOnce(index)
      const exit =
        'spawnError' in raw
          ? { kind: 'spawn_error' as const, message: raw.spawnError }
          : closeExit(raw.exitCode, raw.signal, raw.timedOut ? 'process group killed' : '')
      const label = `${testPath} run ${index + 1}`
      const verdict =
        exit.kind === 'exited' && 'exitCode' in raw
          ? gateVerdict(
              exit.code,
              label,
              // `node --test`: 0 pass, 1 fail; any other exit names no verdict (an inconclusive run).
              verdictExitsReading([0, 1], code => ({
                errorLine: code === 0 ? null : extractFirstErrorLine(raw),
              })),
            )
          : childVerdict<never>(exit, label, () => null)
      results[index] = { verdict, elapsedMs: round1(raw.elapsedMs) }
    }
  }
  await Promise.all(Array.from({ length: Math.min(concurrency, runs) }, worker))
  const failed: Array<{ index: number; errorLine: string }> = []
  const inconclusiveRuns: FlakeMeasurement['inconclusiveRuns'] = []
  for (const [index, { verdict }] of results.entries()) {
    if (verdict.kind === 'inconclusive') inconclusiveRuns.push({ index, ...verdict })
    else if (verdict.value.errorLine !== null)
      failed.push({ index, errorLine: verdict.value.errorLine })
  }
  const times = results.map(r => r.elapsedMs)
  const failures = failed.length
  const complete = inconclusiveRuns.length === 0
  return {
    test: testPath,
    runs,
    concurrency,
    passes: runs - failures - inconclusiveRuns.length,
    failures,
    rate: complete ? failures / runs : null,
    status: !complete
      ? 'inconclusive'
      : failures === 0
        ? 'not_reproduced'
        : failures === runs
          ? 'always_fails'
          : 'flaky',
    firstErrorLine: failed[0]?.errorLine ?? null,
    failingRuns: failed.map(r => r.index),
    inconclusiveRuns,
    elapsed: {
      wallMs: round1(performance.now() - wallStart),
      minMs: Math.min(...times),
      meanMs: round1(times.reduce((a, b) => a + b, 0) / runs),
      maxMs: Math.max(...times),
    },
  }
}

/**
 * Bisect plan over `commits` = first-parent ancestry path after `good` up to and including `bad`
 * (oldest first, i.e. `git rev-list --reverse --first-parent --ancestry-path good..bad`).
 */
export function buildBisectPlan(opts: {
  good: string
  bad: string
  commits: readonly string[]
}): BisectPlan {
  const { good, bad, commits } = opts
  if (commits.length === 0) {
    throw new Error(`no commits on the ancestry path ${good}..${bad}; is ${good} an ancestor?`)
  }
  if (commits[commits.length - 1] !== bad) {
    throw new Error(`ancestry path ${good}..${bad} does not end at ${bad}`)
  }
  return { good, bad, candidates: [...commits], maxSteps: Math.ceil(Math.log2(commits.length)) }
}

/**
 * Binary search for the first bad candidate. `plan.bad` is known bad and `plan.good` known good;
 * `probe(sha)` resolves to a measurement; bad means `failures > 0`.
 */
export async function bisectFirstBad(opts: {
  plan: BisectPlan
  probe: (sha: string) => Promise<InfraVerdict<{ failures: number; runs: number }>>
}): Promise<
  | { kind: 'conclusive'; firstBad: string; steps: BisectStep[] }
  | { kind: 'inconclusive'; sha: string; fault: RunFault }
> {
  const { candidates } = opts.plan
  let lo = 0
  let hi = candidates.length - 1
  const steps: BisectStep[] = []
  while (lo < hi) {
    const mid = Math.floor((lo + hi) / 2)
    const sha = candidates[mid]!
    const sample = await opts.probe(sha)
    if (sample.kind === 'inconclusive') return { kind: 'inconclusive', sha, fault: sample }
    const m = sample.value
    const verdict = m.failures > 0 ? 'bad' : 'good'
    steps.push({ sha, verdict, failures: m.failures, runs: m.runs })
    if (verdict === 'bad') hi = mid
    else lo = mid + 1
  }
  return { kind: 'conclusive', firstBad: candidates[lo]!, steps }
}

function git(cwd: string, args: readonly string[]): string {
  return execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })
    .toString()
    .trim()
}

function errText(err: unknown): string {
  const e = err as { stderr?: unknown; message?: unknown }
  return String(e?.stderr || e?.message || err).trim()
}

/** Synchronous, unconditional removal; reports instead of throwing. */
function removeTempWorktree(repoTop: string, dir: string): WorktreeCleanup {
  const errors: string[] = []
  try {
    git(repoTop, ['worktree', 'remove', '--force', dir])
  } catch (err) {
    errors.push(`git worktree remove: ${errText(err)}`)
  }
  try {
    rmSync(dir, { recursive: true, force: true })
    git(repoTop, ['worktree', 'prune'])
  } catch (err) {
    errors.push(`rm/prune: ${errText(err)}`)
  }
  const removed = !existsSync(dir)
  return { dir, removed, error: removed ? null : errors.join('; ') || 'directory still present' }
}

/**
 * Creates a detached worktree at `sha` and defers its removal on `scope` (registered before any
 * run, so LIFO disposal kills runs first). `onCleanup` receives the removal result.
 */
function createTempWorktree(opts: {
  scope: RunScope
  repoTop: string
  sha: string
  worktreeRoot: string
  onCleanup: (c: WorktreeCleanup) => void
}): string {
  const { scope, repoTop, sha, worktreeRoot, onCleanup } = opts
  mkdirSync(worktreeRoot, { recursive: true })
  const dir = mkdtempSync(join(worktreeRoot, 'bisect-flake-'))
  scope.defer(() => {
    const cleanup = removeTempWorktree(repoTop, dir)
    if (cleanup.error) process.stderr.write(`[bisect-flake] cleanup failed: ${cleanup.error}\n`)
    onCleanup(cleanup)
  })
  git(repoTop, ['worktree', 'add', '--detach', '--quiet', dir, sha])
  for (const dep of LINKED_DEP_DIRS) {
    const src = join(repoTop, dep)
    const dest = join(dir, dep)
    if (existsSync(src) && existsSync(dirname(dest)) && !existsSync(dest)) {
      symlinkSync(src, dest, 'dir')
    }
  }
  return dir
}

export interface BisectFlakeOptions {
  testPath: string
  runs: number
  concurrency: number
  good: string | null
  bad: string
  timeoutMs: number | null
  cwd: string
  worktreeRoot: string
}

/** Disposes `scope` on SIGINT/SIGTERM (killing runs + removing the worktree), then exits. */
function disposeOnSignal(scope: RunScope): () => void {
  const onSignal = (signal: NodeJS.Signals): void => {
    const code = signal === 'SIGINT' ? 130 : 143
    scope.dispose().then(
      () => process.exit(code),
      (err: unknown) => {
        process.stderr.write(`[bisect-flake] teardown failed: ${errText(err)}\n`)
        process.exit(code)
      },
    )
  }
  process.once('SIGINT', onSignal)
  process.once('SIGTERM', onSignal)
  return () => {
    process.off('SIGINT', onSignal)
    process.off('SIGTERM', onSignal)
  }
}

/**
 * Without `good`: measure in `cwd`. With `good`: measure `bad` in a temp detached worktree, then
 * (if reproduced and `good` is clean) bisect to the first bad commit.
 */
export async function runBisectFlake(o: BisectFlakeOptions): Promise<FlakeReport> {
  const scope = new RunScope()
  const releaseSignals = disposeOnSignal(scope)
  let cleanup: WorktreeCleanup | null = null
  let report: Omit<FlakeReport, 'cleanup'>
  try {
    const measureIn = (cwd: string, testPath: string): Promise<FlakeMeasurement> => {
      const runOnce = nodeTestRunner({ host: scope, testPath, cwd, timeoutMs: o.timeoutMs })
      return measureFlakeRate({ testPath, runs: o.runs, concurrency: o.concurrency, runOnce })
    }
    if (o.good === null) {
      const m = await measureIn(o.cwd, o.testPath)
      report = { ...m, ref: 'working-tree', sha: null, bisect: null }
    } else {
      report = await bisectInWorktree(o, o.good, scope, measureIn, c => (cleanup = c))
    }
  } finally {
    releaseSignals()
    await scope.dispose()
  }
  return { ...report, cleanup }
}

async function bisectInWorktree(
  o: BisectFlakeOptions,
  good: string,
  scope: RunScope,
  measureIn: (cwd: string, testPath: string) => Promise<FlakeMeasurement>,
  onCleanup: (c: WorktreeCleanup) => void,
): Promise<Omit<FlakeReport, 'cleanup'>> {
  const repoTop = git(o.cwd, ['rev-parse', '--show-toplevel'])
  const absTest = isAbsolute(o.testPath) ? o.testPath : resolve(o.cwd, o.testPath)
  const testInRepo = join(
    relative(realpathSync(repoTop), realpathSync(dirname(absTest))),
    basename(absTest),
  )
  if (testInRepo.startsWith('..')) throw new Error(`--test ${o.testPath} is outside ${repoTop}`)
  const goodSha = git(repoTop, ['rev-parse', '--verify', `${good}^{commit}`])
  const badSha = git(repoTop, ['rev-parse', '--verify', `${o.bad}^{commit}`])
  const { worktreeRoot } = o
  const dir = createTempWorktree({ scope, repoTop, sha: badSha, worktreeRoot, onCleanup })
  const measureAt = async (sha: string): Promise<FlakeMeasurement> => {
    git(dir, ['checkout', '--detach', '--quiet', sha])
    if (!existsSync(join(dir, testInRepo))) {
      throw new Error(`test file ${testInRepo} does not exist at ${sha}`)
    }
    return measureIn(dir, testInRepo)
  }
  const badM = await measureAt(badSha)
  const base = { ...badM, ref: o.bad, sha: badSha }
  const refs: BisectRefs = { good, goodSha, bad: o.bad, badSha }
  const incomplete = (sha: string, fault: RunFault): Omit<FlakeReport, 'cleanup'> => ({
    ...base,
    bisect: { ...refs, status: 'inconclusive', sha, fault },
  })
  if (badM.inconclusiveRuns[0]) return incomplete(badSha, badM.inconclusiveRuns[0])
  if (badM.failures === 0) return { ...base, bisect: { ...refs, status: 'bad_not_reproduced' } }
  const goodM = await measureAt(goodSha)
  if (goodM.inconclusiveRuns[0]) return incomplete(goodSha, goodM.inconclusiveRuns[0])
  if (goodM.failures > 0) {
    const goodRuns = { failures: goodM.failures, runs: goodM.runs }
    return { ...base, bisect: { ...refs, status: 'good_reproduces', goodRuns } }
  }
  const revList = ['rev-list', '--reverse', '--first-parent', '--ancestry-path']
  const commits = git(repoTop, [...revList, `${goodSha}..${badSha}`])
    .split('\n')
    .filter(Boolean)
  const plan = buildBisectPlan({ good: goodSha, bad: badSha, commits })
  const result = await bisectFirstBad({
    plan,
    probe: async sha => {
      const measurement = await measureAt(sha)
      return measurement.inconclusiveRuns[0] ?? conclusive(measurement)
    },
  })
  if (result.kind === 'inconclusive') return incomplete(result.sha, result.fault)
  const { firstBad, steps } = result
  const firstBadSubject = git(repoTop, ['log', '-1', '--format=%s', firstBad])
  const found = { status: 'found' as const, firstBad, firstBadSubject, steps }
  return { ...base, bisect: { ...refs, ...found, candidates: plan.candidates.length } }
}

/** Compact 5-line text report. */
export function formatReport(r: FlakeReport): string {
  const short = (sha: string | null): string => (sha ? sha.slice(0, 12) : '-')
  const pct = r.rate === null ? 'n/a' : `${(r.rate * 100).toFixed(1)}%`
  const b = r.bisect
  let bisectLine = 'bisect: not requested (pass --good <ref>)'
  if (b?.status === 'found') {
    bisectLine =
      `bisect: first bad ${short(b.firstBad)} "${b.firstBadSubject}" ` +
      `(${b.steps.length} steps over ${b.candidates} commits, good=${short(b.goodSha)})`
  } else if (b?.status === 'inconclusive') {
    bisectLine = `bisect: inconclusive at ${short(b.sha)} — ${b.fault.detail}`
  } else if (b?.status === 'bad_not_reproduced') {
    bisectLine = `bisect: skipped — ${b.bad} did not reproduce in ${r.runs} runs`
  } else if (b?.status === 'good_reproduces') {
    bisectLine =
      `bisect: skipped — good ${b.good} also fails ` +
      `(${b.goodRuns.failures}/${b.goodRuns.runs}); pick an older --good`
  }
  return [
    `bisect-flake: ${r.test} @ ${r.ref}${r.sha ? ` (${short(r.sha)})` : ''}`,
    `runs ${r.runs}  concurrency ${r.concurrency}  failures ${r.failures}  rate ${pct}  ` +
      `status ${r.status}`,
    `elapsed min ${r.elapsed.minMs}ms  mean ${r.elapsed.meanMs}ms  max ${r.elapsed.maxMs}ms  ` +
      `wall ${r.elapsed.wallMs}ms`,
    `first error: ${r.firstErrorLine ?? '-'}`,
    bisectLine,
    ...r.inconclusiveRuns.map(run => `inconclusive: ${run.detail}`),
  ].join('\n')
}

const USAGE =
  'usage: node scripts/bisect-flake.mts --test <path> [--runs 10] [--concurrency 1] ' +
  '[--good <ref>] [--bad HEAD] [--timeout-ms <ms>] [--worktree-root <dir>] [--json]\n'

function positiveInt(name: string, raw: string): number {
  const n = Number(raw)
  if (!Number.isInteger(n) || n < 1) throw new Error(`--${name} must be a positive integer`)
  return n
}

function parseCli(argv: string[]): (BisectFlakeOptions & { json: boolean }) | 'help' {
  const { values } = parseArgs({
    args: argv,
    options: {
      test: { type: 'string' },
      runs: { type: 'string', default: '10' },
      concurrency: { type: 'string', default: '1' },
      good: { type: 'string' },
      bad: { type: 'string', default: 'HEAD' },
      'timeout-ms': { type: 'string' },
      'worktree-root': { type: 'string' },
      json: { type: 'boolean', default: false },
      help: { type: 'boolean', default: false },
    },
  })
  if (values.help) return 'help'
  if (!values.test) throw new Error('--test <path> is required')
  const timeout = values['timeout-ms']
  const root = values['worktree-root']
  return {
    testPath: values.test,
    runs: positiveInt('runs', values.runs),
    concurrency: positiveInt('concurrency', values.concurrency),
    good: values.good ?? null,
    bad: values.bad,
    timeoutMs: timeout === undefined ? null : positiveInt('timeout-ms', timeout),
    cwd: process.cwd(),
    worktreeRoot: root ? resolve(root) : join(homedir(), '.cache', 'kovo', 'bisect-flake'),
    json: values.json,
  }
}

export async function runCli(argv: string[]): Promise<number> {
  let parsed: ReturnType<typeof parseCli>
  try {
    parsed = parseCli(argv)
  } catch (err) {
    process.stderr.write(`[bisect-flake] ${errText(err)}\n${USAGE}`)
    return 2
  }
  if (parsed === 'help') {
    process.stdout.write(USAGE)
    return 0
  }
  const { json, ...opts } = parsed
  try {
    const report = await runBisectFlake(opts)
    process.stdout.write(
      json ? `${JSON.stringify(report, null, 2)}\n` : `${formatReport(report)}\n`,
    )
    if (report.status === 'inconclusive' || report.bisect?.status === 'inconclusive')
      return INFRA_FAULT_EXIT
    return report.failures > 0 ? 1 : 0
  } catch (err) {
    process.stderr.write(`[bisect-flake] error: ${errText(err)}\n`)
    return 2
  }
}

function invokedDirectly(): boolean {
  if (!process.argv[1]) return false
  return realpathSync(resolve(process.argv[1])) === realpathSync(fileURLToPath(import.meta.url))
}

if (invokedDirectly()) process.exitCode = await runCli(process.argv.slice(2))
