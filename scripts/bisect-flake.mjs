#!/usr/bin/env node
/**
 * bisect-flake.mjs — deterministic `$0` flaky-test reproducer + first-bad-commit bisect driver.
 *
 *   node scripts/bisect-flake.mjs --test <path> [--runs 10] [--concurrency 2]
 *     [--good <ref>] [--bad HEAD] [--timeout-ms <ms>] [--worktree-root <dir>] [--json]
 *
 * 1. Measure: runs `node --test --test-reporter=tap <path>` N times (optionally `--concurrency`
 *    at a time to surface timing/load flakes) and records pass/fail counts, elapsed times, and
 *    the first failing error line.
 * 2. Bisect (only with `--good`): inside a temporary detached `git worktree` (the caller's
 *    checkout is never touched) it measures `--bad`; if the flake reproduces and `--good` stays
 *    clean, it binary-searches the first-parent ancestry path `good..bad` (git-bisect semantics:
 *    a commit is bad when >= 1 of N runs fails) to the first bad commit. The temp worktree is
 *    removed unconditionally in `finally` (and on SIGINT/SIGTERM, which also kill in-flight runs).
 *
 * Exit: 0 not reproduced, 1 reproduced, 2 usage/runtime error.
 */
import { spawn, execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync } from 'node:fs'
import { homedir } from 'node:os'
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'

/** Untracked dependency dirs symlinked into the temp worktree so imports resolve at any commit. */
const LINKED_DEP_DIRS = Object.freeze(['node_modules', 'worker/node_modules'])

/** In-flight test children, killed on SIGINT/SIGTERM so no orphan runs in a removed worktree. */
const activeChildren = new Set()

/**
 * First failing error line of one run: TAP `error:` line, else the first `not ok` line, else
 * the first non-empty stderr line, else the exit code / signal.
 */
export function extractFirstErrorLine({ stdout = '', stderr = '', exitCode, signal, timedOut }) {
  if (timedOut) return `timed out (killed with ${signal ?? 'SIGTERM'})`
  const lines = `${stdout}\n${stderr}`.split('\n')
  const tapError = lines.find(l => /^\s*error:\s/.test(l))
  if (tapError) return tapError.trim()
  const notOk = lines.find(l => /^\s*not ok\b/.test(l))
  if (notOk) return notOk.trim()
  const errLine = stderr.split('\n').find(l => l.trim() !== '')
  if (errLine) return errLine.trim()
  return signal ? `killed by ${signal}` : `exit code ${exitCode}`
}

/** Signals a run's whole process group; an already-exited group (ESRCH) is not an error. */
function killRunTree(child, signal) {
  try {
    process.kill(-child.pid, signal)
  } catch (err) {
    if (err?.code !== 'ESRCH') throw err
  }
}

/** Spawns one real `node --test` run. Strips NODE_TEST_CONTEXT so nested runners report TAP. */
export function spawnNodeTestRun({ testPath, cwd, timeoutMs }) {
  return new Promise((resolvePromise, reject) => {
    const env = { ...process.env }
    delete env.NODE_TEST_CONTEXT
    const started = performance.now()
    const child = spawn(process.execPath, ['--test', '--test-reporter=tap', testPath], {
      cwd,
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
      // Own process group: `node --test` runs files in grandchild processes, so kills target the group.
      detached: true,
    })
    activeChildren.add(child)
    let stdout = ''
    let stderr = ''
    let timedOut = false
    const timer =
      timeoutMs === undefined
        ? undefined
        : setTimeout(() => {
            timedOut = true
            killRunTree(child, 'SIGTERM')
          }, timeoutMs)
    child.stdout.setEncoding('utf8').on('data', d => (stdout += d))
    child.stderr.setEncoding('utf8').on('data', d => (stderr += d))
    child.on('error', err => {
      if (timer) clearTimeout(timer)
      activeChildren.delete(child)
      reject(err)
    })
    child.on('close', (exitCode, signal) => {
      if (timer) clearTimeout(timer)
      activeChildren.delete(child)
      const elapsedMs = performance.now() - started
      resolvePromise({ exitCode, signal, stdout, stderr, elapsedMs, timedOut })
    })
  })
}

function round1(n) {
  return Math.round(n * 10) / 10
}

/**
 * Runs `runOnce(index)` `runs` times with at most `concurrency` in flight. `runOnce` resolves to
 * `{ exitCode, signal, stdout, stderr, elapsedMs, timedOut }` (real default: `spawnNodeTestRun`).
 */
export async function measureFlakeRate({
  testPath,
  runs,
  concurrency = 1,
  cwd = process.cwd(),
  timeoutMs,
  runOnce = () => spawnNodeTestRun({ testPath, cwd, timeoutMs }),
}) {
  if (!Number.isInteger(runs) || runs < 1) throw new Error(`runs must be a positive integer`)
  if (!Number.isInteger(concurrency) || concurrency < 1) {
    throw new Error(`concurrency must be a positive integer`)
  }
  const results = new Array(runs)
  let next = 0
  const wallStart = performance.now()
  const worker = async () => {
    while (next < runs) {
      const index = next++
      const raw = await runOnce(index)
      const ok = raw.exitCode === 0 && !raw.timedOut
      results[index] = {
        index,
        ok,
        exitCode: raw.exitCode,
        elapsedMs: round1(raw.elapsedMs),
        errorLine: ok ? null : extractFirstErrorLine(raw),
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(concurrency, runs) }, worker))
  const failed = results.filter(r => !r.ok)
  const times = results.map(r => r.elapsedMs)
  const failures = failed.length
  return {
    test: testPath,
    runs,
    concurrency,
    passes: runs - failures,
    failures,
    rate: failures / runs,
    status: failures === 0 ? 'not_reproduced' : failures === runs ? 'always_fails' : 'flaky',
    firstErrorLine: failed[0]?.errorLine ?? null,
    failingRuns: failed.map(r => r.index),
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
export function buildBisectPlan({ good, bad, commits }) {
  if (commits.length === 0) {
    throw new Error(`no commits on the ancestry path ${good}..${bad}; is ${good} an ancestor?`)
  }
  if (commits[commits.length - 1] !== bad) {
    throw new Error(`ancestry path ${good}..${bad} does not end at ${bad}`)
  }
  return {
    good,
    bad,
    candidates: [...commits],
    maxSteps: Math.ceil(Math.log2(commits.length)),
  }
}

/**
 * Binary search for the first bad candidate. `plan.bad` is known bad and `plan.good` known good;
 * `probe(sha)` resolves to a measurement (`{ failures, runs, ... }`); bad means `failures > 0`.
 */
export async function bisectFirstBad({ plan, probe }) {
  const { candidates } = plan
  let lo = 0
  let hi = candidates.length - 1
  const steps = []
  while (lo < hi) {
    const mid = Math.floor((lo + hi) / 2)
    const sha = candidates[mid]
    const m = await probe(sha)
    const verdict = m.failures > 0 ? 'bad' : 'good'
    steps.push({ sha, verdict, failures: m.failures, runs: m.runs })
    if (verdict === 'bad') hi = mid
    else lo = mid + 1
  }
  return { firstBad: candidates[lo], steps }
}

function git(cwd, args) {
  return execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })
    .toString()
    .trim()
}

function createTempWorktree({ repoTop, sha, worktreeRoot }) {
  mkdirSync(worktreeRoot, { recursive: true })
  const dir = mkdtempSync(join(worktreeRoot, 'bisect-flake-'))
  try {
    git(repoTop, ['worktree', 'add', '--detach', '--quiet', dir, sha])
    for (const dep of LINKED_DEP_DIRS) {
      const src = join(repoTop, dep)
      const dest = join(dir, dep)
      if (existsSync(src) && existsSync(dirname(dest)) && !existsSync(dest)) {
        symlinkSync(src, dest, 'dir')
      }
    }
  } catch (err) {
    const cleanup = removeTempWorktree({ repoTop, dir })
    if (cleanup.error) err.message += ` (cleanup failed: ${cleanup.error})`
    throw err
  }
  return dir
}

/** Synchronous, unconditional removal; returns `{ removed, error }` (never throws). */
function removeTempWorktree({ repoTop, dir }) {
  const errors = []
  try {
    git(repoTop, ['worktree', 'remove', '--force', dir])
  } catch (err) {
    errors.push(`git worktree remove: ${String(err?.stderr ?? err?.message ?? err).trim()}`)
  }
  try {
    rmSync(dir, { recursive: true, force: true })
    git(repoTop, ['worktree', 'prune'])
  } catch (err) {
    errors.push(`rm/prune: ${String(err?.message ?? err).trim()}`)
  }
  const removed = !existsSync(dir)
  return { dir, removed, error: removed ? null : errors.join('; ') || 'directory still present' }
}

/**
 * Full CLI flow. Without `good`: measure in the caller's cwd. With `good`: measure `bad` in a
 * temp detached worktree, then (if reproduced and `good` is clean) bisect to the first bad commit.
 */
export async function runBisectFlake({
  testPath,
  runs,
  concurrency,
  good,
  bad = 'HEAD',
  timeoutMs,
  cwd = process.cwd(),
  worktreeRoot = join(homedir(), '.cache', 'kovo', 'bisect-flake'),
}) {
  if (good === undefined) {
    const m = await measureFlakeRate({ testPath, runs, concurrency, cwd, timeoutMs })
    return { ...m, ref: 'working-tree', sha: null, bisect: null, cleanup: null }
  }
  const repoTop = git(cwd, ['rev-parse', '--show-toplevel'])
  const absTest = isAbsolute(testPath) ? testPath : resolve(cwd, testPath)
  const testInRepo = join(
    relative(realpathSync(repoTop), realpathSync(dirname(absTest))),
    basename(absTest),
  )
  if (testInRepo.startsWith('..')) throw new Error(`--test ${testPath} is outside ${repoTop}`)
  const goodSha = git(repoTop, ['rev-parse', '--verify', `${good}^{commit}`])
  const badSha = git(repoTop, ['rev-parse', '--verify', `${bad}^{commit}`])

  const dir = createTempWorktree({ repoTop, sha: badSha, worktreeRoot })
  let cleanup = null
  const onSignal = signal => {
    for (const child of activeChildren) killRunTree(child, 'SIGKILL')
    const result = removeTempWorktree({ repoTop, dir })
    if (result.error) process.stderr.write(`[bisect-flake] cleanup failed: ${result.error}\n`)
    process.exit(signal === 'SIGINT' ? 130 : 143)
  }
  process.once('SIGINT', onSignal)
  process.once('SIGTERM', onSignal)
  const measureAt = async sha => {
    git(dir, ['checkout', '--detach', '--quiet', sha])
    if (!existsSync(join(dir, testInRepo))) {
      throw new Error(`test file ${testInRepo} does not exist at ${sha}`)
    }
    return measureFlakeRate({ testPath: testInRepo, runs, concurrency, cwd: dir, timeoutMs })
  }
  const bisectInWorktree = async () => {
    const badM = await measureAt(badSha)
    const base = { ...badM, ref: bad, sha: badSha }
    const bisectBase = { good, goodSha, bad, badSha }
    if (badM.failures === 0) {
      return { ...base, bisect: { ...bisectBase, status: 'bad_not_reproduced' } }
    }
    const goodM = await measureAt(goodSha)
    if (goodM.failures > 0) {
      const goodSummary = { failures: goodM.failures, runs: goodM.runs }
      return {
        ...base,
        bisect: { ...bisectBase, status: 'good_reproduces', goodRuns: goodSummary },
      }
    }
    const commits = git(repoTop, [
      'rev-list',
      '--reverse',
      '--first-parent',
      '--ancestry-path',
      `${goodSha}..${badSha}`,
    ])
      .split('\n')
      .filter(Boolean)
    const plan = buildBisectPlan({ good: goodSha, bad: badSha, commits })
    const { firstBad, steps } = await bisectFirstBad({ plan, probe: measureAt })
    const subject = git(repoTop, ['log', '-1', '--format=%s', firstBad])
    return {
      ...base,
      bisect: {
        ...bisectBase,
        status: 'found',
        firstBad,
        firstBadSubject: subject,
        candidates: plan.candidates.length,
        steps,
      },
    }
  }
  let report
  try {
    report = await bisectInWorktree()
  } finally {
    process.off('SIGINT', onSignal)
    process.off('SIGTERM', onSignal)
    cleanup = removeTempWorktree({ repoTop, dir })
    if (cleanup.error) process.stderr.write(`[bisect-flake] cleanup failed: ${cleanup.error}\n`)
  }
  return { ...report, cleanup }
}

/** Compact 5-line text report. */
export function formatReport(r) {
  const short = sha => (sha ? sha.slice(0, 12) : '-')
  const pct = `${(r.rate * 100).toFixed(1)}%`
  const b = r.bisect
  let bisectLine = 'bisect: not requested (pass --good <ref>)'
  if (b?.status === 'found') {
    bisectLine =
      `bisect: first bad ${short(b.firstBad)} "${b.firstBadSubject}" ` +
      `(${b.steps.length} steps over ${b.candidates} commits, good=${short(b.goodSha)})`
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
  ].join('\n')
}

const USAGE =
  'usage: node scripts/bisect-flake.mjs --test <path> [--runs 10] [--concurrency 1] ' +
  '[--good <ref>] [--bad HEAD] [--timeout-ms <ms>] [--worktree-root <dir>] [--json]\n'

function positiveInt(name, raw) {
  const n = Number(raw)
  if (!Number.isInteger(n) || n < 1) throw new Error(`--${name} must be a positive integer`)
  return n
}

export async function runCli(argv, { stdout = process.stdout, stderr = process.stderr } = {}) {
  let opts
  try {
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
    if (values.help) {
      stdout.write(USAGE)
      return 0
    }
    if (!values.test) throw new Error('--test <path> is required')
    opts = {
      testPath: values.test,
      runs: positiveInt('runs', values.runs),
      concurrency: positiveInt('concurrency', values.concurrency),
      good: values.good,
      bad: values.bad,
      timeoutMs:
        values['timeout-ms'] === undefined
          ? undefined
          : positiveInt('timeout-ms', values['timeout-ms']),
      json: values.json,
    }
    if (values['worktree-root']) opts.worktreeRoot = resolve(values['worktree-root'])
  } catch (err) {
    stderr.write(`[bisect-flake] ${err.message}\n${USAGE}`)
    return 2
  }
  try {
    const { json, ...rest } = opts
    const report = await runBisectFlake(rest)
    stdout.write(json ? `${JSON.stringify(report, null, 2)}\n` : `${formatReport(report)}\n`)
    return report.failures > 0 ? 1 : 0
  } catch (err) {
    const detail = err?.stderr ? `${err.message}\n${String(err.stderr).trim()}` : err?.message
    stderr.write(`[bisect-flake] error: ${detail ?? err}\n`)
    return 2
  }
}

function invokedDirectly() {
  if (!process.argv[1]) return false
  return realpathSync(resolve(process.argv[1])) === realpathSync(fileURLToPath(import.meta.url))
}

if (invokedDirectly()) process.exitCode = await runCli(process.argv.slice(2))
