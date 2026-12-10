/**
 * Worker-side pre-enqueue fast check (zero LLM): before a green implement branch enters the shared merge
 * train, run an incremental `tsc --noEmit` and the directly touched `tests/*.test.ts` files inside the
 * worker's warm checkout, or run touched tests on the pulled-back remote tip. Job-done turns a failing
 * check into a `merge-failed` row in worker-gate FAILED_PHASES format, so `--auto-repair` can resume
 * the stream with the exact failure tail.
 *
 * The merge train still runs the authoritative worker-gate. The warm local check reports when it skips
 * a dirty worktree or cold compiler. The remote check requires a test verdict within its deadline.
 */

import { spawnSync as nodeSpawnSync, type SpawnSyncReturns } from 'node:child_process'
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import { withScratchWorktree } from './with-scratch-worktree.mts'

const CODE_FILE_RE = /\.(?:ts|tsx|mts|js|mjs)$/
/** Limit for the warm local check (the rest are reported as `tests_truncated=<n>`). */
export const PRE_ENQUEUE_TEST_FILE_LIMIT = 8
export const PRE_ENQUEUE_TEST_TIMEOUT_MS = 30_000
const REMOTE_CHECK_BUDGET_MS = 25_000
/** A warm incremental tsc is ~5s; past this the merge-train gate is the faster verdict. */
export const PRE_ENQUEUE_TSC_TIMEOUT_MS = 120_000
const TSC_HEAP_MB = 8192
const TAIL_LINES = 40
const TSC_BIN = join('node_modules', 'typescript', 'bin', 'tsc')
const TSC_BUILDINFO = join('.kovo', 'tsc.tsbuildinfo')
const TSC_ERROR_RE = /error TS\d+:/
export type PreEnqueueFailReason = 'tsc' | 'fast-test'
export type PreEnqueueResult =
  | { ok: true; elapsedMs: number; skipped?: string; tests: number; truncatedTests: number }
  | { ok: false; reason: PreEnqueueFailReason; detail: string; elapsedMs: number }
export interface PreEnqueueInput {
  worktreeDir: string
  baseRef: string | null | undefined
  changedFiles: readonly string[]
  skip: boolean
  testDeadline?: number
}
type Env = Record<string, string | undefined>
type SpawnText = (
  cmd: string,
  args: string[],
  opts: Record<string, unknown>,
) => SpawnSyncReturns<string>
type Git = (cwd: string, args: string[], timeout?: number) => { code: number; stdout: string }
export interface PreEnqueueJob {
  stream: string
  branch: string | null
  baseSha?: string | null
  localWorktree?: string | null
  noPreEnqueueCheck?: boolean
}

/** worker-gate.sh phase labels (merge-gate-phases.mts maps them to the `tsc` / `fast-test` reasons). */
const PHASE_LABEL: Record<PreEnqueueFailReason, string> = {
  tsc: 'typecheck',
  'fast-test': 'fast behavioral suites (pre-enqueue touched tests)',
}

/** Directly touched test files of a diff, in diff order. */
export function touchedTestFiles(changedFiles: readonly string[]): string[] {
  return changedFiles.filter(f => f.startsWith('tests/') && f.endsWith('.test.ts'))
}

const tailOf = (text: string, n = TAIL_LINES): string =>
  String(text ?? '')
    .split('\n')
    .map(l => l.replace(/\s+$/, ''))
    .filter(l => l.trim())
    .slice(-n)
    .join('\n')

const timedOut = (r: SpawnSyncReturns<string>): boolean =>
  (r.error as NodeJS.ErrnoException | undefined)?.code === 'ETIMEDOUT' ||
  (r.status === null && r.signal !== null)

/**
 * -> `{ ok: true, elapsedMs, skipped?, tests, truncatedTests }` | `{ ok: false, reason: 'tsc' | 'fast-test',
 * detail, elapsedMs }`. `changedFiles` are repo-relative paths of the branch diff against `baseRef`; `skip`
 * (`--no-pre-enqueue-check`) passes immediately. A remote deadline selects the bounded touched-test check.
 */
export function runPreEnqueueCheck(
  { worktreeDir, baseRef, changedFiles, skip, testDeadline }: PreEnqueueInput,
  deps: { spawnSync?: SpawnText; env?: Env; now?: () => number } = {},
): PreEnqueueResult {
  const { spawnSync = nodeSpawnSync as SpawnText, env = process.env, now = Date.now } = deps
  const started = now()
  const pass = (skipped: string | null, tests = 0, truncatedTests = 0): PreEnqueueResult => ({
    ok: true,
    elapsedMs: now() - started,
    ...(skipped ? { skipped } : {}),
    tests,
    truncatedTests,
  })
  const fail = (reason: PreEnqueueFailReason, detail: string): PreEnqueueResult => ({
    ok: false,
    reason,
    detail,
    elapsedMs: now() - started,
  })
  if (skip) return pass('disabled')
  if (!baseRef) return pass('no-base')
  if (!changedFiles.some(f => CODE_FILE_RE.test(f))) return pass('no-code-changes')
  // A parent `node --test` context would make the child report into it (exit 0) instead of failing.
  const { NODE_TEST_CONTEXT: _parentTestContext, ...childEnv } = ensureKovoTmpEnv(env)
  const run = (args: string[], timeout: number) =>
    spawnSync(process.execPath, args, {
      cwd: worktreeDir,
      env: childEnv,
      encoding: 'utf8',
      timeout,
      killSignal: 'SIGKILL',
      maxBuffer: 32 << 20,
    })

  if (testDeadline === undefined) {
    if (!existsSync(join(worktreeDir, 'tsconfig.json'))) return pass('no-tsconfig')
    if (!existsSync(join(worktreeDir, TSC_BIN))) return pass('tsc-unavailable')
    if (!existsSync(join(worktreeDir, TSC_BUILDINFO))) return pass('tsc-cold-cache')
    const tsc = run(
      [
        `--max-old-space-size=${TSC_HEAP_MB}`,
        TSC_BIN,
        '--noEmit',
        '--incremental',
        '--tsBuildInfoFile',
        TSC_BUILDINFO,
        '--pretty',
        'false',
      ],
      PRE_ENQUEUE_TSC_TIMEOUT_MS,
    )
    if (timedOut(tsc)) return pass('tsc-timeout')
    if (tsc.status !== 0) {
      const out = `${tsc.stdout ?? ''}\n${tsc.stderr ?? ''}`
      const errors = out.split('\n').filter(l => TSC_ERROR_RE.test(l))
      if (errors.length === 0) return pass('tsc-indeterminate')
      return fail('tsc', tailOf(errors.join('\n')))
    }
  }

  const touched = touchedTestFiles(changedFiles)
  const tests =
    testDeadline === undefined ? touched.filter(f => existsSync(join(worktreeDir, f))) : touched
  const picked = testDeadline === undefined ? tests.slice(0, PRE_ENQUEUE_TEST_FILE_LIMIT) : tests
  const truncated = tests.length - picked.length
  if (picked.length === 0) return pass(null)
  const remaining = testDeadline === undefined ? PRE_ENQUEUE_TEST_TIMEOUT_MS : testDeadline - now()
  if (remaining <= 0) return fail('fast-test', 'Remote pre-enqueue check exceeded its time budget')
  const t = run(['--test', '--test-reporter=tap', ...picked], remaining)
  if (timedOut(t) && testDeadline === undefined)
    return pass('fast-test-timeout', picked.length, truncated)
  if (t.status !== 0) {
    const reason = timedOut(t)
      ? 'Remote pre-enqueue tests exceeded their time budget'
      : t.error?.message
    return fail('fast-test', tailOf([t.stdout, t.stderr, reason].filter(Boolean).join('\n')))
  }
  return pass(null, picked.length, truncated)
}

function checkRemoteTip(
  job: PreEnqueueJob,
  {
    repoRoot,
    git,
    env,
    spawnSync,
  }: { repoRoot: string; git: Git; env: Env; spawnSync?: SpawnText },
): PreEnqueueResult {
  const started = Date.now()
  const testDeadline = started + REMOTE_CHECK_BUDGET_MS
  const remaining = () => Math.max(1, testDeadline - Date.now())
  const tip = git(
    repoRoot,
    ['rev-parse', '--verify', `refs/heads/${job.branch}^{commit}`],
    remaining(),
  )
  if (!job.baseSha || tip.code !== 0)
    throw new Error(
      `Pre-enqueue check for ${job.stream} could not resolve the base or pulled-back tip`,
    )
  const diff = git(
    repoRoot,
    ['diff', '--name-only', '-z', '--diff-filter=ACMRT', `${job.baseSha}...${tip.stdout}`],
    remaining(),
  )
  if (diff.code !== 0)
    throw new Error(`Pre-enqueue check for ${job.stream} could not diff the pulled-back tip`)
  const changedFiles = touchedTestFiles(diff.stdout.split('\0'))
  if (!changedFiles.length)
    return {
      ok: true,
      elapsedMs: Date.now() - started,
      skipped: 'no-touched-tests',
      tests: 0,
      truncatedTests: 0,
    }
  const result = withScratchWorktree(
    { repoRoot, sha: tip.stdout, env, git, prefix: 'kovo-pre-enqueue-', setupTimeout: remaining() },
    (worktreeDir, runEnv) =>
      runPreEnqueueCheck(
        {
          worktreeDir,
          baseRef: job.baseSha,
          changedFiles,
          skip: false,
          testDeadline,
        },
        { env: runEnv, spawnSync },
      ),
  )
  if ('failed' in result)
    throw new Error(`Pre-enqueue check for ${job.stream} could not open the pulled-back tip`)
  return { ...result, elapsedMs: Date.now() - started }
}

/**
 * Merge-gate-shaped failure text of a failed check: a `worker-gate: FAILED_PHASES=` line plus the phase
 * tail, so `classifyMergeFailure` / `formatGatePhaseTails` treat it exactly like a gate bounce.
 */
export function formatPreEnqueueFailure(
  stream: string,
  result: Extract<PreEnqueueResult, { ok: false }>,
): string {
  const label = PHASE_LABEL[result.reason]
  const tail = result.detail.split('\n')
  return [
    `[kovo-dispatch] PRE_ENQUEUE_FAIL job=${stream} reason=${result.reason} elapsed_ms=${result.elapsedMs}`,
    `worker-gate: FAILED_PHASES=${label}`,
    `-- FAIL ${label} (last ${tail.length} log lines)`,
    ...tail.map(l => `   | ${l}`),
  ].join('\n')
}

/** Where a job's code lives for the pre-enqueue check (the ONE route selector, shared with the overlap). */
export type PreEnqueueRoute =
  | { kind: 'worktree'; dir: string }
  | { kind: 'remote-tip' }
  | { kind: 'no-worktree' }

/** An attached local worktree gets the warm check; otherwise a remote job checks its pulled-back tip. */
export function preEnqueueRoute(
  job: Pick<PreEnqueueJob, 'localWorktree'>,
  remote: boolean,
): PreEnqueueRoute {
  const wt = job.localWorktree
  if (wt && existsSync(wt)) return { kind: 'worktree', dir: wt }
  return remote ? { kind: 'remote-tip' } : { kind: 'no-worktree' }
}

type PreEnqueueJobDeps = {
  repoRoot: string
  remote: boolean
  git: Git
  say: (line: string) => void
  env: Env
  spawnSync?: SpawnText
}

/**
 * job-done entry point: check the clean local worktree or the pulled-back commit against `job.baseSha`.
 */
export function preEnqueueCheckJob(job: PreEnqueueJob, deps: PreEnqueueJobDeps): PreEnqueueResult {
  return preEnqueueCheckRoute(job, preEnqueueRoute(job, deps.remote), deps)
}

/** The check (+ its `PRE_ENQUEUE_*` log line) on an explicit route; `job.branch` is what the worktree must be on. */
export function preEnqueueCheckRoute(
  job: PreEnqueueJob,
  route: PreEnqueueRoute,
  deps: PreEnqueueJobDeps,
): PreEnqueueResult {
  const { git, say, env, spawnSync } = deps
  const check = () => {
    const skip = job.noPreEnqueueCheck === true
    const wt = route.kind === 'worktree' ? route.dir : ''
    const base = { worktreeDir: wt, baseRef: job.baseSha, changedFiles: [], skip }
    if (skip) return runPreEnqueueCheck(base, { env, spawnSync })
    const skipped = (why: string): PreEnqueueResult => ({
      ok: true,
      elapsedMs: 0,
      skipped: why,
      tests: 0,
      truncatedTests: 0,
    })
    if (route.kind === 'remote-tip') return checkRemoteTip(job, deps)
    if (route.kind === 'no-worktree') return skipped('no-worktree')
    if (git(wt, ['rev-parse', '--abbrev-ref', 'HEAD']).stdout !== job.branch)
      return skipped('not-on-branch')
    const status = git(wt, ['status', '--porcelain'])
    if (status.code !== 0 || status.stdout) return skipped('dirty')
    const diff = job.baseSha ? git(wt, ['diff', '--name-only', `${job.baseSha}...HEAD`]) : null
    if (diff && diff.code !== 0) return skipped('diff-failed')
    const changedFiles = String(diff?.stdout ?? '')
      .split('\n')
      .filter(Boolean)
    return runPreEnqueueCheck({ ...base, changedFiles }, { env, spawnSync })
  }
  const r = check()
  if (!r.ok) {
    say(
      `[kovo-dispatch] PRE_ENQUEUE_FAIL job=${job.stream} reason=${r.reason} elapsed_ms=${r.elapsedMs}`,
    )
    return r
  }
  const extra = [
    r.skipped ? ` skipped=${r.skipped}` : '',
    r.tests ? ` tests=${r.tests}` : '',
    r.truncatedTests ? ` tests_truncated=${r.truncatedTests}` : '',
  ].join('')
  say(`[kovo-dispatch] PRE_ENQUEUE_CHECK job=${job.stream} ok=1 elapsed_ms=${r.elapsedMs}${extra}`)
  return r
}
