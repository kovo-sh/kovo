/**
 * Worker-side pre-enqueue fast check (zero LLM): before a green implement branch enters the shared merge
 * train, run an incremental `tsc --noEmit` and the directly touched `tests/*.test.ts` files inside the
 * worker's warm checkout. A failure never reaches the merge train: job-done turns it into a `merge-failed`
 * row whose summary uses the worker-gate FAILED_PHASES format, so `--auto-repair` classifies it (`tsc` /
 * `fast-test`) and hot-resumes the stream with the exact failure tail.
 *
 * Advisory fast path only: the merge train still runs the authoritative worker-gate. Anything that cannot
 * be decided quickly and deterministically (no worktree, dirty tree, cold or missing compiler, timeouts,
 * a tsc exit without `error TS` lines) passes with `skipped=<why>` and is logged, never silently dropped.
 */

import { spawnSync as nodeSpawnSync, type SpawnSyncReturns } from 'node:child_process'
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'

const CODE_FILE_RE = /\.(?:ts|tsx|mts|js|mjs)$/
/** Touched test files run per check (the rest are reported as `tests_truncated=<n>`). */
export const PRE_ENQUEUE_TEST_FILE_LIMIT = 8
export const PRE_ENQUEUE_TEST_TIMEOUT_MS = 30_000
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
}
type Env = Record<string, string | undefined>
type SpawnText = (
  cmd: string,
  args: string[],
  opts: Record<string, unknown>,
) => SpawnSyncReturns<string>
type Git = (cwd: string, args: string[]) => { code: number; stdout: string }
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
 * (`--no-pre-enqueue-check`) passes immediately. tsc runs first; the touched tests run only when it passes.
 */
export function runPreEnqueueCheck(
  { worktreeDir, baseRef, changedFiles, skip }: PreEnqueueInput,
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

  if (!existsSync(join(worktreeDir, 'tsconfig.json'))) return pass('no-tsconfig')
  if (!existsSync(join(worktreeDir, TSC_BIN))) return pass('tsc-unavailable')
  if (!existsSync(join(worktreeDir, TSC_BUILDINFO))) return pass('tsc-cold-cache')
  const tscArgs = [
    '--noEmit',
    '--incremental',
    '--tsBuildInfoFile',
    TSC_BUILDINFO,
    '--pretty',
    'false',
  ]
  const tsc = run(
    [`--max-old-space-size=${TSC_HEAP_MB}`, TSC_BIN, ...tscArgs],
    PRE_ENQUEUE_TSC_TIMEOUT_MS,
  )
  if (timedOut(tsc)) return pass('tsc-timeout')
  if (tsc.status !== 0) {
    const out = `${tsc.stdout ?? ''}\n${tsc.stderr ?? ''}`
    const errors = out.split('\n').filter(l => TSC_ERROR_RE.test(l))
    if (errors.length === 0) return pass('tsc-indeterminate')
    return fail('tsc', tailOf(errors.join('\n')))
  }

  const tests = touchedTestFiles(changedFiles).filter(f => existsSync(join(worktreeDir, f)))
  const picked = tests.slice(0, PRE_ENQUEUE_TEST_FILE_LIMIT)
  const truncated = tests.length - picked.length
  if (picked.length === 0) return pass(null)
  const t = run(['--test', '--test-reporter=tap', ...picked], PRE_ENQUEUE_TEST_TIMEOUT_MS)
  if (timedOut(t)) return pass('fast-test-timeout', picked.length, truncated)
  if (t.status !== 0) return fail('fast-test', tailOf(`${t.stdout ?? ''}\n${t.stderr ?? ''}`))
  return pass(null, picked.length, truncated)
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

/**
 * job-done entry point: run the check in `job.localWorktree` (clean, on `job.branch`) against the diff
 * from `job.baseSha`, and log `PRE_ENQUEUE_CHECK ... ok=1` or `PRE_ENQUEUE_FAIL ... reason=<r>`.
 */
export function preEnqueueCheckJob(
  job: PreEnqueueJob,
  deps: { git: Git; say: (line: string) => void; env: Env; spawnSync?: SpawnText },
): PreEnqueueResult {
  const { git, say, env, spawnSync } = deps
  const wt = job.localWorktree
  const check = () => {
    const skip = job.noPreEnqueueCheck === true
    const base = { worktreeDir: wt ?? '', baseRef: job.baseSha, changedFiles: [], skip }
    if (skip) return runPreEnqueueCheck(base, { env, spawnSync })
    const skipped = (why: string): PreEnqueueResult => ({
      ok: true,
      elapsedMs: 0,
      skipped: why,
      tests: 0,
      truncatedTests: 0,
    })
    if (!wt || !existsSync(wt)) return skipped('no-worktree')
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
