/**
 * Pre-enqueue check (zero LLM), the ONE check every enqueue path runs before a branch enters the shared merge
 * train: kovo-dispatch job-done (`preEnqueueCheckJob`) and `merge-train-queue.mjs enqueue` (`preEnqueueCheckCli`).
 *
 *   1. changed = files of `merge-base(main, tip)..tip` (renames split into delete + add);
 *   2. merged  = `git merge-tree --write-tree main tip` committed as a detached merge (a conflict fails here);
 *   3. in a scratch worktree of `merged` (borrowed node_modules + a COPY of the warm tsc buildinfo):
 *      incremental `tsc --noEmit`, then the fail-closed reverse-import-graph selector (`test-impact.ts`, the
 *      selector behind `worker-gate.sh --scope=graph`) over `changed` picks every fast test that can observe
 *      the change, including untouched tests that import changed modules and tests main added since the fork;
 *   4. the selection runs through the gate's runner (`scripts/run-fast-tests.sh`: affected-first ordering,
 *      isolated contention-flake retry). FULL selector mode runs the whole fast inventory; nothing is sampled.
 *      Build-artifact consumers are deferred to the merge gate (no vite prebuild here), as in gate preflight.
 *
 * Every result reports `selected=<n> elapsed_ms=<ms>` so the per-branch cost stays visible. A failure is
 * rendered in worker-gate FAILED_PHASES format (`formatPreEnqueueFailure`) so `--auto-repair` resumes the
 * stream with the exact tail; a merge conflict is rendered as a conflict bounce (rebase repair).
 */

import { spawnSync as nodeSpawnSync, type SpawnSyncReturns } from 'node:child_process'
import { copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import { computeImpactedTests, listFastTests } from './test-impact.ts'
import { withScratchWorktree } from './with-scratch-worktree.mts'

/** A warm incremental tsc is ~5s; past this the merge-train gate is the faster verdict. */
export const PRE_ENQUEUE_TSC_TIMEOUT_MS = 120_000
const TSC_HEAP_MB = 8192
const TAIL_LINES = 40
const TSC_BIN = join('node_modules', 'typescript', 'bin', 'tsc')
const TSC_BUILDINFO = join('.kovo', 'tsc.tsbuildinfo')
const TSC_ERROR_RE = /error TS\d+:/
const MAIN_REF = 'refs/heads/main'
const RUNNER = join('scripts', 'run-fast-tests.sh')
const SELECTION_FILE = join('.kovo', 'pre-enqueue-tests.txt')
/** Same predicate as `test_needs_build` in worker-gate.sh: suites that read build/ or boot the built server. */
const BUILD_PATH_RE = /^tests\/(?:ui\/|ux-|ui-|e2e-)/
const BUILD_TEXT_RE = /build\/(?:server|client)|npm run build|['"]build['"]/

export type PreEnqueueFailReason = 'tsc' | 'fast-test' | 'conflict'
export interface PreEnqueueStats {
  elapsedMs: number
  /** Fast tests handed to the runner (0 when skipped). */
  selected: number
  /** Selected build-artifact consumers left to the merge gate. */
  deferredBuild: number
  /** Selector mode + reason, or the skip reason. */
  selection: string
}
export type PreEnqueueResult =
  | ({ ok: true; skipped?: string; tsc: string } & PreEnqueueStats)
  | ({ ok: false; reason: PreEnqueueFailReason; detail: string } & PreEnqueueStats)
export interface PreEnqueueInput {
  /** Checkout owning the refs (the coordinator repo, or any worktree of it). */
  repoRoot: string
  branch: string
  /** Branch head to check (default `refs/heads/<branch>`). */
  sha?: string | null
  skip: boolean
  /** Warm `.kovo/tsc.tsbuildinfo` to copy into the scratch worktree (default `<repoRoot>/.kovo/...`). */
  warmBuildInfo?: string | null
}
type Env = Record<string, string | undefined>
type SpawnText = (
  cmd: string,
  args: string[],
  opts: Record<string, unknown>,
) => SpawnSyncReturns<string>
type Git = (cwd: string, args: string[], timeout?: number) => { code: number; stdout: string }
export interface PreEnqueueDeps {
  git?: Git
  spawnSync?: SpawnText
  env?: Env
  now?: () => number
}
export interface PreEnqueueJob {
  stream: string
  branch: string | null
  localWorktree?: string | null
  noPreEnqueueCheck?: boolean
}

/** worker-gate.sh phase labels (merge-gate-phases.mts maps them to the `tsc` / `fast-test` reasons). */
const PHASE_LABEL: Record<Exclude<PreEnqueueFailReason, 'conflict'>, string> = {
  tsc: 'typecheck',
  'fast-test': 'fast behavioral suites (pre-enqueue impacted tests)',
}

const defaultGit: Git = (cwd, args, timeout) => {
  const r = nodeSpawnSync('git', ['-C', cwd, ...args], {
    encoding: 'utf8',
    timeout,
    killSignal: 'SIGKILL',
    maxBuffer: 32 << 20,
  })
  return { code: r.status ?? 1, stdout: (r.stdout ?? '').trim() }
}

const skippedResult = (why: string, elapsedMs = 0): PreEnqueueResult => ({
  ok: true,
  skipped: why,
  tsc: 'skipped',
  elapsedMs,
  selected: 0,
  deferredBuild: 0,
  selection: why,
})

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

function needsBuild(worktreeDir: string, rel: string): boolean {
  if (BUILD_PATH_RE.test(rel)) return true
  return BUILD_TEXT_RE.test(readFileSync(join(worktreeDir, rel), 'utf8'))
}

/**
 * Fast tests of the merged tree that can observe `changedFiles`: the graph selector's scoped set, or the whole
 * fast inventory when it fails closed to FULL; build-artifact consumers are split out as `deferred`.
 */
export function selectPreEnqueueTests(
  worktreeDir: string,
  changedFiles: readonly string[],
  env: Env = {},
): { tests: string[]; deferred: string[]; selection: string } {
  const impact = computeImpactedTests(worktreeDir, changedFiles, { env })
  const picked =
    impact.mode === 'scoped' ? impact.selectedTests : listFastTests(worktreeDir).universe
  const tests: string[] = []
  const deferred: string[] = []
  for (const t of picked) (needsBuild(worktreeDir, t) ? deferred : tests).push(t)
  return { tests, deferred, selection: `${impact.mode}: ${impact.reason}` }
}

/** Detached merge commit of `tip` onto `main` (the tip itself when it already contains main). */
function mergedCommit(
  git: Git,
  repoRoot: string,
  main: string,
  tip: string,
): { sha: string } | { conflict: string[] } {
  if (git(repoRoot, ['merge-base', '--is-ancestor', main, tip]).code === 0) return { sha: tip }
  const merge = git(repoRoot, [
    'merge-tree',
    '--write-tree',
    '--name-only',
    '--no-messages',
    main,
    tip,
  ])
  const [tree, ...conflicts] = merge.stdout.split('\n').filter(Boolean)
  if (merge.code === 1) return { conflict: [...new Set(conflicts)] }
  if (merge.code !== 0 || !tree) throw new Error(`git merge-tree ${main} ${tip} failed`)
  const ident = ['-c', 'user.name=kovo-pre-enqueue', '-c', 'user.email=pre-enqueue@localhost']
  const commit = git(repoRoot, [
    ...ident,
    'commit-tree',
    tree,
    '-p',
    main,
    '-p',
    tip,
    '-m',
    'pre-enqueue merge',
  ])
  if (commit.code !== 0 || !commit.stdout) throw new Error(`git commit-tree ${tree} failed`)
  return { sha: commit.stdout }
}

/**
 * Check `branch` merged with the CURRENT main. Throws when the refs cannot be resolved (callers fail closed).
 */
export function runPreEnqueueCheck(
  { repoRoot, branch, sha, skip, warmBuildInfo }: PreEnqueueInput,
  deps: PreEnqueueDeps = {},
): PreEnqueueResult {
  const { git = defaultGit, spawnSync = nodeSpawnSync as SpawnText, env = process.env } = deps
  const now = deps.now ?? Date.now
  const started = now()
  const stats = (selected: number, deferredBuild: number, selection: string): PreEnqueueStats => ({
    elapsedMs: now() - started,
    selected,
    deferredBuild,
    selection,
  })
  const skipped = (why: string): PreEnqueueResult => skippedResult(why, now() - started)
  if (skip) return skipped('disabled')
  const rev = (ref: string) =>
    git(repoRoot, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`])
  const main = rev(MAIN_REF)
  const tip = rev(sha || `refs/heads/${branch}`)
  if (main.code !== 0 || tip.code !== 0)
    throw new Error(`pre-enqueue: cannot resolve ${MAIN_REF} or ${sha || branch} in ${repoRoot}`)
  const base = git(repoRoot, ['merge-base', main.stdout, tip.stdout])
  if (base.code !== 0) throw new Error(`pre-enqueue: no merge-base of main and ${branch}`)
  const diff = git(repoRoot, ['diff', '--name-only', '--no-renames', '-z', base.stdout, tip.stdout])
  if (diff.code !== 0)
    throw new Error(`pre-enqueue: cannot diff ${branch} against its main fork point`)
  const changedFiles = diff.stdout.split('\0').filter(Boolean)
  if (changedFiles.length === 0) return skipped('no-changes')
  const merged = mergedCommit(git, repoRoot, main.stdout, tip.stdout)
  if ('conflict' in merged) {
    const files = merged.conflict.join(' ')
    const detail = `merge conflict with main ${main.stdout.slice(0, 12)}: ${files}`
    return { ok: false, reason: 'conflict', detail, ...stats(0, 0, 'merge-conflict') }
  }

  const result = withScratchWorktree(
    { repoRoot, sha: merged.sha, env, git, prefix: 'kovo-pre-enqueue-' },
    (wt, runEnv): PreEnqueueResult => {
      // A parent `node --test` context would make children report into it (exit 0) instead of failing.
      const { NODE_TEST_CONTEXT: _parentTestContext, ...childEnv } = ensureKovoTmpEnv(runEnv)
      const run = (cmd: string, args: string[], extraEnv: Env, timeout?: number) =>
        spawnSync(cmd, args, {
          cwd: wt,
          env: { ...childEnv, ...extraEnv },
          encoding: 'utf8',
          timeout,
          killSignal: 'SIGKILL',
          maxBuffer: 64 << 20,
        })
      mkdirSync(join(wt, '.kovo'), { recursive: true })
      const tsc = typecheck(wt, warmBuildInfo ?? join(repoRoot, TSC_BUILDINFO), run)
      if ('error' in tsc)
        return { ok: false, reason: 'tsc', detail: tsc.error, ...stats(0, 0, 'typecheck') }
      const { tests, deferred, selection } = selectPreEnqueueTests(wt, changedFiles, childEnv)
      if (tests.length === 0)
        return { ok: true, tsc: tsc.state, ...stats(0, deferred.length, selection) }
      writeFileSync(join(wt, SELECTION_FILE), `${tests.join('\n')}\n`)
      const t = run(
        'bash',
        [
          RUNNER,
          '--suites-only',
          '--quarantine',
          'tests/QUARANTINE.json',
          '--files-from',
          SELECTION_FILE,
        ],
        { KOVO_AFFECTED_BASE: main.stdout },
      )
      const done = stats(tests.length, deferred.length, selection)
      if (t.status === 0) return { ok: true, tsc: tsc.state, ...done }
      const detail = tailOf([t.stdout, t.stderr, t.error?.message].filter(Boolean).join('\n'))
      return { ok: false, reason: 'fast-test', detail, ...done }
    },
  )
  if ('failed' in result)
    throw new Error(`pre-enqueue: cannot open a scratch worktree of ${merged.sha}`)
  return { ...result, elapsedMs: now() - started }
}

/** Incremental tsc in the scratch tree seeded from a COPY of the warm buildinfo (a cold compile is skipped). */
function typecheck(
  wt: string,
  warmBuildInfo: string,
  run: (cmd: string, args: string[], env: Env, timeout?: number) => SpawnSyncReturns<string>,
): { state: string } | { error: string } {
  if (!existsSync(join(wt, 'tsconfig.json'))) return { state: 'skipped:no-tsconfig' }
  if (!existsSync(join(wt, TSC_BIN))) return { state: 'skipped:tsc-unavailable' }
  if (!existsSync(warmBuildInfo)) return { state: 'skipped:tsc-cold-cache' }
  copyFileSync(warmBuildInfo, join(wt, TSC_BUILDINFO))
  const args = [`--max-old-space-size=${TSC_HEAP_MB}`, TSC_BIN, '--noEmit', '--incremental']
  args.push('--tsBuildInfoFile', TSC_BUILDINFO, '--pretty', 'false')
  const tsc = run(process.execPath, args, {}, PRE_ENQUEUE_TSC_TIMEOUT_MS)
  if (timedOut(tsc)) return { state: 'skipped:tsc-timeout' }
  if (tsc.status === 0) return { state: 'ok' }
  const errors = `${tsc.stdout ?? ''}\n${tsc.stderr ?? ''}`
    .split('\n')
    .filter(l => TSC_ERROR_RE.test(l))
  return errors.length === 0
    ? { state: 'skipped:tsc-indeterminate' }
    : { error: tailOf(errors.join('\n')) }
}

/** One summary line: `PRE_ENQUEUE_CHECK <who> ok=1 selected=<n> elapsed_ms=<ms> ...` or `PRE_ENQUEUE_FAIL ...`. */
export function formatPreEnqueueLine(who: string, r: PreEnqueueResult): string {
  const counts = `selected=${r.selected} elapsed_ms=${r.elapsedMs}`
  if (!r.ok) return `PRE_ENQUEUE_FAIL ${who} reason=${r.reason} ${counts}`
  const extra = [
    r.skipped ? ` skipped=${r.skipped}` : ` tsc=${r.tsc}`,
    r.deferredBuild ? ` deferred_build=${r.deferredBuild}` : '',
    r.skipped ? '' : ` selection="${r.selection}"`,
  ].join('')
  return `PRE_ENQUEUE_CHECK ${who} ok=1 ${counts}${extra}`
}

/**
 * Merge-gate-shaped failure text of a failed check: a `worker-gate: FAILED_PHASES=` line plus the phase
 * tail, so `classifyMergeFailure` / `formatGatePhaseTails` treat it exactly like a gate bounce. A conflict
 * has no gate phase: its `merge conflict` line classifies as a rebase bounce.
 */
export function formatPreEnqueueFailure(
  stream: string,
  result: Extract<PreEnqueueResult, { ok: false }>,
): string {
  return [
    `[kovo-dispatch] ${formatPreEnqueueLine(`job=${stream}`, result)}`,
    failureBody(result),
  ].join('\n')
}

function failureBody(result: Extract<PreEnqueueResult, { ok: false }>): string {
  if (result.reason === 'conflict') return result.detail
  const label = PHASE_LABEL[result.reason]
  const tail = result.detail.split('\n')
  return [
    `worker-gate: FAILED_PHASES=${label}`,
    `-- FAIL ${label} (last ${tail.length} log lines)`,
    ...tail.map(l => `   | ${l}`),
  ].join('\n')
}

export function preEnqueueWarmBuildInfo(job: PreEnqueueJob, repoRoot: string): string | null {
  const local = job.localWorktree && join(job.localWorktree, TSC_BUILDINFO)
  if (local && existsSync(local)) return local
  const shared = join(repoRoot, TSC_BUILDINFO)
  return existsSync(shared) ? shared : null
}

/** job-done entry point: check the job's committed branch head merged with the current main. */
export function preEnqueueCheckJob(
  job: PreEnqueueJob,
  deps: {
    repoRoot: string
    git: Git
    say: (line: string) => void
    env: Env
    spawnSync?: SpawnText
    sha?: string
  },
): PreEnqueueResult {
  const { repoRoot, git, say, env, spawnSync, sha } = deps
  const r = job.branch
    ? runPreEnqueueCheck(
        {
          repoRoot,
          branch: job.branch,
          sha,
          skip: job.noPreEnqueueCheck === true,
          warmBuildInfo: preEnqueueWarmBuildInfo(job, repoRoot),
        },
        { git, env, spawnSync },
      )
    : skippedResult('no-branch')
  say(`[kovo-dispatch] ${formatPreEnqueueLine(`job=${job.stream}`, r)}`)
  return r
}

/**
 * `merge-train-queue.mjs enqueue` entry point: true when the ticket may be written. `skip` (`--skip-check`,
 * already-gated tickets only) is logged; a failure prints the full failure text.
 */
export function preEnqueueCheckCli(
  { repoRoot, branch, sha, skip }: { repoRoot: string; branch: string; sha: string; skip: boolean },
  say: (line: string) => void,
): boolean {
  const who = `branch=${branch} sha=${String(sha).slice(0, 12)}`
  if (skip) {
    say(`PRE_ENQUEUE_CHECK ${who} skipped=--skip-check (already-gated ticket)`)
    return true
  }
  const r = runPreEnqueueCheck({ repoRoot, branch, sha, skip: false })
  say(formatPreEnqueueLine(who, r))
  if (!r.ok) say(failureBody(r))
  return r.ok
}
