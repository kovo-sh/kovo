/**
 * kovo-dispatch auto-merge default (AUTO-MERGE-DEFAULT -> a): `implement` jobs land through the ONE merge
 * train unless the caller opts out with `--hold` (CLI) or `"hold": true` / `"autoMerge": false` (per DAG
 * job). `--auto-merge` / `"autoMerge": true` stay accepted as no-ops. research / review / ops never merge
 * (buildJobPlan gates merge wiring on `implement`); `--dry-run` never spawns.
 *
 * Kernel lane (fail closed, never relying on merge-batch alone): a kernel-touching branch that would land
 * on main or on a `--target-branch` integration branch needs the R3-05 `--kernel-review` chain; `--allow-kernel` alone yields KERNEL_REVIEW_REQUIRED.
 *
 * Merge-train priority lane: `--merge-priority critical|high|normal|low` (DAG job field `"mergePriority"`)
 * becomes the enqueued ticket's `priority` (scripts/lib/merge-train-priority.mts). Fix-forwards that repair main
 * (post-merge P0 auto-dispatch, ci-auto-heal) pass `critical`; flagship council cutover streams pass `high`;
 * background recall / bug-hunt streams may pass `low`. Unset enqueues with no priority, so the queue's default
 * (`normal`) applies and a ticket an operator already raised keeps its lane.
 *
 * Pre-enqueue flake recheck (TURN-KILLER-WAVE2: a): a `PRE_ENQUEUE_FAIL reason=fast-test` whose failing test
 * files (<= FLAKE_RECHECK_FILE_THRESHOLD, all outside the branch's own changed files) pass when re-run once in
 * isolation ($0 `node --test <files>` on a scratch checkout of the same main+tip merge) is a transient flake:
 * log PRE_ENQUEUE_FLAKE_RECOVERED and enqueue instead of spawning AUTO_REPAIR. Every other case (tsc / conflict
 * / trailer failures, touched or unknown branch files, a repeat failure, an unrunnable retry) keeps the failure.
 */

import { spawnSync as nodeSpawnSync, type SpawnSyncReturns } from 'node:child_process'
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { BranchChangesError, branchOwnChanges } from './dispatch-branch-changes.mts'
import { TICKET_PRIORITIES, type TicketPriority } from './merge-train-priority.mts'
import { mergedCommit, type PreEnqueueResult } from './pre-enqueue-check.mts'
import { withScratchWorktree } from './with-scratch-worktree.mts'

export const HOLD_FLAG = '--hold'
export const KERNEL_REVIEW_REQUIRED = 'KERNEL_REVIEW_REQUIRED'

export const MERGE_PRIORITY_FLAG = '--merge-priority'

type UsageErrorCtor = new (message: string) => Error

/** Validate a `--merge-priority` / `"mergePriority"` value at parse time (unknown values are usage errors). */
export function parseMergePriority(
  raw: unknown,
  where: string,
  UsageError: UsageErrorCtor,
): TicketPriority {
  const legal: readonly unknown[] = TICKET_PRIORITIES
  if (legal.includes(raw)) return raw as TicketPriority
  throw new UsageError(
    `${where} must be one of ${TICKET_PRIORITIES.join('|')} (got ${JSON.stringify(raw)})`,
  )
}

/** CLI: effective auto-merge (default on). `--hold` + `--auto-merge` is a contradiction, not a precedence rule. */
export function resolveCliAutoMerge(
  flags: { hold: boolean; autoMerge: boolean },
  UsageError: UsageErrorCtor,
): boolean {
  if (flags.hold && flags.autoMerge)
    throw new UsageError(`${HOLD_FLAG} cannot be combined with --auto-merge`)
  return !flags.hold
}

/**
 * DAG node: per-job auto-merge override. `"hold": true` -> false; `"autoMerge": <bool>` -> that value;
 * neither -> undefined (inherit the run default). Both `"hold": true` and `"autoMerge": true` is a usage error.
 */
export function resolveDagNodeAutoMerge(
  raw: { hold?: unknown; autoMerge?: unknown },
  where: string,
  UsageError: UsageErrorCtor,
): boolean | undefined {
  if (raw.hold !== undefined && typeof raw.hold !== 'boolean')
    throw new UsageError(`${where}: hold must be a boolean`)
  if (raw.autoMerge !== undefined && typeof raw.autoMerge !== 'boolean')
    throw new UsageError(`${where}: autoMerge must be a boolean`)
  if (raw.hold === true && raw.autoMerge === true)
    throw new UsageError(`${where}: "hold": true cannot be combined with "autoMerge": true`)
  return raw.hold === true ? false : raw.autoMerge
}

/** Plan-level hold: at least one implement job and none of them lands (main merge train or --target-branch). */
export function planIsHeld(
  jobs: ReadonlyArray<{ mode: string; autoMerge: unknown; targetMerge?: unknown }>,
): boolean {
  const implement = jobs.filter(j => j.mode === 'implement')
  return implement.length > 0 && implement.every(j => !j.autoMerge && !j.targetMerge)
}

/**
 * job-done kernel lane: a kernel diff on a job that would land (main merge train, or `landsOnTarget`: the
 * `--target-branch` fast-merge, B-05) without the R3-05 review chain. Returns the failure detail, or null
 * when the job may proceed (no kernel files, held, or on the R3-05 lane).
 */
export function kernelReviewRequiredDetail(
  job: { autoMerge?: boolean; landsOnTarget?: boolean; kernelLane?: boolean },
  kernelFiles: readonly string[],
): string | null {
  const lands = Boolean(job.autoMerge || job.landsOnTarget)
  if (kernelFiles.length === 0 || !lands || job.kernelLane) return null
  return `${KERNEL_REVIEW_REQUIRED} files=${kernelFiles.join(',')}`
}

export const PRE_ENQUEUE_FLAKE_RECOVERED = 'PRE_ENQUEUE_FLAKE_RECOVERED'
export const PRE_ENQUEUE_FLAKE_RECHECK = 'PRE_ENQUEUE_FLAKE_RECHECK'
/**
 * Operator-set eligibility threshold (stream brief TURN-KILLER-WAVE2: a), not a truncation: a fast-test failure
 * naming more files is never a flake candidate and keeps the normal AUTO_REPAIR path whole.
 */
export const FLAKE_RECHECK_FILE_THRESHOLD = 3
/** Wall-clock ceiling of the one isolated `node --test` retry (a hung retry fails closed to AUTO_REPAIR). */
export const FLAKE_RECHECK_TIMEOUT_MS = 5 * 60_000
const TEST_FILE_RE = /^tests\/[\w./-]+\.test\.[cm]?[jt]sx?$/
const MAIN_REF = 'refs/heads/main'

export type FlakeRecheckVerdict =
  | { readonly kind: 'ineligible'; readonly why: string }
  | { readonly kind: 'recovered'; readonly files: readonly string[] }
  | { readonly kind: 'still-failing'; readonly files: readonly string[]; readonly detail: string }

export interface FlakeRerunResult {
  readonly ok: boolean
  readonly detail: string
}

export interface FlakeRecheckDeps {
  /** The branch's own changed files, or null when git cannot answer (fail closed: no retry). */
  readonly touched: () => readonly string[] | null
  /** Re-run `files` once in isolation; a throw counts as a failed retry. */
  readonly rerun: (files: readonly string[]) => FlakeRerunResult
  readonly say: (line: string) => void
}

const oneLine = (s: string) => JSON.stringify(s.split('\n').find(l => l.trim()) ?? '')

/** Pure recheck policy (see module doc). Only a `recovered` verdict may skip AUTO_REPAIR. */
export function preEnqueueFlakeRecheck(
  stream: string,
  pre: PreEnqueueResult,
  deps: FlakeRecheckDeps,
): FlakeRecheckVerdict {
  if (pre.ok || pre.reason !== 'fast-test') return { kind: 'ineligible', why: 'not-fast-test' }
  const tag = `[kovo-dispatch] ${PRE_ENQUEUE_FLAKE_RECHECK} job=${stream}`
  const skip = (why: string): FlakeRecheckVerdict => {
    deps.say(`${tag} skipped=${why}`)
    return { kind: 'ineligible', why }
  }
  const files = pre.failedFiles
  if (files.length === 0) return skip('no-failed-files')
  if (files.length > FLAKE_RECHECK_FILE_THRESHOLD)
    return skip(`failed-files>${FLAKE_RECHECK_FILE_THRESHOLD} count=${files.length}`)
  if (!files.every(f => TEST_FILE_RE.test(f))) return skip('non-test-file')
  const touched = deps.touched()
  if (!touched) return skip('branch-files-unknown')
  const own = files.filter(f => touched.includes(f))
  if (own.length) return skip(`touched-test files=${own.join(',')}`)
  let r: FlakeRerunResult
  try {
    r = deps.rerun(files)
  } catch (err) {
    r = { ok: false, detail: `retry-error: ${(err as Error).message}` }
  }
  if (r.ok) {
    const why = '(isolated retry passed; AUTO_REPAIR skipped, enqueueing)'
    deps.say(
      `[kovo-dispatch] ${PRE_ENQUEUE_FLAKE_RECOVERED} job=${stream} files=${files.join(',')} ${why}`,
    )
    return { kind: 'recovered', files }
  }
  deps.say(`${tag} result=still-failing files=${files.join(',')} detail=${oneLine(r.detail)}`)
  return { kind: 'still-failing', files, detail: r.detail }
}

type Env = Record<string, string | undefined>
type Git = (cwd: string, args: string[], timeout?: number) => { code: number; stdout: string }
type SpawnText = (
  cmd: string,
  args: string[],
  opts: Record<string, unknown>,
) => SpawnSyncReturns<string>

/**
 * Re-run `files` once with `node --test` in a scratch worktree of the current main merged with the branch tip
 * (the tree shape the pre-enqueue check tested). Throws when the refs or the scratch worktree are unavailable.
 */
export function rerunIsolatedOnMergedTree(
  input: { repoRoot: string; branch: string; env: Env; git: Git },
  files: readonly string[],
  spawnSync: SpawnText = nodeSpawnSync as SpawnText,
): FlakeRerunResult {
  const { repoRoot, branch, env, git } = input
  const rev = (ref: string) =>
    git(repoRoot, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`])
  const [main, tip] = [rev(MAIN_REF), rev(`refs/heads/${branch}`)]
  if (main.code !== 0 || tip.code !== 0)
    throw new Error(`cannot resolve ${MAIN_REF} or refs/heads/${branch}`)
  const merged = mergedCommit(git, repoRoot, main.stdout, tip.stdout)
  if ('conflict' in merged)
    return { ok: false, detail: `merge conflict with main: ${merged.conflict.join(',')}` }
  const prefix = 'kovo-flake-recheck-'
  const run = withScratchWorktree({ repoRoot, sha: merged.sha, env, git, prefix }, (wt, runEnv) => {
    const missing = files.filter(f => !existsSync(join(wt, f)))
    if (missing.length) return { ok: false, detail: `not in merged tree: ${missing.join(',')}` }
    // A parent `node --test` context would make the child report into it (exit 0) instead of failing.
    const { NODE_TEST_CONTEXT: _parent, ...childEnv } = runEnv
    const t = spawnSync(process.execPath, ['--test', '--test-force-exit', ...files], {
      cwd: wt,
      env: childEnv,
      encoding: 'utf8',
      timeout: FLAKE_RECHECK_TIMEOUT_MS,
      killSignal: 'SIGKILL',
      maxBuffer: 64 << 20,
    })
    if (t.status === 0) return { ok: true, detail: 'pass' }
    const out = [t.stdout, t.stderr, t.error?.message].filter(Boolean).join('\n')
    const why =
      out.split('\n').find(l => /^\s*not ok\b|Error/.test(l)) ?? out.trim().split('\n').at(-1)
    return { ok: false, detail: `exit=${t.status ?? t.signal} ${why ?? ''}`.trim() }
  })
  if ('failed' in run) throw new Error(`cannot open a scratch worktree of ${merged.sha}`)
  return run
}

/**
 * job-done entry point (kovo-dispatch-results failPre): the flake recheck of a failed pre-enqueue check
 * against the job's own commits since `baseSha` and a merged-tree isolated retry.
 */
export function recheckPreEnqueueFlake(
  job: { stream: string; branch: string | null; baseSha?: string | null },
  pre: PreEnqueueResult,
  deps: { repoRoot: string; git: Git; env: Env; say: (line: string) => void },
): FlakeRecheckVerdict {
  const { branch, baseSha } = job
  const touched = () => {
    if (!branch || !baseSha) return null
    try {
      return branchOwnChanges({ repoRoot: deps.repoRoot, branch, baseSha, targetRefs: ['main'] })
    } catch (err) {
      if (err instanceof BranchChangesError) return null
      throw err
    }
  }
  const rerun = (files: readonly string[]) => {
    if (!branch) throw new Error('no branch')
    return rerunIsolatedOnMergedTree({ ...deps, branch }, files)
  }
  return preEnqueueFlakeRecheck(job.stream, pre, { touched, rerun, say: deps.say })
}
