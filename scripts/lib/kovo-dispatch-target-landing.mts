/**
 * kovo-dispatch `--target-branch`: create + TARGET_SYNC the integration branch, fast-merge green rows onto it through the
 * lease gate, and promote it to main (`--promote-main`).
 */

import type { ChildProcess } from 'node:child_process'
import { HANDOFF_OVERRIDE_DETAIL } from './gate-override.mts'
import { killCmdGroup } from './kovo-dispatch-dag-cmd.mts'
import { runMergeStreamOffLoop } from './kovo-dispatch-dag-landing.mts'
import { landWithLeaseGate } from './kovo-dispatch-dag-lease.mjs'
import { ensureTargetBranch, fastMergeOntoTarget, targetLockDir } from './kovo-dispatch-helpers.mjs'
import { defaultGit } from './kovo-dispatch-kernel-overlap.mts'
import { fileLeaseRebaseRows } from './kovo-dispatch-lease-rebase.mts'
import { mergeFailureDetail } from './kovo-dispatch-merge-failure.mts'
import { withMergeLock } from './kovo-dispatch-merge-lock.mjs'
import { PREMERGE_HEAD_UNATTESTED } from './kovo-dispatch-preflight-review.mjs'
import { resolveRepoContext, worktreeIsDirty } from './kovo-dispatch-repo-context.mts'
import { ABORT_EXIT_CODE, finalExitCode } from './kovo-dispatch-results.mjs'
import {
  NO_TARGET_SYNC_FLAG,
  resolveTargetSyncConflict,
  settleTargetSyncConflict,
  spawnResolverDispatch,
  syncTargetBranch,
} from './kovo-dispatch-target-branch.mts'
import { TARGET_REF_NOT_FF_DETAIL } from './kovo-dispatch-target-ref.mts'
import { targetSyncJobDetail } from './kovo-dispatch-target-sync-report.mts'
import { SELF } from './kovo-dispatch-usage.mts'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { ALREADY_ON_MAIN_DETAIL } from './no-commits-outcome.mts'
import type { RunAbort } from './kovo-dispatch-dag-targets.mts'
import type { TargetMergeResult } from './kovo-dispatch-helpers.mjs'
import type { TargetSync, TargetSyncConflict } from './kovo-dispatch-target-branch.mts'
import type {
  DispatchDeps,
  DispatchOpts,
  DispatchPlan,
  DispatchResult,
  Env,
  Git,
  Say,
} from './kovo-dispatch-types.mts'

/** One row's landing: the fast-merge outcome, or why no attested head could land. */
type TargetLanding =
  | { readonly intMerge: TargetMergeResult }
  | { readonly exit: 1; readonly detail: string }

/** --target-branch (auto-merge default, not --hold): fast-merge each green implement row onto the integration branch (per-target lock). */
export async function landRowsOnTarget(
  res: DispatchResult,
  plan: DispatchPlan,
  deps: DispatchDeps,
  { env, say }: { env: Env; say: Say },
): Promise<DispatchResult> {
  const t = plan.targetBranch
  if (!t?.intMerge) return res
  const git = deps.git ?? defaultGit
  let changed = false
  let landings = 0
  for (const row of res.rows) {
    if (
      row.exit !== 0 ||
      row.mode !== 'implement' ||
      !row.branch ||
      row.detail === ALREADY_ON_MAIN_DETAIL
    )
      continue
    if (row.detail === HANDOFF_OVERRIDE_DETAIL) continue // handoff_override: never landed
    const { branch, attestedHead } = row
    const planJob = plan.jobs.find(j => j.stream === row.stream)
    const onWait = () => say(`[kovo-dispatch] INT_MERGE_WAIT job=${row.stream} lock=${t.lock}`)
    const isDirty = (wt: string) => worktreeIsDirty(wt, git)
    const gate = { say, env, touchedFiles: deps.leaseTouchedFiles, overrun: deps.overrun }
    const landed = await landWithLeaseGate(
      row,
      planJob,
      plan,
      gate,
      async (): Promise<TargetLanding> => {
        if (!attestedHead) {
          // no pre-merge lane attested a head (hook-less recovery / legacy seam): never land
          say(`[kovo-dispatch] INT_MERGE_REFUSED_UNATTESTED job=${row.stream} branch=${row.branch}`)
          return { exit: 1, detail: PREMERGE_HEAD_UNATTESTED }
        }
        const intMerge = await withMergeLock(
          t.lock,
          () => {
            const targetWorktree =
              resolveRepoContext(plan.repoRoot, { env, git }).worktreeByBranch.get(t.ref) ?? null
            const src = { branch, head: attestedHead }
            return fastMergeOntoTarget({
              repoRoot: plan.repoRoot,
              target: t.ref,
              ...src,
              git,
              targetWorktree,
              isDirty,
            })
          },
          { onWait },
        )
        return { intMerge }
      },
    )
    if (!('intMerge' in landed)) {
      Object.assign(row, landed) // the refused row (lease violation; branch preserved, not landed)
      fileLeaseRebaseRows([row], plan.jobs, { env, say }) // executePlan's hook never sees target-path refusals
      changed = true
      continue
    }
    const merge = landed.intMerge
    say(
      `[kovo-dispatch] INT_MERGE_DONE job=${row.stream} into=${t.ref} exit=${merge.exit} ${merge.line}`,
    )
    row.merge = merge
    if (merge.exit !== 0) {
      row.exit = 1
      const details: Record<string, string> = {
        conflict: 'int-merge-conflict',
        'not-ff': TARGET_REF_NOT_FF_DETAIL,
        'head-moved': PREMERGE_HEAD_UNATTESTED,
      }
      row.detail = details[merge.status] ?? 'int-merge-failed'
      changed = true
    } else landings++
  }
  if (landings) await deps.syncTargetEarly?.(t.ref) // before the rows release their dependents
  return changed ? { exitCode: finalExitCode(res.rows.map(r => r.exit)), rows: res.rows } : res
}

interface PromoteIo {
  readonly repoRoot: string
  readonly env: Env
  readonly deps: Pick<DispatchDeps, 'git'>
  readonly say: Say
  readonly unlanded: readonly string[]
  readonly abort: RunAbort
}
type PromoteOpts = Pick<DispatchOpts, 'promoteMain' | 'targetBranch'>

/**
 * --promote-main: ONE authoritative merge-stream.sh of the fully wired integration branch, only when all jobs are green
 * AND landed. `unlanded` names the jobs that exited 0 without landing (handoff_override): the target lacks their work.
 * The merge child runs off the event loop: sibling DAG nodes' exits, lease heartbeats and SIGTERM are served meanwhile.
 * After an abort no merge starts, and the abort kills a running one.
 */
export async function promoteTargetToMain(
  opts: PromoteOpts,
  exitCode: number,
  { repoRoot, env, deps, say, unlanded, abort }: PromoteIo,
): Promise<number> {
  if (!opts.promoteMain) return exitCode
  const ref = opts.targetBranch as string // validateTargetOpts: --promote-main requires --target-branch
  if (exitCode !== 0) {
    say(
      `[kovo-dispatch] PROMOTE_MAIN_SKIPPED target=${ref} reason=not-all-jobs-green exit=${exitCode}`,
    )
    return exitCode
  }
  if (unlanded.length > 0) {
    say(
      `[kovo-dispatch] PROMOTE_MAIN_SKIPPED target=${ref} reason=unlanded-jobs unlanded=${unlanded.join(',')}`,
    )
    return 1
  }
  if (!(await syncTarget(ref, repoRoot, { git: deps.git ?? defaultGit, env, say })).ok) {
    say(`[kovo-dispatch] PROMOTE_MAIN_SKIPPED target=${ref} reason=target-sync-failed`)
    return 1
  }
  if (abort.aborted) {
    say(`[kovo-dispatch] PROMOTE_MAIN_SKIPPED target=${ref} reason=aborted`)
    return ABORT_EXIT_CODE
  }
  const label = `promote-main target=${ref}`
  const m = await runMergeStreamOffLoop(ref, { repoRoot, env, say, abort, label })
  const detail = m.exit === 0 ? '' : ` detail=${mergeFailureDetail(m)}` // no verdict: merge-unsettled, never merge-failed
  say(`[kovo-dispatch] PROMOTE_MAIN_DONE target=${ref} exit=${m.exit}${detail} ${m.line ?? ''}`)
  return m.exit !== 0 && abort.aborted ? ABORT_EXIT_CODE : m.exit
}

/**
 * The run's own promotion, after every job settled: `promoteTargetToMain` in an abort scope of its own, since the DAG's
 * signal handlers are gone by then and the merge child's process group no longer hears the terminal's Ctrl-C.
 */
export async function promoteRunToMain(
  opts: PromoteOpts,
  exitCode: number,
  {
    deps,
    ...io
  }: Omit<PromoteIo, 'abort' | 'deps'> & {
    readonly deps: Pick<DispatchDeps, 'git' | 'signalTarget'>
  },
): Promise<number> {
  const signals = (deps.signalTarget ?? process) as Pick<NodeJS.EventEmitter, 'on' | 'off'>
  const abort = { aborted: false, children: new Set<ChildProcess>() }
  const onSignal = () => {
    abort.aborted = true
    for (const c of abort.children) killCmdGroup(c, 'SIGTERM')
  }
  const names = ['SIGTERM', 'SIGINT'] as const
  for (const n of names) signals.on(n, onSignal)
  try {
    return await promoteTargetToMain(opts, exitCode, { ...io, deps, abort })
  } finally {
    for (const n of names) signals.off(n, onSignal)
  }
}

/**
 * Create the integration branch from main when absent (never for --dry-run), then TARGET_SYNC it with upstream.
 * `{ ok: true, moved }`, or `{ ok: false, detail }` (the jobs' result-line detail) on a creation or sync failure.
 */
export async function ensureTarget(
  opts: Pick<DispatchOpts, 'targetBranch' | 'noTargetSync' | 'repo' | 'pool'>,
  repoRoot: string,
  deps: Pick<DispatchDeps, 'git' | 'stderr' | 'targetSyncResolver'>,
  say: Say,
  env: Env,
  external: boolean,
): Promise<{ ok: true; moved: boolean } | { ok: false; detail: string }> {
  if (!opts.targetBranch) return { ok: true, moved: false }
  const git = deps.git ?? defaultGit
  const r = ensureTargetBranch({ repoRoot, ref: opts.targetBranch, git })
  say(`[kovo-dispatch] ${r.ok ? 'TARGET_BRANCH' : 'TARGET_BRANCH_FAILED'} ${r.note}`)
  if (!r.ok) return { ok: false, detail: `target-branch ${r.note}` }
  if (opts.noTargetSync) {
    say(
      `[kovo-dispatch] TARGET_SYNC_SKIPPED target=${opts.targetBranch} reason=${NO_TARGET_SYNC_FLAG}`,
    )
    return { ok: true, moved: false }
  }
  const ref = opts.targetBranch
  const resync = () => syncTarget(ref, repoRoot, { git, env, say })
  let s = await resync()
  if (s.status === 'conflict') {
    const write = (c: string) => (deps.stderr ?? process.stderr).write(c)
    const run = deps.targetSyncResolver ?? spawnResolverDispatch({ cwd: repoRoot, env, write })
    const at = {
      ref: opts.targetBranch,
      repoRoot,
      repo: opts.repo,
      script: SELF,
      scratchRoot: resolveKovoTmpDir(env),
      pool: opts.pool,
    }
    const resolve = (conflict: TargetSyncConflict) =>
      resolveTargetSyncConflict({ ...at, conflict, run, resync, say })
    s = await settleTargetSyncConflict({
      conflict: s,
      ref: opts.targetBranch,
      external,
      resolve,
      env,
      say,
    })
  }
  return s.ok
    ? { ok: true, moved: s.status !== 'up-to-date' }
    : { ok: false, detail: targetSyncJobDetail(s) }
}

/** Merge origin/main / main into the integration branch under its per-target lock (kovo-dispatch-target-branch.mts). */
async function syncTarget(
  ref: string,
  repoRoot: string,
  { git, env, say }: { git: Git; env: Env; say: Say },
): Promise<TargetSync> {
  const ctx = resolveRepoContext(repoRoot, { env, git })
  const input = {
    repoRoot,
    ref,
    git,
    scratchRoot: resolveKovoTmpDir(env),
    isDirty: (wt: string) => worktreeIsDirty(wt, git),
    targetWorktree: ctx.worktreeByBranch.get(ref) ?? null,
  }
  const s = await withMergeLock(targetLockDir(ctx.commonDir, ref), () => syncTargetBranch(input))
  say(`[kovo-dispatch] ${s.ok ? 'TARGET_SYNC' : 'TARGET_SYNC_FAILED'} status=${s.status} ${s.line}`)
  return s
}
