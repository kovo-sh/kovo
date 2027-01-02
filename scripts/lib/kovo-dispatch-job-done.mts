/**
 * kovo-dispatch around one job's run: detach / re-attach the resume worktree (`prepareResume`, `syncResumeWorktree`) and
 * the `job-done` hook (`runJobDoneWithResume`) with its scratch-worktree PRE_GATE_OXFMT safety net.
 */

import { existsSync, mkdtempSync, readFileSync, rmSync, symlinkSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { checkAgentDocsDispatch } from './agent-docs-dispatch.mts'
import { isGeminiAgentDocsAuthor } from './dispatch-agy.mts'
import { runKernelGuardedPreMerge } from './kovo-dispatch-kernel-guard.mjs'
import { defaultGit } from './kovo-dispatch-kernel-overlap.mts'
import { preMergeSeamResult, runPreMergeChain } from './kovo-dispatch-preflight-review.mjs'
import { detachResumeWorktree, reattachResumeWorktree } from './kovo-dispatch-repo-context.mts'
import { hostParked } from './host-parked.mts'
import { externalSalvageSkip } from './kovo-dispatch-repo.mts'
import { runJobDone, runPreGateOxfmtAll } from './kovo-dispatch-results.mjs'
import { BRANCH_PREFIX } from './kovo-dispatch-usage.mts'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import type { ReattachResult } from './kovo-dispatch-repo-context.mts'
import type { KernelGuardResult } from './kovo-dispatch-kernel-guard.mjs'
import type {
  PreGateOxfmtDeps,
  PreGateOxfmtJob,
  PreGateOxfmtResult,
} from './kovo-dispatch-results.mjs'
import type { Env, Git, PlannedJob, Say, Sink } from './kovo-dispatch-types.mts'

/** The resume facts a ctx job carries (`branch` absent: agents/<stream>). */
interface ResumeRef {
  readonly worktree: string | null
  readonly branch?: string | null
}
/** The run ctx fields read here; `runJobDone` owns (and re-validates) the rest. */
interface JobDoneCtx {
  readonly jobs?: Readonly<Record<string, { stream: string; resume?: ResumeRef } | undefined>>
  readonly external?: boolean
}
type GateJob = Parameters<typeof checkAgentDocsDispatch>[0]
interface GateDeps {
  readonly repoRoot: string
  readonly say: Say
}

/**
 * job-done PRE_GATE_OXFMT safety net: with no local worktree (a remote branch pulled back, or a resumed
 * branch from an older worker-exec), check `job.branch` out in a throwaway worktree (node_modules
 * symlinked), run the same pre-gate there, and always remove it in `finally`. A parked host
 * (host-parked.mts) needs no checkout: the pre-gate formats the branch on a pool node.
 */
export function preGateOxfmtWithScratch(
  job: PreGateOxfmtJob,
  deps: PreGateOxfmtDeps = {},
): PreGateOxfmtResult {
  const exists = deps.exists ?? existsSync
  const say = deps.say ?? (() => {})
  if (
    job.mode !== 'implement' ||
    !job.branch ||
    (job.localWorktree && exists(job.localWorktree)) ||
    !deps.repoRoot ||
    hostParked(deps.env ?? process.env).kind !== 'open'
  ) {
    return runPreGateOxfmtAll(job, deps)
  }
  const git = deps.git ?? defaultGit
  const dir = mkdtempSync(join(resolveKovoTmpDir(deps.env ?? process.env), 'kovo-pregate-oxfmt-'))
  const wt = join(dir, 'wt')
  try {
    if (git(deps.repoRoot, ['worktree', 'add', '--quiet', wt, job.branch]).code !== 0) {
      say(`[kovo-dispatch] PRE_GATE_OXFMT job=${job.stream} fixed=0 reason=scratch-worktree-failed`)
      return { fixed: false, reason: 'scratch-worktree-failed' }
    }
    for (const nm of ['node_modules', join('worker', 'node_modules')]) {
      const src = join(deps.repoRoot, nm)
      if (existsSync(src) && existsSync(dirname(join(wt, nm))) && !existsSync(join(wt, nm)))
        symlinkSync(src, join(wt, nm))
    }
    return runPreGateOxfmtAll({ ...job, localWorktree: wt }, { ...deps, git })
  } finally {
    git(deps.repoRoot, ['worktree', 'remove', '--force', wt])
    rmSync(dir, { recursive: true, force: true })
    git(deps.repoRoot, ['worktree', 'prune'])
  }
}

/**
 * Before dispatch: a clean checked-out resume worktree is detached so remote-exec's forced pull-back
 * can update agents/<stream>. If it turned dirty since planning, the job is pinned local (fail closed).
 */
export function prepareResume(
  job: PlannedJob,
  { git = defaultGit, say = () => {} }: { git?: Git; say?: Say } = {},
): PlannedJob {
  if (!job.resume?.detachDuringRemote) return job
  const d = detachResumeWorktree({
    worktree: job.resume.worktree as string, // detachDuringRemote: the branch is checked out there
    branchTipSha: job.resume.branchTipSha,
    git,
    say,
  })
  if (d.ok && d.via === 'remote_pull') {
    say(
      `[kovo-dispatch] RESUME_REMOTE_PULL job=${job.stream} worktree=${job.resume.worktree} reason=${d.reason}`,
    )
  }
  if (d.ok) return job
  say(
    `[kovo-dispatch] RESUME_PINNED_LOCAL job=${job.stream} worktree=${job.resume.worktree} reason=${d.reason}`,
  )
  job.resume = null
  job.placement = {
    ...job.placement,
    candidates: ['local'],
    pinnedLocal: d.reason,
    remoteEligible: false,
  }
  job.remote = null
  const { remoteBranch: _drop, ...rb } = job.runBatchJob
  job.runBatchJob = { ...rb, remoteBundle: false, remoteBaseRef: job.baseSha } // a resume tip on an attached worktree is a no-op
  return job
}

/** Re-attach a detached resume worktree; a refusal leaves edits untouched and prints a diagnostic. */
export function syncResumeWorktree(
  stream: string,
  resume: ResumeRef,
  {
    git = defaultGit,
    say = () => {},
    exists,
  }: {
    git?: Git
    say?: Say
    exists?: (path: string) => boolean
  } = {},
): ReattachResult {
  const r = reattachResumeWorktree({
    worktree: resume.worktree,
    branch: resume.branch ?? `${BRANCH_PREFIX}${stream}`,
    git,
    exists,
  })
  if (!r.ok) {
    say(
      `[kovo-dispatch] RESUME_SYNC_REFUSED job=${stream} worktree=${resume.worktree} reason=${r.reason} ` +
        `(commits are on ${resume.branch ?? `${BRANCH_PREFIX}${stream}`}; save your edits, then git checkout it there)`,
    )
  }
  return r
}

/** The pre-merge seam of one job: docs and kernel-manifest guards, then the kernel review and preflight lanes. */
export const preMergeReview = (
  job: GateJob,
  gateDeps: GateDeps,
): KernelGuardResult | { ok: false; detail: string } =>
  checkAgentDocsDispatch(job, { ...gateDeps, isDocsAuthor: isGeminiAgentDocsAuthor }) ??
  runKernelGuardedPreMerge(job, gateDeps, (j, d) => preMergeSeamResult(runPreMergeChain(j, d)))

/** `job-done` hook: re-attach the resume worktree onto the pulled-back tip first, then the shared hook. */
export async function runJobDoneWithResume(
  argv: readonly string[],
  deps: { readonly env?: Env; readonly stderr?: Sink; readonly git?: Git } = {},
): Promise<number> {
  const env = deps.env ?? process.env
  const stderr = deps.stderr ?? process.stderr
  const i = argv.indexOf('--ctx')
  let external = false
  if (i >= 0 && argv[i + 1]) {
    let job: { stream: string; resume?: ResumeRef } | null = null
    try {
      const ctx = JSON.parse(readFileSync(argv[i + 1], 'utf8')) as JobDoneCtx
      job = ctx.jobs?.[env.JOB_NAME as string] ?? null
      external = ctx.external === true
    } catch {
      job = null // runJobDone reports the unreadable ctx itself
    }
    if (job?.resume)
      syncResumeWorktree(job.stream, job.resume, {
        git: deps.git,
        say: l => stderr.write(`${l}\n`),
      })
  }
  const salvage = external ? { salvageHandoff: externalSalvageSkip } : {} // guardian tsc + sim-gate never verify it
  return runJobDone(argv, {
    preGateOxfmt: preGateOxfmtWithScratch,
    runKernelReview: preMergeReview,
    ...salvage,
    ...deps,
  })
}
