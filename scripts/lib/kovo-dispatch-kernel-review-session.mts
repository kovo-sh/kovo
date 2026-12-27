/**
 * One placed session of the R3-05 review chain (kovo-dispatch-kernel-review.mjs) on the branch worktree: the reviewer,
 * its fix-up, or the single author revision after a structured rejection.
 */
import type { spawnSync as nodeSpawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { DEFAULT_EXPECTED_MODEL } from '../dispatch-worker.mjs'
import { LOCAL_NODE } from './agy-node-registry.mts'
import type { KernelReviewer } from './kernel-review-spillover-fallback.mts'
import { buildReviewerArgv } from './kovo-dispatch-kernel-review-brief.mts'
import { tail } from './kovo-dispatch-kernel-review-gates.mts'
import { branchHeadSha } from './kovo-dispatch-kernel-review-lane.mts'
import {
  kernelRepairCommitProblem,
  kernelRepairWorktreeProblem,
} from './kovo-dispatch-repair-brief.mts'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { writeGeneratedBrief } from './log-redact.mts'
import {
  type PostJobRef,
  type PostJobSessionSpec,
  runPostJobSession,
} from './post-job-placement.mts'

/** The finished job's fields the chain's sessions and guards read. */
export interface KernelReviewJob extends PostJobRef {
  readonly reviewModel?: string
  readonly reviewEffort?: string | null
  readonly allowKernel?: boolean
  readonly lease?: readonly string[]
  readonly closesPostReviews?: readonly string[]
}
export interface SessionDeps {
  readonly repoRoot: string
  readonly env: NodeJS.ProcessEnv
  readonly say: (line: string) => void
  readonly spawnSync: typeof nodeSpawnSync
  readonly opts: {
    readonly cwd: string
    readonly env: NodeJS.ProcessEnv
    readonly encoding: 'utf8'
    readonly maxBuffer: number
  }
}
/** What a session pins on top of its worktree and prompt file (`buildReviewerArgv`). */
interface SessionPin {
  readonly model?: string | null
  readonly effort?: string | null
  readonly reviewer?: KernelReviewer
  readonly expectedModel?: string
}
type PlacedSession = ReturnType<typeof runPostJobSession>
type RepairScope = Parameters<typeof kernelRepairCommitProblem>[2]
type AuthorRevision =
  | { readonly head: string }
  | { readonly problem: string; readonly noCommit?: true }

/** The `buildReviewerArgv` pin of a session that writes the fix instead of reviewing it. */
export const AUTHOR_SESSION_PIN = Object.freeze({ expectedModel: DEFAULT_EXPECTED_MODEL })

/** One dispatch-worker session on the branch worktree, placed like a coding worker (POST-JOB-PLACEMENT). */
export function runPlacedSession(
  job: KernelReviewJob,
  prompt: string,
  tmpPrefix: string,
  { repoRoot, env, say, spawnSync, opts }: SessionDeps,
  pin: SessionPin = {},
): PlacedSession {
  const tmp = mkdtempSync(join(resolveKovoTmpDir(env), tmpPrefix))
  try {
    const promptFile = join(tmp, 'prompt.md')
    writeGeneratedBrief(promptFile, prompt)
    const local = { worktree: job.localWorktree, promptFile }
    // A remote session's commits are pulled back onto the branch before any later check runs on the pulled
    // head, and its stdout (the verdict line) crosses as the remote stdout frame; local only when no remote is
    // eligible. Nothing uncommitted ever survives a remote session, so the protocol never relies on it.
    const session: PostJobSessionSpec = {
      prompt,
      argv: at => buildReviewerArgv({ ...at, ...pin }),
      runLocal: () => spawnSync(process.execPath, buildReviewerArgv({ ...local, ...pin }), opts),
    }
    // A neon review runs on exactly the AgY node selectKernelReviewer picked (the signed-in account its quota check
    // counted; pool nodes may lack agy sign-in), never moved; a forced neon without a qualified node stays local.
    const node = pin.reviewer?.kind === 'neon' ? (pin.reviewer.node ?? LOCAL_NODE) : null
    return runPostJobSession(job, session, { repoRoot, env: opts.env, say, spawnSync }, node)
  } finally {
    rmSync(tmp, { recursive: true, force: true })
  }
}

/**
 * The single author revision session: `{ head }` = the new branch head, a strict descendant of the pre-revision
 * head; `{ problem }` when the session fails, makes no commit, rewrites the branch, or git cannot answer.
 */
export function runAuthorRevision(
  job: KernelReviewJob,
  prompt: string,
  passDeps: SessionDeps,
  scope: RepairScope | null,
  expectedHead: string | null | undefined,
): AuthorRevision {
  const { repoRoot, spawnSync } = passDeps
  const before = branchHeadSha(repoRoot, job.branch, spawnSync)
  if (!before) return { problem: `cannot resolve ${job.branch} before the revision` }
  if (expectedHead && before !== expectedHead)
    return { problem: 'branch moved since the counterexample review' }
  const dirty = () => scope && kernelRepairWorktreeProblem(job.localWorktree, passDeps)
  const beforeProblem = dirty()
  if (beforeProblem) return { problem: beforeProblem }
  const rev = runPlacedSession(job, prompt, 'kovo-kernel-revise-', passDeps, AUTHOR_SESSION_PIN)
  if (rev.status !== 0)
    return { problem: `author revision exit=${rev.status ?? 'signal'}: ${tail(rev)}` }
  const after = branchHeadSha(repoRoot, job.branch, spawnSync)
  if (!after) return { problem: `cannot resolve ${job.branch} after the revision` }
  const afterProblem = dirty()
  if (afterProblem) return { problem: afterProblem }
  if (after === before) return { problem: 'author revision made no new commit', noCommit: true }
  const args = ['-C', repoRoot, 'merge-base', '--is-ancestor', before, after]
  if (spawnSync('git', args, { encoding: 'utf8' }).status !== 0)
    return { problem: `author revision rewrote ${before.slice(0, 12)} -> ${after.slice(0, 12)}` }
  const outside = scope && kernelRepairCommitProblem(before, after, scope, passDeps)
  if (outside) return { problem: outside }
  return { head: after }
}
