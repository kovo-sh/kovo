/**
 * One placed session of the R3-05 review chain (kovo-dispatch-kernel-review.mjs) on the branch worktree: the reviewer,
 * its fix-up, or the single author revision after a structured rejection.
 */
import type { spawnSync as nodeSpawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { DEFAULT_EXPECTED_MODEL } from '../dispatch-worker.mjs'
import { capInvocation } from './child-mem-cap.mts'
import { type KernelReviewer, neonNodes } from './kernel-review-spillover-fallback.mts'
import { buildReviewerArgv } from './kovo-dispatch-kernel-review-brief.mts'
import { tail } from './kovo-dispatch-kernel-review-gates.mts'
import { branchHeadSha } from './kovo-dispatch-kernel-review-lane.mts'
import { sayKernelStep } from './kovo-dispatch-kernel-steps.mts'
import {
  kernelRepairCommitProblem,
  kernelRepairWorktreeProblem,
} from './kovo-dispatch-repair-brief.mts'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { writeGeneratedBrief } from './log-redact.mts'
import {
  type NodeSession,
  POST_JOB_KIND,
  type PostJobDeps,
  type PostJobRef,
  type PostJobSessionSpec,
  runPostJobSession,
  runSessionOnNodes,
  type SessionKind,
} from './post-job-placement.mts'
import type { SpawnResult } from './post-job-remote-session.mts'
import { OOM_EXIT_CODE } from './worker-memcap.mjs'

/** The finished job's fields the chain's sessions and guards read. */
export interface KernelReviewJob extends PostJobRef {
  readonly reviewModel?: string
  readonly reviewEffort?: string | null
  readonly allowKernel?: boolean
  readonly lease?: readonly string[]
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

/**
 * A session on this host under this checkout's memory cap, whatever launcher it starts. A cap kill is named on stderr
 * and turns a failure into exit 137; a session that lost only a child to the cap and still exited 0 keeps its 0, so a
 * rejection it printed stands. An invalid cap setting fails the session.
 */
function runLocalCapped(
  argv: readonly string[],
  { spawnSync, opts }: Pick<SessionDeps, 'spawnSync' | 'opts'>,
): SpawnResult {
  let capped: ReturnType<typeof capInvocation>
  try {
    capped = capInvocation(
      { command: process.execPath, args: argv, env: opts.env },
      { role: 'post-job', cwd: opts.cwd, hostEnv: opts.env, capKills: 'scope' },
    )
  } catch (err) {
    return { status: 1, stdout: '', stderr: `memory cap: ${(err as Error).message}` }
  }
  const r = spawnSync(capped.command, capped.args, { ...opts, env: capped.env })
  const memKill = capped.finish({ exitCode: r.status, signal: r.signal })
  if (memKill === null) return r
  const status = r.status === 0 ? 0 : OOM_EXIT_CODE
  return { ...r, status, stderr: `${r.stderr}\n[child-mem-cap] post-job ${memKill}` }
}

/** `run` one dispatch-worker session on the branch worktree; its prompt file lives as long as the call. */
function withSessionSpec<T>(
  job: KernelReviewJob,
  prompt: string,
  tmpPrefix: string,
  { repoRoot, env, say, spawnSync, opts }: SessionDeps,
  pin: SessionPin,
  step: 'review' | 'repair',
  run: (session: PostJobSessionSpec, at: PostJobDeps) => T,
): T {
  const tmp = mkdtempSync(join(resolveKovoTmpDir(env), tmpPrefix))
  const askedAt = Date.now()
  let placedAt: number | null = null
  const onPlaced = () => void (placedAt = Date.now())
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
      runLocal: () => runLocalCapped(buildReviewerArgv({ ...local, ...pin }), { spawnSync, opts }),
    }
    return run(session, { repoRoot, env: opts.env, say, spawnSync, onPlaced })
  } finally {
    sayKernelStep(say, job.stream, 'wait', askedAt, `for=${step}`, placedAt ?? Date.now())
    if (placedAt !== null) sayKernelStep(say, job.stream, step, placedAt)
    rmSync(tmp, { recursive: true, force: true })
  }
}

/** One Claude session, placed like a coding worker (POST-JOB-PLACEMENT); `kind`: what the pool places and bills. */
export function runPlacedSession(
  job: KernelReviewJob,
  prompt: string,
  tmpPrefix: string,
  deps: SessionDeps,
  pin: Omit<SessionPin, 'reviewer'> = {},
  kind: SessionKind = POST_JOB_KIND.session,
): PlacedSession {
  const step = kind === POST_JOB_KIND.repair ? 'repair' : 'review'
  return withSessionSpec(job, prompt, tmpPrefix, deps, pin, step, (session, at) =>
    runPostJobSession(job, session, at, kind),
  )
}

/**
 * One session of the chain's reviewer. Opus is placed like a coding worker; Neon waits for a node that can run it
 * (`neonNodes`, read again on every pick) and is `unavailable` when none does.
 */
export function runReviewerSession(
  job: KernelReviewJob,
  prompt: string,
  tmpPrefix: string,
  deps: SessionDeps,
  pin: SessionPin & { readonly reviewer: KernelReviewer },
): NodeSession {
  return withSessionSpec(job, prompt, tmpPrefix, deps, pin, 'review', (session, at) =>
    pin.reviewer.kind === 'neon'
      ? runSessionOnNodes(job, session, at, () => neonNodes(deps.env))
      : { kind: 'ran', result: runPostJobSession(job, session, at) },
  )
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
  const [pin, kind] = [AUTHOR_SESSION_PIN, POST_JOB_KIND.repair]
  const rev = runPlacedSession(job, prompt, 'kovo-kernel-revise-', passDeps, pin, kind)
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
