/**
 * R3-05 overlap for kovo-dispatch job-done: on an auto-merge kernel-lane implement job, the (synchronous,
 * ~minutes) review chain and the pre-enqueue fast check run CONCURRENTLY on the same formatted head. Enqueue
 * still requires BOTH to pass; nothing about either check is relaxed:
 *   - the pre-enqueue check runs in an async child process (`startPreEnqueueChild`: this script in
 *     `--pre-enqueue-child` mode) so it overlaps a review chain that blocks the event loop in `spawnSync`;
 *   - both results bind to one head: the branch head is read before, between and after the two checks, and
 *     the check reports the head it saw at its own start / end;
 *   - a head the review chain attests (`review.head`, e.g. a Reviewed-by or fix commit) invalidates only the
 *     concurrent pre-enqueue result -> the check re-runs on that head before enqueue;
 *   - any other head movement discards both results and re-runs them serially (review, then pre-enqueue).
 * Logs `KERNEL_REVIEW_OVERLAP job=<s> review_ms=<n> pre_enqueue_ms=<n> saved_ms=<n>`.
 */

import { spawn, spawnSync as nodeSpawnSync } from 'node:child_process'
import { resolve as resolvePath } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  type PreEnqueueJob,
  type PreEnqueueResult,
  preEnqueueCheckJob,
} from './pre-enqueue-check.mts'

type Env = Record<string, string | undefined>
type GitResult = { code: number; stdout: string; stderr: string }
type Git = (cwd: string, args: string[], timeout?: number) => GitResult
type Say = (line: string) => void
/** A review-chain result; `head` is the branch head its gates passed on (fresh review / preflight only). */
export type OverlapReview = { ok: boolean; detail?: string; head?: string | null }
export type PreEnqueueRun = {
  pre: PreEnqueueResult
  headStart: string | null
  headEnd: string | null
  finishedAt: number
}
export type PreEnqueueDeps = { repoRoot: string; remote: boolean; git: Git; say: Say; env: Env }
type OverlapJob = PreEnqueueJob & { branch: string }

const PRE_ENQUEUE_CHILD_FLAG = '--pre-enqueue-child'
const OVERLAP_SCRIPT = fileURLToPath(import.meta.url)
const STDERR_TAIL_CHARS = 2000
/** Pre-enqueue skips caused by transient worktree state a concurrently running reviewer can produce. */
const WORKTREE_STATE_SKIPS = new Set(['dirty', 'not-on-branch', 'no-worktree', 'diff-failed'])

export function defaultGit(cwd: string, args: string[], timeout?: number): GitResult {
  const r = nodeSpawnSync('git', ['-C', cwd, ...args], {
    encoding: 'utf8',
    timeout,
    killSignal: 'SIGKILL',
  })
  return { code: r.status ?? 1, stdout: (r.stdout ?? '').trim(), stderr: (r.stderr ?? '').trim() }
}

/** Commit SHA of `refs/heads/<branch>` in `repoRoot` (shared with its worktrees), or null when git fails. */
export function branchHead(git: Git, repoRoot: string, branch: string): string | null {
  const r = git(repoRoot, ['rev-parse', '--verify', `refs/heads/${branch}^{commit}`])
  return r.code === 0 && r.stdout ? r.stdout : null
}

/** The pre-enqueue check bracketed by the branch head it ran against. */
export function preEnqueueWithHeads(job: OverlapJob, deps: PreEnqueueDeps): PreEnqueueRun {
  const headStart = branchHead(deps.git, deps.repoRoot, job.branch)
  const pre = preEnqueueCheckJob(job, deps)
  const headEnd = branchHead(deps.git, deps.repoRoot, job.branch)
  return { pre, headStart, headEnd, finishedAt: Date.now() }
}

/**
 * Production pre-enqueue runner: this script as an async child (`--pre-enqueue-child`, job JSON on stdin,
 * `PreEnqueueRun` JSON on stdout, `say` lines on stderr) with the real git, so it keeps running while the
 * parent is blocked in the synchronous review chain. A failing child (e.g. an unresolvable remote tip)
 * rejects, exactly like the in-process call threw.
 */
export function startPreEnqueueChild(
  job: OverlapJob,
  deps: PreEnqueueDeps,
): Promise<PreEnqueueRun> {
  const { repoRoot, remote, env, say } = deps
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [OVERLAP_SCRIPT, PRE_ENQUEUE_CHILD_FLAG], {
      cwd: repoRoot,
      env,
      stdio: ['pipe', 'pipe', 'pipe'],
    })
    let out = ''
    let err = ''
    let pending = ''
    child.stdout.setEncoding('utf8').on('data', (c: string) => (out += c))
    child.stderr.setEncoding('utf8').on('data', (c: string) => {
      err = `${err}${c}`.slice(-STDERR_TAIL_CHARS)
      const lines = `${pending}${c}`.split('\n')
      pending = lines.pop() ?? ''
      for (const l of lines) if (l.trim()) say(l)
    })
    child.once('error', reject)
    child.once('close', (code, signal) => {
      if (pending.trim()) say(pending)
      if (code !== 0) {
        const why = `exit=${code ?? signal}: ${err.trim().split('\n').slice(-6).join(' | ')}`
        reject(new Error(`pre-enqueue check for ${job.stream} failed (${why})`))
        return
      }
      try {
        resolve(JSON.parse(out) as PreEnqueueRun)
      } catch (e) {
        reject(new Error(`pre-enqueue check for ${job.stream}: unparseable child result (${e})`))
      }
    })
    child.stdin.end(JSON.stringify({ job, repoRoot, remote }))
  })
}

async function runPreEnqueueChildMain(): Promise<void> {
  let input = ''
  for await (const c of process.stdin) input += c
  const { job, repoRoot, remote } = JSON.parse(input) as {
    job: OverlapJob
    repoRoot: string
    remote: boolean
  }
  const say = (line: string) => process.stderr.write(`${line}\n`)
  const run = preEnqueueWithHeads(job, { repoRoot, remote, git: defaultGit, say, env: process.env })
  process.stdout.write(JSON.stringify(run))
}

const short = (sha: string | null | undefined) => (sha ? sha.slice(0, 12) : '-')
type Settled<T> = { value: T; error?: undefined } | { error: unknown; value?: undefined }

/**
 * Run the review chain and the pre-enqueue check concurrently; returns `{ review, pre }` where `pre` is the
 * check result bound to the reviewed head (null when the check could not produce one for a failed review).
 * A throwing review re-throws after the check settles; a throwing check re-throws only when the review passed.
 */
export async function runKernelReviewOverlap(
  job: OverlapJob,
  deps: {
    runReview: () => OverlapReview | Promise<OverlapReview>
    startPreEnqueue: () => Promise<PreEnqueueRun>
    git: Git
    repoRoot: string
    say: Say
  },
): Promise<{ review: OverlapReview; pre: PreEnqueueResult | null }> {
  const { runReview, startPreEnqueue, git, repoRoot, say } = deps
  const head = () => branchHead(git, repoRoot, job.branch)
  const tag = `[kovo-dispatch] KERNEL_REVIEW_OVERLAP`
  const started = Date.now()
  const head0 = head()
  const settled: Promise<Settled<PreEnqueueRun>> = startPreEnqueue().then(
    value => ({ value }),
    (error: unknown) => ({ error }),
  )
  let review: OverlapReview
  try {
    review = await runReview()
  } catch (err) {
    await settled
    throw err
  }
  const reviewMs = Date.now() - started
  const headReview = head()
  const preRun = await settled
  const wallMs = Date.now() - started
  const preMs = preRun.value ? preRun.value.finishedAt - started : wallMs
  const savedMs = Math.max(0, reviewMs + preMs - wallMs)
  say(`${tag} job=${job.stream} review_ms=${reviewMs} pre_enqueue_ms=${preMs} saved_ms=${savedMs}`)
  if (!review.ok) {
    if (preRun.error !== undefined)
      say(`${tag}_PRE_ERROR job=${job.stream} ${String(preRun.error)}`)
    return { review, pre: preRun.value?.pre ?? null }
  }
  if (!preRun.value) throw preRun.error
  const { pre, headStart, headEnd } = preRun.value
  const headFinal = head()
  const stable =
    head0 !== null && [headReview, headFinal, headStart, headEnd].every(h => h === head0)
  const skipped = pre.ok ? (pre.skipped ?? '') : ''
  if (stable && !WORKTREE_STATE_SKIPS.has(skipped)) return { review, pre }
  // A head the review chain attests (its own fix / Reviewed-by commit) only stales the concurrent check.
  const attested = headFinal !== null && headReview === headFinal && review.head === headFinal
  if (stable || attested) {
    const why = stable ? `skipped=${skipped}` : `review_head=${short(headFinal)}`
    say(`${tag}_RERUN job=${job.stream} mode=pre-enqueue ${why}`)
    const again = await startPreEnqueue()
    if ([again.headStart, again.headEnd, head()].every(h => h === headFinal))
      return { review, pre: again.pre }
  }
  const heads = `head=${short(head0)} review_head=${short(headReview)} pre_heads=${short(headStart)}..${short(headEnd)}`
  say(`${tag}_RERUN job=${job.stream} mode=serial ${heads} final=${short(head())}`)
  const serial = await runReview()
  if (!serial.ok) return { review: serial, pre: null }
  return { review: serial, pre: (await startPreEnqueue()).pre }
}

if (
  process.argv[1] &&
  pathToFileURL(resolvePath(process.argv[1])).href === import.meta.url &&
  process.argv[2] === PRE_ENQUEUE_CHILD_FLAG
) {
  runPreEnqueueChildMain().catch((err: unknown) => {
    process.stderr.write(`${err instanceof Error ? (err.stack ?? err.message) : String(err)}\n`)
    process.exitCode = 1
  })
}
