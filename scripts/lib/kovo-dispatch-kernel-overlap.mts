/**
 * R3-05 overlap for kovo-dispatch job-done: on an auto-merge kernel-lane implement job, the (synchronous,
 * ~minutes) review chain and the pre-enqueue fast check run CONCURRENTLY on the same formatted head. Enqueue
 * still requires BOTH to pass; nothing about either check is relaxed:
 *   - the pre-enqueue check runs in an async child process (`startPreEnqueueChild`: this script in
 *     `--pre-enqueue-child` mode, job JSON in argv) so it overlaps a review chain that blocks the event loop
 *     in `spawnSync` (a stdin EOF would only reach the child once that loop resumes);
 *   - both results bind to one head: the branch head is read before, between and after the two checks, and
 *     the check reports the head it saw at its own start / end;
 *   - the shared pre-enqueue check pins the observed branch head and checks it merged with current main
 *     in a scratch worktree, so in-flight reviewer edits cannot leak into tsc or the impacted tests;
 *   - a cold typecheck is retried if the review makes a warm buildinfo available; an unexpected skip
 *     of the entire check cannot satisfy the overlap;
 *   - a head the review chain attests (`review.head`: a Reviewed-by or fix commit, or the one auto-revise author
 *     commit a brand-new review then passed) invalidates only the concurrent pre-enqueue result -> the check
 *     re-runs on that head before enqueue;
 *   - any other head movement discards both results and re-runs them serially (review, then pre-enqueue) under
 *     the same binding: the serial check must run on exactly the head the serial review passed on (unchanged,
 *     or the reviewer's own descendant commit); a head that moves again fails the job closed.
 * Logs `KERNEL_REVIEW_OVERLAP job=<s> review_ms=<n> pre_enqueue_ms=<n> saved_ms=<n>`.
 */

import { spawn, spawnSync as nodeSpawnSync } from 'node:child_process'
import { resolve as resolvePath } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  type PreEnqueueJob,
  type PreEnqueueResult,
  preEnqueueCheckJob,
  preEnqueueWarmBuildInfo,
} from './pre-enqueue-check.mts'

type Env = Record<string, string | undefined>
type GitResult = { code: number; stdout: string; stderr: string }
type Git = (cwd: string, args: string[], timeout?: number) => GitResult
type Say = (line: string) => void
/**
 * A review-chain result; `head` is the branch head its gates passed on (fresh review / preflight only). The chain
 * spends its auto-revise round once per job, so the serial re-run below never starts a second revision.
 */
export type OverlapReview = { ok: boolean; detail?: string; head?: string | null }
export type PreEnqueueRun = {
  pre: PreEnqueueResult
  headStart: string | null
  headEnd: string | null
  /** Wall-clock bounds of the check itself (not the child boot), for the overlap `saved_ms`. */
  startedAt: number
  finishedAt: number
}
export type PreEnqueueDeps = { repoRoot: string; git: Git; say: Say; env: Env }
type OverlapJob = PreEnqueueJob & { branch: string }

const PRE_ENQUEUE_CHILD_FLAG = '--pre-enqueue-child'
const OVERLAP_SCRIPT = fileURLToPath(import.meta.url)
const STDERR_TAIL_CHARS = 2000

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

/** Check the committed branch head in the shared pre-enqueue scratch merge and bracket it with ref reads. */
export function preEnqueueWithHeads(job: OverlapJob, deps: PreEnqueueDeps): PreEnqueueRun {
  const { git, repoRoot } = deps
  const startedAt = Date.now()
  const headStart = branchHead(git, repoRoot, job.branch)
  if (!headStart)
    throw new Error(`pre-enqueue check for ${job.stream}: unresolvable ${job.branch} head`)
  const pre = preEnqueueCheckJob(job, { ...deps, sha: headStart })
  const headEnd = branchHead(git, repoRoot, job.branch)
  return { pre, headStart, headEnd, startedAt, finishedAt: Date.now() }
}

/**
 * Production pre-enqueue runner: this script as an async child (`--pre-enqueue-child <job JSON>`,
 * `PreEnqueueRun` JSON on stdout, `say` lines on stderr) with the real git, so it keeps running while the
 * parent is blocked in the synchronous review chain. A failing child (e.g. an unresolvable branch tip)
 * rejects, exactly like the in-process call threw.
 */
export function startPreEnqueueChild(
  job: OverlapJob,
  deps: PreEnqueueDeps,
): Promise<PreEnqueueRun> {
  const { repoRoot, env, say } = deps
  return new Promise((resolve, reject) => {
    const input = JSON.stringify({ job, repoRoot })
    const child = spawn(process.execPath, [OVERLAP_SCRIPT, PRE_ENQUEUE_CHILD_FLAG, input], {
      cwd: repoRoot,
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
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
  })
}

function runPreEnqueueChildMain(input: string): void {
  const { job, repoRoot } = JSON.parse(input) as {
    job: OverlapJob
    repoRoot: string
  }
  const say = (line: string) => process.stderr.write(`${line}\n`)
  const run = preEnqueueWithHeads(job, { repoRoot, git: defaultGit, say, env: process.env })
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
    /** Starts one check logging through `say` (the concurrent run's lines are held until the review passes). */
    startPreEnqueue: (say: Say) => Promise<PreEnqueueRun>
    reviewFailureDetail: string
    git: Git
    repoRoot: string
    say: Say
  },
): Promise<{ review: OverlapReview; pre: PreEnqueueResult | null }> {
  const { runReview, startPreEnqueue, reviewFailureDetail, git, repoRoot, say } = deps
  const head = () => branchHead(git, repoRoot, job.branch)
  const tag = `[kovo-dispatch] KERNEL_REVIEW_OVERLAP`
  const started = Date.now()
  const head0 = head()
  // Parity with the serial path (no check after a failed review): the concurrent check's log is replayed
  // only once the review passed; a failed review drops it (a failing check still surfaces as the merge row).
  const held: string[] = []
  const settled: Promise<Settled<PreEnqueueRun>> = startPreEnqueue(line => held.push(line)).then(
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
  if (review.ok) for (const line of held) say(line)
  const wallMs = Date.now() - started
  const preMs = preRun.value ? preRun.value.finishedAt - preRun.value.startedAt : wallMs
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
  const problem = verdictProblem(pre)
  if (stable && !problem) return { review, pre }
  // A head the review chain attests (its own fix / Reviewed-by commit) only stales the concurrent check; any
  // third head observed by the check (or a head that left and came back) is foreign movement -> serial.
  const attested =
    headReview === headFinal &&
    headFinal !== head0 &&
    vouches(review, head0, headFinal) &&
    [headStart, headEnd].every(h => h === head0 || h === headFinal)
  if (stable || attested) {
    const why = stable ? problem : `review_head=${short(headFinal)}`
    say(`${tag}_RERUN job=${job.stream} mode=pre-enqueue ${why}`)
    const again = await startPreEnqueue(say)
    if (boundTo(again, headFinal)) return counted(review, again)
  }
  const heads = `head=${short(head0)} review_head=${short(headReview)} pre_heads=${short(headStart)}..${short(headEnd)}`
  say(`${tag}_RERUN job=${job.stream} mode=serial ${heads} final=${short(head())}`)
  // Serial fallback, held to the same binding: the check must run on exactly the head the review passed on.
  const serialFrom = head()
  const serial = await runReview()
  if (!serial.ok) return { review: serial, pre: null }
  const reviewed = head()
  if (!vouches(serial, serialFrom, reviewed))
    return headMoved(`review ${short(serialFrom)} -> ${short(reviewed)}`)
  const last = await startPreEnqueue(say)
  if (!boundTo(last, reviewed))
    return headMoved(
      `pre-enqueue ${short(last.headStart)}..${short(last.headEnd)} != ${short(reviewed)}`,
    )
  return counted(serial, last)

  /** `to` is the head the passing review stands for: unchanged since `from`, or its own descendant commit. */
  function vouches(r: OverlapReview, from: string | null, to: string | null): boolean {
    if (from === null || to === null) return false
    return to === from || (r.head === to && isAncestor(git, repoRoot, from, to))
  }
  function boundTo(run: PreEnqueueRun, h: string | null): boolean {
    return h !== null && run.headStart === h && run.headEnd === h && head() === h
  }
  function verdictProblem(pre: PreEnqueueResult): string | null {
    if (!pre.ok) return null
    if (pre.skipped && pre.skipped !== 'disabled' && pre.skipped !== 'no-changes')
      return `skipped=${pre.skipped}`
    if (pre.tsc === 'skipped:tsc-cold-cache' && preEnqueueWarmBuildInfo(job, repoRoot))
      return 'warm_buildinfo=available'
    return null
  }
  function counted(r: OverlapReview, run: PreEnqueueRun) {
    const why = verdictProblem(run.pre)
    if (!why) return { review: r, pre: run.pre }
    say(`${tag}_NO_VERDICT job=${job.stream} ${why} (failing closed)`)
    return { review: { ok: false, detail: reviewFailureDetail }, pre: null }
  }
  function headMoved(why: string): { review: OverlapReview; pre: null } {
    say(`${tag}_HEAD_MOVED job=${job.stream} ${why} (serial re-run; failing closed)`)
    return { review: { ok: false, detail: reviewFailureDetail }, pre: null }
  }
}

function isAncestor(git: Git, repoRoot: string, from: string, to: string): boolean {
  return git(repoRoot, ['merge-base', '--is-ancestor', from, to]).code === 0
}

if (
  process.argv[1] &&
  pathToFileURL(resolvePath(process.argv[1])).href === import.meta.url &&
  process.argv[2] === PRE_ENQUEUE_CHILD_FLAG
) {
  try {
    runPreEnqueueChildMain(process.argv[3] ?? '')
  } catch (err) {
    process.stderr.write(`${err instanceof Error ? (err.stack ?? err.message) : String(err)}\n`)
    process.exitCode = 1
  }
}
