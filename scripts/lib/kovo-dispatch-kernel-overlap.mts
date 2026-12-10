/**
 * R3-05 overlap for kovo-dispatch job-done: on an auto-merge kernel-lane implement job, the (synchronous,
 * ~minutes) review chain and the pre-enqueue fast check run CONCURRENTLY on the same formatted head. Enqueue
 * still requires BOTH to pass; nothing about either check is relaxed:
 *   - the pre-enqueue check runs in an async child process (`startPreEnqueueChild`: this script in
 *     `--pre-enqueue-child` mode, job JSON in argv) so it overlaps a review chain that blocks the event loop
 *     in `spawnSync` (a stdin EOF would only reach the child once that loop resumes);
 *   - both results bind to one head: the branch head is read before, between and after the two checks, and
 *     the check reports the head it saw at its own start / end;
 *   - the check runs where the job's code lives (`preEnqueueRoute`, the selector `preEnqueueCheckJob` uses): an
 *     attached worktree is checked in a private detached snapshot of the head it binds to, so in-flight
 *     reviewer edits cannot leak into its tsc / tests; a remote job without one checks its pulled-back tip;
 *   - only a result that ran the touched tests counts: a no-verdict skip (`NO_VERDICT_SKIPS`, e.g. a cold
 *     snapshot's `tsc-cold-cache`) re-runs on the remote-tip path, and a result whose route is no longer the
 *     job's route (the review chain attached the worktree) re-runs like a stale head;
 *   - a head the review chain attests (`review.head`, e.g. a Reviewed-by or fix commit) invalidates only the
 *     concurrent pre-enqueue result -> the check re-runs on that head before enqueue;
 *   - any other head movement discards both results and re-runs them serially (review, then pre-enqueue) under
 *     the same binding: the serial check must run on exactly the head the serial review passed on (unchanged,
 *     or the reviewer's own descendant commit); a head that moves again fails the job closed.
 * Logs `KERNEL_REVIEW_OVERLAP job=<s> review_ms=<n> pre_enqueue_ms=<n> saved_ms=<n>`.
 */

import { spawn, spawnSync as nodeSpawnSync } from 'node:child_process'
import { copyFileSync, existsSync, mkdirSync } from 'node:fs'
import { join, resolve as resolvePath } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  type PreEnqueueJob,
  type PreEnqueueResult,
  type PreEnqueueRoute,
  preEnqueueCheckRoute,
  preEnqueueRoute,
} from './pre-enqueue-check.mts'
import { withScratchWorktree } from './with-scratch-worktree.mts'

// Untyped .mjs sibling: typed dynamic import (the job-done failure detail the review chain itself reports).
const { KERNEL_REVIEW_FAILED } = (await import(
  new URL('./kovo-dispatch-kernel-review.mjs', import.meta.url).href
)) as { KERNEL_REVIEW_FAILED: string }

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
  /** The route `preEnqueueRoute` selected at the check's start (before any no-verdict remote-tip re-run). */
  route: PreEnqueueRoute['kind']
  /** Wall-clock bounds of the check itself (not the child boot), for the overlap `saved_ms`. */
  startedAt: number
  finishedAt: number
}
export type PreEnqueueDeps = { repoRoot: string; remote: boolean; git: Git; say: Say; env: Env }
type OverlapJob = PreEnqueueJob & { branch: string }

const PRE_ENQUEUE_CHILD_FLAG = '--pre-enqueue-child'
const OVERLAP_SCRIPT = fileURLToPath(import.meta.url)
const STDERR_TAIL_CHARS = 2000
const TSC_BUILDINFO = join('.kovo', 'tsc.tsbuildinfo')
/**
 * Pre-enqueue skips that ran no touched test (transient worktree state, or a worktree without a warm
 * buildinfo): such a result never satisfies the overlap; the check re-runs on the remote-tip path.
 */
const NO_VERDICT_SKIPS = new Set([
  'dirty',
  'not-on-branch',
  'no-worktree',
  'diff-failed',
  'tsc-cold-cache',
])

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

/**
 * The pre-enqueue check bracketed by the branch head it ran against, on the route `preEnqueueRoute` selects:
 * an attached worktree runs the warm tsc + touched-test check in a private detached snapshot of `headStart`
 * (never in the worktree the reviewer edits; no git probe takes its index.lock), a remote job without one
 * runs the remote-tip check. A result that ran no touched test (`NO_VERDICT_SKIPS`, e.g. a snapshot without
 * warm buildinfo -> `tsc-cold-cache`) re-runs on the remote-tip path, which requires a test verdict.
 * An unresolvable branch head / base throws (fail closed).
 */
export function preEnqueueWithHeads(job: OverlapJob, deps: PreEnqueueDeps): PreEnqueueRun {
  const { git, repoRoot, say } = deps
  const startedAt = Date.now()
  const headStart = branchHead(git, repoRoot, job.branch)
  if (!headStart)
    throw new Error(`pre-enqueue check for ${job.stream}: unresolvable ${job.branch} head`)
  const route = preEnqueueRoute(job, deps.remote)
  let pre =
    route.kind === 'worktree'
      ? snapshotCheck({ ...job, localWorktree: route.dir }, headStart, deps)
      : preEnqueueCheckRoute(job, route, deps)
  if (!ranVerdict(pre) && route.kind !== 'remote-tip') {
    say(
      `[kovo-dispatch] PRE_ENQUEUE_REMOTE_TIP job=${job.stream} route=${route.kind} skipped=${skippedOf(pre)}`,
    )
    pre = preEnqueueCheckRoute(job, { kind: 'remote-tip' }, deps)
  }
  const headEnd = branchHead(git, repoRoot, job.branch)
  return { pre, headStart, headEnd, route: route.kind, startedAt, finishedAt: Date.now() }
}

const skippedOf = (pre: PreEnqueueResult): string => (pre.ok ? (pre.skipped ?? '') : '')
/** False for a passing result that ran no touched test; a failure is always a verdict. */
const ranVerdict = (pre: PreEnqueueResult): boolean => !NO_VERDICT_SKIPS.has(skippedOf(pre))

function snapshotCheck(
  job: OverlapJob & { localWorktree: string },
  sha: string,
  deps: PreEnqueueDeps,
): PreEnqueueResult {
  const { git, repoRoot, env } = deps
  const r = withScratchWorktree(
    { repoRoot, sha, env, git, prefix: 'kovo-overlap-pre-' },
    (snap, runEnv) => {
      const warm = join(job.localWorktree, TSC_BUILDINFO)
      if (existsSync(warm)) {
        mkdirSync(join(snap, '.kovo'), { recursive: true })
        copyFileSync(warm, join(snap, TSC_BUILDINFO))
      }
      // A detached snapshot reports `HEAD` for `rev-parse --abbrev-ref HEAD`; it IS the commit under check.
      return preEnqueueCheckRoute(
        { ...job, localWorktree: snap, branch: 'HEAD' },
        { kind: 'worktree', dir: snap },
        { ...deps, env: runEnv },
      )
    },
  )
  if ('failed' in r)
    throw new Error(
      `pre-enqueue check for ${job.stream}: could not open a snapshot of ${short(sha)}`,
    )
  return r
}

/**
 * Production pre-enqueue runner: this script as an async child (`--pre-enqueue-child <job JSON>`,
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
    const input = JSON.stringify({ job, repoRoot, remote })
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
    /** The job runs on a remote node (the `preEnqueueRoute` input the check itself uses). */
    remote: boolean
    say: Say
  },
): Promise<{ review: OverlapReview; pre: PreEnqueueResult | null }> {
  const { runReview, startPreEnqueue, git, repoRoot, remote, say } = deps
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
  if (stable && counts(preRun.value, head0)) return { review, pre }
  // A head the review chain attests (its own fix / Reviewed-by commit) only stales the concurrent check; any
  // third head observed by the check (or a head that left and came back) is foreign movement -> serial.
  const attested =
    headReview === headFinal &&
    headFinal !== head0 &&
    vouches(review, head0, headFinal) &&
    [headStart, headEnd].every(h => h === head0 || h === headFinal)
  if (stable || attested) {
    const why = stable ? stale(preRun.value) : `review_head=${short(headFinal)}`
    say(`${tag}_RERUN job=${job.stream} mode=pre-enqueue ${why}`)
    const again = await startPreEnqueue()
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
  const last = await startPreEnqueue()
  if (!boundTo(last, reviewed))
    return headMoved(
      `pre-enqueue ${short(last.headStart)}..${short(last.headEnd)} route=${last.route} != ${short(reviewed)}`,
    )
  return counted(serial, last)

  /** `to` is the head the passing review stands for: unchanged since `from`, or its own descendant commit. */
  function vouches(r: OverlapReview, from: string | null, to: string | null): boolean {
    if (from === null || to === null) return false
    return to === from || (r.head === to && isAncestor(git, repoRoot, from, to))
  }
  /** The run checked exactly head `h` on the route the job has now (the route the serial order would take). */
  function boundTo(run: PreEnqueueRun, h: string | null): boolean {
    const onHead = h !== null && run.headStart === h && run.headEnd === h && head() === h
    return onHead && run.route === preEnqueueRoute(job, remote).kind
  }
  /** Bound AND it ran the touched tests: the only result that can stand beside a passing review. */
  function counts(run: PreEnqueueRun, h: string | null): boolean {
    return boundTo(run, h) && ranVerdict(run.pre)
  }
  function stale(run: PreEnqueueRun): string {
    return ranVerdict(run.pre)
      ? `route=${run.route}->${preEnqueueRoute(job, remote).kind}`
      : `skipped=${skippedOf(run.pre)}`
  }
  /** A bound run that still ran no touched test fails closed (never "passed"). */
  function counted(r: OverlapReview, run: PreEnqueueRun) {
    if (ranVerdict(run.pre)) return { review: r, pre: run.pre }
    say(
      `${tag}_NO_VERDICT job=${job.stream} skipped=${skippedOf(run.pre)} (no touched-test verdict; failing closed)`,
    )
    return { review: { ok: false, detail: KERNEL_REVIEW_FAILED }, pre: null }
  }
  function headMoved(why: string): { review: OverlapReview; pre: null } {
    say(`${tag}_HEAD_MOVED job=${job.stream} ${why} (serial re-run; failing closed)`)
    return { review: { ok: false, detail: KERNEL_REVIEW_FAILED }, pre: null }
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
