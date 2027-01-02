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
 *     of the entire check cannot satisfy the overlap; an infra-inconclusive check (`preEnqueueDeferral`) bound to
 *     the head the passing review attests defers to the merge train with that attestation
 *     (`KERNEL_REVIEW_OVERLAP_DEFERRED_TO_TRAIN`): the train's gate runs every check, nothing is skipped;
 *   - a head the review chain attests (`review.head`: a Reviewed-by or fix commit, or the one auto-revise author
 *     commit a brand-new review then passed) invalidates only the concurrent pre-enqueue result -> the check
 *     re-runs on that head before enqueue; when the concurrent check PASSED on the pre-review head and the
 *     review delta touches only pin/test files (`pinOnlyReviewDelta`), the re-run keeps every merged-tree
 *     check but runs only the corpus/pin data routes' suites (test-impact `dataFileRoute`) + the touched tests
 *     (`KERNEL_REVIEW_OVERLAP_PIN_ONLY_FAST`); any other delta (src/**, scripts/**, package*.json, ...) or a
 *     non-passing pre-review check re-runs the full selection unchanged;
 *   - a passing review writes the branch, so the tip is settled first (two equal head reads,
 *     branch-tip-settle.mts; a tip still moving fails closed) and a concurrent check not bound to the settled tip is
 *     superseded: its held lines are dropped (`KERNEL_REVIEW_OVERLAP_PRE_SUPERSEDED`) and only the one re-run on
 *     the settled head reports (never a double PRE_ENQUEUE_FAIL);
 *   - any other head movement discards both results and re-runs them serially (review, then pre-enqueue) under
 *     the same binding: the serial check must run on exactly the head the serial review passed on (unchanged,
 *     or the reviewer's own descendant commit); a head that moves again fails the job closed.
 * The review starts at once (kovo-dispatch-kernel-steps.mts `startKernelReview`, with the fuzzers beside it), and so does
 * the kernel fast guard (`runKernelFastGuard`: the reviewer-checklist ratchets, the commit-trailer guards and the guard
 * suites), on a scratch checkout of the observed head: a session may be editing the job's worktree. Either ends the
 * review as soon as it has failed for good, and the job gets its merge-failed row (an auto-repairable bounce):
 *   - the check: a failure while the review runs gets the job-done flake recheck at once (`FlakeRechecks.beside`). Only a
 *     failure that recovers there, or is a load flake, leaves the review alone;
 *   - the guard: failed suites run once more at once on the merged tree (`FlakeRechecks.guard`). A case that fails again
 *     there is the verdict, and the head's ledger row is the guard's failure (the cancelled check writes none). Anything
 *     else (a static check, a retry that passed, never ran or was not eligible) waits for the check. A check that passed
 *     contradicts the guard: only logged. A check that failed too decides as above; for one that crashed the guard's
 *     failure is rechecked in its place.
 * Ending it (`ReviewRun.cancel`) also ends whatever else still runs on that head. A session that has given its verdict is
 * not thrown away: a pass is recorded and its memo serves the repaired branch, a failed review stays the job's detail.
 * When the review repairs a rejection itself, its brief also names the failure known by then, and the checks of the
 * replaced head are ended: the check runs again on the head the fresh review attests.
 * The rechecks run in a child, so this process keeps relaying logs and can cancel at any time. A review that ends first
 * waits for the others: no result leaves here before every check has one.
 * Logs `KERNEL_REVIEW_OVERLAP job=<s> review_ms=<n> pre_enqueue_ms=<n> saved_ms=<n>`.
 */

import { type ChildProcess, spawnSync as nodeSpawnSync } from 'node:child_process'
import { existsSync, realpathSync } from 'node:fs'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  type PreEnqueueJob,
  type PreEnqueueResult,
  preEnqueueCheckJob,
  preEnqueueWarmBuildInfo,
} from './pre-enqueue-check.mts'
import { resolveMergeTrainQueueDir } from './kovo-state-dir.mts'
import {
  preEnqueueDeferral,
  recordPreEnqueueVerdict,
  skippedResult,
} from './pre-enqueue-deferral.mts'
import {
  BRANCH_TIP_SETTLE_MAX_MS,
  BRANCH_TIP_SETTLE_POLL_MS,
  awaitSettledBranchTip,
  sleepMs,
  supersededBy,
} from './branch-tip-settle.mts'
import type { FlakeRecheckVerdict } from './kovo-dispatch-auto-merge.mts'
import type { FlakeRechecks, GuardRecheck } from './kovo-dispatch-flake-rechecks.mts'
import { kernelLaneOf } from './kernel-lane.mts'
import {
  KERNEL_GUARD_REASONS,
  type KernelFastGuardVerdict,
  runKernelFastGuard,
} from './pre-enqueue-static-ratchets.mts'
import { runKernelCheck } from './kernel-check-offload.mts'
import {
  type ReviewRun,
  runJsonChild,
  sayKernelStep,
  startStep,
  type StepRun,
} from './kovo-dispatch-kernel-steps.mts'
import { wallClock } from './post-job-placement.mts'
import {
  childVerdict,
  closeExit,
  exitStatus,
  foldInfraVerdict,
  spawnSyncExit,
} from './merge-infra-verdict.mts'
import { KERNEL_REVIEW_CHILD_TIMEOUT_MS } from './merge-train-kernel-review.mts'
import { dataFileRoute } from './test-impact-data-routes.mts'
import {
  type SchedulerSpawn,
  spawnPoolScheduler,
  withLocalPostJobLock,
} from './post-job-remote-offload.mts'
import { formatWorktreeAddFailure, withScratchWorktree } from './with-scratch-worktree.mts'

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
type PreEnqueueFailed = Extract<PreEnqueueResult, { ok: false }>
/** The concurrent check's standing: a verdict, an infra deferral to the merge gate, or no verdict (fail closed). */
type PreVerdict =
  | { readonly kind: 'verdict' }
  | { readonly kind: 'deferred'; readonly fault: string }
  | { readonly kind: 'none'; readonly why: string }
type OverlapJob = PreEnqueueJob & { branch: string; kernelReviewCounterexampleRepairHead?: string }
/**
 * What the guard and the concurrent check say of the pre-review head. Only `failed` (for good: module doc) ends the review;
 * its `failure` is the pre-enqueue merge-failed row auto-repair routes by `failure.reason`.
 */
export type PreReviewOutcome =
  | { readonly kind: 'passed' }
  | { readonly kind: 'recovered-after-flake'; readonly files: readonly string[] }
  /** A pure wall-cap timeout under a saturated pool (flake recheck `load-flake`): deferred to the merge gate. */
  | { readonly kind: 'load-flake-deferred'; readonly files: readonly string[] }
  | { readonly kind: 'failed'; readonly failure: PreEnqueueFailed }
/** One of them, settled. `retried`: the guard's own retry, which stands for the check that never ended. */
type HeadOutcome =
  | Exclude<PreReviewOutcome, { kind: 'failed' }>
  | {
      readonly kind: 'failed'
      readonly failure: PreEnqueueFailed
      readonly by: 'guard' | 'check'
      readonly retried?: Extract<GuardRecheck, { kind: 'confirmed' }>
    }
export type KernelReviewOverlapResult = {
  review: OverlapReview
  pre: PreEnqueueResult | null
  preReview: PreReviewOutcome
}
type OverlapDeps = {
  /** Starts one review of the branch head; `onRepair` as in kovo-dispatch-kernel-steps.mts `StepDeps`. */
  startReview: (onRepair: () => PreEnqueueFailed | null) => ReviewRun
  /** Starts one check logging through `say` (the concurrent run's lines are held until the review passes). */
  startPreEnqueue: (say: Say) => StepRun<PreEnqueueRun>
  /** The pin-only fast check on the reviewed head (default: host-local `preEnqueueWithHeads`, pinned tests). */
  startPinOnlyCheck?: (say: Say, tests: readonly string[]) => Promise<PreEnqueueRun>
  /** The kernel fast guard's failure on `head`, else null (default: `preReviewKernelGuard` in a child process). */
  startPreReviewGuard?: (head: string | null) => StepRun<PreEnqueueFailed | null>
  /** The job-done flake rechecks of this job's failed results. */
  rechecks: FlakeRechecks
  reviewFailureDetail: string
  git: Git
  repoRoot: string
  env: Env
  say: Say
}

/** Review-delta paths the pin-only fast check admits; anything else (src/**, scripts/**, package*.json) is full. */
const PIN_ONLY_PATH_RE = /^(?:tests\/parity\/(?:corpus|pin-signatures)\/.+|tests\/[^/]+\.test\.ts)$/
const TOP_LEVEL_TEST_RE = /^tests\/[^/]+\.test\.ts$/
export type ReviewDeltaEntry = { path: string; deleted: boolean }
const PRE_ENQUEUE_CHILD_FLAG = '--pre-enqueue-child'
/** `--kernel-fast-guard-child --base <ref>`: the fast guard on the cwd worktree, its verdict as one JSON line. */
const FAST_GUARD_CHILD_FLAG = '--kernel-fast-guard-child'
const OVERLAP_SCRIPT = fileURLToPath(import.meta.url)
const OVERLAP_REL = 'scripts/lib/kovo-dispatch-kernel-overlap.mts'
/** `--pre-review-guard-child <job JSON>`: `preReviewKernelGuard` of one head, its failure (or null) as JSON. */
const PRE_REVIEW_GUARD_CHILD_FLAG = '--pre-review-guard-child'
/**
 * The review result of a job whose guard or check failed for good (`PreReviewOutcome` `failed`): the review was cancelled
 * and the job is the pre-enqueue `merge-failed` row (kovo-dispatch-results.mjs MERGE_FAILED, auto-repairable).
 */
const REVIEW_CANCELLED = 'merge-failed'
const KERNEL_GUARD_BASE = 'main'

/**
 * The production job-done git probe (branch heads, review deltas, ancestry, guard pre-checks): serialized host-wide
 * under the `job-done-git` post-job lock, so a burst of simultaneous job completions never stampedes this host.
 */
export function defaultGit(cwd: string, args: readonly string[], timeout?: number): GitResult {
  return withLocalPostJobLock('job-done-git', () => {
    const r = nodeSpawnSync('git', ['-C', cwd, ...args], {
      encoding: 'utf8',
      timeout,
      killSignal: 'SIGKILL',
    })
    const stderr = (r.stderr ?? '').trim() || (r.error ? `git: ${r.error.message}` : '')
    // No exit status (spawn error, ENOBUFS, timeout, kill) is its shell status (127 / 124 / 128+n), never git's
    // exit 1 (merge-tree: conflict; show-ref: missing): callers read only a real git exit as a verdict.
    return { code: exitStatus(spawnSyncExit(r)), stdout: (r.stdout ?? '').trim(), stderr }
  })
}

/** Commit SHA of `refs/heads/<branch>` in `repoRoot` (shared with its worktrees), or null when git fails. */
export function branchHead(git: Git, repoRoot: string, branch: string): string | null {
  const r = git(repoRoot, ['rev-parse', '--verify', `refs/heads/${branch}^{commit}`])
  return r.code === 0 && r.stdout ? r.stdout : null
}

/**
 * The pin-only fast check's test list for a reviewer delta: each parity corpus / pin-signature path's test-impact
 * data route (`dataFileRoute`, the gate's own corpus -> pin-suite edges) plus the touched top-level tests (deleted
 * ones are not run). Null (full re-run) when the delta is empty, unreadable, touches any path outside
 * PIN_ONLY_PATH_RE, routes a path FULL, or selects no test (e.g. only deleted tests).
 */
export function pinOnlyReviewDelta(delta: readonly ReviewDeltaEntry[] | null): string[] | null {
  if (!delta?.length) return null
  if (!delta.every(e => PIN_ONLY_PATH_RE.test(e.path) && !e.path.split('/').includes('..')))
    return null
  const tests = new Set<string>()
  for (const e of delta) {
    if (TOP_LEVEL_TEST_RE.test(e.path)) {
      if (!e.deleted) tests.add(e.path)
      continue
    }
    const route = dataFileRoute(e.path)
    if (route?.mode === 'full') return null // a full-suite data file is never narrowed
    if (route?.mode === 'scoped' || route?.mode === 'kernel-metadata')
      for (const t of route.tests) tests.add(t)
  }
  return tests.size ? [...tests] : null
}

/** `git diff --name-status from..to` as entries (renames split into delete + add); null when git fails. */
export function reviewDelta(
  git: Git,
  repoRoot: string,
  from: string,
  to: string,
): ReviewDeltaEntry[] | null {
  const r = git(repoRoot, ['diff', '--name-status', '--no-renames', '-z', from, to])
  if (r.code !== 0) return null
  const parts = r.stdout.split('\0')
  const out: ReviewDeltaEntry[] = []
  for (let i = 0; i + 1 < parts.length; i += 2)
    out.push({ path: parts[i + 1]!, deleted: parts[i]!.trim() === 'D' })
  return out
}

/**
 * The kernel fast guard on a scratch checkout of `head` when the branch touches the kernel lane: its failure as a
 * pre-enqueue result, else null (green / not applicable / fault, logged).
 */
export function preReviewKernelGuard(
  job: OverlapJob,
  deps: { git: Git; repoRoot: string; say: Say; env: Env; scheduler: SchedulerSpawn },
  head: string | null,
): PreEnqueueFailed | null {
  const { git, repoRoot, say, env, scheduler } = deps
  if (!head) return null
  const changed = git(repoRoot, ['diff', '--name-only', `${KERNEL_GUARD_BASE}...${head}`])
  if (changed.code !== 0) return null
  const startedAt = Date.now()
  const at = { repoRoot, sha: head, env, git, prefix: 'kovo-kernel-guard-' }
  const ran = withScratchWorktree(at, (wt, wtEnv): KernelFastGuardVerdict =>
    kernelLaneOf(wt, changed.stdout.split('\n').filter(Boolean)).length === 0
      ? { kind: 'not-applicable' }
      : kernelFastGuardPlaced(wt, wtEnv, scheduler),
  )
  const v: KernelFastGuardVerdict =
    'kind' in ran ? ran : { kind: 'fault', detail: formatWorktreeAddFailure(ran) }
  const tag = `[kovo-dispatch] KERNEL_REVIEW_PRE_GUARD job=${job.stream} head=${short(head)}`
  const ms = () => Date.now() - startedAt
  if (v.kind === 'fault') say(`${tag} inconclusive elapsed_ms=${ms()} ${v.detail}`)
  if (v.kind === 'pass') say(`${tag} ok=1 checks=${v.checks} suites=${v.suites} elapsed_ms=${ms()}`)
  if (v.kind !== 'fail') return null
  const { failure } = v
  say(`${tag} ok=0 reason=${failure.reason} failed=${failure.failedFiles.join(',') || '-'}`)
  const stats = { elapsedMs: ms(), selected: failure.failedFiles.length, deferredBuild: 0 }
  return { ok: false, ...failure, ...stats, selection: 'kernel-fast-guard: pre-review' }
}

/** `preReviewKernelGuard` as a child, so it overlaps everything else. A crashed child names no verdict: logged, null. */
function startPreReviewGuard(
  job: OverlapJob,
  deps: PreEnqueueDeps,
  head: string | null,
): StepRun<PreEnqueueFailed | null> {
  const { repoRoot, say } = deps
  const env = deps.env as NodeJS.ProcessEnv
  const argv = [
    OVERLAP_SCRIPT,
    PRE_REVIEW_GUARD_CHILD_FLAG,
    JSON.stringify({ job, repoRoot, head }),
  ]
  const start = async (onChild: (c: ChildProcess) => void) => {
    try {
      const at = { cwd: repoRoot, env, say, onChild }
      return await runJsonChild<PreEnqueueFailed | null>(`kernel guard of ${job.stream}`, argv, at)
    } catch (err) {
      const why = (err as Error).message
      say(`[kovo-dispatch] KERNEL_REVIEW_PRE_GUARD job=${job.stream} inconclusive ${why}`)
      return null
    }
  }
  return startStep('KERNEL_REVIEW_PRE_GUARD', job.stream, start, { ...deps, env })
}

/**
 * The kernel fast guard on `wt`: on a pool remote (the worktree's own child entry) when `local` is disabled, else in
 * process under the `kernel-fast-guard` post-job lock. No readable verdict is a `fault` (the guard is inconclusive and
 * R3-05 still runs: the guard can only abort a review early, never stand in for one).
 */
export function kernelFastGuardPlaced(
  wt: string,
  env: Env,
  scheduler: SchedulerSpawn,
): KernelFastGuardVerdict {
  const args = [OVERLAP_REL, FAST_GUARD_CHILD_FLAG, '--base', KERNEL_GUARD_BASE]
  let local: KernelFastGuardVerdict | null = null
  const run = runKernelCheck({
    label: 'kernel-fast-guard',
    cwd: wt,
    local: [process.execPath, ...args],
    remote: args,
    checker: 'worktree',
    pinLocal: null,
    stateFile: null,
    timeoutMs: KERNEL_REVIEW_CHILD_TIMEOUT_MS,
    clock: wallClock,
    env,
    runLocal: () => {
      local = runKernelFastGuard(wt, KERNEL_GUARD_BASE, env, nodeSpawnSync)
      return { status: 0, stdout: '', stderr: '' }
    },
    scheduler,
    say: line => void process.stderr.write(`${line}\n`),
  })
  if (run.where === 'unplaced') return { kind: 'fault', detail: `not offloaded: ${run.reason}` }
  if (run.where === 'local' && local !== null) return local
  const { stdout, status } = run.result
  const v = childVerdict(closeExit(status, null, ''), 'remote kernel fast guard', code =>
    code === 0 ? fastGuardVerdict(stdout) : null,
  )
  return foldInfraVerdict(v, {
    conclusive: verdict => verdict,
    inconclusive: (_fault, detail): KernelFastGuardVerdict => ({ kind: 'fault', detail }),
  })
}

/** A remote fast-guard child's verdict line, validated; anything else is a `fault`. */
function fastGuardVerdict(stdout: string): KernelFastGuardVerdict {
  const fault = (why: string): KernelFastGuardVerdict => ({
    kind: 'fault',
    detail: `remote kernel fast guard exit=0: ${why}`,
  })
  const line = stdout.trim().split('\n').pop() ?? ''
  if (!line.startsWith('{')) return fault('no verdict')
  let v: unknown
  try {
    v = JSON.parse(line)
  } catch (err) {
    return fault(`unparseable verdict (${(err as Error).message})`)
  }
  const o = (v ?? {}) as Record<string, unknown>
  const f = (o.failure ?? {}) as Record<string, unknown>
  const files = Array.isArray(f.failedFiles) ? f.failedFiles : null
  const reason = KERNEL_GUARD_REASONS.find(r => r === f.reason)
  switch (o.kind) {
    case 'not-applicable':
      return { kind: 'not-applicable' }
    case 'pass':
      return typeof o.checks === 'number' && typeof o.suites === 'number'
        ? { kind: 'pass', checks: o.checks, suites: o.suites }
        : fault('malformed pass')
    case 'fault':
      return { kind: 'fault', detail: String(o.detail ?? 'remote fault') }
    case 'fail':
      if (!reason || typeof f.detail !== 'string' || typeof f.firstError !== 'string')
        return fault('malformed failure')
      if (!files?.every((e): e is string => typeof e === 'string'))
        return fault('malformed failure files')
      return {
        kind: 'fail',
        failure: { reason, detail: f.detail, failedFiles: files, firstError: f.firstError },
      }
    default:
      return fault(`unknown verdict kind ${JSON.stringify(o.kind)}`)
  }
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
 * rejects, exactly like the in-process call threw. `onChild` (the DAG abort set, `startPreEnqueueCheck`)
 * sees the child synchronously; a registered child leads its own process group so the owner's group kill also
 * reaches its tsc / test grandchildren (as kovo-dispatch-merge-spawn.mts `spawnCollect`).
 */
export function startPreEnqueueChild(
  job: OverlapJob,
  deps: PreEnqueueDeps & { readonly onChild?: (c: ChildProcess) => void },
): Promise<PreEnqueueRun> {
  const { repoRoot, env, say, onChild } = deps
  const argv = [OVERLAP_SCRIPT, PRE_ENQUEUE_CHILD_FLAG, JSON.stringify({ job, repoRoot })]
  const at = { cwd: repoRoot, env: env as NodeJS.ProcessEnv, say, onChild }
  return runJsonChild<PreEnqueueRun>(`pre-enqueue check for ${job.stream}`, argv, at)
}

/** The check beside a review: `startPreEnqueueChild` that can be cancelled. A cancelled one rejects and ledgers nothing. */
export function startPreEnqueueCheck(
  job: OverlapJob,
  deps: PreEnqueueDeps,
): StepRun<PreEnqueueRun> {
  const start = (onChild: (c: ChildProcess) => void) =>
    startPreEnqueueChild(job, { ...deps, onChild })
  const at = { ...deps, env: deps.env as NodeJS.ProcessEnv }
  return startStep('PRE_ENQUEUE', job.stream, start, at)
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
 * Run the review chain and the pre-enqueue check concurrently; returns `{ review, pre, preReview }` where `pre` is
 * the check result bound to the reviewed head (null when the check could not produce one for a failed review).
 * A throwing review re-throws after the check settles; a throwing check re-throws only when the review passed.
 */
export async function runKernelReviewOverlap(
  job: OverlapJob,
  deps: OverlapDeps,
): Promise<KernelReviewOverlapResult> {
  const { git, repoRoot, say, rechecks } = deps
  const tag = `[kovo-dispatch] KERNEL_REVIEW_OVERLAP`
  const started = Date.now()
  const head0 = branchHead(git, repoRoot, job.branch)
  // Parity with the serial path (no check after a failed review): the concurrent check's log is replayed
  // only once the review passed; a failed review drops it (a failing check still surfaces as the merge row).
  const held: string[] = []
  const check = deps.startPreEnqueue(line => held.push(line))
  const guard = (deps.startPreReviewGuard ?? (h => startPreReviewGuard(job, deps, h)))(head0)
  const s: {
    /** What is known to fail on `head0` and no recheck has cleared. */
    red: PreEnqueueFailed | null
    /** Nothing that runs on `head0` decides anything any more. */
    over: boolean
    /** Set once the review replaces `head0` itself: the end of what ran on it. */
    replaced: Promise<void> | null
    reviewEnded: boolean
  } = { red: null, over: false, replaced: null, reviewEnded: false }
  const endChecks = async (why: string) => {
    s.over = true
    await Promise.all([check.cancel(why), guard.cancel(why), rechecks.cancel(why)])
  }
  const settled: Promise<Settled<PreEnqueueRun>> = check.done.then(
    value => ({ value }),
    (error: unknown) => {
      if (!s.over) return { error }
      // Cancelled: no verdict on `head0`, so whatever head the review attests is checked again.
      const pre = skippedResult('cancelled')
      const [headStart, headEnd] = [head0, head0]
      return { value: { pre, headStart, headEnd, startedAt: started, finishedAt: Date.now() } }
    },
  )
  const run = deps.startReview(() => {
    s.replaced ??= endChecks('repair')
    return s.red
  })
  const reviewed = run.done
    .then(review => ({ review, endedAt: Date.now(), head: branchHead(git, repoRoot, job.branch) }))
    .finally(() => (s.reviewEnded = true))
  reviewed.catch(() => undefined) // read below, once the checks have settled

  /** The flake recheck of a failure of `head0`: only what it does not clear is `failed`. */
  const recheck = async (failure: PreEnqueueFailed, by: 'guard' | 'check') => {
    s.red = failure
    const outcome = recheckedOutcome(await rechecks.beside(failure), failure, by)
    if (outcome.kind !== 'failed') s.red = null
    return outcome
  }
  const checkOutcome = async (): Promise<HeadOutcome> => {
    const { value } = await settled
    // After the review has ended, job-done judges the check's failure, on the head it is bound to.
    if (!value || value.pre.ok || s.over || (s.reviewEnded && !s.red)) return PASSED
    return recheck(value.pre, s.red ? 'guard' : 'check') // a red guard it agrees with came first
  }
  const checked = checkOutcome()
  const guardOutcome = async (): Promise<HeadOutcome> => {
    const failure = await guard.done
    const at = `head=${short(head0)} outcome=${s.over ? 'cancelled' : failure ? 'failed' : 'no-failure'}`
    sayKernelStep(say, job.stream, 'guard', started, at)
    if (!failure || s.over) return PASSED
    s.red ??= failure
    const retried = failure.reason === 'fast-test' ? await recheckGuard(job, deps, failure) : null
    if (s.over) return PASSED
    if (retried?.kind === 'confirmed') return { kind: 'failed', failure, by: 'guard', retried }
    const { value } = await settled
    if (s.over) return PASSED
    if (!value) return recheck(failure, 'guard')
    if (!value.pre.ok) return checked
    s.red = null
    say(
      `${tag}_PRE_REVIEW_GUARD_CONTRADICTED job=${job.stream} (merged-tree check passed; review goes on)`,
    )
    return PASSED
  }

  const outcome = await firstFailed([guardOutcome(), checked])
  if (outcome.kind === 'failed' && !s.replaced) {
    const { failure, by, retried } = outcome
    const [cancelled] = await Promise.all([run.cancel(by), endChecks(by)])
    // A review that had its verdict may have turned to the repair of `head0` meanwhile, this failure in its brief.
    if (!s.replaced) {
      if (retried) {
        // The row the cancelled check would have left: what failed is known, and so are the heads it failed on.
        const { sha, main: testedMain, firstError } = retried
        const result = { ...failure, firstError, testedMain }
        const queueDir = resolveMergeTrainQueueDir(deps.env)
        recordPreEnqueueVerdict(queueDir, { branch: job.branch, sha, result })
      }
      for (const line of held) say(line)
      const end = cancelled ? 'cancelled' : 'had ended'
      say(
        `${tag}_PRE_REVIEW_ABORT job=${job.stream} reason=${failure.reason} by=${by} (R3-05 review ${end})`,
      )
      const review = cancelled ? { ok: false, detail: REVIEW_CANCELLED } : await run.done
      return { review, pre: failure, preReview: { kind: 'failed', failure } }
    }
  }
  await s.replaced
  const preReview = outcome.kind === 'failed' ? PASSED : outcome
  switch (preReview.kind) {
    case 'passed':
      break
    case 'recovered-after-flake':
      say(
        `${tag}_PRE_REVIEW_FLAKE_RECOVERED job=${job.stream} files=${preReview.files.join(',')} (reviewing)`,
      )
      break
    case 'load-flake-deferred':
      say(
        `${tag}_PRE_REVIEW_LOAD_FLAKE job=${job.stream} files=${preReview.files.join(',')} (reviewing; merge gate re-gates)`,
      )
      break
    default:
      return assertNever(preReview)
  }
  return {
    ...(await reviewBoundToHead(job, deps, { started, head0, held, settled, reviewed })),
    preReview,
  }
}

const PASSED = { kind: 'passed' } as const

/** The first outcome that failed for good, at once; else, when all have settled, the one that says more than `passed`. */
function firstFailed(outcomes: readonly Promise<HeadOutcome>[]): Promise<HeadOutcome> {
  const failures = outcomes.map(o =>
    o.then(v => (v.kind === 'failed' ? v : new Promise<never>(() => undefined))),
  )
  const all = Promise.all(outcomes).then(vs => vs.find(v => v.kind !== 'passed') ?? PASSED)
  return Promise.race([...failures, all])
}

/** The immediate retry of a red guard's suites, as one log line and its verdict. */
async function recheckGuard(
  job: OverlapJob,
  { rechecks, say }: Pick<OverlapDeps, 'rechecks' | 'say'>,
  failure: PreEnqueueFailed,
): Promise<GuardRecheck> {
  const startedAt = Date.now()
  const r = await rechecks.guard(failure)
  const result = r.kind === 'confirmed' ? 'still-failing' : `open why=${r.why}`
  say(
    `[kovo-dispatch] KERNEL_REVIEW_PRE_GUARD_RECHECK job=${job.stream} ms=${Date.now() - startedAt} result=${result}`,
  )
  return r
}

/**
 * Only `recovered` ledgers a pass the train admits: any other verdict re-enqueuing the same head is refused on the
 * ledgered FAIL (preEnqueueStanding) and dropped, so it stays a repairable `failed` row.
 */
function recheckedOutcome(
  verdict: FlakeRecheckVerdict,
  failure: PreEnqueueFailed,
  by: 'guard' | 'check',
): HeadOutcome {
  switch (verdict.kind) {
    case 'recovered':
      return { kind: 'recovered-after-flake', files: verdict.files }
    case 'load-flake':
      return { kind: 'load-flake-deferred', files: verdict.files }
    case 'ineligible':
    case 'still-failing':
    case 'capacity-timeout': // the retry never ran: the failure stands (fail closed)
      return { kind: 'failed', failure, by }
    default:
      return assertNever(verdict)
  }
}

function assertNever(x: never): never {
  throw new Error(`kernel overlap: unhandled variant ${JSON.stringify(x)}`)
}

/** The concurrent review + pre-enqueue check once nothing ended the review early, bound to one reviewed head. */
async function reviewBoundToHead(
  job: OverlapJob,
  deps: OverlapDeps,
  s: {
    started: number
    head0: string | null
    held: string[]
    settled: Promise<Settled<PreEnqueueRun>>
    /** The review's result, when it ended, and the branch head right then. */
    reviewed: Promise<{ review: OverlapReview; endedAt: number; head: string | null }>
  },
): Promise<{ review: OverlapReview; pre: PreEnqueueResult | null }> {
  const { startReview, startPreEnqueue, reviewFailureDetail, git, repoRoot, say } = deps
  const { started, head0, held, settled } = s
  const startPinOnly =
    deps.startPinOnlyCheck ??
    (async (lineSay: Say, pinnedTests: readonly string[]) =>
      preEnqueueWithHeads(
        { ...job, pinnedTests },
        { repoRoot, git, say: lineSay, env: process.env },
      ))
  const head = () => branchHead(git, repoRoot, job.branch)
  const tag = `[kovo-dispatch] KERNEL_REVIEW_OVERLAP`
  const {
    review,
    endedAt,
    head: headReview,
  } = await s.reviewed.catch(async err => {
    await settled
    throw err
  })
  const reviewMs = endedAt - started
  const preRun = await settled
  // The overlap window, before the tip settle below.
  const wallMs = Math.max(reviewMs, (preRun.value?.finishedAt ?? Date.now()) - started)
  // R3-05 writes the branch on a pass: settle the tip first, so the check runs ONCE on the final sha and a check
  // superseded mid-flight never reports (no double PRE_ENQUEUE_FAIL); branch-tip-settle.mts.
  const tip = review.ok
    ? await awaitSettledBranchTip({
        readHead: head,
        sleep: sleepMs,
        now: Date.now,
        pollMs: BRANCH_TIP_SETTLE_POLL_MS,
        maxMs: BRANCH_TIP_SETTLE_MAX_MS,
      })
    : null
  const superseded =
    tip?.kind === 'settled' && preRun.value !== undefined && supersededBy(preRun.value, tip.head)
  if (superseded && preRun.value) {
    const { headStart: from, headEnd: to } = preRun.value
    say(
      `${tag}_PRE_SUPERSEDED job=${job.stream} pre_heads=${short(from)}..${short(to)} ` +
        `settled=${short(tip.head)} (R3-05 wrote the branch mid-check; one check runs on the settled head)`,
    )
  } else if (review.ok) for (const line of held) say(line)
  const preMs = preRun.value ? preRun.value.finishedAt - preRun.value.startedAt : wallMs
  const savedMs = Math.max(0, reviewMs + preMs - wallMs)
  say(`${tag} job=${job.stream} review_ms=${reviewMs} pre_enqueue_ms=${preMs} saved_ms=${savedMs}`)
  if (!review.ok) {
    if (preRun.error !== undefined)
      say(`${tag}_PRE_ERROR job=${job.stream} ${String(preRun.error)}`)
    return { review, pre: preRun.value?.pre ?? null }
  }
  if (!preRun.value) throw preRun.error
  if (tip?.kind !== 'settled')
    return headMoved(`branch tip unsettled after ${tip?.waitedMs ?? 0}ms last=${short(tip?.last)}`)
  const { pre, headStart, headEnd } = preRun.value
  const headFinal = tip.head
  const stable =
    head0 !== null && [headReview, headFinal, headStart, headEnd].every(h => h === head0)
  const checked = classifyPre(pre)
  const problem = checked.kind === 'none' ? checked.why : null
  if (stable && checked.kind === 'deferred') return deferredToTrain(review, pre, checked.fault)
  if (stable && checked.kind === 'verdict') return { review, pre }
  // A head the review chain attests only stales the concurrent check, including an observed author repair
  // head that the fresh review attested. Other movement takes the serial path only before a repair.
  const repairHead = job.kernelReviewCounterexampleRepairHead
  const attested =
    headReview === headFinal &&
    headFinal !== head0 &&
    vouches(review, head0, headFinal) &&
    [headStart, headEnd].every(h => h === head0 || h === headFinal || h === repairHead)
  // Pin-only fast check: the concurrent check passed on head0 and the attested delta is pin/test files only.
  const passedOnHead0 =
    pre.ok && !pre.skipped && !problem && headStart === head0 && headEnd === head0
  const pinned =
    attested && passedOnHead0 && head0 && headFinal
      ? pinOnlyReviewDelta(reviewDelta(git, repoRoot, head0, headFinal))
      : null
  if (pinned) {
    say(
      `${tag}_PIN_ONLY_FAST job=${job.stream} review_head=${short(headFinal)} tests=${pinned.join(',')}`,
    )
    const narrow = await startPinOnly(say, pinned)
    if (boundTo(narrow, headFinal)) return counted(review, narrow)
  } else if (stable || attested) {
    const why = stable ? problem : `review_head=${short(headFinal)}`
    say(`${tag}_RERUN job=${job.stream} mode=pre-enqueue ${why}`)
    const again = await startPreEnqueue(say).done
    if (boundTo(again, headFinal)) return counted(review, again)
  }
  const heads = `head=${short(head0)} review_head=${short(headReview)} pre_heads=${short(headStart)}..${short(headEnd)}`
  if (repairHead) return headMoved(`after counterexample repair: ${heads}`)
  say(`${tag}_RERUN job=${job.stream} mode=serial ${heads} final=${short(head())}`)
  // Serial fallback, held to the same binding: the check must run on exactly the head the review passed on.
  const serialFrom = head()
  const serial = await startReview(() => null).done
  if (!serial.ok) return { review: serial, pre: null }
  const reviewed = head()
  if (!vouches(serial, serialFrom, reviewed))
    return headMoved(`review ${short(serialFrom)} -> ${short(reviewed)}`)
  const last = await startPreEnqueue(say).done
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
  function classifyPre(pre: PreEnqueueResult): PreVerdict {
    if (!pre.ok) return { kind: 'verdict' }
    const fault = preEnqueueDeferral(pre)
    if (fault !== null) return { kind: 'deferred', fault }
    if (pre.skipped && pre.skipped !== 'disabled' && pre.skipped !== 'no-changes')
      return { kind: 'none', why: `skipped=${pre.skipped}` }
    if (pre.tsc === 'skipped:tsc-cold-cache' && preEnqueueWarmBuildInfo(job, repoRoot))
      return { kind: 'none', why: 'warm_buildinfo=available' }
    return { kind: 'verdict' }
  }
  function counted(r: OverlapReview, run: PreEnqueueRun) {
    const checked = classifyPre(run.pre)
    switch (checked.kind) {
      case 'verdict':
        return { review: r, pre: run.pre }
      case 'deferred':
        return deferredToTrain(r, run.pre, checked.fault)
      case 'none':
        say(`${tag}_NO_VERDICT job=${job.stream} ${checked.why} (failing closed)`)
        return { review: { ok: false, detail: reviewFailureDetail }, pre: null }
      default:
        return assertNever(checked)
    }
  }
  /**
   * A head-bound check that reached no verdict for an infra fault, on the head the passing review attests: the
   * branch goes to the merge train with that attestation, and the train's gate runs every check on the merged tree.
   */
  function deferredToTrain(r: OverlapReview, pre: PreEnqueueResult, fault: string) {
    say(
      `${tag}_DEFERRED_TO_TRAIN job=${job.stream} fault=${fault} (review attested; the merge gate runs every check)`,
    )
    return { review: r, pre }
  }
  function headMoved(why: string): { review: OverlapReview; pre: null } {
    say(`${tag}_HEAD_MOVED job=${job.stream} ${why} (failing closed)`)
    return { review: { ok: false, detail: reviewFailureDetail }, pre: null }
  }
}

/**
 * The job-done line for a branch whose R3-05 review PASSED but whose pre-enqueue check failed on a non-kernel check
 * (or deferred to the train): the review memo stays recorded against the kernel-diff fingerprint, so the repair's
 * re-dispatch reuses it (KERNEL_REVIEW_MEMO_HIT) and does not run a second review while the kernel bytes are
 * unchanged. Null when the review did not pass or the check passed.
 */
export function reviewMemoPreservedLine(
  stream: string,
  review: { ok: boolean },
  pre: PreEnqueueResult | null,
): string | null {
  if (!review.ok || !pre || pre.ok) return null
  return (
    `[kovo-dispatch] KERNEL_REVIEW_MEMO_PRESERVED job=${stream} pre_enqueue_reason=${pre.reason} ` +
    '(R3-05 passed; a repair that leaves the kernel lane unchanged reuses the review memo)'
  )
}

function isAncestor(git: Git, repoRoot: string, from: string, to: string): boolean {
  return git(repoRoot, ['merge-base', '--is-ancestor', from, to]).code === 0
}

/** The child entries by flag, on the process's own folder and environment. Returns the exit code; no flag of ours: 0. */
export function main(
  argv: readonly string[],
  { stdout }: { readonly stdout: { write(text: string): unknown } },
): number {
  const [flag, input = ''] = argv
  if (flag === FAST_GUARD_CHILD_FLAG) {
    const at = argv.indexOf('--base')
    const base = at >= 0 ? argv[at + 1] : undefined
    if (!base) {
      process.stderr.write(`${FAST_GUARD_CHILD_FLAG}: --base <ref> is required\n`)
      return 2
    }
    const v = runKernelFastGuard(process.cwd(), base, process.env, nodeSpawnSync)
    stdout.write(`${JSON.stringify(v)}\n`)
  }
  if (flag === PRE_REVIEW_GUARD_CHILD_FLAG) {
    const { job, repoRoot, head } = JSON.parse(input) as {
      job: OverlapJob
      repoRoot: string
      head: string | null
    }
    const say = (line: string) => void process.stderr.write(`${line}\n`)
    const deps = { git: defaultGit, repoRoot, say, env: process.env, scheduler: spawnPoolScheduler }
    stdout.write(JSON.stringify(preReviewKernelGuard(job, deps, head)))
  }
  if (flag === PRE_ENQUEUE_CHILD_FLAG) {
    try {
      runPreEnqueueChildMain(input)
    } catch (err) {
      process.stderr.write(`${err instanceof Error ? (err.stack ?? err.message) : String(err)}\n`)
      return 1
    }
  }
  return 0
}

/**
 * Entry-point check on real paths: node resolves the main module's symlinks for `import.meta.url`, so a symlinked
 * script path (a remote snapshot under a linked dir) must be resolved too, or the child entry silently never runs.
 */
const isMain =
  process.argv[1] !== undefined &&
  existsSync(process.argv[1]) &&
  pathToFileURL(realpathSync(process.argv[1])).href === import.meta.url
if (isMain) process.exitCode = main(process.argv.slice(2), process)
