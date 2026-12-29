/**
 * One ci-auto-heal heal job (a bounded attempt or the owned fix): dispatch the worker, run the R3-05 review when the
 * branch touched the kernel, then land it. scripts/lib/ci-heal-attempts.mts decides which job runs and when.
 */
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { REMOTE_UNREACHABLE_EXIT_CODE, WAIT_EXIT_CODE } from '../pool-scheduler.mjs'
import { POOL_UNAVAILABLE_EXIT_CODE } from '../run-batch.mjs'
import { EXIT, type HealPaths } from './ci-heal-args.mts'
import { type Dossier, clip } from './ci-heal-dossier.mts'
import { enqueueHealBranch, healLandingFor } from './ci-heal-enqueue.mts'
import {
  VERDICT_FLIP_RE,
  logMentionsVerdictFlip,
  mergeBaseIntoHealBranch,
} from './ci-heal-land.mts'
import { execVerdict } from './ci-heal-local-verify.mts'
import { buildKernelReviewPrompt } from './ci-heal-prompt.mts'
import { mergeBlockedRedMain } from './ci-heal-red-lock-gate.mts'
import { HEAL_ALREADY_ON_MAIN, type HealRun, type HealState } from './ci-heal-state.mts'
import { HEAL_STOPPED_RED_LOCK_EVENT } from './ci-red-status.mts'
import { generatedBriefRawTerms, rawTermsArgv } from './generated-brief-raw-terms.mts'
import { changedPathsArgv, changedPathsOf } from './git-branch-cas.mts'
import { redact } from './log-redact.mts'
import { ALREADY_FIXED_AFTER_FLAG, SHA_RE } from './kovo-dispatch-usage.mts'
import { readRedLock } from './main-red-lock-ownership.mts'
import { deferRedLockProof } from './main-red-lock-proof.mts'
import {
  type ChildExit,
  type InfraVerdict,
  inconclusive,
  verdictExits,
} from './merge-infra-verdict.mts'
import { alreadyOnMainLine } from './no-commits-outcome.mts'

const DISPATCH_USAGE_EXIT_CODE = 2
// Dispatch never ran a heal (quota-gated / no pool node / remote unreachable): defer, never burn an attempt.
const DISPATCH_INFRA_EXIT_CODES = new Set([
  WAIT_EXIT_CODE,
  POOL_UNAVAILABLE_EXIT_CODE,
  REMOTE_UNREACHABLE_EXIT_CODE,
])
/** kovo-dispatch.mjs's job verdict exits: 0 ok, 1 failed, 2 usage refusal, 42 handoff; any other exit names none. */
const DISPATCH_EXITS = verdictExits({ 0: 0, 1: 1, 2: 2, 42: 42 })
/** merge-stream.sh's verdict exits: 0 landed, 1 rejected (conflict / red main / gate FAIL), 2 FAIL / usage, 3 precheck
 *  conflict (merge-train-land.mts); 75 GATE_UNAVAILABLE and every crash / kill exit name none. */
const MERGE_STREAM_EXITS = verdictExits({ 0: 0, 1: 1, 2: 2, 3: 3 })
const MAX_DISPATCH_STDERR_TAIL_CHARS = 16 * 1024 // kovo-cap: render:lane=stderr-diagnostic
const DISPATCH_EXEC_OPTIONS = { reportStderr: true, maxBuffer: 64 * 1024 * 1024 }

interface HealExecOptions {
  cwd?: string
  env?: NodeJS.ProcessEnv
  maxBuffer?: number
  timeout?: number
  reportStderr?: boolean
}
interface HealExecResult {
  code: number
  stdout: string
  stderr: string
  timedOut: boolean
  childExit: ChildExit
}
type HealExec = (cmd: string, args: string[], opts?: HealExecOptions) => HealExecResult

/** What a tick ends with: the process exit code and the printed result. */
export interface HealOutcome {
  readonly code: number
  readonly result: Readonly<Record<string, unknown>>
  readonly forceJson?: boolean
}

/** What the heal ladder needs from the running tick; `state` and `rs` are the tick's own live records. */
export interface HealTick {
  readonly opts: { readonly branch: string; readonly maxAttempts: number }
  readonly exec: HealExec
  /** `exec` bounded by the landing-git budget (origin / GitHub round-trips). */
  readonly remote: HealExec
  readonly env: NodeJS.ProcessEnv
  readonly now: () => string
  readonly stderr: (text: string) => void
  readonly paths: HealPaths
  readonly root: string
  readonly dry: boolean
  readonly event: (e: Record<string, unknown>) => void
  readonly base: Readonly<Record<string, unknown>>
  readonly runId: string
  readonly state: HealState
  readonly rs: HealRun
  readonly persist: () => void
  readonly dossier: Dossier
  readonly ciOnly: boolean
  readonly summary: (d: Dossier) => Record<string, unknown>
  readonly escalate: (reason: string) => HealOutcome
}

/** The fields a settled job records next to its outcome. */
export type JobNote = Readonly<Record<string, unknown>> & {
  readonly reason?: string
  readonly sha?: string
}

export interface HealJob {
  readonly stream: string
  readonly attempt: number | 'owned'
  readonly promptFile: string
  readonly priority: string
  readonly finish: (outcome: string, extra?: JobNote) => null
  readonly defer: (
    stage: string,
    r: HealExecResult,
    verdict: Inconclusive,
    reason?: string,
  ) => HealOutcome | null
  readonly stopRedMain: (extra: JobNote) => null
}
type Inconclusive = Extract<InfraVerdict<never>, { kind: 'inconclusive' }>

/**
 * kovo-dispatch argv for a heal (or its R3-05 review) worker. `--allow-kernel` opts into the dispatch
 * kernel-manifest guard: a heal may legitimately touch the kernel, and this script gates such branches
 * itself (detectKernelFiles -> fresh Opus R3-05 review dispatch -> merge-stream check-kernel-review).
 * `--hold`: this script lands the branch itself, so the dispatcher's auto-merge default must not.
 * The review brief has no log excerpts, so it never takes `--allow-raw-security-terms`.
 * `failedHeadSha` (the red run's head) lets a heal whose fix landed before its base settle ALREADY_ON_MAIN; a malformed
 * one is not passed, so the claim keeps the strict after-base rule. A review never claims it.
 */
export function healDispatchArgv(
  stream: string,
  promptFile: string,
  {
    review = false,
    priority,
    failedHeadSha,
  }: { review?: boolean; priority: string; failedHeadSha: string },
): string[] {
  // The shared raw-terms rule (generated-brief-raw-terms.mts): flag only for a verbatim span that still trips the lint.
  const rawTerms = review
    ? []
    : rawTermsArgv(generatedBriefRawTerms(readFileSync(promptFile, 'utf8'), { stream }))
  return [
    'scripts/kovo-dispatch.mjs',
    '--stream',
    stream,
    '--prompt-file',
    promptFile,
    '--model',
    'opus',
    '--mode',
    'implement',
    '--pool',
    'auto',
    '--allow-kernel',
    '--hold',
    // GitHub red never locks main: a bounded heal attempt rides the normal lane; the owned fix (escalation) is critical.
    '--merge-priority',
    priority,
    ...(!review && SHA_RE.test(failedHeadSha) ? [ALREADY_FIXED_AFTER_FLAG, failedHeadSha] : []),
    ...rawTerms,
  ]
}

export function dispatchFailure({ code, stderr }: Pick<HealExecResult, 'code' | 'stderr'>): {
  exit: number
  reason?: string
} {
  if (code !== DISPATCH_USAGE_EXIT_CODE) return { exit: code }
  const reason = redact(stderr ?? '')
    .trim()
    .slice(-MAX_DISPATCH_STDERR_TAIL_CHARS)
    .trimStart()
  return { exit: code, reason: reason || 'dispatcher exited 2 without stderr' }
}

type KernelFiles =
  | { readonly ok: true; readonly files: string[] }
  | { readonly ok: false; readonly files: string[]; readonly reason: string }

/** Files a branch touches that are in the confirmation-kernel manifest. */
export function detectKernelFiles({
  exec,
  root,
  base,
  head,
}: {
  exec: HealExec
  root: string
  base: string
  head: string
}): KernelFiles {
  let manifest: { files?: unknown }
  try {
    manifest = JSON.parse(readFileSync(join(root, 'scripts', 'kernel-manifest.json'), 'utf8'))
  } catch {
    return { ok: false, files: [], reason: 'kernel_manifest_unreadable' }
  }
  const kernel = new Set<string>(Array.isArray(manifest.files) ? manifest.files : [])
  const r = exec('git', ['-C', root, ...changedPathsArgv(`${base}...${head}`)])
  if (r.code !== 0) return { ok: false, files: [], reason: 'branch_diff_failed' }
  return { ok: true, files: changedPathsOf(r.stdout).filter(f => kernel.has(f)) }
}

/** merge-stream.sh `--json` result (its last stdout line); `{}` when it printed none, so the reason falls back to the exit. */
function mergeStreamJson(stdout: string): {
  status?: unknown
  reason?: unknown
  log?: unknown
  newSha?: unknown
} {
  const last =
    String(stdout ?? '')
      .trim()
      .split('\n')
      .pop() || '{}'
  try {
    return JSON.parse(last) ?? {}
  } catch {
    return { reason: `unparsed merge-stream output: ${clip(redact(last), 120)}` }
  }
}

/** merge-stream.sh argv for a heal branch; `waiveLock` is the lock token observed before its dispatch ('none': no lock). */
export const mergeArgvFor = (tick: HealTick, branch: string, waiveLock: string): string[] => [
  'scripts/merge-stream.sh',
  branch,
  '--base',
  tick.opts.branch,
  '--clear-red-lock-if',
  waiveLock,
  '--remote-gate',
  'auto',
  '--json',
]
export const pushArgvFor = (tick: HealTick): string[] => [
  '-C',
  tick.root,
  'push',
  'origin',
  tick.opts.branch,
]

/** End the tick on a red lock no heal may waive (exit 3, ONE ledger row). */
export function stopOnRedLock(
  tick: HealTick,
  status: string,
  attempt: HealJob['attempt'],
  stage: string,
  lockToken: string | null,
  extra: Readonly<Record<string, unknown>> = {},
): HealOutcome {
  const { base, dry, runId } = tick
  const out = { status, ...base, attempt, stage, lockToken, ...extra, dryRun: dry }
  const src = extra.lockSource ? ` source=${extra.lockSource}` : ''
  const line = `${status} run=${runId} attempt=${attempt} stage=${stage}${src} lock=${lockToken}\n`
  tick.stderr(line)
  tick.persist()
  tick.event({ type: HEAL_STOPPED_RED_LOCK_EVENT, ...out })
  return { code: EXIT.BLOCKED, result: out }
}

/**
 * The heal landed over `waiveLock` and is pushed: main may be green, but only our own gates retire that lock. Owe its
 * proof on the landed sha (main-red-lock-proof.mts), so the standing consumer's next red-lock wake re-runs what the lock
 * names there and clears it on a pass. Another lock on disk by now: nothing is recorded. Every line is also ONE
 * `heal_red_lock_proof` ledger row; a proof that could not be recorded never fails the landed heal.
 */
function oweWaivedLockProof(tick: HealTick, job: HealJob, waiveLock: string, landedSha: unknown) {
  const lines: string[] = []
  const say = (line: string) => {
    lines.push(line)
    tick.stderr(`${line}\n`)
  }
  try {
    if (typeof landedSha !== 'string' || !SHA_RE.test(landedSha))
      throw new Error('merge-stream reported no landed sha')
    const io = { lockFile: tick.paths.lockFile, say, now: tick.now }
    deferRedLockProof(io, landedSha, cur => cur.token === waiveLock, 'ci_heal_landed')
  } catch (err) {
    say(`RED_LOCK_PROOF_UNRECORDED lock=${waiveLock} ${(err as Error).message}`)
  }
  if (lines.length)
    tick.event({ type: 'heal_red_lock_proof', ...tick.base, attempt: job.attempt, lines })
}

const dispatch = (r: HealExecResult, label: string) =>
  DISPATCH_INFRA_EXIT_CODES.has(r.code)
    ? inconclusive('setup', `${label}: exit ${r.code} (dispatch unavailable)`)
    : execVerdict(r, label, DISPATCH_EXITS)

/**
 * One heal job (a bounded attempt or the owned fix): dispatch -> R3-05 kernel review -> land -> push. Returns the
 * tick's result, or null once the job failed (settled through `job.finish`).
 */
export function runHealJob(tick: HealTick, job: HealJob, waiveLock: string): HealOutcome | null {
  const { opts, exec, remote, env, paths, root, event, base, runId, dossier, escalate } = tick
  const dispatchOpts = { ...DISPATCH_EXEC_OPTIONS, cwd: root }
  // KOVO_DEFER_RED_LOCK_CLEAR: merge-stream skips the waived main-red.lock but leaves it in place: a
  // merge_batch_main_red lock is retired by our own gates, never by a GitHub-run heal (`oweWaivedLockProof`).
  const mergeEnv = { ...process.env, ...env, KOVO_DEFER_RED_LOCK_CLEAR: '1' }
  const healBranch = `agents/${job.stream}`
  const failedHeadSha = dossier.headSha
  const d = exec(
    'node',
    healDispatchArgv(job.stream, job.promptFile, { priority: job.priority, failedHeadSha }),
    dispatchOpts,
  )
  const dv = dispatch(d, 'heal dispatch')
  if (dv.kind === 'inconclusive') {
    const reason = DISPATCH_INFRA_EXIT_CODES.has(d.code)
      ? `dispatch_infra_exit_${d.code}`
      : dv.detail
    return job.defer('dispatch', d, dv, reason)
  }
  if (dv.value !== 0) return job.finish('dispatch_failed', dispatchFailure(d))
  // job-done proved a main commit after the failed head already fixed it: the heal branch is empty, nothing to land.
  const settled = alreadyOnMainLine(d.stderr, job.stream)
  if (settled !== null) {
    job.finish(HEAL_ALREADY_ON_MAIN, { reason: settled })
    return {
      code: EXIT.OK,
      result: { status: 'HEAL_ALREADY_ON_MAIN', ...base, attempt: job.attempt },
    }
  }
  const kernel = detectKernelFiles({ exec, root, base: opts.branch, head: healBranch })
  if (!kernel.ok) return job.finish('kernel_check_failed', { reason: kernel.reason })
  if (kernel.files.length > 0) {
    const reviewFile = job.promptFile.replace(/\.prompt\.md$/, '-kernel-review.prompt.md')
    writeFileSync(
      reviewFile,
      buildKernelReviewPrompt({
        dossier,
        stream: job.stream,
        kernelFiles: kernel.files,
        branch: opts.branch,
      }),
    )
    const rv = exec(
      'node',
      healDispatchArgv(job.stream, reviewFile, {
        review: true,
        priority: job.priority,
        failedHeadSha,
      }),
      dispatchOpts,
    )
    const review = dispatch(rv, 'kernel review')
    if (review.kind === 'inconclusive') return job.defer('kernel_review', rv, review)
    if (review.value !== 0)
      return job.finish('kernel_review_failed', {
        ...dispatchFailure(rv),
        kernelFiles: kernel.files,
      })
  }
  // Green main (no lock to waive): the merge train lands and pushes it; never wait on its merge-queue.lock.
  if (healLandingFor(waiveLock).kind === 'enqueue') {
    const q = enqueueHealBranch({
      exec,
      root,
      branch: healBranch,
      priority: job.priority,
      placementLane: 'critical',
    })
    if (q.kind === 'failed') {
      const reason = redact(q.output).slice(-MAX_DISPATCH_STDERR_TAIL_CHARS)
      return job.finish('enqueue_failed', { step: q.step, exitCode: q.code, reason })
    }
    job.finish('enqueued', { sha: q.sha, ticket: q.ticket, kernelFiles: kernel.files })
    tick.stderr(`HEAL_ENQUEUED run=${runId} branch=${healBranch} sha=${q.sha}\n`)
    const kernelReviewed = kernel.files.length > 0
    const result = {
      status: 'HEAL_ENQUEUED',
      ...base,
      attempt: job.attempt,
      branch: healBranch,
      sha: q.sha,
      kernelReviewed,
    }
    return { code: EXIT.OK, result }
  }
  const land = () =>
    exec('bash', mergeArgvFor(tick, healBranch, waiveLock), {
      cwd: root,
      maxBuffer: 8 * 1024 * 1024,
      env: mergeEnv,
    })
  let m = land()
  // CONFLICT: main moved while the heal ran. Merge main into the heal branch and land once more in the same attempt
  // (never a new one); a conflict with the heal's own change stays a rejection.
  if (m.code !== 0 && mergeStreamJson(m.stdout).status === 'CONFLICT') {
    const sync = mergeBaseIntoHealBranch({ exec, root, base: opts.branch, branch: healBranch })
    event({ type: 'heal_landing_conflict_sync', ...base, attempt: job.attempt, sync })
    if (sync.kind === 'merged') m = land()
  }
  const merged = execVerdict(m, 'heal merge', MERGE_STREAM_EXITS)
  if (merged.kind === 'inconclusive') return job.defer('merge', m, merged)
  if (merged.value !== 0) {
    const mj = mergeStreamJson(m.stdout)
    const reason = clip(redact(String(mj.reason ?? mj.status ?? `exit ${m.code}`)), 200)
    if (mergeBlockedRedMain(mj.status)) {
      // main locked red while the gate ran: an operator freeze, not a rejection
      job.stopRedMain({ mergeStatus: mj.status, reason })
      const lockToken = readRedLock(paths.lockFile)?.token ?? null
      return stopOnRedLock(
        tick,
        'HEAL_STOPPED_RED_MAIN',
        job.attempt,
        'merge_blocked_red_main',
        lockToken,
        { reason },
      )
    }
    job.finish('merge_rejected', { mergeStatus: mj.status ?? null, reason })
    return VERDICT_FLIP_RE.test(reason) || logMentionsVerdictFlip(mj.log)
      ? escalate('merge_rejected_verdict_flip')
      : null
  }
  const p = remote('git', pushArgvFor(tick), { cwd: root })
  if (p.code !== 0) {
    job.finish('push_failed', {
      timedOut: Boolean(p.timedOut),
      reason: clip(redact(p.stderr.trim().split('\n').pop() ?? ''), 200),
    })
    return escalate(
      p.timedOut ? 'push_timed_out_after_local_merge' : 'push_failed_after_local_merge',
    )
  }
  oweWaivedLockProof(tick, job, waiveLock, mergeStreamJson(m.stdout).newSha)
  job.finish('merged', { kernelFiles: kernel.files })
  const kernelReviewed = kernel.files.length > 0
  return {
    code: EXIT.OK,
    result: { status: 'HEALED', ...base, attempt: job.attempt, branch: healBranch, kernelReviewed },
  }
}
