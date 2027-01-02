/**
 * One ci-auto-heal heal job (a bounded attempt or the owned fix): dispatch the worker, run the R3-05 review when the
 * branch touched the kernel, then land it. scripts/lib/ci-heal-attempts.mts decides which job runs and when.
 */
import { readFileSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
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
import {
  type ChildExit,
  type InfraVerdict,
  inconclusive,
  verdictExits,
} from './merge-infra-verdict.mts'
import { LANDING_GIT_TIMEOUT_MS } from './merge-batch-publish.mts'
import { recordPushRefusal } from './merge-batch-push-incident.mts'
import { alreadyOnMainLine } from './no-commits-outcome.mts'
import { MERGE_STATUS } from './merge-status.mts'
import { hasPrivateSources } from './private-sources.mts'
import { type RefusedPush, checkPublic, pushPublic } from './public-push.mts'
import { gitOutput } from './public-push-commits.mts'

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
 *  conflict (merge-train-land.mts); 75 GATE_UNAVAILABLE / PRIVATE_UNCHECKED and every crash / kill exit name none. */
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
  /** An infra deferral gives the attempt back once; a `private_check` one (no verdict on the heal) always. */
  readonly defer: (
    stage: 'dispatch' | 'kernel_review' | 'merge' | 'private_check',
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

/**
 * merge-stream.sh argv for a heal branch; `waiveLock` is the lock token observed before its dispatch ('none': no lock).
 * `--check-push`: `pushHealed` pushes the base afterwards.
 */
export const mergeArgvFor = (tick: HealTick, branch: string, waiveLock: string): string[] => [
  'scripts/merge-stream.sh',
  branch,
  '--base',
  tick.opts.branch,
  '--clear-red-lock-if',
  waiveLock,
  '--remote-gate',
  'auto',
  '--check-push',
  '--json',
]

type HealPush =
  | { readonly kind: 'pushed' }
  | { readonly kind: 'failed'; readonly timedOut: boolean; readonly reason: string }
  | RefusedPush

const localTip = ({ root, opts }: HealTick): string | null =>
  gitOutput(root, ['rev-parse', '--verify', '--quiet', `refs/heads/${opts.branch}^{commit}`])

/** Ledgers a refused push of the local branch beside main-red.lock (the gate state dir). */
const recordRefusal = ({ opts, paths }: HealTick, sha: string, { block, reason }: RefusedPush) =>
  recordPushRefusal(dirname(paths.lockFile), { reason: block, base: opts.branch, sha }, reason)

/**
 * The heal this tick is about to dispatch would be landed from here, but nothing on the local branch as it stands could
 * be (the private sources are unusable, or it holds private content itself): the tick ends before it spends a dispatch or
 * an attempt. null: go on.
 */
export function stopUnpushable(
  tick: HealTick,
  attempt: HealJob['attempt'],
  waiveLock: string,
): HealOutcome | null {
  const { root, opts, env, base, event } = tick
  // A heal for the train is refused by the same check, on a host that has the sources.
  if (tick.dry || (healLandingFor(waiveLock).kind === 'enqueue' && !hasPrivateSources(env)))
    return null
  const sha = localTip(tick)
  const refused = sha === null ? null : checkPublic({ repo: root, branch: opts.branch, sha, env })
  if (sha === null || refused === null) return null
  recordRefusal(tick, sha, refused)
  const result = { status: 'HEAL_DEFERRED', ...base, attempt, fault: 'remote' }
  event({ type: 'heal_unpushable', ...result, block: refused.block, reason: refused.reason })
  return { code: EXIT.OK, result: { ...result, reason: refused.reason } }
}

/** Pushes the healed local branch to origin through the one guarded push (public-push.mts). */
function pushHealed(tick: HealTick): HealPush {
  const { root, opts, remote, env, paths } = tick
  const sha = localTip(tick)
  if (sha === null)
    return { kind: 'failed', timedOut: false, reason: `no local branch ${opts.branch}` }
  let timedOut = false
  const push = pushPublic({
    ...{ repo: root, branch: opts.branch, sha, env, timeoutMs: LANDING_GIT_TIMEOUT_MS },
    stateDir: dirname(paths.lockFile),
    run: (cmd, args, { cwd }) => {
      const r = remote(cmd, [...args], { cwd })
      timedOut = Boolean(r.timedOut)
      return { status: r.code, stdout: r.stdout, stderr: r.stderr }
    },
  })
  if (push.kind === 'refused') {
    recordRefusal(tick, sha, push)
    return push
  }
  const { status, stderr } = push.result
  if (status === 0) return { kind: 'pushed' }
  return { kind: 'failed', timedOut, reason: (stderr ?? '').trim().split('\n').pop() ?? '' }
}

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
  // merge_batch_main_red lock is retired by our own gates, never by a GitHub-run heal: main moved, so the lock owes a
  // proof on the new head at the consumer's next red-lock wake (main-red-lock-proof.mts).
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
  /** The landing gave no verdict on the heal: one answer for both ways to land (`HealJob.defer`). */
  const unlanded = (r: HealExecResult, verdict: Inconclusive) => {
    const unchecked = `${r.stdout}${r.stderr}`.includes(MERGE_STATUS.PRIVATE_UNCHECKED)
    return job.defer(unchecked ? 'private_check' : 'merge', r, verdict)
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
      if (q.verdict.kind === 'inconclusive') return unlanded(q.run, q.verdict)
      const reason = redact(q.output).slice(-MAX_DISPATCH_STDERR_TAIL_CHARS)
      return job.finish('enqueue_failed', { step: q.step, exitCode: q.run.code, reason })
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
  if (merged.kind === 'inconclusive') return unlanded(m, merged)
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
    if (mj.status === MERGE_STATUS.PRIVATE_CONTENT) {
      // The heal's own commits hold it: another attempt on that branch would be refused for them again.
      job.finish('private_content', { reason })
      return escalate('private_content')
    }
    job.finish('merge_rejected', { mergeStatus: mj.status ?? null, reason })
    return VERDICT_FLIP_RE.test(reason) || logMentionsVerdictFlip(mj.log)
      ? escalate('merge_rejected_verdict_flip')
      : null
  }
  const p = pushHealed(tick)
  if (p.kind === 'refused') {
    job.finish(p.block, { reason: p.reason })
    return escalate(`${p.block}_after_local_merge`)
  }
  if (p.kind === 'failed') {
    job.finish('push_failed', { timedOut: p.timedOut, reason: clip(redact(p.reason), 200) })
    return escalate(
      p.timedOut ? 'push_timed_out_after_local_merge' : 'push_failed_after_local_merge',
    )
  }
  job.finish('merged', { kernelFiles: kernel.files })
  const kernelReviewed = kernel.files.length > 0
  return {
    code: EXIT.OK,
    result: { status: 'HEALED', ...base, attempt: job.attempt, branch: healBranch, kernelReviewed },
  }
}
