#!/usr/bin/env node
/**
 * Post-merge P0 attempt supervisor + single lease-widened retry (P0-LEASE-WIDEN).
 *
 * post-merge-p0-dispatch.mts `dispatchOne` spawns, detached and with the per-id dispatch log as stdio,
 *   node scripts/lib/post-merge-p0-widen.mts --id <p0-id> --state-dir <state> -- <kovo-dispatch argv>
 * and transfers the P0 claim to THIS process, which runs the dispatcher to completion. When that first attempt
 * (`fix-p0-<id>`) ends with no commits on its branch and the worker's final result text carries
 * `LEASE_WIDEN: <repo-relative path>` lines (post-merge-review-p0.mts `parseLeaseWidenRequest`), it re-dispatches
 * ONCE on stream `fix-p0-<id>-w`: same brief plus a widened-retry section, lease = first lease ∪ admitted paths
 * (`p0WidenLease`: literal repo paths only, never agent docs / `.git` / symlink escapes; a kernel file adds the R3-05
 * lane and `--allow-kernel --kernel-review`). Same dispatcher flags otherwise. A first attempt that committed but failed
 * its gate hands its commits over: the widened branch starts at its tip (`seedWidenedBranch`), never again from main.
 *
 * Bookkeeping: the retry is a reclaim (`p0_claimed { stream: fix-p0-<id>-w, reclaim: true }`, then `p0_dispatched`),
 * so `merge-queue-daemon --status` shows `owner=fix-p0-<id>-w attempts=fix-p0-<id>,fix-p0-<id>-w`;
 * `POST_MERGE_P0_LEASE_WIDENED` goes to the P0 log. The widened retry is single per P0 for good: any earlier
 * `fix-p0-<id>-w` claim spends it. It never shares the dead-claimant reclaim budget (MAX_RECLAIMS): a first attempt
 * that was itself a reclaim (e.g. the claim a lapsed deferral left behind) still gets its one widened retry.
 *
 * Terminal (no loop, 2026-12-16: two P0s re-dispatched 30x): whenever the last attempt this supervisor ran wrote a
 * worker RESULT but ended without commits and no widened retry follows (no request, refused, ineligible, already
 * spent, or the widened retry itself came back empty), it ledgers `p0_needs_owner { files: the LEASE_WIDEN paths }`
 * and prints `POST_MERGE_P0_UNOWNED` exactly once.
 *
 * Failed attempt (spent, retryable): an attempt that wrote a worker RESULT but whose dispatcher exited non-zero (a
 * committed fix whose pre-enqueue gate or merge failed) ledgers `p0_attempt_failed { pid, exit, signature }` and logs
 * `POST_MERGE_P0_ATTEMPT_FAILED`: it spends one attempt of the retry streak (post-merge-p0-retry-schedule.mts backoff +
 * bound). A fix the train already `landed` is terminal progress whatever its dispatcher exit: it never fails, widens,
 * or retries (the ledger close follows). An unlanded commit is not progress when the gate failed: such an attempt
 * still gets its widened retry when the worker asked for one. A failed attempt whose signature (`p0FailureSignature`: the last PRE_ENQUEUE_FAIL's failing
 * files + first assertion line) repeats the streak's previous failed attempt stops automatic retry: `p0_needs_owner`
 * + POST_MERGE_P0_UNOWNED (repeat-signature reason), once.
 *
 * Refused on purpose (terminal): a dispatcher that refuses the job through the repeat-patch tripwire (a kernel file with
 * >= 2 bugfixes in 72 hours) would refuse every retry too. The supervisor files one interrupt to the branch's owner room
 * (post-merge-p0-repeat-patch.mts) and ledgers `p0_needs_owner`.
 *
 * Infra fault (retryable, never terminal): an attempt that never wrote a worker RESULT (pool unavailable, timeout,
 * OOM: `no-result`), never spawned (`spawn-error`), or whose outcome could not be read (`decide-fault`: a throw while
 * deciding, e.g. an unreadable merge-train queue, a killed git, a ledger read fault) says nothing about the P0 itself. It ledgers
 * `p0_attempt_fault { pid: this supervisor, fault }` and logs `POST_MERGE_P0_ATTEMPT_FAULT` once: the P0 folds to
 * unowned and the unowned-retry timer re-dispatches it under its ledger-derived backoff (post-merge-p0-retry-schedule.mts:
 * a fault counts toward the failure streak, so a P0 whose attempts keep faulting is exhausted, never looped). `dispatchOne` never claims a `needs_owner` P0 again (a close or an operator's claim ends it). Only a
 * claim no longer ours (or a closed P0) skips the terminal row: its real owner's state is never overwritten.
 * Eligibility fails closed: the claim must be ours or still held by our dispatching parent (`dispatchOne` hands it over
 * right after the spawn, post-merge-p0-claim.mts; a claim left on a parent that died before the handover is still
 * ours, and the next dispatch pass renames it to this pid), the P0 open and undeferred, the widened retry unused and
 * the first DAG manifest readable.
 *
 * The result text is the worker's untruncated final message as worker-exec relays it into the job's run-batch log
 * (`readJobResult`, kovo-dispatch-results.mjs; the same RESULT marker on local and remote nodes), located through the
 * attempt's dispatcher summary row. Every decision logs exactly one P0-log line (`_SKIPPED` / `_REFUSED` /
 * `_WIDENED`), so a skip is never silent.
 */
import { type SpawnOptions, spawn as nodeSpawn } from 'node:child_process'
import { readFileSync, statSync } from 'node:fs'
import { writeGeneratedBrief } from './log-redact.mts'
import { generatedBriefRawTerms } from './generated-brief-raw-terms.mts'
import { dirname, isAbsolute, join } from 'node:path'
import { isAgentDocPath } from './agent-docs-dispatch.mts'
import { bootIdentity } from './boot-safe-lock.mts'
import { readPidLockHolder } from './pid-claim.mts'
import { type P0WidenStart, buildWidenedP0Brief } from './post-merge-p0-brief.mts'
import {
  appendP0Log,
  isKernelFile,
  p0ClaimPaths,
  p0DispatchArgv,
  p0DispatchLogPath,
} from './post-merge-p0-dispatch.mts'
import { fileRepeatPatchInterrupt, repeatPatchRefusal } from './post-merge-p0-repeat-patch.mts'
import { p0Rejections } from './post-merge-p0-rejections.mts'
import { type P0Id, parseP0Id } from './post-merge-p0-id.mts'
import { type P0BranchProgress, p0BranchProgress, readP0Stall } from './post-merge-p0-stall.mts'
import {
  p0RetryBudgets,
  p0RetryLine,
  p0RetrySchedule,
  p0RetryStreaks,
} from './post-merge-p0-retry-schedule.mts'
import { DISPATCH_LOG_PREFIX, PRE_ENQUEUE_LINE_TAG } from './pre-enqueue-check.mts'
import { p0Stream, p0WidenedStream } from './post-merge-p0-superseded.mts'
import {
  type P0AttemptFault,
  appendLedger,
  foldLedger,
  isOpenP0,
  ledgerPath,
  readLedger,
} from './post-merge-review-ledger.mts'
import {
  type P0WidenPlan,
  type P0WidenRejection,
  p0WidenLease,
  parseLeaseWidenRequest,
  writeP0DagManifest,
} from './post-merge-review-p0.mts'
import { gitOut } from './merge-infra-git.mts'
import { STREAM_BRANCH_PREFIX } from './merge-train-stream-key.mts'

const sibling = (rel: string) => new URL(rel, import.meta.url).href
const { lintWorkerBrief } = (await import(sibling('../check-worker-brief.mjs'))) as {
  lintWorkerBrief(text: string): { ok: boolean }
}
/** The dispatcher's own lease matcher (the landing gate's `fileInLease`), so "already leased" agrees with it. */
const { fileInLease } = (await import(sibling('./kovo-dispatch-greening.mjs'))) as {
  fileInLease(file: string, lease: readonly string[]): boolean
}

type Widened = Extract<P0WidenPlan, { kind: 'widened' }>
/** What the supervisor concluded once the first attempt's dispatcher exited. */
export type P0WidenDecision =
  | { kind: 'progressed' }
  /** Committed, but the dispatcher exited non-zero (gate / merge failed) and no widened retry follows. */
  | { kind: 'gate-failed'; exit: number; reason: string }
  /** Infra fault: no worker RESULT marker (pool unavailable, timeout, OOM): retryable, never `p0_needs_owner`. */
  | { kind: 'no-result'; reason: string }
  /** The dispatcher refused the job on purpose (repeat-patch tripwire): terminal, the owner room is told. */
  | { kind: 'repeat-patch-refused'; refusal: string }
  /** Infra fault while deciding (unreadable queue, killed git, ledger read): retryable, never `p0_needs_owner`. */
  | { kind: 'decide-fault'; reason: string }
  | { kind: 'no-request' }
  /** `requested`: the worker's LEASE_WIDEN paths once parsed (the needs-owner alert names them), else []. */
  | { kind: 'ineligible'; reason: string; requested: string[] }
  | { kind: 'refused'; reason: string; rejected: P0WidenRejection[]; requested: string[] }
  | { kind: 'widen'; plan: Widened; argv: string[]; dagFile: string; start: P0WidenStart }

export interface P0SuperviseDeps {
  spawn: typeof nodeSpawn
  env: NodeJS.ProcessEnv
  pid: number
  /** The `dispatchOne` process that spawned this supervisor and held the claim until its handover at spawn. */
  parentPid: number
  say: (m: string) => void
}

const message = (err: unknown): string => String((err as Error)?.message ?? err)
const nowIso = (): string => new Date().toISOString()
const logSize = (file: string): number => statSync(file, { throwIfNoEntry: false })?.size ?? 0
const rejectedText = (r: readonly P0WidenRejection[]): string =>
  r.length ? ` rejected=${r.map(x => `${x.path}:${x.reason.replace(/\s+/g, '-')}`).join(',')}` : ''

/** Why a decision does not re-dispatch (the skip line and the needs-owner row both quote it). */
function skipReason(d: Exclude<P0WidenDecision, { kind: 'widen' }>): string {
  switch (d.kind) {
    case 'progressed':
      return 'first attempt committed'
    case 'gate-failed':
      return `first attempt committed but its gate failed (exit ${d.exit}); ${d.reason}`
    case 'no-result':
      return `no worker result: ${d.reason}`
    case 'repeat-patch-refused':
      return `dispatch refused: ${d.refusal}`
    case 'decide-fault':
      return `decision faulted: ${d.reason}`
    case 'no-request':
      return 'no widen request found'
    case 'ineligible':
      return `ineligible: ${d.reason}`
    case 'refused':
      return `${d.reason}${rejectedText(d.rejected)}`
    default:
      return assertNever(d)
  }
}
/** The one P0-log line for a decision that does not re-dispatch. */
const skipLine = (id: string, d: Exclude<P0WidenDecision, { kind: 'widen' }>): string =>
  `POST_MERGE_P0_LEASE_WIDEN_${d.kind === 'refused' ? 'REFUSED' : 'SKIPPED'} id=${id} reason=${skipReason(d)}`
const assertNever = (x: never): never => {
  throw new Error(`unhandled P0 widen decision ${JSON.stringify(x)}`)
}

type AttemptEnd = { kind: 'exited'; code: number } | { kind: 'spawn-error'; reason: string }

/** Run one dispatcher attempt in the foreground (shared stdio = the per-id dispatch log). */
function runAttempt(
  argv: readonly string[],
  { repo, deps, onSpawn }: { repo: string; deps: P0SuperviseDeps; onSpawn: () => void },
): Promise<AttemptEnd> {
  return new Promise(settle => {
    let done = false
    const finish = (r: AttemptEnd) => {
      if (!done) settle(r)
      done = true
    }
    const opts: SpawnOptions = { cwd: repo, env: deps.env, stdio: 'inherit' }
    const child = deps.spawn(process.execPath, [...argv], opts)
    child.once('spawn', onSpawn)
    child.once('error', err => finish({ kind: 'spawn-error', reason: message(err) }))
    child.once('exit', code => finish({ kind: 'exited', code: code ?? 1 }))
  })
}

type JobResult = { kind: 'result'; text: string } | { kind: 'missing'; reason: string }
const { readJobResult } = (await import(sibling('./kovo-dispatch-results.mjs'))) as {
  readJobResult(jobLog: string): JobResult
}
/** Columns of a kovo-dispatch per-job summary row: STREAM | MODE | MODEL | NODE | EXIT | STATUS | LOG (LOG is last). */
const SUMMARY_ROW_COLUMNS = 7

/** The worker's final result for `stream`: its job log comes from this attempt's dispatcher summary row. */
function attemptResult(attemptText: string, stream: string): JobResult {
  const jobLog = attemptText
    .split('\n')
    .map(l => l.split(' | '))
    .findLast(cols => cols.length >= SUMMARY_ROW_COLUMNS && cols[0] === stream)
    ?.at(-1)
    ?.trim()
  if (!jobLog || !isAbsolute(jobLog))
    return { kind: 'missing', reason: `no dispatcher summary row with a job log for ${stream}` }
  return readJobResult(jobLog)
}

/** One supervised P0 attempt: `env` locates the merge-train queue (`p0BranchProgress`). */
interface P0Attempt {
  repo: string
  stateDir: string
  id: string
  argv: string[]
  env: NodeJS.ProcessEnv
}

/** The claim holders that mean "ours": this supervisor, or its dispatching parent mid-handover. */
interface P0Claimants {
  pid: number
  parentPid: number
}
/** Is the claim still this supervisor's (or in transit to it) and the P0 open? Else why not (null = ours). */
function claimNotOurs(
  id: string,
  stateDir: string,
  { pid, parentPid }: P0Claimants,
): string | null {
  const holder = readPidLockHolder(p0ClaimPaths(stateDir, id).pidFile)
  if (holder !== pid && holder !== parentPid)
    return `claim file no longer held by supervisor pid ${pid} or its dispatcher parent pid ${parentPid}`
  const folded = foldLedger(readLedger(ledgerPath(stateDir)).records)
  return folded.findings.some(x => x.id === id && isOpenP0(x)) ? null : 'P0 no longer open'
}

/** Is the claim ours, the P0 open + undeferred, the single widened retry unused? */
function widenEligibility(id: string, stateDir: string, claimants: P0Claimants): string | null {
  const foreign = claimNotOurs(id, stateDir, claimants)
  if (foreign) return foreign
  const { records } = readLedger(ledgerPath(stateDir))
  const folded = foldLedger(records)
  if (folded.deferrals.has(id)) return 'P0 deferred'
  const owner = folded.owners.get(id)
  if (!owner || owner.stream !== p0Stream(id)) return `owner stream is ${owner?.stream ?? 'none'}`
  const widened = p0WidenedStream(id)
  if (records.some(r => r.kind === 'p0_claimed' && r.id === id && r.stream === widened))
    return 'widened retry already spent'
  return null
}

/** The worker's LEASE_WIDEN paths in one attempt's result text, else []. */
function requestedPaths(resultText: string): string[] {
  const request = parseLeaseWidenRequest(resultText)
  return request.kind === 'none' ? [] : request.paths
}

/** Did the attempt's branch commit? A fix-forward the train already landed counts (its fork-point count reads 0). */
function committed(p: P0BranchProgress): boolean {
  switch (p.kind) {
    case 'none':
      return false
    case 'unlanded':
    case 'landed':
      return true
    default:
      return assertNever(p)
  }
}

/** Is the widened branch still exactly the first attempt's commits? Then the retry itself committed nothing. */
const isUntouchedStart = (p: P0BranchProgress, start: P0WidenStart): boolean =>
  p.kind === 'unlanded' && start.kind === 'first-attempt' && p.tip === start.tip

/** One finished attempt: its dispatch-log bytes and its dispatcher's exit code. */
interface P0AttemptEnd {
  text: string
  exit: number
}

/**
 * Decide the single widened retry after the first attempt. A fix the train already landed is terminal progress whatever
 * the dispatcher's exit (the ledger close follows). An unlanded commit is progress only when the dispatcher exited 0:
 * a committed attempt whose gate failed may still widen on request, else it is `gate-failed` (never `needs_owner`).
 */
export async function decideP0Widen(
  attempt: P0Attempt,
  end: P0AttemptEnd,
  claimants: P0Claimants,
): Promise<P0WidenDecision> {
  const { repo, id, env } = attempt
  const progress = await p0BranchProgress(repo, p0Stream(id), env)
  if (progress.kind === 'landed') return { kind: 'progressed' }
  const didCommit = committed(progress)
  if (didCommit && end.exit === 0) return { kind: 'progressed' }
  const start: P0WidenStart =
    progress.kind === 'unlanded' ? { kind: 'first-attempt', tip: progress.tip } : { kind: 'main' }
  const d = await widenPlanFor(attempt, end.text, { claimants, start })
  switch (d.kind) {
    case 'no-request':
    case 'ineligible':
    case 'refused':
      return didCommit ? { kind: 'gate-failed', exit: end.exit, reason: skipReason(d) } : d
    case 'progressed':
    case 'gate-failed':
    case 'no-result':
    case 'repeat-patch-refused':
    case 'decide-fault':
    case 'widen':
      return d
    default:
      return assertNever(d)
  }
}

/**
 * Cut the widened stream's branch from the first attempt's commits: the dispatcher resumes an existing branch from its tip,
 * so a fix that passed its reviews is finished, not written again from main. The branch is new (one widened retry per P0).
 */
function seedWidenedBranch(repo: string, id: string, start: P0WidenStart): void {
  if (start.kind === 'main') return
  const branch = `${STREAM_BRANCH_PREFIX}${p0WidenedStream(id)}`
  gitOut(repo, ['branch', '--no-track', branch, start.tip], process.env)
}

/** The widen plan from the first attempt's result text (`decideP0Widen` maps a committed attempt's skips). */
async function widenPlanFor(
  { repo, stateDir, id, argv, env }: P0Attempt,
  attemptText: string,
  { claimants, start }: { claimants: P0Claimants; start: P0WidenStart },
): Promise<P0WidenDecision> {
  const result = attemptResult(attemptText, p0Stream(id))
  if (result.kind === 'missing') {
    const refusal = repeatPatchRefusal(attemptText)
    if (refusal !== null) return { kind: 'repeat-patch-refused', refusal }
    return { kind: 'no-result', reason: result.reason }
  }
  const request = parseLeaseWidenRequest(result.text)
  if (request.kind === 'none') return { kind: 'no-request' }
  const requested = request.paths
  const ineligible = widenEligibility(id, stateDir, claimants)
  if (ineligible) return { kind: 'ineligible', reason: ineligible, requested }
  const dagAt = argv.indexOf('--dag')
  const firstDag = dagAt >= 0 ? argv[dagAt + 1] : undefined
  if (!firstDag)
    return { kind: 'ineligible', reason: 'first attempt argv has no --dag manifest', requested }
  let plan: P0WidenPlan
  let brief: { template: string; text: string }
  try {
    const dagPath = isAbsolute(firstDag) ? firstDag : join(repo, firstDag)
    const [node] = JSON.parse(readFileSync(dagPath, 'utf8')) as Array<{
      promptFile: string
      lease: string[]
    }>
    if (!node || !Array.isArray(node.lease))
      return { kind: 'ineligible', reason: `widen plan: ${dagPath} has no leased node`, requested }
    plan = p0WidenLease(node.lease, request.paths, {
      repo,
      leadId: id,
      isKernel: f => isKernelFile(repo, f),
      isAgentDoc: isAgentDocPath,
      inLease: fileInLease,
    })
    if (plan.kind === 'refused') return { ...plan, requested }
    brief = buildWidenedP0Brief(readFileSync(node.promptFile, 'utf8'), {
      id,
      added: plan.added,
      start,
      rejections: p0Rejections([id], readLedger(ledgerPath(stateDir)).records, env),
    })
  } catch (err) {
    // Every throw here is an infra read fault (DAG / kernel-manifest / promptFile I/O or JSON): retryable, never
    // an ineligibility verdict (the same `decide-fault` class superviseP0Attempts ledgers as p0_attempt_fault).
    return { kind: 'decide-fault', reason: `widen plan read: ${message(err)}` }
  }
  if (!lintWorkerBrief(brief.template).ok)
    return { kind: 'ineligible', reason: 'widened brief template fails the brief lint', requested }
  const dir = dirname(isAbsolute(firstDag) ? firstDag : join(repo, firstDag))
  const promptFile = join(dir, `${id}-w.prompt.md`)
  const dagFile = join(dir, `${id}-w.dag.json`)
  const generated = generatedBriefRawTerms(brief.text, { stream: p0WidenedStream(id) })
  writeGeneratedBrief(promptFile, generated.text)
  const stream = p0WidenedStream(id)
  writeP0DagManifest(dagFile, { stream, promptFile, lease: plan.lease })
  const kernel = argv.includes('--allow-kernel') || plan.kernel
  const rawEvidence = generated.allowRawSecurityTerms
  return {
    kind: 'widen',
    plan,
    argv: p0DispatchArgv(dagFile, { kernel, rawEvidence }),
    dagFile,
    start,
  }
}

/**
 * Run the first attempt, then at most one lease-widened retry. Resolves the exit code of the last attempt run.
 */
export async function superviseP0Attempts(
  { repo, stateDir, id, argv }: Omit<P0Attempt, 'env'>,
  deps: P0SuperviseDeps,
): Promise<number> {
  const logFile = p0DispatchLogPath(stateDir, id)
  const offset = logSize(logFile)
  const ledger = ledgerPath(stateDir)
  /** Retryable infra fault (module doc): the timer's backoff owns the next attempt. Printed exactly once. */
  const attemptFault = (attempt: string, fault: P0AttemptFault, reason: string) => {
    const foreign = claimNotOurs(id, stateDir, deps)
    if (foreign) return deps.say(`POST_MERGE_P0_ATTEMPT_FAULT_SKIPPED id=${id} reason=${foreign}`)
    const row = { kind: 'p0_attempt_fault' as const, id, stream: attempt, pid: deps.pid, fault }
    appendLedger(ledger, [{ ...row, reason, ts: nowIso() }])
    const line = `POST_MERGE_P0_ATTEMPT_FAULT id=${id} stream=${attempt} fault=${fault} retry=backoff reason=${reason}`
    appendP0Log(stateDir, line)
    deps.say(line)
  }
  /** Terminal: the last attempt ended without commits and no retry follows (module doc). Printed exactly once. */
  const needsOwner = (attempt: string, reason: string, files: readonly string[]) => {
    const foreign = claimNotOurs(id, stateDir, deps)
    if (foreign) return deps.say(`POST_MERGE_P0_NEEDS_OWNER_SKIPPED id=${id} reason=${foreign}`)
    const row = { kind: 'p0_needs_owner' as const, id, stream: attempt, reason, files: [...files] }
    appendLedger(ledger, [{ ...row, ts: nowIso() }])
    const needs = files.length ? ` needs=${files.join(',')}` : ''
    const line = `POST_MERGE_P0_UNOWNED id=${id} stream=${attempt} reason=${reason}${needs}`
    appendP0Log(stateDir, line)
    deps.say(line)
  }
  /** A RESULT-bearing attempt whose dispatcher exited non-zero: one spent attempt, or the repeat stop (module doc). */
  const attemptFailed = (attempt: string, exit: number, attemptOffset: number) => {
    const foreign = claimNotOurs(id, stateDir, deps)
    if (foreign) return deps.say(`POST_MERGE_P0_ATTEMPT_FAILED_SKIPPED id=${id} reason=${foreign}`)
    const stall = readP0Stall({ kind: 'attempt', file: logFile, offset: attemptOffset }, 1)
    const head = `POST_MERGE_P0_ATTEMPT_FAILED id=${id} stream=${attempt} exit=${exit}`
    const say = (line: string) => {
      appendP0Log(stateDir, line)
      deps.say(line)
    }
    const signature = p0FailureSignature(
      readFileSync(logFile).subarray(attemptOffset).toString('utf8'),
    )
    const row = {
      kind: 'p0_attempt_failed' as const,
      id,
      stream: attempt,
      pid: deps.pid,
      exit,
      signature,
    }
    appendLedger(ledger, [{ ...row, reason: stall.verdict, ts: nowIso() }])
    const streak = p0RetryStreaks(readLedger(ledger).records).get(id)
    const s = p0RetrySchedule(streak, Date.now(), p0RetryBudgets(deps.env))
    say(
      `${head} spent=1 signature=${signature ?? '-'} ${p0RetryLine(id, s)} reason=${stall.verdict}`,
    )
    if (s.kind === 'repeated')
      needsOwner(
        attempt,
        `repeat failure signature on consecutive attempts, automatic retry stopped: ${s.signature}`,
        [],
      )
  }
  /** Refused on purpose: tell the owner room, then stop for good. An interrupt nobody could file stays retryable. */
  const repeatPatchRefused = (attempt: string, refusal: string) => {
    let told: string
    try {
      if (claimNotOurs(id, stateDir, deps) !== null) told = 'no interrupt filed'
      else {
        const { item, room } = fileRepeatPatchInterrupt({ id, ledger, refusal }, deps.env)
        told = `interrupt=${item} room=${room}`
      }
    } catch (err) {
      const why = `repeat-patch interrupt not filed: ${message(err)}; ${refusal}`
      return attemptFault(attempt, 'decide-fault', why)
    }
    needsOwner(attempt, `repeat-patch refusal, automatic retry stopped; ${told}; ${refusal}`, [])
  }
  const first = await runAttempt(argv, { repo, deps, onSpawn: () => {} })
  if (first.kind === 'spawn-error') {
    deps.say(`POST_MERGE_P0_SUPERVISOR_SPAWN_FAILED id=${id} reason=${first.reason}`)
    attemptFault(p0Stream(id), 'spawn-error', first.reason)
    return 1
  }
  let decision: P0WidenDecision
  try {
    const attemptText = readFileSync(logFile).subarray(offset).toString('utf8')
    const end = { text: attemptText, exit: first.code }
    decision = await decideP0Widen({ repo, stateDir, id, argv, env: deps.env }, end, deps)
    if (decision.kind === 'widen') seedWidenedBranch(repo, id, decision.start)
  } catch (err) {
    // A throw is an infra fault (queue / git / ledger unreadable), never an ineligibility verdict.
    decision = { kind: 'decide-fault', reason: message(err) }
  }
  const stream = p0WidenedStream(id)
  if (decision.kind !== 'widen') {
    const line = skipLine(id, decision)
    appendP0Log(stateDir, line)
    deps.say(line)
    if (decision.kind === 'no-result')
      attemptFault(p0Stream(id), 'no-result', `first attempt: ${decision.reason}`)
    else if (decision.kind === 'repeat-patch-refused')
      repeatPatchRefused(p0Stream(id), decision.refusal)
    else if (decision.kind === 'decide-fault')
      attemptFault(p0Stream(id), 'decide-fault', `first attempt: ${decision.reason}`)
    else if (decision.kind === 'gate-failed') attemptFailed(p0Stream(id), decision.exit, offset)
    else if (decision.kind !== 'progressed') {
      const files = 'requested' in decision ? decision.requested : []
      needsOwner(
        p0Stream(id),
        `first attempt ended without commits; ${skipReason(decision)}`,
        files,
      )
    }
    return first.code
  }
  const owner = bootIdentity(deps.pid) // this supervisor: it owns the widened attempt's claim
  appendLedger(ledger, [
    { kind: 'p0_claimed', id, stream, pid: deps.pid, owner, reclaim: true, ts: nowIso() },
  ])
  const widened =
    `POST_MERGE_P0_LEASE_WIDENED id=${id} from=${p0Stream(id)} stream=${stream} ` +
    `added=${decision.plan.added.join(',')}${rejectedText(decision.plan.rejected)}`
  appendP0Log(stateDir, widened)
  deps.say(widened)
  const secondAt = logSize(logFile)
  const onSpawn = () =>
    appendLedger(ledger, [
      {
        kind: 'p0_dispatched',
        id,
        stream,
        pid: deps.pid,
        owner,
        log: logFile,
        logOffset: secondAt,
        ts: nowIso(),
      },
    ])
  const second = await runAttempt(decision.argv, { repo, deps, onSpawn })
  if (second.kind === 'spawn-error') {
    attemptFault(stream, 'spawn-error', `lease-widened retry: ${second.reason}`)
    return 1
  }
  let progress: P0BranchProgress
  try {
    progress = await p0BranchProgress(repo, stream, deps.env)
  } catch (err) {
    const why = `lease-widened retry ${stream}: branch progress unreadable: ${message(err)}`
    attemptFault(stream, 'decide-fault', why)
    return second.code
  }
  // The first attempt's commits, unchanged: progress once their gate passes, else the worker's own request decides below.
  const inheritedOnly = isUntouchedStart(progress, decision.start)
  if (committed(progress) && !(inheritedOnly && second.code !== 0)) {
    // A landed fix is terminal progress whatever the exit; only an unlanded commit's non-zero exit spends an attempt.
    if (progress.kind === 'unlanded' && second.code !== 0)
      attemptFailed(stream, second.code, secondAt)
    return second.code
  }
  let result: JobResult
  let refusal: string | null = null
  try {
    const text = readFileSync(logFile).subarray(secondAt).toString('utf8')
    result = attemptResult(text, stream)
    if (result.kind === 'missing') refusal = repeatPatchRefusal(text)
  } catch (err) {
    deps.say(`POST_MERGE_P0_WIDEN_RESULT_UNREADABLE id=${id} reason=${message(err)}`)
    result = { kind: 'missing', reason: `dispatch log unreadable: ${message(err)}` }
  }
  if (refusal !== null) {
    repeatPatchRefused(stream, refusal)
    return second.code
  }
  if (result.kind === 'missing') {
    attemptFault(stream, 'no-result', `lease-widened retry (exit ${second.code}): ${result.reason}`)
    return second.code
  }
  const requested = requestedPaths(result.text)
  if (inheritedOnly && requested.length === 0) {
    // Nothing more was needed, only the gate failed: an attempt like any other (a lane infra fault stays uncharged).
    attemptFailed(stream, second.code, secondAt)
    return second.code
  }
  const why = `lease-widened retry ${stream} ended without commits (exit ${second.code}); single retry spent`
  needsOwner(stream, why, requested)
  return second.code
}

const PRE_ENQUEUE_FAIL_HEAD = `${DISPATCH_LOG_PREFIX}${PRE_ENQUEUE_LINE_TAG.fail} `
/** One ` name=value` field of a PRE_ENQUEUE_FAIL line (`failureFields`): a bare token or a `"…"` string, else null. */
function failField(line: string, name: string): string | null {
  const at = line.indexOf(` ${name}=`)
  if (at < 0) return null
  const rest = line.slice(at + name.length + 2)
  if (!rest.startsWith('"')) return rest.split(' ', 1)[0] || null
  const end = rest.indexOf('"', 1)
  return end < 0 ? null : rest.slice(0, end + 1)
}
/**
 * An attempt's failure signature: the failing files and first assertion line of its last PRE_ENQUEUE_FAIL line
 * (pre-enqueue-check.mts `formatPreEnqueueLine`). Null when the attempt printed none or the line names no files or no
 * first error: such failures never stop retry early (the streak bound still does).
 */
function p0FailureSignature(attemptText: string): string | null {
  const line = attemptText.split('\n').findLast(l => l.startsWith(PRE_ENQUEUE_FAIL_HEAD))
  if (!line) return null
  const [failed, firstError] = [failField(line, 'failed'), failField(line, 'first_error')]
  return failed && firstError ? `failed=${failed} first_error=${firstError}` : null
}

function parseCli(args: readonly string[]): { id: P0Id; stateDir: string; argv: string[] } {
  const sep = args.indexOf('--')
  if (sep < 0) throw new Error('missing `--` before the dispatcher argv')
  const flags = args.slice(0, sep)
  const value = (flag: string): string => {
    const at = flags.indexOf(flag)
    const v = at >= 0 ? flags[at + 1] : undefined
    if (!v) throw new Error(`missing ${flag}`)
    return v
  }
  const raw = value('--id')
  const id = parseP0Id(raw)
  if (!id) throw new Error(`--id ${raw} is neither a pmr id nor a kernel P0 finding id`)
  const argv = args.slice(sep + 1)
  if (!argv.length) throw new Error('empty dispatcher argv')
  return { id, stateDir: value('--state-dir'), argv }
}

if (import.meta.main) {
  let cli: ReturnType<typeof parseCli>
  try {
    cli = parseCli(process.argv.slice(2))
  } catch (err) {
    process.stderr.write(`post-merge-p0-widen: ${message(err)}\n`)
    process.exit(2)
  }
  const say = (m: string) => process.stderr.write(`${m}\n`)
  const deps = {
    spawn: nodeSpawn,
    env: process.env,
    pid: process.pid,
    parentPid: process.ppid,
    say,
  }
  const { id, stateDir, argv } = cli
  process.exitCode = await superviseP0Attempts(
    { repo: process.cwd(), id: id.id, stateDir, argv },
    deps,
  )
}
