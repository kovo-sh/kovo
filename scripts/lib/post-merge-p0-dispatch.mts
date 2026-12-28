/**
 * Post-merge P0 fix-forward ownership (P0-AUTO-OWN). Every open P0 the post-merge review ledgers gets exactly one
 * fix-forward worker, dispatched through scripts/kovo-dispatch.mjs (stream `fix-p0-<id>`):
 *
 *   1. claim   the shared single-owner pid-file claim (scripts/lib/pid-claim.mts, also ci-auto-heal's lock) at
 *              `<state>/post-merge-p0/<id>.pid`, then ledger `p0_claimed`. A live claim (or a dead claimant whose
 *              `agents/<stream>` branch already has commits AND is live in the merge train, post-merge-p0-stall.mts)
 *              means the P0 is owned: no second dispatch. A dead claimant without branch progress is reclaimable once
 *              (`reclaim: true`); one whose progressed branch is not in the train is STALLED (`p0_stalled`,
 *              `POST_MERGE_P0_STALLED`) and re-dispatched once as a continuation on that branch, quoting the
 *              dispatcher's failure tail. Past MAX_RECLAIMS either waits out its retry backoff as POST_MERGE_P0_UNOWNED
 *              (post-merge-p0-retry-schedule.mts), then is reclaimed again: never silent, never parked for good.
 *   2. brief   `<state>/post-merge-p0/<id>.prompt.md`: file:line, blamed branch, landed range, quoted reviewer
 *              evidence and the mandatory `Fixes-post-merge: <id>` trailer. The generated template must pass
 *              scripts/check-worker-brief.mjs on its own; the brief is then auto-neutralized and only a verbatim path
 *              or code span left in the quoted evidence may add `--allow-raw-security-terms` (generated-brief-raw-terms.mts).
 *   3. spawn   detached supervisor (post-merge-p0-widen.mts: one `LEASE_WIDEN:` retry) running
 *              `node scripts/kovo-dispatch.mjs --dag <id>.dag.json --pool auto --auto-merge --auto-repair 1`
 *              (one opus implement node leased to the findings' files, base = local main; post-merge-review-p0.mts)
 *              (+ `--allow-kernel --kernel-review` for a scripts/kernel-manifest.json file; R3-05 stays mandatory),
 *              full (`KOVO_DISPATCH_VERBOSE=1`) output to `<state>/merge-logs/post-merge-p0-dispatch-<id>.log`.
 *              The claim (and the subsystem lock) moves to the supervisor pid right after the spawn, never later
 *              (post-merge-p0-claim.mts: a daemon restart mid-wait must not orphan it). Started = the dispatcher's
 *              `[kovo-dispatch] start` marker written by THIS attempt (bytes past the log size at spawn; the log is
 *              append-only across attempts; also re-read on exit) or exit 0.
 *              Liveness, not a wall clock: log growth OR process-group CPU growth restarts the registered
 *              no-progress window (`dispatchStartIdleMs`, process-group-liveness.mts); only a dispatcher silent AND
 *              idle that long, or one that exits first, is a failure.
 *   4. fail    any brief-lint / kernel-manifest / spawn / pre-start exit / missing start marker failure releases the
 *              claim (after a spawn: once the supervisor's process group is killed; a dead claimant whose supervisor
 *              still runs is `owned`, never reclaimed), ledgers `p0_dispatch_error` and appends `POST_MERGE_P0_UNOWNED id=<id> reason=...` to
 *              `<state>/merge-logs/post-merge-p0.log`.
 *
 * Chain (AGENTS.md rule 6): a P0 blamed on another P0's owner branch `agents/fix-p0-<predecessor>` is the second
 * patch in that subsystem. Its brief adds a section demanding a fix of the shared state machine / contract (rule 8)
 * and quotes the predecessor's file, edge and proof in the evidence block; one `p0_chain` row is ledgered per id,
 * `POST_MERGE_P0_CHAIN` is printed and logged on every dispatch attempt, and `--status` shows `chain=<predecessor>`.
 * Dispatch itself is unchanged (a predecessor missing from the ledger still dispatches, flagged `(not in ledger)`).
 *
 * Grouping (one stream per shared root, post-merge-p0-group.mts): open P0s from one review that share a file or an
 * edge function, or are kernel P0s of one branch (post-merge-p0-kernel.mts), are dispatched as ONE `fix-p0-<lead>` stream whose brief lists every grouped finding and demands one
 * `Fixes-post-merge:` line per id; each other id is ledgered `p0_grouped` (owner = the lead stream in `--status`,
 * printed `POST_MERGE_P0_GROUPED`) and never dispatched on its own while grouped. Open P0s on the same file group
 * whatever review found them; one that joins a running stream is told to its worker (post-merge-p0-late-member.mts).
 * Coalescing: a P0 whose files a non-bot writer holds (registry worker, merge-queue ticket; post-merge-p0-coalesce.mts)
 * or another bot holds through the shared subsystem lock (another P0 fix-forward, the coord-backlog drainer;
 * post-merge-p0-subsystem-lock.mts) is `p0_coalesced`, never spawned (unreadable = held). A free group takes the lock,
 * drains every id coalesced on its keys into its brief (drained ids are `p0_grouped` behind it for the pass) and hands
 * the lock to the supervisor pid: released when it exits.
 *
 * Landing (`closeLandedFixes`, called by startPostMergeReview for every merge-batch landing) closes each open finding
 * named by a `Fixes-post-merge: <id>` trailer in the landed range (`--by` = the trailer commit) or whose owner stream
 * `agents/fix-p0-<id>` is in the train's landed branch set (`--by` = that branch's landed sha), through the ledger
 * close path; a quarantine finding closes only once quarantineResolvedOnMain holds on the landed head.
 * `KOVO_POST_MERGE_P0_AUTODISPATCH=0` disables dispatch (tests/offline only; default ON).
 *
 * Deferral (AGENTS.md rule 6: findings folded into a structural ticket): `<state>/post-merge-p0-defer.json`
 * `{ "rules": [{ "ticket", "pathPrefixes": [...], "reason", "until"? }] }`. An open P0 whose repo-relative file starts
 * with a live rule's prefix is never claimed or dispatched: `p0_deferred` is ledgered once per id + ticket and
 * `POST_MERGE_P0_DEFERRED` printed. The finding stays OPEN (still blocks `--fail-on-open`). Once no live rule covers a
 * deferred P0 (rule expired or removed), `p0_deferral_lifted` is ledgered before ownership is evaluated, so an
 * already-owned fix-forward stops being superseded even though no new `p0_claimed` follows. No file, a malformed one
 * (one warning) or a rule past its `until`: no rule applies.
 */
import { type ChildProcess, spawn } from 'node:child_process'
import { appendFileSync, existsSync, mkdirSync, readFileSync, rmSync, statSync } from 'node:fs'
import { writeGeneratedBrief } from './log-redact.mts'
import { generatedBriefRawTerms } from './generated-brief-raw-terms.mts'
import { dirname, join } from 'node:path'
import { type BatchBranch } from './merge-batch-blame.mts'
import {
  kernelParentPostReviews,
  p0BaseAlignment,
  p0FindingLease,
  writeP0DagManifest,
} from './post-merge-review-p0.mts'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import { VERBOSE_ENV } from './kovo-dispatch-compact-output.mts'
import { NO_APPEND_ARGV } from './kovo-dispatch-dag-room.mts'
import { gitOut } from './merge-infra-git.mts'
import { safeKillGroupNote } from './merge-infra-safe-kill.mts'
import { appendMergeLogClock } from './merge-log-clock.mts'
import {
  MERGE_GATE_HANG_BUDGETS,
  resolveMergeGateHangBudget,
} from '../../src/server/core/budgets/run-safety-budgets-merge-gate.ts'
import {
  type FoldedDeferral,
  type FoldedFinding,
  type FoldedGroup,
  type FoldedOwner,
  type P0ChainRecord,
  type P0OwnerRecord,
  appendLedger,
  closeFinding,
  foldLedger,
  groupBoundToLead,
  isOpenP0,
  releasedP0s,
  ledgerPath,
  p0LogPath,
  readLedger,
} from './post-merge-review-ledger.mts'
import { type OwnerAlive, bootIdentity, currentOwner, ownerAlive } from './boot-safe-lock.mts'
import { type IsAlive, type PidLockPaths, readPidLockHolder } from './pid-claim.mts'
import { assertNever } from './merge-infra-verdict.mts'
import {
  abandonP0Supervisor,
  adoptLiveP0Supervisor,
  handOverP0Claim,
  liveP0ClaimHolder,
  p0SupervisorArgv,
  releaseP0Claim,
  takeP0Claim,
} from './post-merge-p0-claim.mts'
import { p0IdOfBranch, p0Stream } from './post-merge-p0-superseded.mts'
import { readP0Close } from './post-merge-p0-close-verdict.mts'
import { backlogPathForLedger, reconcilePmrBacklogAfterSettle } from './pmr-backlog-reconcile.mts'
import { defaultScopeProbe, spawnScopedReviewChild } from './post-merge-review-spawn.mts'
import { claimedP0IdsOfMessage } from './merge-train-claimed-p0s.mts'
import { foldLeadPid, groupP0s } from './post-merge-p0-group.mts'
import { tellLeadWorker } from './post-merge-p0-late-member.mts'
import { isKernelFile, sameKernelBranchIn } from './post-merge-p0-kernel.mts'
import {
  type P0HolderSources,
  coalesceBehind,
  memoHolderSources,
  productionHolderSources,
} from './post-merge-p0-coalesce.mts'
import { type P0GateResult, p0DispatchGate } from './post-merge-p0-subsystem-lock.mts'
import { type P0DeferRule, p0DeferPath, readP0DeferRules } from './post-merge-p0-defer-rules.mts'
import { p0DeferRuleFor } from './post-merge-p0-chain-breaker.mts'
import { p0Rejections } from './post-merge-p0-rejections.mts'
import { type P0Chain, repoP0Brief, p0ChainLine, p0ChainOf } from './post-merge-p0-brief.mts'
import { readProcessTable } from './merge-train-dispatch-owners.mts'
import {
  type P0BranchProgress,
  type P0TrainPresence,
  p0AttemptSlice,
  p0BranchProgress,
  p0ClaimingTicket,
  p0StalledLine,
  p0TrainPresence,
  presenceText,
  readP0Stall,
} from './post-merge-p0-stall.mts'
import { type P0DispatchOutcome } from './post-merge-p0-outcome.mts'
import { deferP0, liftP0Deferral } from './post-merge-p0-deferral.mts'
import { watchGroupLiveness } from './process-group-liveness.mts'
import {
  type P0RetrySchedule,
  p0RetryBudgets,
  p0RetryLine,
  p0RetrySchedule,
  p0RetryStreaks,
} from './post-merge-p0-retry-schedule.mts'

export { isKernelFile, p0Stream, p0SupervisorArgv }
export { type P0Status, collectP0Status, p0StatusLines } from './post-merge-p0-status.mts'
export { type P0DispatchOutcome, p0OutcomeLine } from './post-merge-p0-outcome.mts'
export {
  P0_DEFER_FILE,
  type P0DeferRule,
  type P0DeferRules,
  matchP0DeferRule,
  p0DeferPath,
  readP0DeferRules,
} from './post-merge-p0-defer-rules.mts'
export {
  FIXES_TRAILER,
  type P0Chain,
  buildP0Brief,
  p0ChainLine,
  p0ChainOf,
} from './post-merge-p0-brief.mts'

interface BriefLintModule {
  lintWorkerBrief(text: string): { ok: boolean; findings: Array<{ id: string; line: number }> }
  ALLOW_RAW_SECURITY_TERMS_FLAG: string
}
const sibling = (rel: string) => new URL(rel, import.meta.url).href
const { lintWorkerBrief, ALLOW_RAW_SECURITY_TERMS_FLAG } = (await import(
  sibling('../check-worker-brief.mjs')
)) as BriefLintModule
const { redact } = (await import(sibling('../ci-auto-heal.mjs'))) as { redact(s: string): string }

export const AUTODISPATCH_ENV = 'KOVO_POST_MERGE_P0_AUTODISPATCH'
export const START_MARKER = '[kovo-dispatch] start '
/**
 * A dispatcher blocked on a lease / claim prints one QUEUE_WAIT line and then waits silently (kovo-dispatch-lease-queue
 * QUEUE_WAIT_BUDGET_SEC, fail-closed exit on timeout). It is a live owner, not a hung one: the PID claim's liveness
 * covers its later exit, so the no-progress window must not SIGTERM it (2026-12-16: two P0s orphaned that way).
 */
export const QUEUE_WAIT_MARKER = '[kovo-dispatch] QUEUE_WAIT '
/**
 * No-progress window before the start marker (registered: MERGE_GATE_HANG_BUDGETS.dispatchStartIdleMs, lowered by
 * KOVO_DISPATCH_START_IDLE_MS). A liveness window, not a wall clock: see `awaitStart`.
 */
export const P0_START_TIMEOUT_MS = MERGE_GATE_HANG_BUDGETS.dispatchStartIdleMs
const P0_START_POLL_MS = 250
const MAX_DISPATCH_LOG_TAIL_CHARS = 4 * 1024 // kovo-cap: render:lane=stderr-diagnostic
export const MAX_RECLAIMS = 1

type Spawn = typeof spawn
export interface P0DispatchDeps {
  env?: NodeJS.ProcessEnv
  spawn?: Spawn
  isAlive?: OwnerAlive // recorded-owner liveness (ledger owner rows, claim file); default ownerAlive
  startTimeoutMs?: number
  pollMs?: number
  say?: (m: string) => void
  now?: () => number // the retry schedule's clock (post-merge-p0-retry-schedule.mts); default Date.now
  holders?: P0HolderSources // live file holders (registry, merge queue); default productionHolderSources
}
type P0Finding = Pick<
  FoldedFinding,
  | 'id'
  | 'reviewId'
  | 'ruleId'
  | 'file'
  | 'line'
  | 'edge'
  | 'proof'
  | 'branch'
  | 'blame'
  | 'base'
  | 'head'
>

const message = (err: unknown): string => String((err as Error)?.message ?? err)
const nowIso = (): string => new Date().toISOString()
const oneLine = (s: string): string => s.replace(/\s+/g, ' ').trim()
const p0Dir = (stateDir: string): string => join(stateDir, 'post-merge-p0')
export const p0ClaimPaths = (stateDir: string, id: string): PidLockPaths => ({
  stateDir: p0Dir(stateDir),
  pidFile: join(p0Dir(stateDir), `${id}.pid`),
})
export const p0DispatchLogPath = (stateDir: string, id: string): string =>
  join(stateDir, 'merge-logs', `post-merge-p0-dispatch-${id}.log`)

export function appendP0Log(stateDir: string, line: string): void {
  mkdirSync(dirname(p0LogPath(stateDir)), { recursive: true })
  appendFileSync(p0LogPath(stateDir), `${nowIso()} ${line}\n`)
}

/** The sync R3-05 opt-in justification kovo-dispatch requires (SYNC_KERNEL_REVIEW_REQUIRES_REASON otherwise). */
const P0_SYNC_REVIEW_REASON =
  'kernel P0 fix-forward of a landed post-merge review: REVIEW-LIMIT-2 settles it pre-merge'

/** kovo-dispatch argv (relative to the repo root, like ci-auto-heal's healDispatchArgv). */
export function p0DispatchArgv(
  dagFile: string,
  { kernel, rawEvidence }: { kernel: boolean; rawEvidence: boolean },
): string[] {
  return [
    // The one-node DAG carries stream, prompt, opus/implement and the finding-scoped lease (post-merge-review-p0.mts).
    ...['scripts/kovo-dispatch.mjs', '--dag', dagFile, ...NO_APPEND_ARGV],
    // A post-merge P0 is not an emergency (STRICT-CRITICAL): `high` lane; `fix-p0-*` still skips dispatch pressure.
    ...['--pool', 'auto', '--auto-merge', '--auto-repair', '1', '--merge-priority', 'high'],
    // Kernel: the one sync R3-05 review (+ at most one in-branch revision) settles pre-merge (REVIEW-LIMIT-2).
    ...(kernel ? ['--sync-kernel-review-reason', P0_SYNC_REVIEW_REASON] : []),
    ...(kernel ? ['--allow-kernel', '--kernel-review', '--sync-kernel-review'] : []),
    // generated-brief-raw-terms.mts: only a verbatim file/branch/code span in the quoted evidence can still trip it.
    ...(rawEvidence ? [ALLOW_RAW_SECURITY_TERMS_FLAG] : []),
  ]
}

/** The per-id dispatch log is append-only across attempts: one attempt owns only the bytes past its spawn offset. */
export interface AttemptLog {
  file: string
  offset: number
}
const readAttempt = (log: AttemptLog): string =>
  readFileSync(log.file).subarray(log.offset).toString('utf8')

function logTail(log: AttemptLog): string {
  let text = ''
  try {
    text = readAttempt(log)
  } catch (err) {
    return `(dispatch log unreadable: ${message(err)})`
  }
  return oneLine(redact(text.slice(-MAX_DISPATCH_LOG_TAIL_CHARS))) || '(empty dispatch log)'
}

/**
 * THIS attempt printed its start marker / exited 0 (ok), or failed / stalled. `timeoutMs` is a no-progress window
 * (process-group-liveness.mts): log growth or CPU growth of the attempt's process group restarts it, so a busy
 * pre-start phase is never killed, logging or not; only a dispatcher silent AND idle for a whole window is SIGTERMed
 * (process group). Shared: flaky-test-dispatch.mts.
 */
export function awaitStart(
  child: ChildProcess,
  attempt: AttemptLog,
  { timeoutMs, pollMs }: { timeoutMs: number; pollMs: number },
): Promise<{ ok: true } | { ok: false; reason: string }> {
  return new Promise(settle => {
    let done = false
    let seen = 0 // chars of this attempt's log already observed
    // Detached spawn: the child leads its own process group (pgid = pid), the group the stall kill signals.
    const liveness = watchGroupLiveness(child.pid, timeoutMs)
    // The log file is created (append-open) before the spawn, so an unreadable log is a real failure.
    const scan = (): 'done' | 'grew' | 'quiet' => {
      let text: string
      try {
        text = readAttempt(attempt)
      } catch (err) {
        finish({ ok: false, reason: `dispatch log unreadable: ${message(err)}` })
        return 'done'
      }
      if (text.includes(START_MARKER) || text.includes(QUEUE_WAIT_MARKER)) {
        finish({ ok: true })
        return 'done'
      }
      if (text.length <= seen) return 'quiet'
      seen = text.length
      return 'grew'
    }
    const finish = (r: { ok: true } | { ok: false; reason: string }) => {
      if (done) return
      done = true
      clearInterval(poll)
      settle(r)
    }
    child.once('error', err => finish({ ok: false, reason: `spawn error: ${message(err)}` }))
    child.once('exit', (code, signal) => {
      if (code === 0) return finish({ ok: true })
      scan() // a fast attempt can print its marker and exit before the next poll: started, not failed
      const how = code === null ? `killed by ${signal}` : `exit ${code}`
      finish({ ok: false, reason: `dispatcher ${how}: ${logTail(attempt)}` })
    })
    const poll = setInterval(() => {
      const seenNow = scan()
      if (seenNow === 'done') return
      const v = liveness.tick(seenNow === 'grew')
      if (v.kind === 'live') return
      const killNote = child.pid ? safeKillGroupNote(child.pid, 'SIGTERM') : ''
      finish({
        ok: false,
        reason: `no start marker: dispatcher silent for ${timeoutMs}ms, ${v.note}${killNote}: ${logTail(attempt)}`,
      })
    }, pollMs)
  })
}

async function dispatchOne(
  f: P0Finding,
  members: readonly P0Finding[],
  owner: FoldedOwner | undefined,
  chain: { chain: P0Chain | null; recorded: boolean },
  ctx: {
    repo: string
    stateDir: string
    deps: Required<Omit<P0DispatchDeps, 'env' | 'holders'>>
    env: NodeJS.ProcessEnv
    /** Pre-spawn gate: a live holder -> the coalesced outcome; free -> the held subsystem lock + drained P0s. */
    gate: (p0s: readonly P0Finding[], stream: string) => Promise<P0GateResult>
    /** Drained P0s the lead's dispatched brief named (grouped behind it for the rest of this pass). */
    named: Map<string, { lead: string; pid: number }>
  },
): Promise<P0DispatchOutcome> {
  const { repo, stateDir, deps } = ctx
  const ledger = ledgerPath(stateDir)
  const stream = p0Stream(f.id)
  const paths = p0ClaimPaths(stateDir, f.id)
  const record = (r: P0OwnerRecord) => appendLedger(ledger, [r])
  const unowned = (reason: string): P0DispatchOutcome => {
    const clean = oneLine(reason)
    record({ kind: 'p0_dispatch_error', id: f.id, stream, reason: clean, ts: nowIso() })
    const line = `POST_MERGE_P0_UNOWNED id=${f.id} stream=${stream} reason=${clean}`
    appendP0Log(stateDir, line)
    deps.say(line)
    return { id: f.id, stream, status: 'error', reason: clean }
  }
  // Terminal (post-merge-p0-widen.mts): the supervisor already alerted once; never re-claimed, never re-logged.
  if (owner?.state === 'needs_owner')
    return {
      id: f.id,
      stream: owner.stream,
      status: 'error',
      reason: `needs owner: ${owner.lastError?.reason}`,
    }
  const liveHolder = liveP0ClaimHolder(paths, deps.isAlive)
  if (liveHolder !== null) return { id: f.id, stream, status: 'owned', pid: liveHolder }
  const holder = readPidLockHolder(paths.pidFile)
  const held = Number.isInteger(holder) && holder > 0
  // Fail closed: a dead claimant whose detached supervisor still runs is owned, never stalled or reclaimed.
  const live = held ? adoptLiveP0Supervisor(paths, { id: f.id, stateDir, dead: holder }) : null
  if (live?.kind === 'live') return { id: f.id, stream, status: 'owned', pid: live.pid }
  if (live?.kind === 'unreadable')
    return unowned(`claimant pid ${holder} is gone; supervisor probe failed: ${live.reason}`)
  try {
    const claiming = await p0ClaimingTicket(f.id, ctx.env)
    if (claiming) return { id: f.id, status: 'progressed', ...claiming }
  } catch (err) {
    return unowned(`merge-train queue unreadable: ${message(err)}`)
  }
  const spent = (owner?.reclaims ?? 0) >= MAX_RECLAIMS
  // Past MAX_RECLAIMS the retry schedule paces reclaims (P0-UNOWNED-RETRY): never parked for good.
  const backoff = spent ? retryBackoff(f.id, ctx) : null
  const waiting = (why: string, s: P0RetrySchedule): P0DispatchOutcome => {
    // No ledger row: a pass that only finds the P0 waiting must not restart its backoff clock.
    const clean = oneLine(`${why}; ${p0RetryLine(f.id, s)}`)
    const line = `POST_MERGE_P0_UNOWNED id=${f.id} stream=${stream} reason=${clean}`
    appendP0Log(stateDir, line)
    deps.say(line)
    return { id: f.id, stream, status: 'error', reason: clean }
  }
  const last = owner?.stream ?? stream // dead claimant's attempt: `-w` after a widened retry (post-merge-p0-widen)
  let progress: P0BranchProgress
  try {
    progress = await p0BranchProgress(repo, last, ctx.env) // a landed fix-forward is progress, never reclaimed
  } catch (err) {
    return unowned(`agents/${last} progress unreadable: ${message(err)}`)
  }
  let progressed: boolean
  switch (progress.kind) {
    case 'none':
      progressed = false
      break
    case 'landed':
      if (held) return { id: f.id, stream: last, status: 'progressed', train: progress }
      progressed = true
      break
    case 'unlanded':
      progressed = true
      break
    default:
      return assertNever(progress)
  }
  let stall: { verdict: string; tail: string } | null = null
  let infraStall = false
  if (held && progressed) {
    let train: P0TrainPresence
    try {
      train = await p0TrainPresence(repo, last, ctx.env)
    } catch (err) {
      return unowned(
        `claimant pid ${holder} is gone; merge-train state unreadable: ${message(err)}`,
      )
    }
    if (train.kind !== 'absent') return { id: f.id, stream: last, status: 'progressed', train }
    const slice = p0AttemptSlice(owner, p0DispatchLogPath(stateDir, f.id)) // its own attempt only
    const raw = readP0Stall(slice, MAX_DISPATCH_LOG_TAIL_CHARS)
    stall = { verdict: oneLine(redact(raw.verdict)), tail: redact(raw.tail) }
    const why = `claimant pid ${holder} is gone; agents/${last} progressed but ${presenceText(train)}`
    // A kernel-lane infra fault (no review verdict) is paced by the retry schedule but never spends a reclaim.
    infraStall = raw.laneInfra
    const paced = backoff ?? (infraStall ? retryBackoff(f.id, ctx) : null)
    if (paced) {
      const budget = backoff
        ? 'reclaim budget already spent'
        : 'kernel review lane infra fault, not counted'
      return waiting(`${why}; ${budget}; last dispatcher: ${stall.verdict}`, paced)
    }
    record({
      kind: 'p0_stalled',
      id: f.id,
      stream,
      pid: holder,
      reason: stall.verdict,
      ts: nowIso(),
    })
    const line = p0StalledLine(f.id, stream, stall.verdict)
    appendP0Log(stateDir, line)
    deps.say(line)
  } else if (held && backoff)
    return waiting(
      `claimant pid ${holder} is gone without branch progress; reclaim budget already spent`,
      backoff,
    )
  const gate = await ctx.gate([f, ...members], stream)
  if (gate.kind === 'held') return gate.outcome
  const { lock } = gate
  const all = [...members, ...gate.extra] // every drained id rides this one worker (one Fixes-post-merge line each)
  // A stalled branch's progress is exactly what this continuation resumes: only a live pid keeps the claim then.
  const alive: IsAlive = (pid, owner) => deps.isAlive(pid, owner) || (!stall && progressed)
  let take: ReturnType<typeof takeP0Claim>
  try {
    take = takeP0Claim(paths, alive)
  } catch (err) {
    lock.release() // nothing claimed yet: only the subsystem lock is ours
    return unowned(`claim: ${message(err)}`)
  }
  if (take.kind === 'held') {
    lock.release()
    return { id: f.id, stream, status: 'owned', pid: take.pid }
  }
  const claimant = take.holder
  const reclaim = held && !infraStall
  const fail = (reason: string) => {
    releaseP0Claim(paths, claimant)
    lock.release()
    return unowned(reason)
  }
  // Claim -> spawn: every statement that can throw runs inside this try, so a throw releases the claim and the lock.
  let argv: string[]
  let attemptLog: AttemptLog
  let spawnEnv: NodeJS.ProcessEnv
  try {
    const claimed = { id: f.id, stream, pid: claimant.pid, owner: currentOwner(), reclaim }
    record({ kind: 'p0_claimed', ...claimed, ts: nowIso() })
    const kernel = [f, ...all].some(x => isKernelFile(repo, x.file))
    const built = repoP0Brief(
      repo,
      f,
      {
        ...{ kernel, chain: chain.chain, members: all, stall },
        rejections: p0Rejections(
          [f.id, ...all.map(x => x.id)],
          readLedger(ledger).records,
          ctx.env,
        ),
      },
      { processes: () => readProcessTable(), say: deps.say },
    )
    if (built.kind === 'escalate') return fail(`deliverable check: ${built.detail}`)
    const { brief } = built
    const templateLint = lintWorkerBrief(brief.template)
    if (!templateLint.ok)
      return fail(`brief lint: ${templateLint.findings.map(x => `${x.id}@${x.line}`).join(',')}`)
    if (chain.chain)
      announceChain(f, chain.chain, { stateDir, say: deps.say, record: !chain.recorded })
    const lease = p0FindingLease([f, ...all], x => isKernelFile(repo, x), p0Dir(stateDir))
    if (lease.kind === 'refused') return fail(`lease: ${lease.reason}`)
    const base = p0BaseAlignment(repo)
    if (base.kind === 'refused') return fail(`base: ${base.reason}`)
    const promptFile = join(p0Dir(stateDir), `${f.id}.prompt.md`)
    const generated = generatedBriefRawTerms(brief.text, { stream })
    writeGeneratedBrief(promptFile, generated.text)
    const dagFile = join(p0Dir(stateDir), `${f.id}.dag.json`)
    const closesPostReviews = kernel ? kernelParentPostReviews([f, ...all]) : []
    writeP0DagManifest(dagFile, { stream, promptFile, lease: lease.lease, closesPostReviews })
    argv = p0DispatchArgv(dagFile, { kernel, rawEvidence: generated.allowRawSecurityTerms })
    const file = p0DispatchLogPath(stateDir, f.id)
    appendMergeLogClock(file, Date.now(), deps.say) // dates this attempt's lines, before its own offset; best-effort
    attemptLog = { file, offset: existsSync(file) ? statSync(file).size : 0 }
    // Full transcript: this log is a file, not a room tool result. Compact output holds every line past its
    // 2 KB head budget (pre-start lease / prune lines spend it) until exit, start marker included.
    spawnEnv = { ...ensureKovoTmpEnv(ctx.env), [VERBOSE_ENV]: '1' }
  } catch (err) {
    return fail(`brief: ${message(err)}`)
  }
  const logFile = attemptLog.file
  // Own `kovo-pmr-` scope (post-merge-review-spawn.mts): a consumer stop never kills the supervisor (nor its reclaim).
  const r = spawnScopedReviewChild(f.id, p0SupervisorArgv(f.id, stateDir, argv), {
    cwd: repo,
    env: spawnEnv,
    logPath: logFile,
    detached: true,
    spawnChild: deps.spawn,
    scopeProbe: defaultScopeProbe(ctx.env),
    say: deps.say,
    onSpawnError: () => undefined, // awaitStart owns the async `error` event: it fails this attempt
  })
  if (r.kind === 'spawn_failed') return fail(`spawn error: ${r.reason}`)
  const child = r.child
  const wait = { timeoutMs: deps.startTimeoutMs, pollMs: deps.pollMs }
  const pid = child.pid
  if (!pid) {
    // No process: the async `error` event names why; the claim never left the claimant.
    const late = await awaitStart(child, attemptLog, wait)
    return fail(late.ok ? 'dispatcher started without a pid' : late.reason)
  }
  // Handover at spawn, before the (long, liveness-extended) start wait: the locks name the longest-lived owner.
  const handed = handOverP0Claim(paths, claimant, pid)
  if (handed.kind === 'lost') {
    lock.release()
    const note = safeKillGroupNote(pid, 'SIGTERM')
    return unowned(`claim taken by pid ${handed.holder} before handover to pid ${pid}${note}`)
  }
  // Start failure: kill the supervisor's group first, then release; a refused kill keeps the claim on that pid.
  const abort = (reason: string) => {
    const end = abandonP0Supervisor(paths, handed.holder)
    if (end.kind === 'kept') return unowned(`${reason}; claim kept by pid ${pid}${end.note}`)
    lock.release()
    return unowned(reason)
  }
  // The subsystem lock lives as long as the supervisor (released by its exit: PID liveness).
  if (!lock.handover(pid)) {
    lock.release()
    return abort(`subsystem lock changed hands before transfer to pid ${pid}`)
  }
  const started = await awaitStart(child, attemptLog, wait)
  child.unref()
  if (!started.ok) return abort(started.reason)
  for (const x of gate.extra) ctx.named.set(x.id, { lead: f.id, pid })
  const dispatched = { id: f.id, stream, pid, log: logFile, logOffset: attemptLog.offset }
  record({ kind: 'p0_dispatched', ...dispatched, owner: bootIdentity(pid), ts: nowIso() })
  const line = `POST_MERGE_P0_OWNED id=${f.id} stream=${stream} pid=${pid}`
  appendP0Log(stateDir, line)
  deps.say(line)
  return { id: f.id, stream, status: 'dispatched', pid, argv, stalled: stall?.verdict ?? null }
}

/** A spent P0's schedule while it backs off or its retry streak is exhausted; null once the retry is due. */
function retryBackoff(
  id: string,
  ctx: { stateDir: string; env: NodeJS.ProcessEnv; deps: { now: () => number } },
): P0RetrySchedule | null {
  const streak = p0RetryStreaks(readLedger(ledgerPath(ctx.stateDir)).records).get(id)
  const s = p0RetrySchedule(streak, ctx.deps.now(), p0RetryBudgets(ctx.env))
  return s.kind === 'due' ? null : s
}

/** Chained dispatch visibility: one `p0_chain` ledger row per id, the CHAIN line on every dispatch attempt. */
function announceChain(
  f: P0Finding,
  chain: P0Chain,
  { stateDir, say, record }: { stateDir: string; say: (m: string) => void; record: boolean },
): void {
  if (record) {
    const row: P0ChainRecord = {
      kind: 'p0_chain',
      id: f.id,
      predecessor: chain.predecessorId,
      predecessorInLedger: chain.predecessor !== null,
      ts: nowIso(),
    }
    appendLedger(ledgerPath(stateDir), [row])
  }
  const line = p0ChainLine(f.id, chain, f.file)
  appendP0Log(stateDir, line)
  say(line)
}

type WaitFold = Pick<ReturnType<typeof foldLedger>, 'findings' | 'coalesced' | 'deferrals'>
const waitingIn = ({ findings, coalesced, deferrals }: WaitFold): FoldedFinding[] =>
  findings.filter(f => isOpenP0(f) && coalesced.has(f.id) && !deferrals.has(f.id))

/**
 * Open, non-deferred P0s still waiting behind a holder (fold `coalesced`: not claimed, grouped or closed since). They
 * own no stream, so nothing else re-runs them: every dispatch pass adds them to its own findings (a later review's
 * P0 on the same file groups with them), and every landing starts a `--dispatch-open` pass while any waits
 * (startPostMergeReview), since a landing is how a merge-queue ticket or a P0 owner stream ends.
 */
export function waitingP0s(file: string): FoldedFinding[] {
  return waitingIn(foldLedger(readLedger(file).records))
}

/** Dispatch one fix-forward worker per still-open P0 in `findings` plus every waiting P0 (sequential; per-finding failures are ledgered). */
export async function dispatchOpenP0s(
  { repo, stateDir, findings }: { repo: string; stateDir: string; findings: readonly P0Finding[] },
  deps: P0DispatchDeps = {},
): Promise<P0DispatchOutcome[]> {
  const env = deps.env ?? process.env
  if (env[AUTODISPATCH_ENV] === '0')
    return findings.map(f => ({ id: f.id, stream: p0Stream(f.id), status: 'disabled' }))
  const full = {
    spawn: deps.spawn ?? spawn,
    isAlive: deps.isAlive ?? ownerAlive,
    startTimeoutMs: deps.startTimeoutMs ?? resolveMergeGateHangBudget('dispatchStartIdleMs', env),
    pollMs: deps.pollMs ?? P0_START_POLL_MS,
    say: deps.say ?? ((m: string) => process.stdout.write(`${m}\n`)),
    now: deps.now ?? Date.now,
  }
  const defer = readP0DeferRules(stateDir)
  if (defer.kind === 'malformed')
    full.say(
      `POST_MERGE_P0_DEFER_RULES_INVALID file=${p0DeferPath(stateDir)} error=${oneLine(defer.error)} ` +
        '(ignoring all deferral rules; every open P0 is dispatched)',
    )
  const rules = defer.kind === 'loaded' ? defer.rules : []
  const out: P0DispatchOutcome[] = []
  const live: P0Finding[] = []
  const fold = () => foldLedger(readLedger(ledgerPath(stateDir)).records)
  const before = fold()
  // Waiting P0s have no stream of their own: re-evaluate them beside this pass's findings (same-file grouping too).
  const given = new Set(findings.map(f => f.id))
  const candidates = [...findings, ...waitingIn(before).filter(f => !given.has(f.id))]
  for (const f of candidates) {
    if (!before.findings.some(x => x.id === f.id && isOpenP0(x))) continue
    const rule = p0DeferRuleFor(rules, f, before.findings, { stateDir, nowMs: Date.now() })
    const prior = before.deferrals.get(f.id)
    const log = { log: (line: string) => appendP0Log(stateDir, line), say: full.say }
    if (rule) out.push(deferP0(f, rule, prior, { ledger: ledgerPath(stateDir), ...log }))
    else {
      if (prior) liftP0Deferral(f, prior, { ledger: ledgerPath(stateDir), ...log })
      live.push(f)
    }
  }
  // Holders + the subsystem lock dir resolve from the caller's env, as their writers do (registry, lock dir: the state
  // root; queue: `resolveMergeTrainQueueDir`). Never `stateDir`: nobody need write there -> a spawn on a held file.
  const sources = memoHolderSources(deps.holders ?? productionHolderSources(repo, env))
  const say = (line: string) => {
    appendP0Log(stateDir, line)
    full.say(line)
  }
  const gate = p0DispatchGate({ stateDir, env, sources, fold, isAlive: full.isAlive, say })
  const named = new Map<string, { lead: string; pid: number }>()
  const ctx = { repo, stateDir, deps: full, env, gate, named }
  const solo = async (f: P0Finding, members: readonly P0Finding[]) => {
    const folded = fold()
    const by = named.get(f.id) // drained into an earlier lead's brief this pass: never a second worker
    if (by) return groupOne(f, by.lead, by.pid, folded.groups.get(f.id), ctx)
    const chain = { chain: p0ChainOf(f, folded.findings), recorded: folded.chains.has(f.id) }
    return dispatchOne(f, members, folded.owners.get(f.id), chain, ctx)
  }
  const sameKernelBranch = sameKernelBranchIn(repo)
  for (const { lead, members } of groupP0s(live, before.owners, sameKernelBranch)) {
    const led = await solo(lead, members)
    out.push(led)
    const after = fold()
    for (const m of members) {
      const prior = after.groups.get(m.id)
      const kernelSibling = sameKernelBranch(lead, m)
      // The lead waits behind a holder: its kernel sibling waits too, even on a free file, so one stream fixes both.
      const wait = after.coalesced.get(lead.id)
      if (led.status === 'coalesced' && kernelSibling && wait) {
        out.push(coalesceBehind(m, wait, after.coalesced.get(m.id), { stateDir, say }))
        continue
      }
      // A member folds into the lead's stream when a lead brief named it (this pass, or the dispatch its p0_grouped row is
      // bound to) or the lead's live fix undoes the same landing (`foldLeadPid`); else it is dispatched alone.
      const pid = foldLeadPid(led, lead, m, groupBoundToLead(prior, after.owners), kernelSibling)
      const outcome = pid === null ? await solo(m, []) : groupOne(m, lead.id, pid, prior, ctx)
      out.push(outcome)
      const stream = led.status === 'owned' && after.owners.get(lead.id)?.stream
      if (stream) tellLeadWorker({ finding: m, lead: lead.id, stream, outcome, stateDir, env, say })
    }
  }
  return out
}

/** A member named in the lead's dispatched brief: ledgered once per id + lead dispatch, printed every pass. */
function groupOne(
  m: P0Finding,
  lead: string,
  leadPid: number,
  prior: FoldedGroup | undefined,
  { stateDir, deps }: { stateDir: string; deps: { say: (m: string) => void } },
): P0DispatchOutcome {
  const stream = p0Stream(lead)
  if (prior?.lead !== lead || prior.leadPid !== leadPid)
    appendLedger(ledgerPath(stateDir), [
      { kind: 'p0_grouped', id: m.id, lead, stream, leadPid, ts: nowIso() },
    ])
  const line = `POST_MERGE_P0_GROUPED id=${m.id} lead=${lead} stream=${stream} file=${m.file}`
  appendP0Log(stateDir, line)
  deps.say(line)
  return { id: m.id, stream, status: 'grouped', lead }
}

/** Owner-branch binding: a landed branch named exactly the `fix-p0-<id>` stream (`p0IdOfBranch`). */
type CloseVia = 'trailer' | 'owner-branch'

/**
 * Close every open finding landed in `base..head`, bound either by a `Fixes-post-merge: <id>` line or a
 * `Closes-post-review: <id>` trailer (`claimedP0IdsOfMessage`; `by` = that commit) or by a landed branch named exactly `agents/fix-p0-<id>` (`by` = that branch's pinned landed sha) —
 * fallback/human commits on the owner branch need not carry the trailer. An id bound both ways closes once; the
 * trailer commit wins.
 */
export function closeLandedFixes(
  {
    repo,
    baseSha,
    headSha,
    branches,
    stateDir,
  }: {
    repo: string
    baseSha: string
    headSha: string
    branches: readonly BatchBranch[]
    stateDir: string
  },
  say: (m: string) => void,
): Array<{ id: string; by: string }> {
  // A failed log throws (MergeInfraFault, its fault kind kept): never read as "no claimed P0s".
  const log = gitOut(repo, ['log', '--format=%H%x1f%B%x1e', `${baseSha}..${headSha}`], process.env)
  const bindings = new Map<string, { by: string; via: CloseVia }>()
  for (const entry of log.split('\x1e')) {
    const [sha, body] = entry.trim().split('\x1f')
    if (!sha || !body) continue
    for (const id of claimedP0IdsOfMessage(body))
      if (!bindings.has(id)) bindings.set(id, { by: sha, via: 'trailer' })
  }
  for (const b of branches) {
    const owner = p0IdOfBranch(b.name)
    if (owner && !bindings.has(owner)) bindings.set(owner, { by: b.sha, via: 'owner-branch' })
  }
  const ledger = ledgerPath(stateDir)
  const announce = (line: string): void => {
    appendP0Log(stateDir, line)
    say(line)
  }
  const closed: Array<{ id: string; by: string }> = []
  for (const [id, { by, via }] of bindings) {
    const f = foldLedger(readLedger(ledger).records).findings.find(x => x.id === id)
    const c = readP0Close(f, repo, headSha) // a throwing main read skips this id only (infra_fault)
    if (c.kind === 'skip') {
      const detail = c.detail ? ` detail=${oneLine(c.detail)}` : ''
      say(`POST_MERGE_P0_CLOSE_SKIPPED id=${id} by=${by} via=${via} reason=${c.reason}${detail}`)
      continue
    }
    closeFinding(ledger, id, by, c.verdict)
    rmSync(p0ClaimPaths(stateDir, id).pidFile, { force: true })
    announce(`POST_MERGE_P0_CLOSED id=${id} by=${by} via=${via}`)
    closed.push({ id, by })
  }
  // A closed lead releases each grouped member its range did not name: unowned until the next dispatch pass.
  for (const [id, r] of releasedP0s(ledger))
    if (closed.some(c => c.id === r.lead))
      announce(`POST_MERGE_P0_RELEASED id=${id} lead=${r.lead} by=${r.by}`)
  const backlogPath = backlogPathForLedger(ledger, process.env)
  if (closed.length) reconcilePmrBacklogAfterSettle({ backlogPath, pmrLedgerPath: ledger }, say)
  return closed
}
