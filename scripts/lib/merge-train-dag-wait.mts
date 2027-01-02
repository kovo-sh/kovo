/**
 * A dispatcher's wait on ONE merge-train ticket (createDagMergeTrain in merge-train-dag-train.mts).
 *
 * The ticket's own queue state is the only terminal signal: `landed` / `failed` return the stored status, a
 * replaced head is UNRESOLVED. While the ticket is still `queued` / `in_flight`, a red `main-red.lock`, a
 * kicked sweep that reports BLOCKED_RED_LOCK / CYCLE_FAILED / STOPPED (operator-killed consumer, merge-batch
 * child that died with an empty summary) is only a logged WAITING progress line: the queue still owns the
 * ticket and a later sweep lands or fails it. No sweep is kicked while the red lock is present.
 *
 * Sweep ownership: while `sweepDriver()` names a live driver (the standing `merge-queue-daemon.mjs --daemon`
 * consumer, merge-train-standing-consumer.mts, which wakes on every queue-file change) the waiter never kicks;
 * it only re-reads its ticket every `lockPollMs`. With no driver it logs ONE fallback line and kicks
 * `--once --queued-only` sweeps itself, backing off exponentially from `lockPollMs` up to `backoffCapMs` while
 * consecutive sweeps report LOCK_BUSY / IDLE / YIELD_FAST_LANE (another consumer holds the lock / nothing claimable
 * yet / an operator fast-lane holds the train): `sweepPace` classifies every sweep status exhaustively.
 *
 * A head the train itself replaced (merge-train-sibling-rebase.mts `trainRebase`) is followed, not UNRESOLVED.
 *
 * Code freshness: every loop iteration starts with `deps.checkCode()`; callers run the wait only through
 * merge-train-fresh-wait.mts `followFreshMergeWait`, which reloads this module when merge-train code changes.
 *
 * Exit invariant: exit 0 <=> the ticket reached `landed`, or `superseded` with status SUPERSEDED on a `fix-p0-<id>`
 * branch (the train dropped it because its P0 closed elsewhere: post-merge-p0-superseded.mts; the stream stops
 * cleanly). Any other `superseded` ticket (operator `drop`, re-slice retirement: status DROPPED) never landed: it
 * returns DROPPED with exit 1 and the drop reason, so no caller reports it landed or starts dependents on it.
 * When the deadline passes with the ticket still queued / in flight the branch is NOT on main, so the wait
 * returns STILL_QUEUED with exit 1: DAG dependents never start from a main without it and merge-stream.sh
 * never reports it landed. Auto-repair skips it by its
 * distinct row detail (kovo-dispatch-results.mjs mergeFailureDetail), never re-dispatching a queued branch.
 */
import type { MainRedFact } from './merge-batch-main-red.mts'
import { assertNever } from './merge-infra-verdict.mts'
import { MERGE_STATUS } from './merge-status.mts'
import { p0IdOfBranch, SUPERSEDED_STATUS } from './post-merge-p0-superseded.mts'

/** Queue states in which the ticket is still owned by the train (keep waiting). */
const LIVE_STATES: ReadonlySet<string> = new Set(['queued', 'in_flight'])
/** Every status a `merge-queue-daemon.mjs --once --queued-only --json` sweep reports (merge-train-queue.mjs
 *  drainRollingTrain + the kick's own spawn / parse failures). */
const SWEEP_STATUSES = [
  'LOCK_BUSY',
  'IDLE',
  'YIELD_FAST_LANE',
  'BLOCKED_RED_LOCK',
  'CYCLE_FAILED',
  'STOPPED',
  'CODE_STALE',
  'DRAINED',
] as const
type SweepStatus = (typeof SWEEP_STATUSES)[number]
const isSweepStatus = (s: string): s is SweepStatus =>
  (SWEEP_STATUSES as readonly string[]).includes(s)

/**
 * How the no-driver waiter paces after a kicked sweep: `backoff` = the kick was redundant (another holder owns the
 * flock, nothing claimable, or an operator fast-lane holds the train), so pause and grow the exponential backoff;
 * `pause` = wait `lockPollMs` and re-read before the next kick; `rekick` = the sweep made progress, kick again.
 * An unknown status pauses (never a tight re-kick loop on a status this waiter does not know).
 */
type SweepPace = 'backoff' | 'pause' | 'rekick'
function sweepPace(status: string): SweepPace {
  if (!isSweepStatus(status)) return 'pause'
  switch (status) {
    case 'LOCK_BUSY':
    case 'IDLE':
    case 'YIELD_FAST_LANE':
      return 'backoff'
    case 'BLOCKED_RED_LOCK':
    case 'CYCLE_FAILED':
    case 'STOPPED':
    case 'CODE_STALE':
      return 'pause'
    case 'DRAINED':
      return 'rekick'
    default:
      return assertNever(status)
  }
}

/** One `merge-queue-daemon.mjs --once --queued-only --json` result (status + optional detail). */
export interface Sweep {
  readonly status: string
  readonly error?: string
  readonly redLock?: string
}

/** The queue-entry fields the wait reads (merge-train-queue-store.mts `readQueue().entries[]`). */
export interface WaitTicket {
  readonly sha: string
  readonly state: string
  readonly status: string | null
  readonly reason: string
  readonly logPath: string | null
  /** merge-batch's structured red-main fact (merge-batch-main-red.mts MAIN_RED_UNKNOWN), else null / absent. */
  readonly mainRed?: MainRedFact | null
  /** Set when the train re-headed the ticket itself (merge-train-sibling-rebase.mts): prior heads -> `to`. */
  readonly trainRebase?: {
    readonly from: readonly string[]
    readonly to: string
    readonly onto: string
  } | null
}

/** True when `ticket` is the train's own rebase of the `sha` head (never a producer's re-enqueue). */
function trainRebasedFrom(ticket: WaitTicket, sha: string): boolean {
  const r = ticket.trainRebase
  return !!r && r.to === ticket.sha && r.from.includes(sha)
}

export interface WaitDeps<O> {
  readonly readTicket: (branch: string) => WaitTicket | undefined
  readonly kick: () => Promise<Sweep>
  /** Description of `main-red.lock` when it is present, else null. */
  readonly redLock: () => string | null
  /** Description of the live process that drives sweeps for this waiter (standing consumer), else null. */
  readonly sweepDriver: () => string | null
  readonly outcome: (
    branch: string,
    status: string,
    exit: number,
    note?: string,
    logPath?: string | null,
    mainRed?: MainRedFact | null,
  ) => O
  readonly say: (line: string) => void
  /**
   * Between-polls merge-train code freshness check (merge-train-fresh-wait.mts followFreshMergeWait): throws to
   * hand the wait back for a reload from fresh files when the merge-train code fingerprint moved.
   */
  readonly checkCode: () => void
  readonly now: () => number
  readonly sleep: (ms: number) => Promise<unknown>
  readonly lockTimeoutMs: number
  readonly lockPollMs: number
  /** Ceiling of the no-driver LOCK_BUSY / IDLE backoff (raised to `lockPollMs` when smaller). */
  readonly backoffCapMs: number
}

function sweepReason(sweep: Sweep | undefined): string {
  if (sweep?.status === 'BLOCKED_RED_LOCK') return `main is locked red (${sweep.redLock})`
  if (sweep?.status === 'CYCLE_FAILED') return `merge train cycle failed: ${sweep.error}`
  if (sweep?.status === 'STOPPED') return 'merge train stopped before settlement'
  if (sweep?.status === 'YIELD_FAST_LANE') return 'an operator --fast-lane holds the merge train'
  return ''
}

/** Wait until (branch, sha)'s ticket settles, its head is replaced, or the deadline passes (STILL_QUEUED). */
export async function waitForTicket<O>(
  branch: string,
  enqueuedSha: string,
  deps: WaitDeps<O>,
): Promise<O> {
  let sha = enqueuedSha
  const deadline = deps.now() + deps.lockTimeoutMs
  let sweep: Sweep | undefined
  let lastReason = ''
  let kicking = false
  let busy = 0 // consecutive LOCK_BUSY / IDLE kicks
  const backoffMs = () =>
    Math.min(Math.max(deps.lockPollMs, deps.backoffCapMs), deps.lockPollMs * 2 ** (busy - 1))
  // checkCode runs between polls, never on entry: a (re-)entered wait first re-checks its deadline and sleeps (or
  // kicks) before the next check, so a check that throws at once (failed fresh reimport) can never hot-spin.
  let entered = false
  for (;;) {
    if (entered) deps.checkCode() // every poll: a long wait must not keep stale merge-train code
    entered = true
    const ticket = deps.readTicket(branch)
    if (ticket && ticket.sha !== sha && trainRebasedFrom(ticket, sha)) {
      deps.say(
        `[kovo-dispatch] merge-train: TRAIN_REBASED ${branch} ${sha.slice(0, 12)} -> ${ticket.sha.slice(0, 12)} ` +
          `onto main ${ticket.trainRebase?.onto.slice(0, 12)}; following the rebased head`,
      )
      sha = ticket.sha
    }
    if (ticket?.sha !== sha)
      return deps.outcome(branch, 'UNRESOLVED', 1, 'queued head was replaced')
    if (ticket.state === 'landed' || ticket.state === 'failed')
      return deps.outcome(
        branch,
        ticket.status ?? 'UNRESOLVED',
        Number(ticket.state === 'failed'),
        ticket.reason,
        ticket.logPath,
        ticket.mainRed ?? null,
      )
    if (ticket.state === 'superseded') {
      // Only a closed P0's fix-forward is a clean, non-failing stop; a drop / re-slice retirement never landed.
      if (ticket.status === SUPERSEDED_STATUS && p0IdOfBranch(branch) !== null)
        return deps.outcome(branch, SUPERSEDED_STATUS, 0, ticket.reason)
      const why = `dropped unlanded (status ${ticket.status ?? 'none'}): ${ticket.reason}`
      return deps.outcome(branch, MERGE_STATUS.DROPPED, 1, why, ticket.logPath)
    }
    if (!LIVE_STATES.has(ticket.state))
      return deps.outcome(branch, 'UNRESOLVED', 1, `unknown ticket state ${ticket.state}`)
    const red = deps.redLock()
    const driver = red === null ? deps.sweepDriver() : null
    const reason =
      red !== null
        ? `main is locked red (${red})`
        : driver !== null
          ? `sweeps driven by ${driver}`
          : sweepReason(sweep)
    if (reason && reason !== lastReason)
      deps.say(
        `[kovo-dispatch] merge-train: WAITING ${branch} — ${reason}; ticket still ${ticket.state}`,
      )
    lastReason = reason
    if (deps.now() >= deadline)
      return deps.outcome(branch, MERGE_STATUS.STILL_QUEUED, 1, `ticket=${ticket.state}`)
    if (red !== null || driver !== null) {
      kicking = false
      busy = 0
      await deps.sleep(deps.lockPollMs)
      sweep = undefined
      continue
    }
    if (sweep !== undefined && sweepPace(sweep.status) !== 'rekick') {
      await deps.sleep(busy > 0 ? backoffMs() : deps.lockPollMs)
      sweep = undefined // re-read the ticket, red lock and driver before the next kick
      continue
    }
    if (!kicking)
      deps.say(
        `[kovo-dispatch] merge-train: no live standing consumer — ${branch} waiter kicks one-shot sweeps ` +
          `(LOCK_BUSY/IDLE/YIELD_FAST_LANE backoff ${deps.lockPollMs}..${Math.max(deps.lockPollMs, deps.backoffCapMs)}ms)`,
      )
    kicking = true
    sweep = await deps.kick()
    busy = sweepPace(sweep.status) === 'backoff' ? busy + 1 : 0
  }
}

/** Extra probes for following a ticket another live process (the stream's repair-claim owner) will enqueue. */
export interface RepairWaitDeps<O> extends WaitDeps<O> {
  /** Current `refs/heads/<branch>` tip, else null. */
  readonly tip: (branch: string) => string | null
  /** True once the owner's repair claim is released (the probe never keeps it). */
  readonly claimReleased: () => boolean
}

/**
 * Wait for the landing of a branch whose repair another live process owns. A live ticket is followed through
 * `waitForTicket` (re-followed when its head is replaced); a settled ticket counts only when it is for the
 * branch's CURRENT tip (an older ticket's verdict says nothing about the repaired head): landed / superseded
 * resolve at once, failed only once the owner releases its claim (it may still push a new head) or the deadline
 * (`lockTimeoutMs`) passes. A released claim with no ticket for the tip returns `noLanding`; an expired deadline
 * with none returns STILL_QUEUED.
 */
export async function waitForRepairLanding<O>(
  branch: string,
  noLanding: string,
  deps: RepairWaitDeps<O>,
): Promise<O> {
  const deadline = deps.now() + deps.lockTimeoutMs
  // checkCode runs only right after this loop's own poll sleep (never on entry, never straight after a nested
  // waitForTicket, which checks between its own polls): every check is preceded by a deadline check and a sleep,
  // so a check that throws at once (failed fresh reimport, re-entered wait) cannot hot-spin or burn its skip twice.
  let slept = false
  for (;;) {
    if (slept) deps.checkCode() // every poll: a long wait must not keep stale merge-train code
    slept = false
    const ticket = deps.readTicket(branch)
    if (ticket && LIVE_STATES.has(ticket.state)) {
      const out = await waitForTicket(branch, ticket.sha, {
        ...deps,
        lockTimeoutMs: Math.max(0, deadline - deps.now()),
      })
      if (deps.now() >= deadline) return out
      continue // settled or head replaced: re-read from the top
    }
    const current = ticket !== undefined && ticket.sha === deps.tip(branch)
    const released = deps.claimReleased()
    const expired = deps.now() >= deadline
    if (current && (released || expired || ticket.state !== 'failed'))
      return waitForTicket(branch, ticket.sha, deps)
    if (released) return deps.outcome(branch, noLanding, 1, 'claim released with no ticket')
    if (expired)
      return deps.outcome(branch, MERGE_STATUS.STILL_QUEUED, 1, 'no ticket for the branch tip')
    await deps.sleep(deps.lockPollMs)
    slept = true
  }
}
