/**
 * A dispatcher's wait on ONE merge-train ticket (createDagMergeTrain in merge-train-queue.mjs).
 *
 * The ticket's own queue state is the only terminal signal: `landed` / `failed` return the stored status, a
 * replaced head is UNRESOLVED. While the ticket is still `queued` / `in_flight`, a red `main-red.lock`, a
 * kicked sweep that reports BLOCKED_RED_LOCK / CYCLE_FAILED / STOPPED (operator-killed consumer, merge-batch
 * child that died with an empty summary) is only a logged WAITING progress line: the queue still owns the
 * ticket and a later sweep lands or fails it. No sweep is kicked while the red lock is present.
 *
 * Exit invariant: exit 0 <=> the ticket reached `landed`, or `superseded` (a `fix-p0-<id>` ticket the train
 * dropped because its P0 closed elsewhere: post-merge-p0-superseded.mts; the stream stops cleanly).
 * When the deadline passes with the ticket still queued / in flight the branch is NOT on main, so the wait
 * returns STILL_QUEUED with exit 1: DAG dependents never start from a main without it and merge-stream.sh
 * never reports it landed. Auto-repair skips it by its
 * distinct row detail (kovo-dispatch-results.mjs mergeFailureDetail), never re-dispatching a queued branch.
 */
import { MERGE_STATUS } from './merge-status.mts'

/** Queue states in which the ticket is still owned by the train (keep waiting). */
const LIVE_STATES: ReadonlySet<string> = new Set(['queued', 'in_flight'])
/** Sweep results after which the dispatcher pauses `lockPollMs` before re-reading the ticket. */
const PAUSE_SWEEPS: ReadonlySet<string> = new Set([
  'LOCK_BUSY',
  'IDLE',
  'BLOCKED_RED_LOCK',
  'CYCLE_FAILED',
  'STOPPED',
])

/** One `merge-queue-daemon.mjs --once --queued-only --json` result (status + optional detail). */
export interface Sweep {
  readonly status: string
  readonly error?: string
  readonly redLock?: string
}

/** The queue-entry fields the wait reads (merge-train-queue.mjs `readQueue().entries[]`). */
export interface WaitTicket {
  readonly sha: string
  readonly state: string
  readonly status: string | null
  readonly reason: string
  readonly logPath: string | null
}

export interface WaitDeps<O> {
  readonly readTicket: (branch: string) => WaitTicket | undefined
  readonly kick: () => Promise<Sweep>
  /** Description of `main-red.lock` when it is present, else null. */
  readonly redLock: () => string | null
  readonly outcome: (
    branch: string,
    status: string,
    exit: number,
    note?: string,
    logPath?: string | null,
  ) => O
  readonly say: (line: string) => void
  readonly now: () => number
  readonly sleep: (ms: number) => Promise<unknown>
  readonly lockTimeoutMs: number
  readonly lockPollMs: number
}

function sweepReason(sweep: Sweep | undefined): string {
  if (sweep?.status === 'BLOCKED_RED_LOCK') return `main is locked red (${sweep.redLock})`
  if (sweep?.status === 'CYCLE_FAILED') return `merge train cycle failed: ${sweep.error}`
  if (sweep?.status === 'STOPPED') return 'merge train stopped before settlement'
  return ''
}

/** Wait until (branch, sha)'s ticket settles, its head is replaced, or the deadline passes (STILL_QUEUED). */
export async function waitForTicket<O>(branch: string, sha: string, deps: WaitDeps<O>): Promise<O> {
  const deadline = deps.now() + deps.lockTimeoutMs
  let sweep: Sweep | undefined
  let lastReason = ''
  for (;;) {
    const ticket = deps.readTicket(branch)
    if (ticket?.sha !== sha)
      return deps.outcome(branch, 'UNRESOLVED', 1, 'queued head was replaced')
    if (ticket.state === 'landed' || ticket.state === 'failed')
      return deps.outcome(
        branch,
        ticket.status ?? 'UNRESOLVED',
        Number(ticket.state === 'failed'),
        ticket.reason,
        ticket.logPath,
      )
    if (ticket.state === 'superseded')
      // closed P0 fix-forward dropped by the train: clean, non-failing stop
      return deps.outcome(branch, ticket.status ?? 'SUPERSEDED', 0, ticket.reason)
    if (!LIVE_STATES.has(ticket.state))
      return deps.outcome(branch, 'UNRESOLVED', 1, `unknown ticket state ${ticket.state}`)
    const red = deps.redLock()
    const reason = red === null ? sweepReason(sweep) : `main is locked red (${red})`
    if (reason && reason !== lastReason)
      deps.say(
        `[kovo-dispatch] merge-train: WAITING ${branch} — ${reason}; ticket still ${ticket.state}`,
      )
    lastReason = reason
    if (deps.now() >= deadline)
      return deps.outcome(branch, MERGE_STATUS.STILL_QUEUED, 1, `ticket=${ticket.state}`)
    if (red !== null || (sweep !== undefined && PAUSE_SWEEPS.has(sweep.status))) {
      await deps.sleep(deps.lockPollMs)
      sweep = undefined // re-read the ticket (and the red lock) before the next kick
      continue
    }
    sweep = await deps.kick()
  }
}
