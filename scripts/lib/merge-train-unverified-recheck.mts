/**
 * Background re-check of `unverified` queued tickets (TRAIN-UNVERIFIED-SOLO a).
 *
 * A ticket whose pre-enqueue check reached no verdict (most often: no free host) is `unverified` and gates solo,
 * holding every other claim while it is in flight (merge-train-critical-scope.mts `unverifiedHold`). During a burst
 * that serializes the whole train. The queued-recheck pass that runs after every landing
 * (merge-train-queued-recheck.mts) calls `recheckUnverifiedTickets`:
 *   1. every queued `unverified` ticket becomes `recheck_pending` (owned by this pid) under ONE queue lock: while it
 *      is pending it never leads a claim, and the verified tickets behind it are claimed and batched
 *      (merge-train-batch-size.mts `recheckPendingHold`; a dead owner reverts it to `unverified`);
 *   2. its head's pre-enqueue check re-runs against the current main, and the verdict is ledgered through the one
 *      writer (`recordPreEnqueueVerdict`), then read back through the admission reader (`preEnqueueStanding`):
 *        - a pass makes the ticket `verified` (it batches on the next claim);
 *        - no verdict again (no host) leaves it `unverified`: it gates alone, with the hold, as before;
 *        - a FAIL first gets the job-done path's ONE flake retry (kovo-dispatch-auto-merge `retryPreEnqueueFlake`:
 *          an isolated merged-tree re-run of failed test files the branch did not touch); a recovered retry on the
 *          same head ledgers a pass (`recordFlakeRecoveredPass`) and the ticket is `verified`;
 *        - a FAIL that stands against the current main refuses it as enqueue does
 *          (`ENQUEUE_REFUSED_PRE_ENQUEUE_FAIL`): the queued ticket settles `failed` (queued-only CAS) and a row lands
 *          on the `--status` dispatch-rejection ledger.
 * No timer and no cap: the re-check's own outcome decides; the next landing re-runs the pass.
 * One `PRE_ENQUEUE_RECHECK start|verified|refused|still_unverified branch=… sha=…` line per transition.
 */
import { dirname } from 'node:path'
import { appendDispatchRejection } from './dispatch-rejection-ledger.mts'
import type { FlakeRetry } from './kovo-dispatch-auto-merge.mts'
import { assertNever } from './merge-infra-verdict.mts'
import { MERGE_STATUS } from './merge-status.mts'
import * as queueLib from './merge-train-queue.mjs'
import type { PreEnqueueResult } from './pre-enqueue-check.mts'
import {
  deferredResult,
  isUnverifiedTicket,
  type PreEnqueueFact,
  preEnqueueStanding,
  recheckOutcome,
  recordFlakeRecoveredPass,
  recordPreEnqueueVerdict,
} from './pre-enqueue-deferral.mts'

/** One re-checked head: the queued ticket's branch, head, stream, and the `unverified` diagnostic it came from. */
export interface RecheckHead {
  readonly branch: string
  readonly sha: string
  readonly stream: string
  readonly diagnostic: string
}

/** Runs the head's pre-enqueue check against the current main (production: `runPlacedPreEnqueueCheck`). */
export type RecheckCheck = (head: RecheckHead) => PreEnqueueResult

/** The flake retry of a failed re-check on the head (production: `retryPreEnqueueFlake` against the train main). */
export type RecheckFlake = (head: RecheckHead, failed: PreEnqueueResult) => FlakeRetry

export interface RecheckTally {
  readonly started: number
  readonly verified: number
  readonly refused: number
  readonly stillUnverified: number
  /** Settled nowhere: the ticket was claimed, dropped or re-enqueued at a new head meanwhile. */
  readonly skipped: number
}

// `withQueue` is a queue internal outside the typed `.d.mts` surface: typed at a dynamic import (as in
// merge-train-orphan-sweep.mts), never an escape cast.
const { markFailed } = queueLib
const sibling = (rel: string) => new URL(rel, import.meta.url).href
const { withQueue } = (await import(sibling('./merge-train-queue.mjs'))) as {
  withQueue<T>(file: string, mutate: (q: { entries: QueueEntry[] }) => T): T
}

const TAG = 'PRE_ENQUEUE_RECHECK'
const at = (h: { readonly branch: string; readonly sha: string }) =>
  `branch=${h.branch} sha=${h.sha.slice(0, 12)}`

interface QueueEntry {
  branch: string
  sha: string
  state: string
  stream?: unknown
  preEnqueue?: unknown
}

/** Step 1: every queued `unverified` ticket becomes `recheck_pending` (owned by `pid`) under one lock. */
function startRechecks(file: string, pid: number, since: string): RecheckHead[] {
  return withQueue(file, q => {
    const heads: RecheckHead[] = []
    for (const e of q.entries) {
      if (e.state !== 'queued' || !isUnverifiedTicket(e)) continue
      const diagnostic = String((e.preEnqueue as { diagnostic?: unknown }).diagnostic ?? '')
      const stream = typeof e.stream === 'string' && e.stream ? e.stream : e.branch
      e.preEnqueue = { kind: 'recheck_pending', since, pid, diagnostic }
      heads.push({ branch: e.branch, sha: e.sha, stream, diagnostic })
    }
    return heads
  })
}

/** CAS: the fact lands only on the same head still queued (a claim / new head meanwhile is left alone). */
function settleFact(file: string, head: RecheckHead, fact: PreEnqueueFact): boolean {
  return withQueue(file, q => {
    const e = q.entries.find(x => x.branch === head.branch)
    if (!e || e.sha !== head.sha || e.state !== 'queued') return false
    e.preEnqueue = fact
    return true
  })
}

function runCheck(check: RecheckCheck, head: RecheckHead): PreEnqueueResult {
  try {
    return check(head)
  } catch (err) {
    // A check that could not run (refs unresolved, spawn error) reached no verdict on the head: it stays unverified.
    return deferredResult('setup', `re-check threw: ${(err as Error).message}`, 0)
  }
}

/**
 * A failed re-check's flake retry: a recovered retry on exactly the re-checked head turns the ledgered FAIL into a
 * pass. Anything else (ineligible, still failing, no capacity, a moved head, a retry that threw) leaves the FAIL
 * standing, with one line naming why.
 */
function retryFlake(
  flake: RecheckFlake,
  queueDir: string,
  head: RecheckHead,
  failed: PreEnqueueResult,
  say: (line: string) => void,
  now: () => Date,
): void {
  let retry: FlakeRetry
  try {
    retry = flake(head, failed)
  } catch (err) {
    say(`${TAG} flake_retry_error ${at(head)} error=${JSON.stringify((err as Error).message)}`)
    return
  }
  const { verdict, retried } = retry
  if (verdict.kind !== 'recovered') return
  if (!retried || retried.branch !== head.branch || retried.sha !== head.sha) {
    say(`${TAG} flake_pass_not_ledgered ${at(head)} why=retried-head-moved`)
    return
  }
  const ledger = recordFlakeRecoveredPass(queueDir, head, verdict, now)
  if (ledger.kind === 'not-ledgered')
    say(`${TAG} flake_pass_not_ledgered ${at(head)} why=${ledger.why}`)
}

/**
 * Re-check every queued `unverified` ticket of the queue at `file` (verdict ledger beside it). `mainSha`: the train
 * main the re-check runs against (recorded on a refused ticket's failure). Returns the tally; `say` gets one line per
 * transition.
 */
export function recheckUnverifiedTickets(o: {
  readonly file: string
  readonly mainSha: string
  readonly check: RecheckCheck
  readonly flake: RecheckFlake
  readonly say: (line: string) => void
  readonly pid?: number
  readonly now?: () => Date
}): RecheckTally {
  const now = o.now ?? (() => new Date())
  const queueDir = dirname(o.file)
  const heads = startRechecks(o.file, o.pid ?? process.pid, now().toISOString())
  const tally = { started: heads.length, verified: 0, refused: 0, stillUnverified: 0, skipped: 0 }
  for (const head of heads) o.say(`${TAG} start ${at(head)} was=${JSON.stringify(head.diagnostic)}`)
  for (const head of heads) {
    const result = runCheck(o.check, head)
    recordPreEnqueueVerdict(queueDir, { branch: head.branch, sha: head.sha, result }, now)
    if (!result.ok) retryFlake(o.flake, queueDir, head, result, o.say, now)
    const outcome = recheckOutcome(preEnqueueStanding(queueDir, head.branch, head.sha), head)
    switch (outcome.kind) {
      case 'refused': {
        const settled = markFailed(head.branch, head.sha, {
          file: o.file,
          status: MERGE_STATUS.FAIL,
          reason: outcome.line,
          mainSha: o.mainSha,
          queuedOnly: true,
        })
        if (!settled) {
          tally.skipped++
          o.say(`${TAG} refused ${at(head)} settled=skipped (claimed or re-enqueued meanwhile)`)
          break
        }
        tally.refused++
        const rec = { ts: now().toISOString(), kind: 'ENQUEUE_REFUSED_PRE_ENQUEUE_FAIL', ...head }
        const ledgerErr = appendDispatchRejection(queueDir, { ...rec, line: outcome.line })
        o.say(`${TAG} refused ${at(head)} ${outcome.line}`)
        if (ledgerErr) o.say(`${TAG} refused ${at(head)} ledger_write_failed=${ledgerErr}`)
        break
      }
      case 'verified':
      case 'still_unverified': {
        const settled = settleFact(o.file, head, outcome.fact)
        if (!settled) tally.skipped++
        else if (outcome.kind === 'verified') tally.verified++
        else tally.stillUnverified++
        const tail = settled ? '' : ' settled=skipped (claimed or re-enqueued meanwhile)'
        o.say(`${TAG} ${outcome.kind} ${at(head)}${tail}`)
        break
      }
      default:
        assertNever(outcome)
    }
  }
  return tally
}
