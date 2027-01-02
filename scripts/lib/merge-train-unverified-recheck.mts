/**
 * Background re-check of `unverified` queued tickets (TRAIN-UNVERIFIED-SOLO a).
 *
 * A ticket whose pre-enqueue check reached no verdict (most often: no free host) is `unverified`: it never batches
 * and gates solo when it leads (a speculative candidate still stacks on it). The queued-recheck pass
 * (merge-train-queued-recheck.mts) calls `recheckUnverifiedTickets` after every landing, and the standing consumer
 * also runs it (`--only unverified`) as soon as the queue gains an unverified head no pass was started for
 * (merge-train-standing-consumer.mts `createPostLandingRecheck` `onQueue`), so the re-check starts before it leads:
 *   1. every queued `unverified` ticket (but an emergency critical one, claimed alone at once) becomes
 *      `recheck_pending` (owned by this pid) under ONE queue lock: while it is pending no claim takes it, and
 *      the verified tickets behind it are claimed and batched. One whose check never ran for want of a node is claimed
 *      too, in batches of its like: its landing check settles it, and the re-check here settles nothing then
 *      (merge-train-batch-size.mts `recheckPendingHold`; a dead owner reverts it to `unverified`);
 *   2. one ticket after another, by priority (critical, high, normal, low), then oldest first (`recheckOrder`),
 *      its head's pre-enqueue check re-runs against the current main, and the verdict is ledgered through the one
 *      writer (`recordPreEnqueueVerdict`), then read back through the admission reader (`preEnqueueStanding`):
 *        - a pass makes the ticket `verified` (it batches on the next claim);
 *        - a check whose container suites alone gave way to a landing's makes it `containers_left`: it batches too, and no
 *          pass re-checks it again (nor one enqueued with that fact), because a pending ticket cannot be claimed. With a
 *          failure on the branch's record (pre-enqueue-deferral.mts) it stays `unverified` until the containers passed;
 *        - no verdict again (no host) leaves it `unverified`: it gates alone when it leads, as before;
 *        - a host fault (`host-deps`, `node-runtime`) is no verdict on the branch either: it stays `unverified`, so the
 *          orphan repair sweep never spends the ticket's repair on a clean head;
 *        - a FAIL of a whole-tree check (the typecheck, a static ratchet) that main ALONE does not provably pass is no
 *          verdict on the branch either (`mainHealth`, the primitive every red-main path asks): it stays `unverified`;
 *        - a FAIL first gets the job-done path's ONE flake retry (kovo-dispatch-auto-merge `retryPreEnqueueFlake`:
 *          an isolated merged-tree re-run of failed test files the branch did not touch), which ledgers its final
 *          outcome on the head in this queue dir: a recovered retry is a pass (the ticket is `verified`), a load
 *          flake an inconclusive deferral (it stays `unverified`);
 *        - an unreadable verdict row (an I/O fault, no verdict) leaves it `unverified`, never ejected;
 *        - a FAIL that stands against the current main refuses it as enqueue does
 *          (`ENQUEUE_REFUSED_PRE_ENQUEUE_FAIL`): the queued ticket settles `failed` (queued-only CAS) and a row lands
 *          on the `--status` dispatch-rejection ledger. No dispatcher waits on such a ticket, so it settles under a
 *          status the orphan repair sweep owns (`refusedStatus`).
 * No timer and no cap: the re-check's own outcome decides; the next landing (or a new unverified head) re-runs it.
 * One `PRE_ENQUEUE_RECHECK start|verified|containers_left|refused|still_unverified branch=… sha=…` line per transition.
 */
import { dirname } from 'node:path'
import { bootIdentity } from './boot-safe-lock.mts'
import { appendDispatchRejection } from './dispatch-rejection-ledger.mts'
import type { FlakeRecheckVerdict } from './kovo-dispatch-auto-merge.mts'
import { hostFaultPreEnqueueReason, wholeTreePreEnqueueReason } from './kovo-dispatch-red-main.mts'
import type { MainHealth } from './main-health-verdict.mts'
import { assertNever } from './merge-infra-verdict.mts'
import { MERGE_STATUS } from './merge-status.mts'
import { awaitsRecheck, earlierHeadFailedGate } from './merge-train-batch-size.mts'
import { queueAgeStart, type QueueAged } from './merge-train-first-enqueue.mts'
import { entryPriority, TICKET_PRIORITIES } from './merge-train-priority.mts'
import { markFailed } from './merge-train-settlement.mts'
import type { PreEnqueueResult } from './pre-enqueue-check.mts'
import {
  afterGateFailure,
  deferredResult,
  type PreEnqueueFact,
  preEnqueueStanding,
  recheckOutcome,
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

/**
 * The flake retry of a failed re-check on the head (production: `retryPreEnqueueFlake` against the train main): it
 * ledgers its final outcome in the queue dir, read back through `preEnqueueStanding`.
 */
export type RecheckFlake = (head: RecheckHead, failed: PreEnqueueResult) => FlakeRecheckVerdict

export interface RecheckTally {
  readonly started: number
  readonly verified: number
  readonly containersLeft: number
  readonly refused: number
  readonly stillUnverified: number
  /** Settled nowhere: the ticket was claimed, dropped or re-enqueued at a new head meanwhile. */
  readonly skipped: number
}

// `withQueue` typed at a dynamic import (as in merge-train-orphan-sweep.mts) over the raw stored ticket fields this
// module reads, never an escape cast.
const sibling = (rel: string) => new URL(rel, import.meta.url).href
const { withQueue } = (await import(sibling('./merge-train-queue-store.mts'))) as {
  withQueue<T>(file: string, mutate: (q: { entries: QueueEntry[] }) => T): T
}

const TAG = 'PRE_ENQUEUE_RECHECK'
const at = (h: { readonly branch: string; readonly sha: string }) =>
  `branch=${h.branch} sha=${h.sha.slice(0, 12)}`

interface QueueEntry extends QueueAged {
  branch: string
  sha: string
  state: string
  stream?: unknown
  preEnqueue?: unknown
  failure?: unknown
  priority?: unknown
  laneAdmission?: unknown
}

/**
 * Re-checks run one at a time, so their order decides who waits: the ticket's own priority, then its age as the claim
 * order counts it (`queueAgeStart`). Recorded 2027-01-02: in list order a high ticket waited 34 min behind two low ones.
 */
const recheckOrder = (a: QueueEntry, b: QueueEntry): number =>
  TICKET_PRIORITIES.indexOf(entryPriority(a)) - TICKET_PRIORITIES.indexOf(entryPriority(b)) ||
  queueAgeStart(a).localeCompare(queueAgeStart(b))

/**
 * Step 1: every queued `unverified` ticket becomes `recheck_pending` (owned by `pid` and its boot identity) under one
 * lock, returned in `recheckOrder`. An EMERGENCY critical ticket is left `unverified` (merge-train-batch-size.mts `awaitsRecheck`): the emergency
 * lane claims it alone at once, so parking it behind sequential re-checks would only delay a red-main fix
 * (pmr-44b737736710).
 */
function startRechecks(file: string, pid: number, since: string): RecheckHead[] {
  return withQueue(file, q => {
    const heads: RecheckHead[] = []
    for (const e of q.entries.filter(awaitsRecheck).sort(recheckOrder)) {
      const diagnostic = String((e.preEnqueue as { diagnostic?: unknown }).diagnostic ?? '')
      const stream = typeof e.stream === 'string' && e.stream ? e.stream : e.branch
      e.preEnqueue = { kind: 'recheck_pending', since, pid, owner: bootIdentity(pid), diagnostic }
      heads.push({ branch: e.branch, sha: e.sha, stream, diagnostic })
    }
    return heads
  })
}

/**
 * CAS: the fact lands only on the same head still queued (a claim / new head meanwhile is left alone: null). Returns the
 * fact as it landed: after a gate failure of an earlier head, containers that gave way again prove nothing new.
 */
function settleFact(
  file: string,
  head: RecheckHead,
  outcome: PreEnqueueFact,
): PreEnqueueFact | null {
  return withQueue(file, q => {
    const e = q.entries.find(x => x.branch === head.branch)
    if (!e || e.sha !== head.sha || e.state !== 'queued') return null
    const fact = earlierHeadFailedGate(e, head.sha) ? afterGateFailure(outcome) : outcome
    e.preEnqueue = fact
    return fact
  })
}

async function runCheck(
  check: RecheckCheck,
  mainHealth: MainHealth,
  head: RecheckHead,
): Promise<PreEnqueueResult> {
  try {
    const result = check(head)
    // A host fault says nothing about the head: ledgered as no verdict, never as a FAIL that ejects the ticket.
    if (!result.ok && hostFaultPreEnqueueReason(result.reason))
      return deferredResult('setup', `${result.reason}: ${result.firstError}`, result.elapsedMs)
    if (result.ok || !wholeTreePreEnqueueReason(result.reason)) return result
    const main = await mainHealth()
    if (main.kind === 'green') return result
    const why = `${result.reason} failed, but main alone is ${main.kind}: ${main.why}`
    return deferredResult('setup', why, result.elapsedMs)
  } catch (err) {
    // A check that could not run (refs unresolved, spawn error) reached no verdict on the head: it stays unverified.
    return deferredResult('setup', `re-check threw: ${(err as Error).message}`, 0)
  }
}

/** The repairable status of a refused head, as the queued-ticket re-check settles it (merge-train-queued-recheck.mts). */
const refusedStatus = (failed: PreEnqueueResult) =>
  !failed.ok && failed.reason === 'conflict'
    ? MERGE_STATUS.CONFLICT_DEFERRED
    : MERGE_STATUS.STATIC_COLLISION

/** A failed re-check's flake retry; a retry that threw leaves the FAIL standing, with one line naming why. */
function retryFlake(
  flake: RecheckFlake,
  head: RecheckHead,
  failed: PreEnqueueResult,
  say: (line: string) => void,
) {
  try {
    flake(head, failed)
  } catch (err) {
    say(`${TAG} flake_retry_error ${at(head)} error=${JSON.stringify((err as Error).message)}`)
  }
}

/**
 * Re-check every queued `unverified` ticket of the queue at `file` (verdict ledger beside it). `mainSha`: the train
 * main the re-check runs against (recorded on a refused ticket's failure). Returns the tally; `say` gets one line per
 * transition.
 */
export async function recheckUnverifiedTickets(o: {
  readonly file: string
  readonly mainSha: string
  readonly check: RecheckCheck
  /** Main alone on the whole-tree checks, asked only about a head that fails one of them. */
  readonly mainHealth: MainHealth
  readonly flake: RecheckFlake
  readonly say: (line: string) => void
  readonly pid?: number
  readonly now?: () => Date
}): Promise<RecheckTally> {
  const now = o.now ?? (() => new Date())
  const queueDir = dirname(o.file)
  const heads = startRechecks(o.file, o.pid ?? process.pid, now().toISOString())
  const ended = { verified: 0, containersLeft: 0, refused: 0, stillUnverified: 0, skipped: 0 }
  const tally = { started: heads.length, ...ended }
  for (const head of heads) o.say(`${TAG} start ${at(head)} was=${JSON.stringify(head.diagnostic)}`)
  for (const head of heads) {
    const result = await runCheck(o.check, o.mainHealth, head)
    recordPreEnqueueVerdict(queueDir, { branch: head.branch, sha: head.sha, result }, now)
    if (!result.ok) retryFlake(o.flake, head, result, o.say)
    const outcome = recheckOutcome(preEnqueueStanding(queueDir, head.branch, head.sha), head)
    switch (outcome.kind) {
      case 'refused': {
        const settled = markFailed(head.branch, head.sha, {
          file: o.file,
          status: refusedStatus(result),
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
      case 'containers_left':
      case 'still_unverified': {
        const settled = settleFact(o.file, head, outcome.fact)
        if (!settled) tally.skipped++
        else if (settled.kind === 'verified') tally.verified++
        else if (settled.kind === 'containers_left') tally.containersLeft++
        else tally.stillUnverified++
        const kind = settled?.kind === 'unverified' ? 'still_unverified' : outcome.kind
        const tail = settled ? '' : ' settled=skipped (claimed or re-enqueued meanwhile)'
        o.say(`${TAG} ${kind} ${at(head)}${tail}`)
        break
      }
      default:
        assertNever(outcome)
    }
  }
  return tally
}
