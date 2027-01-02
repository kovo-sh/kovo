/**
 * Merge-train settlement: every write that ends or puts back a claim, under the queue flock
 * (merge-train-queue-store.mts). A settle is a CAS on (sha, state): a re-enqueued head stays queued, and a ticket that
 * left the claimed state meanwhile stays put (SETTLE_SKIPPED), never revived.
 */
import { dirname } from 'node:path'
import { noteGateVerdict } from './branch-failure-record.mts'
import type { MainRedFact } from './merge-batch-main-red.mts'
import { rowHeadMismatch } from './merge-batch-pin.mts'
import { RETRY_BUDGET, assertNever, settleRow } from './merge-infra-verdict.mts'
import {
  isMergeStatus,
  LANDED_STATUSES,
  MERGE_STATUS,
  type MergeStatus,
  NEUTRAL_STATUSES,
  RETRY_STATUSES,
} from './merge-status.mts'
import * as size from './merge-train-batch-size.mts'
import { type SettleRequeueKind, settleRequeue } from './merge-train-first-enqueue.mts'
import {
  SHA_RE,
  type TicketFailure,
  type TrainEntry,
  type TrainQueue,
  log,
  queuePath,
  withQueue,
} from './merge-train-queue-store.mts'
import * as reslice from './merge-train-reslice.mts'
import * as superseded from './merge-train-superseded-claim.mts'
import { gateLogFailedTests } from './pre-enqueue-refail.mts'

/** Re-queue budget: dequeues a ticket (or sweeps a recall-queue item) may spend on RETRY_STATUSES (merge-status.mts);
 *  the train's ONE retry budget (merge-infra-verdict RETRY_BUDGET), which also bounds a head's repeating infra faults. */
export const MAX_ATTEMPTS = RETRY_BUDGET

/** The ticket fields one settle writes. */
type SettlePatch = Partial<TrainEntry> & Pick<TrainEntry, 'state'>
type VerdictPatch = SettlePatch & Pick<TrainEntry, 'reason' | 'logPath'> & { status: string }
type Bucket = 'landed' | 'requeued' | 'failed'
/** `requeue` is present exactly when the patch re-queues the ticket. */
type Verdict = readonly [patch: VerdictPatch, bucket: Bucket, requeue?: SettleRequeueKind | null]

/** One merge-batch result row (the wire fields settlement reads). */
export interface BatchResultRow {
  readonly branch: string
  readonly status: string
  readonly note?: string
  readonly logPath?: string | null
  readonly sha?: unknown
  readonly mainRed?: MainRedFact | null
  readonly baseRedTests?: unknown
  readonly outcome?: unknown
  readonly fault?: unknown
  /** The run settled this ticket failed already (`settleFailedNow`): the end of the batch settles only a landing. */
  readonly settledFailed?: true
}
type VerdictRow = Omit<BatchResultRow, 'branch' | 'status'> & { readonly status: MergeStatus }
interface ClaimedHead {
  readonly branch: string
  readonly sha: string
}

const CLAIMED: readonly string[] = ['in_flight'] // settle CAS `from`: a consumer's claim (dequeueReadyBatch) ...
const LIVE: readonly string[] = ['queued', 'in_flight'] // ... or any live ticket (a pushed landing, the stall sweeper)
/** What a head proven to be in main is settled landed from. Of the `failed` tickets only a GATE_FAILED one is (`settle`):
 *  a landing that was reverted is in main's history too, and stays failed. */
export const LANDED_OVER: readonly string[] = [...LIVE, 'failed']
const settlesFrom = (e: TrainEntry, from: readonly string[]): boolean =>
  from.includes(e.state) && (e.state !== 'failed' || e.status === MERGE_STATUS.GATE_FAILED)
/** `requeue` (settleRequeue kind): required when `patch` re-queues the ticket, so every re-queue stamps requeues[].at. */
function settle(
  q: TrainQueue,
  landed: string[],
  branch: string,
  sha: string,
  patch: SettlePatch,
  from: readonly string[],
  requeue: SettleRequeueKind | null = null,
): boolean {
  if ((patch.state === 'queued') !== (requeue !== null))
    throw new Error(
      `settle ${branch}: a re-queue needs a requeue kind (state=${patch.state} requeue=${requeue})`,
    )
  const e = q.entries.find(x => x.branch === branch)
  if (!e) return false
  // A claimant settle of a superseded old-head claim (merge-train-superseded-claim.mts) ends it, whatever the ticket's
  // head; a settle that may not end a claim (queuedOnly: `from` lacks in_flight) leaves the live old-head gate held.
  if (from.includes('in_flight') && superseded.settleSupersededClaim(e, sha))
    log(`SUPERSEDED_CLAIM_ENDED branch=${branch} sha=${String(sha).slice(0, 12)} cause=settled`)
  if (e.sha !== sha) return false // re-enqueued at a newer head while in flight: leave it queued
  if (e.state === 'landed' && patch.state === 'landed') return true // settled at its push: cycle end is a no-op
  if (!settlesFrom(e, from)) {
    log(`SETTLE_SKIPPED branch=${branch} state=${e.state} want=${patch.state}`)
    return false
  }
  const at = new Date().toISOString()
  if (requeue) settleRequeue(e, requeue, patch.status ?? null, at)
  Object.assign(e, patch, { claimedBy: null, updatedAt: at })
  delete e.claimStop // settled: no claim left for a stop record to describe
  delete e.claimOwner
  delete e.landingBy
  for (const line of reslice.retireSettledSlices(q, e, e.updatedAt)) log(line)
  if (patch.state === 'landed') landed.push(branch)
  return true
}

/** Record the verdict on a claim, whatever its ticket became meanwhile; a row of another head of the branch is that head's. */
function noteVerdict(file: string, { branch, sha }: ClaimedHead, r: VerdictRow): void {
  const gated = rowHeadMismatch(sha, r) ? String(r.sha) : sha
  noteGateVerdict(dirname(file), { ...r, branch, sha: gated })
}

/** `from`: the states a ticket settles from (default any live ticket). */
export function markLanded(
  branch: string,
  sha: string,
  {
    file = queuePath(),
    landedSha = '',
    from = LIVE,
  }: {
    readonly file?: string
    readonly landedSha?: string
    readonly from?: readonly string[]
  } = {},
): boolean {
  return withQueue(file, (q, landed) => markLandedIn(q, landed, branch, sha, { landedSha, from }))
}

/** `markLanded` for a caller that already holds the queue flock (`q`, `landed`: its `withQueue` arguments). */
export function markLandedIn(
  q: TrainQueue,
  landed: string[],
  branch: string,
  sha: string,
  { landedSha, from }: { readonly landedSha: string; readonly from: readonly string[] },
): boolean {
  // `landedSha` (the pushed landing tip) is the landing record red-revert maps first-parent history through.
  const patch: SettlePatch = {
    state: 'landed',
    status: 'MERGED',
    reason: landedSha ? `landed ${landedSha}` : '',
    landedSha: landedSha || null,
  }
  return settle(q, landed, branch, sha, patch, from)
}

/** Per-attempt facts a terminal real verdict clears: `infraFaults` > 0 on a failed ticket means its LAST attempt was an
 *  infra fault (force-land's `no_verdict`), and `logPath` / `mainRed` are always the last attempt's. */
const VERDICT_CLEARS_ATTEMPT = Object.freeze({ infraFaults: 0, logPath: null, mainRed: null })

export function markFailed(
  branch: string,
  sha: string,
  {
    file = queuePath(),
    status = 'FAILED',
    reason = '',
    mainSha,
    queuedOnly = false,
  }: {
    readonly file?: string
    readonly status?: string
    readonly reason?: string
    readonly mainSha?: string
    readonly queuedOnly?: boolean
  },
): boolean {
  const failure = failureRecord(
    { branch, sha },
    { status, reason, logPath: null },
    'failed',
    mainSha,
    [],
  )
  // A real verdict: it replaces every per-attempt fact of an earlier attempt (an infra retry's `infraFaults` and gate
  // log, a stale `mainRed`), so force-land never reads an earlier attempt's no-verdict as this verdict's.
  const patch: SettlePatch = {
    state: 'failed',
    status,
    reason,
    failedMainSha: mainSha as string, // as given: an omitted main is dropped from the stored ticket
    failure,
    ...VERDICT_CLEARS_ATTEMPT,
  }
  // queuedOnly (merge-train-queued-recheck.mts): a ticket a consumer claimed meanwhile is never failed under it.
  return withQueue(file, (q, landed) => {
    noteGateVerdict(dirname(file), { branch, sha, status })
    return settle(q, landed, branch, sha, patch, queuedOnly ? ['queued'] : LIVE)
  })
}

/** A merge-batch row's base-red tests (settleFail's classification); absent / malformed: none known, so the refail
 *  set keeps every failing test (fail closed). */
function rowBaseRedTests(r: { readonly baseRedTests?: unknown }): string[] {
  return Array.isArray(r.baseRedTests) ? r.baseRedTests.filter(t => typeof t === 'string') : []
}

function verdictPatch(r: VerdictRow, attempts: number, infraFaults: number): Verdict {
  // `mainRed`: merge-batch's structured red-main fact (MAIN_RED_UNKNOWN); every verdict overwrites a stale one.
  const base = {
    status: r.status,
    reason: r.note || '',
    logPath: r.logPath || null,
    mainRed: r.mainRed || null,
  }
  if (LANDED_STATUSES.includes(r.status)) {
    const landedSha =
      r.status === MERGE_STATUS.MERGED && SHA_RE.test(String(r.sha)) ? (r.sha as string) : null
    return [{ ...base, state: 'landed', landedSha }, 'landed']
  }
  if (NEUTRAL_STATUSES.includes(r.status))
    return [
      { ...base, state: 'queued', attempts: Math.max(0, attempts - 1) },
      'requeued',
      'neutral',
    ]
  // An infra fault named no verdict: re-queued with the attempt refunded, until a head fault spends RETRY_BUDGET.
  const infra = settleRow(r, infraFaults)
  switch (infra.kind) {
    case 'verdict':
      break
    case 'infra_retry':
      return [
        {
          ...base,
          state: 'queued',
          attempts: Math.max(0, attempts - 1),
          infraFaults: infra.infraFaults,
        },
        'requeued',
        'infra_retry',
      ]
    case 'infra_exhausted':
      return [
        {
          ...base,
          state: 'failed',
          infraFaults: infra.infraFaults,
          reason: `infra retry budget exhausted after ${infra.infraFaults} fault(s) on this head: ${base.reason}`,
        },
        'failed',
      ]
    default:
      return assertNever(infra)
  }
  // A terminal real verdict clears an earlier attempt's infra faults (a re-queued one keeps the head's budget).
  if (!RETRY_STATUSES.includes(r.status))
    return [{ ...base, state: 'failed', infraFaults: 0 }, 'failed']
  if (attempts < MAX_ATTEMPTS) return [{ ...base, state: 'queued' }, 'requeued', 'retry']
  return [
    {
      ...base,
      state: 'failed',
      infraFaults: 0,
      reason: `re-queue budget exhausted after ${attempts} attempt(s): ${base.reason}`,
    },
    'failed',
  ]
}

/** Shepherd-readable record of the latest rejecting verdict (GATE_FAILED / CONFLICT_DEFERRED / BLOCKED_KERNEL_REVIEW
 *  ...); landed clears it bar a repair's earlier-head gate failure (`size.earlierGateFailure`, applyBatchResults),
 *  neutral re-queues (red main, dry-run) keep the previous record. */
function failureRecord(
  claim: ClaimedHead,
  patch: Pick<VerdictPatch, 'status' | 'reason' | 'logPath'>,
  bucket: Bucket,
  mainSha: string | null | undefined,
  baseRedTests: readonly string[],
): TicketFailure | undefined {
  if ((NEUTRAL_STATUSES as readonly string[]).includes(patch.status)) return undefined
  const { status, logPath, reason: summary } = patch
  return {
    branch: claim.branch,
    sha: claim.sha,
    failedMainSha: mainSha || null,
    status,
    logPath,
    summary,
    // The re-enqueue refail check's input (pre-enqueue-refail.mts), minus merge-batch's base-red classification.
    failedTests: gateLogFailedTests(logPath, baseRedTests),
  }
}

/** A merge-batch row as a verdict; a missing or malformed one is UNRESOLVED. */
const verdictRow = (row: BatchResultRow | undefined): VerdictRow =>
  isMergeStatus(row?.status)
    ? (row as VerdictRow)
    : { status: MERGE_STATUS.UNRESOLVED, note: 'no valid merge-batch verdict' }

const HEAD_MISMATCH_PATCH = Object.freeze({
  state: 'failed',
  status: MERGE_STATUS.MISSING,
  logPath: null,
  mainRed: null,
  infraFaults: 0,
})

/** The whole ticket write of claim `c`'s verdict `r` on main `mainSha`, failure record included. `cur`: its ticket now. */
function claimVerdict(
  c: ClaimedHead,
  cur: TrainEntry | undefined,
  r: VerdictRow,
  mainSha: string,
): Verdict {
  // A row naming another head than the claim (merge-batch-pin.mts) never settles it landed: failed, typed.
  const moved = rowHeadMismatch(c.sha, r)
  const [patch, bucket, requeue = null]: Verdict = moved
    ? [{ ...HEAD_MISMATCH_PATCH, reason: moved }, 'failed']
    : verdictPatch(r, cur?.attempts || 0, cur?.infraFaults || 0)
  patch.failedMainSha = bucket === 'failed' ? mainSha : null // fix-on-sight: re-gate once main moves
  const failure =
    bucket === 'landed'
      ? (size.earlierGateFailure(cur, c.sha) as TicketFailure | null)
      : failureRecord(c, patch, bucket, mainSha, rowBaseRedTests(r))
  if (failure !== undefined) patch.failure = failure
  return [patch, bucket, requeue]
}

/**
 * Settle one claim of this process failed while its batch still runs, as `applyBatchResults` would at its end; that then
 * takes the row's `settledFailed`. False, nothing written: the verdict is no failure, or the ticket is no longer this
 * process's claim on that head (enqueued again, dropped, claimed by another).
 */
export function settleFailedNow(
  row: BatchResultRow & { readonly sha: string },
  { file, mainSha }: { readonly file: string; readonly mainSha: string },
): boolean {
  const claim: ClaimedHead = { branch: row.branch, sha: row.sha }
  return withQueue(file, (q, landed) => {
    const cur = q.entries.find(x => x.branch === claim.branch)
    if (cur?.sha !== claim.sha || cur.state !== 'in_flight' || cur.claimedBy !== process.pid)
      return false
    const [patch, bucket] = claimVerdict(claim, cur, verdictRow(row), mainSha)
    noteVerdict(file, claim, verdictRow(row))
    return bucket === 'failed' && settle(q, landed, claim.branch, claim.sha, patch, CLAIMED)
  })
}

/**
 * Settle every claimed ticket from a merge-batch summary `results` array in ONE locked write.
 * MERGED/NOOP -> landed; RETRY_STATUSES (conflict / base moved / ff race / ...) -> re-queued (until MAX_ATTEMPTS);
 * red-main / MAIN_RED / dry-run / an `infra_fault` row -> re-queued without spending an attempt (a head's repeating infra
 * fault ends failed after RETRY_BUDGET: merge-infra-verdict settleRow); a DROPPED row is no verdict on its head: a ticket
 * still claimed (an operator hold stopped it) is released as it was claimed, a dropped one stays put; the rest -> failed.
 * A `settledFailed` row's ticket is failed already and stays as it is, whoever moved it since; only when its commits landed
 * with the rest after all is it settled landed, over that failure or a re-queue of the same head.
 */
export function applyBatchResults(
  claimed: readonly ClaimedHead[],
  results: readonly BatchResultRow[] | null | undefined,
  { file = queuePath(), mainSha }: { readonly file?: string; readonly mainSha: string },
): Record<Bucket | 'stale', string[]> {
  const byBranch = new Map((results || []).map(r => [r.branch, r]))
  return withQueue(file, (q, landed) => {
    const out: Record<Bucket | 'stale', string[]> = {
      landed: [],
      requeued: [],
      failed: [],
      stale: [],
    }
    for (const c of claimed) {
      const r = verdictRow(byBranch.get(c.branch))
      const cur = q.entries.find(x => x.branch === c.branch)
      if (!rowHeadMismatch(c.sha, r) && r.status === MERGE_STATUS.DROPPED) {
        out[releaseClaimIn(q, landed, c) ? 'requeued' : 'stale'].push(c.branch)
        continue
      }
      const [patch, bucket, requeue] = claimVerdict(c, cur, r, mainSha)
      if (r.settledFailed && bucket !== 'landed') {
        out.failed.push(c.branch)
        continue
      }
      noteVerdict(file, c, r)
      const from = r.settledFailed ? LANDED_OVER : CLAIMED
      if (settle(q, landed, c.branch, c.sha, patch, from, requeue)) out[bucket].push(c.branch)
      else out.stale.push(c.branch)
    }
    return out
  })
}

/** Put one claim back to `queued` with its attempt refunded; its place, enqueue time and last verdict stay. */
function releaseClaimIn(q: TrainQueue, landed: string[], c: ClaimedHead): boolean {
  const e = q.entries.find(x => x.branch === c.branch)
  const attempts = Math.max(0, (e?.attempts || 1) - 1)
  return settle(q, landed, c.branch, c.sha, { state: 'queued', attempts }, CLAIMED, 'released')
}

/** Put claims back (consumer crashed before producing verdicts). */
export function releaseClaims(
  claimed: readonly ClaimedHead[],
  { file = queuePath() }: { readonly file?: string } = {},
): boolean {
  return withQueue(file, (q, landed) => {
    for (const c of claimed) releaseClaimIn(q, landed, c)
    return true
  })
}

/**
 * Put back ONE claim only while the queue still names that exact claim (in_flight, same sha, claimant pid and claim
 * time), compared under the same queue flock as the release: a re-claim between a caller's read and this lock (a
 * dead-claim reclaim handing the ticket to a new live claimant) is never re-queued under its running gate.
 * `'superseded'`: the ticket was re-enqueued at a new head since, which waits on exactly that claim: the claim ends and
 * the new head stays queued, now claimable. `'not_owned'`: the ticket was re-claimed or settled since; left untouched.
 */
export function releaseOwnedClaim(
  claim: ClaimedHead & { readonly claimedBy: number; readonly claimedAt: string },
  { file = queuePath() }: { readonly file?: string } = {},
): 'released' | 'superseded' | 'not_owned' {
  return withQueue(file, (q, landed) => {
    const e = q.entries.find(x => x.branch === claim.branch)
    const owned =
      e?.state === 'in_flight' &&
      e.sha === claim.sha &&
      e.claimedBy === claim.claimedBy &&
      e.claimedAt === claim.claimedAt
    if (!owned) return e && superseded.endSupersededClaim(e, claim) ? 'superseded' : 'not_owned'
    releaseClaimIn(q, landed, claim)
    return 'released'
  })
}
