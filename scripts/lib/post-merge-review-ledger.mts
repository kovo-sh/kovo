/**
 * Post-merge Opus review ledger primitives (append-only JSONL; see scripts/lib/post-merge-review.mts for the runner
 * and scripts/check-post-merge-review.mts for the flip/release backstop). Dependency-free on purpose: the backstop
 * checker must not load the reviewer's import graph.
 *
 * Ledger: `<state>/post-merge-reviews.jsonl` (state = the `gate` location of scripts/lib/kovo-state-dir.mts). Each
 * `appendLedger()` is ONE O_APPEND write, so concurrent writers never interleave records. Records:
 *   finding        { id, severity, ruleId, file, line, edge, proof, branch, blame, landed, base, head, status }
 *   close          { id, by, verdict }               (fix-forward commit; `verdict`: CloseVerdict below)
 *   review_started { reviewId, base, head, landed, backstopSec } (merge-batch parent, before the detached spawn;
 *                                                     backstopSec = the review driver's own kill backstop)
 *   review_done    { reviewId, verdict, findings, openP0 }
 *   review_error   { reviewId, reason, errorClass, gateFailures } (crash, timeout, unparsable/degraded review, spawn failure;
 *                                                     errorClass `auth_missing` = Claude CLI login prompt / no auth
 *                                                     source before spawn, `review_orphaned` = a started review
 *                                                     with no outcome and no live log past its backstop, e.g.
 *                                                     killed with the consumer's cgroup, `transport_failed` =
 *                                                     the reviewer CLI / driver never ran, twice; else
 *                                                     `review_failed`). The first three are infra classes that
 *                                                     post-merge-review-auto-replay.mts re-dispatches.
 *   review_skipped { reviewId, base, head, landed, reason } (intentional skip; covers `landed`, never a gap)
 *   review_replay_stopped { reviewId, signature, errorAt } (two consecutive replay errors of the range shared one
 *                                                     failure signature: auto-replay stops, post-merge-review-replay-stop)
 *   findings_filed { reviewId, base, head, ids }     (old rows only: a rejected after-landing kernel review)
 *   p0_claimed        { id, stream, pid, reclaim }    (exclusive fix-forward claim, before the dispatcher spawns)
 *   p0_dispatched     { id, stream, pid, log }        (dispatcher printed its start marker; pid owns the claim)
 *   p0_dispatch_error { id, stream, reason }          (brief lint, dispatcher exit, spawn error: P0 left unowned)
 *   p0_stalled        { id, stream, pid, reason }     (dead claimant `pid` committed on agents/<stream> but the branch
 *                                                     is not live in the merge train; reason = its dispatcher's last
 *                                                     DONE/FAILED line; a continuation re-dispatch follows)
 *   p0_attempt_fault  { id, stream, pid, fault, reason } (retryable infra fault: supervisor `pid`'s attempt never wrote
 *                                                     a worker RESULT (`no-result`: pool unavailable, timeout, OOM) or
 *                                                     never spawned (`spawn-error`), or its outcome was unreadable
 *                                                     (`decide-fault`). The P0 is left unowned for the
 *                                                     retry timer's backoff (post-merge-p0-retry-schedule.mts); a
 *                                                     same-pid `p0_dispatched` (fast exit: logged after it) neither
 *                                                     re-owns the P0 nor resets the failure streak)
 *   p0_attempt_failed { id, stream, pid, exit, signature, reason } (the supervisor `pid`'s attempt wrote a worker RESULT
 *                                                     but its dispatcher exited non-zero (gate / merge failed):
 *                                                     one spent attempt in the retry streak; `signature` = its last
 *                                                     PRE_ENQUEUE_FAIL `failed=` + `first_error=` (null: none);
 *                                                     two consecutive equal signatures stop automatic retry
 *                                                     (post-merge-p0-retry-schedule.mts). Same late-start rule as
 *                                                     p0_attempt_fault)
 *   p0_needs_owner    { id, stream, reason, files }  (terminal: the attempt supervisor saw its last attempt write a RESULT
 *                                                     but end without commits and no widened retry left (ineligible /
 *                                                     refused / spent), or the dispatcher refused the job through the
 *                                                     repeat-patch tripwire (post-merge-p0-repeat-patch.mts);
 *                                                     `files` = the worker's LEASE_WIDEN paths. Never re-claimed: only
 *                                                     a close or an operator's own claim ends it, post-merge-p0-widen)
 *   p0_deferred       { id, ticket, reason }          (file under a post-merge-p0-defer.json rule: not claimed, the
 *                                                     finding stays open; a later p0_claimed or
 *                                                     p0_deferral_lifted supersedes it)
 *   p0_deferral_lifted { id, ticket }                (the dispatcher found no live rule for a deferred P0 any more:
 *                                                     the deferral ends even when the P0 is already owned)
 *   p0_grouped        { id, lead, stream, leadPid }   (folded into the lead P0's fix-forward stream by the dispatch
 *                                                     whose brief named it; a later own p0_claimed dissolves it)
 *   p0_coalesced      { id, holder, holderKind, file, reason } (not dispatched: another live owner holds the file,
 *                                                     post-merge-p0-coalesce.mts; once per id + holder; a later own
 *                                                     p0_claimed / p0_grouped / close ends the wait)
 *   absence_proof     { id, release, closing, files, adaptation, tests, control, review } (`--prove-absent`: a closed P0 is
 *                                                     absent from one release commit; post-merge-review-absence-proof.mts)
 *   release_exception { id, release, decision, by, reason } (`--except`: the owner ships one release commit although this
 *                                                     open P0 is in it; post-merge-review-release-exception.mts)
 * `foldLedger()` folds the events into current state; reviews go through the one state machine
 * (post-merge-review-state.mts: a started attempt without its own outcome is reported `pending`).
 * post-merge-review-writer.mts `recordOrphanedReviews()` (every reader: `--status`, `--replay-errors`) ledgers each
 * orphaned start once as a `review_error { errorClass: 'review_orphaned' }` through the serialized writer, so a
 * silently killed review child is a replayable error.
 * `reviewBlindness()` is the POST_MERGE_REVIEW_BLIND status alarm (merge-queue `--status`) + the replay selection
 * (`check-post-merge-review.mts --replay-errors`): a range whose latest outcome is `review_error` is unreplayed.
 */
import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { type BootIdentity, parseBootIdentity } from './boot-safe-lock.mts'
import { resolveKovoStatePath } from './kovo-state-dir.mts'
import type { ProvenAbsence } from './post-merge-review-absence-proof.mts'
import {
  type AbsenceProofRecord,
  parseAbsenceProof,
} from './post-merge-review-absence-proof-record.mts'
import type { GrantedException } from './post-merge-review-release-exception.mts'
import {
  type ReleaseExceptionRecord,
  parseReleaseException,
} from './post-merge-review-release-exception-record.mts'
import type { ReviewReplayStoppedRecord } from './post-merge-review-replay-stop.mts'
import { type ReviewAttempt, foldReviewStates } from './post-merge-review-state.mts'

export const LEDGER_FILE = 'post-merge-reviews.jsonl'
export const P0_LOG_FILE = 'post-merge-p0.log'
export type Severity = 'P0' | 'P1' | 'P2'
export type FindingStatus = 'open' | 'closed' | 'overridden'

export interface FindingRecord {
  kind: 'finding'
  id: string
  reviewId: string
  severity: Severity
  ruleId: string
  file: string
  line: number | null
  edge: string | null
  proof: string
  /** Landed branch(es) the finding is attributed to (comma-joined), null when unattributable. */
  branch: string | null
  blame: string
  landed: string[]
  base: string
  head: string
  status: 'open' | 'overridden'
  ts: string
}
/** Rule id of the auto-quarantine escalation P0 (flaky-quarantine-sweep.mts files it). */
export const QUARANTINE_EXPIRY_RULE = 'QUARANTINE-EXPIRY'
export const isQuarantineFinding = (f: Pick<FindingRecord, 'ruleId'>): boolean =>
  f.ruleId === QUARANTINE_EXPIRY_RULE
/**
 * What a close attests: `fix` = the fix-forward commit of a non-quarantine finding; `quarantine_left_main` =
 * quarantineResolvedOnMain (flaky-quarantine-sweep.mts) held on main `mainSha`, the only close of a quarantine
 * finding. `fix_reverted` = a closed finding whose fix was reverted does not hold any more, for `reason`, as of `by`.
 * `legacy` = a row written before verdicts (readLedger): it closes, and a fresh filing re-opens it.
 */
export type WrittenCloseVerdict =
  | { readonly kind: 'fix' }
  | { readonly kind: 'quarantine_left_main'; readonly mainSha: string }
  | { readonly kind: 'fix_reverted'; readonly reason: string }
export type CloseVerdict = WrittenCloseVerdict | { readonly kind: 'legacy' }
export interface CloseRecord {
  kind: 'close'
  id: string
  by: string
  verdict: CloseVerdict
  ts: string
}
/** Whether a close row closes `f`: a quarantine finding never closes on a non-quarantine verdict. */
const closeAttested = (f: Pick<FindingRecord, 'ruleId'>, v: CloseVerdict): boolean =>
  !isQuarantineFinding(f) || (v.kind !== 'fix' && v.kind !== 'fix_reverted')
/**
 * `auth_missing`: the reviewer had no Claude auth (login prompt / pre-spawn probe / no authenticated pool node);
 * `review_orphaned`: the review child vanished without an outcome (recordOrphanedReviews); `transport_failed`: the
 * reviewer CLI or its driver never ran (spawn failure, missing CLI) on the in-process retry too; else `review_failed`.
 */
export type ReviewErrorClass =
  | 'auth_missing'
  | 'review_failed'
  | 'review_orphaned'
  | 'transport_failed'
const ERROR_CLASSES: Readonly<Record<ReviewErrorClass, true>> = {
  auth_missing: true,
  review_failed: true,
  review_orphaned: true,
  transport_failed: true,
}
interface ReviewRangeFields {
  reviewId: string
  base: string
  head: string
  landed: string[]
  ts: string
}
export interface ReviewStartedRecord extends ReviewRangeFields {
  kind: 'review_started'
  /** The review driver's own kill backstop (post-merge-review.mts REVIEW_BACKSTOP_SEC) at spawn time. */
  backstopSec: number
}
/**
 * Backstop for `review_started` rows written before `backstopSec` existed (parse-boundary normalization only):
 * opus-diff-review DEFAULT_TIMEOUT_SEC 1800 + driver grace 30; pinned equal to REVIEW_BACKSTOP_SEC by test.
 */
export const LEGACY_REVIEW_BACKSTOP_SEC = 1830
/**
 * Reviewer escalation tier that produced a review outcome (post-merge-review.mts: `opus`, or `opus-cyber` after a
 * safety stop). Absent when no reviewer ran (spawn failure, orphaned child, signal) and on rows written before tiers.
 */
interface ReviewTierField {
  tier?: string
}
export interface ReviewDoneRecord extends ReviewRangeFields, ReviewTierField {
  kind: 'review_done'
  verdict: string
  findings: number
  openP0: number
}
export interface ReviewErrorRecord extends ReviewRangeFields, ReviewTierField {
  kind: 'review_error'
  reason: string
  errorClass: ReviewErrorClass
  /** Old kernel review rows name the approval gates that failed; [] for every other error and legacy rows. */
  gateFailures: readonly string[]
}
export type ReviewEventRecord = ReviewStartedRecord | ReviewDoneRecord | ReviewErrorRecord
/**
 * Every intentional post-merge review skip path (merge-batch + startPostMergeReview). `range_settled` and
 * `closed_on_main` are on old after-landing kernel review rows only.
 */
export type ReviewSkipReason =
  | 'premerge_notes'
  | 'opus_disabled'
  | 'no_prod_files'
  | 'range_settled'
  | 'closed_on_main'
export interface ReviewSkippedRecord {
  kind: 'review_skipped'
  reviewId: string
  base: string
  head: string
  landed: string[]
  reason: ReviewSkipReason
  ts: string
}

/**
 * Why an attempt is an infra fault (retryable): it never produced a worker RESULT, never spawned, or its supervisor
 * faulted reading its outcome (`decide-fault`: unreadable queue, killed git, ledger read).
 */
export type P0AttemptFault = 'no-result' | 'spawn-error' | 'decide-fault'
/** Fix-forward ownership of one open P0 (scripts/lib/post-merge-p0-dispatch.mts). */
export type P0OwnerRecord =
  | {
      kind: 'p0_claimed'
      id: string
      stream: string
      pid: number
      /** `pid`'s boot-safe identity (null: a legacy row, judged by the PID probe alone). */
      owner: BootIdentity | null
      reclaim: boolean
      ts: string
    }
  | {
      kind: 'p0_dispatched'
      id: string
      stream: string
      pid: number
      /** `pid`'s boot-safe identity (null: a legacy row, judged by the PID probe alone). */
      owner: BootIdentity | null
      log: string
      /** Byte offset of this attempt in the append-only `log` (null: a legacy row, its attempt slice unknown). */
      logOffset: number | null
      ts: string
    }
  | { kind: 'p0_dispatch_error'; id: string; stream: string; reason: string; ts: string }
  | { kind: 'p0_stalled'; id: string; stream: string; pid: number; reason: string; ts: string }
  | {
      kind: 'p0_attempt_fault'
      id: string
      stream: string
      /** The attempt supervisor's pid: the same pid its `p0_dispatched` row names. */
      pid: number
      fault: P0AttemptFault
      reason: string
      ts: string
    }
  | {
      kind: 'p0_attempt_failed'
      id: string
      stream: string
      /** The attempt supervisor's pid: the same pid its `p0_dispatched` row names. */
      pid: number
      exit: number
      /** Failing files + first assertion line of the attempt's last PRE_ENQUEUE_FAIL; null: no such line. */
      signature: string | null
      reason: string
      ts: string
    }
  | {
      kind: 'p0_needs_owner'
      id: string
      stream: string
      reason: string
      files: string[]
      ts: string
    }
/** Auto-own withheld: the finding's file is under a structural ticket's deferral rule (it stays open). */
export interface P0DeferredRecord {
  kind: 'p0_deferred'
  id: string
  ticket: string
  reason: string
  ts: string
}
/** A deferred P0 whose rule lapsed or was removed: the deferral ends (it no longer supersedes its fix-forward). */
export interface P0DeferralLiftedRecord {
  kind: 'p0_deferral_lifted'
  id: string
  ticket: string
  ts: string
}
/**
 * A P0 whose blamed landed branch is another P0's fix-forward stream (`agents/fix-p0-<predecessor>`): the second
 * patch in one subsystem (AGENTS.md rule 6). `predecessorInLedger` false = the predecessor id has no finding row.
 */
export interface P0ChainRecord {
  kind: 'p0_chain'
  id: string
  predecessor: string
  predecessorInLedger: boolean
  ts: string
}
/**
 * A P0 folded into another P0's fix-forward stream (post-merge-p0-group.mts: same file, or same review and same
 * edge function or kernel branch). `stream` = the lead's `fix-p0-<lead>`; the member's own later `p0_claimed`
 * dissolves the grouping, and so does the lead's `close`: a member never stays grouped under a closed lead (it is
 * folded `released` instead).
 */
export interface P0GroupedRecord {
  kind: 'p0_grouped'
  id: string
  lead: string
  stream: string
  /**
   * Dispatcher pid of the lead dispatch whose brief named this member, or of the lead's live fix-forward this member
   * folded behind (same `Revert-of:` landing + file or kernel branch, post-merge-p0-group.mts `foldLeadPid`; released
   * for its own dispatch once the lead closes without it). The grouping binds only while the lead's folded owner is that dispatch
   * (`groupBoundToLead`); null = a pre-binding legacy row, never trusted.
   */
  leadPid: number | null
  ts: string
}
/**
 * Who holds a P0's file (post-merge-p0-coalesce.mts): a running worker-registry writer, a non-landed merge-queue ticket
 * touching the file, another bot holding the shared subsystem lock (post-merge-p0-subsystem-lock.mts), or (fail
 * closed) an unreadable registry / queue / lock dir. `p0_owner` is legacy: rows ledgered before the lock replaced it.
 */
export type P0HolderKind =
  | 'p0_owner'
  | 'registry_worker'
  | 'merge_queue'
  | 'subsystem_lock'
  | 'registry_unreadable'
  | 'queue_unreadable'
  | 'lock_unreadable'
/** A P0 left undispatched because `holder` holds its file: waiting, not deferred (the finding stays open). */
export interface P0CoalescedRecord {
  kind: 'p0_coalesced'
  id: string
  holder: string
  holderKind: P0HolderKind
  file: string
  /** Why the holder source could not be read (`*_unreadable` kinds), else null. */
  reason: string | null
  ts: string
}
/**
 * Old rows only: the settlement of a rejected after-landing kernel review, with every finding id it filed. A legacy row
 * without a range is normalized at the parse boundary (readLedger).
 */
export interface FindingsFiledRecord {
  kind: 'findings_filed'
  reviewId: string
  base: string
  head: string
  ids: string[]
  ts: string
}
export type LedgerRecord =
  | FindingRecord
  | FindingsFiledRecord
  | CloseRecord
  | ReviewEventRecord
  | ReviewSkippedRecord
  | ReviewReplayStoppedRecord
  | P0OwnerRecord
  | P0DeferredRecord
  | P0DeferralLiftedRecord
  | P0ChainRecord
  | P0GroupedRecord
  | P0CoalescedRecord
const isOwnerRecord = (r: LedgerRecord): r is P0OwnerRecord =>
  r.kind === 'p0_claimed' ||
  r.kind === 'p0_dispatched' ||
  r.kind === 'p0_dispatch_error' ||
  r.kind === 'p0_stalled' ||
  r.kind === 'p0_attempt_fault' ||
  r.kind === 'p0_attempt_failed' ||
  r.kind === 'p0_needs_owner'

/**
 * Gate state dir: lib/kovo-state-dir.mts `gate`, the one resolver the ledger writers use (merge-batch ->
 * postMergeReview), so the --fail-on-open backstop reads the live ledger.
 */
export const resolveStateDir = (env: NodeJS.ProcessEnv = process.env): string =>
  resolveKovoStatePath('gate', env)
export const ledgerPath = (stateDir: string): string => join(stateDir, LEDGER_FILE)
export const p0LogPath = (stateDir: string): string => join(stateDir, 'merge-logs', P0_LOG_FILE)
/** Review child log (`startPostMergeReview` / `--replay-errors` both append to it). */
export const reviewLogPath = (stateDir: string, reviewId: string): string =>
  join(stateDir, 'merge-logs', `post-merge-review-${reviewId}.log`)
export const reviewIdFor = (baseSha: string, headSha: string): string =>
  `rv-${baseSha.slice(0, 10)}-${headSha.slice(0, 10)}`
const nowIso = (): string => new Date().toISOString()

/** Append records as ONE O_APPEND write (atomic w.r.t. concurrent appenders on a local filesystem). */
export function appendLedger(
  file: string,
  records: readonly (LedgerRecord | ProvenAbsence | GrantedException)[],
): void {
  if (!records.length) return
  mkdirSync(dirname(file), { recursive: true })
  appendFileSync(file, records.map(r => `${JSON.stringify(r)}\n`).join(''), { mode: 0o600 })
}

export interface LedgerRead {
  readonly records: LedgerRecord[]
  /** Apart from `records`: they change no finding, only what the release check makes of one. */
  readonly absenceProofs: AbsenceProofRecord[]
  /** Apart from `records` for the same reason: an excepted finding stays open. */
  readonly releaseExceptions: ReleaseExceptionRecord[]
  readonly malformed: number
}

/**
 * Parse the ledger; a missing file is empty (no landing wrote one yet: the writers' view, readRequiredLedger is the
 * checkers'), an unparsable line is counted (callers fail closed on it). A legacy
 * `review_error` written before `errorClass` existed is normalized to `review_failed`, a legacy
 * `review_started` without `backstopSec` to LEGACY_REVIEW_BACKSTOP_SEC, a legacy `findings_filed` without a range
 * to the range of its review's `review_done` (the same write, just before it; none = malformed), a `review_error`
 * without `gateFailures` to [] and a `p0_dispatched` without `logOffset` to null, here at the parse boundary. A
 * `p0_claimed` / `p0_dispatched` owner identity is parsed here too (missing or malformed: null, PID probe only).
 */
export function readLedger(file: string): LedgerRead {
  return parseLedger(existsSync(file) ? readFileSync(file, 'utf8') : '')
}

/** `readRequiredLedger` found no ledger it can read; the message names the path. */
export class UnreadableLedgerError extends Error {}

/**
 * The ledger of a caller that answers "is everything reviewed?": a missing or unreadable file throws, naming its path.
 * Without the file nothing is known to be reviewed, so it must never read as an empty (clean) ledger.
 */
export function readRequiredLedger(file: string): LedgerRead {
  let text: string
  try {
    text = readFileSync(file, 'utf8')
  } catch (err) {
    const { code, message } = err as NodeJS.ErrnoException
    throw new UnreadableLedgerError(
      `post-merge review ledger ${file} ${code === 'ENOENT' ? 'does not exist' : `cannot be read (${message})`}: ` +
        "nothing here proves a review ran. Run this on the merge train's host, or name its state with --state-dir / --ledger",
      { cause: err },
    )
  }
  return parseLedger(text)
}

function parseLedger(text: string): LedgerRead {
  const records: LedgerRecord[] = []
  const absenceProofs: AbsenceProofRecord[] = []
  const releaseExceptions: ReleaseExceptionRecord[] = []
  const doneRange = new Map<string, { base: string; head: string }>()
  let malformed = 0
  for (const line of text.split('\n')) {
    if (!line.trim()) continue
    try {
      const r = JSON.parse(line) as
        | LedgerRecord
        | { kind: 'absence_proof' }
        | { kind: 'release_exception' }
      if (!r || typeof r !== 'object' || typeof r.kind !== 'string') malformed += 1
      else if (r.kind === 'absence_proof') {
        const proof = parseAbsenceProof(r)
        if (proof) absenceProofs.push(proof)
        else malformed += 1
      } else if (r.kind === 'release_exception') {
        const exception = parseReleaseException(r)
        if (exception) releaseExceptions.push(exception)
        else malformed += 1
      } else if (
        r.kind === 'findings_filed' &&
        (typeof r.base !== 'string' || typeof r.head !== 'string')
      ) {
        const range = doneRange.get(r.reviewId)
        if (range) records.push({ ...r, ...range })
        else malformed += 1
      } else if (r.kind === 'review_error')
        records.push({
          ...r,
          errorClass: Object.hasOwn(ERROR_CLASSES, String(r.errorClass))
            ? r.errorClass
            : 'review_failed',
          gateFailures: Array.isArray(r.gateFailures) ? r.gateFailures.map(String) : [],
        })
      else if (r.kind === 'p0_dispatched')
        records.push({
          ...r,
          owner: parseBootIdentity(r.owner),
          logOffset: typeof r.logOffset === 'number' ? r.logOffset : null,
        })
      else if (r.kind === 'p0_claimed') records.push({ ...r, owner: parseBootIdentity(r.owner) })
      else if (r.kind === 'review_started')
        records.push({
          ...r,
          backstopSec:
            typeof r.backstopSec === 'number' ? r.backstopSec : LEGACY_REVIEW_BACKSTOP_SEC,
        })
      else if (r.kind === 'p0_grouped' && typeof r.leadPid !== 'number')
        records.push({ ...r, leadPid: null })
      else if (r.kind === 'close' && (typeof r.verdict !== 'object' || r.verdict === null))
        records.push({ ...r, verdict: { kind: 'legacy' } })
      else records.push(r)
      if (r?.kind === 'review_done') doneRange.set(r.reviewId, { base: r.base, head: r.head })
    } catch {
      malformed += 1
    }
  }
  return { records, absenceProofs, releaseExceptions, malformed }
}

export interface FoldedFinding extends Omit<FindingRecord, 'status'> {
  status: FindingStatus
  closedBy?: string
  /** Every commit that closed it, oldest first: a release can hold an earlier one alone. */
  closings: readonly string[]
  closedAt?: string
}
/** Display projection of one review id's state machine (post-merge-review-state.mts `foldReviewStates`). */
export interface FoldedReview {
  reviewId: string
  base: string
  head: string
  landed: string[]
  startedAt: string | null
  /** ts of the latest attempt's outcome (null while pending). */
  outcomeAt: string | null
  /** `pending` = started, `done` = settled, `error` = errored / orphaned, `skipped` = a started attempt skipped. */
  state: 'pending' | 'done' | 'error' | 'skipped'
  /** Set only while `state === 'error'`. */
  errorClass: ReviewErrorClass | null
  reason?: string
  verdict?: string
  /** Tier of the latest outcome (null while pending or when no reviewer tier ran). */
  tier: string | null
}

function projectReview(a: ReviewAttempt): FoldedReview {
  const { reviewId, base, head } = a.range
  const core = { reviewId, base, head, landed: [...a.range.landed], startedAt: a.startedAt }
  switch (a.kind) {
    case 'started':
      return { ...core, outcomeAt: null, state: 'pending', errorClass: null, tier: null }
    case 'settled': {
      const done = { outcomeAt: a.outcomeAt, state: 'done', verdict: a.rawVerdict } as const
      return { ...core, ...done, errorClass: null, tier: a.tier }
    }
    case 'skipped':
      return { ...core, outcomeAt: a.outcomeAt, state: 'skipped', errorClass: null, tier: null }
    case 'errored':
    case 'orphaned': {
      const errorClass = a.kind === 'orphaned' ? 'review_orphaned' : a.errorClass
      return {
        ...core,
        outcomeAt: a.outcomeAt,
        state: 'error',
        errorClass,
        reason: a.reason,
        tier: a.tier,
      }
    }
    default:
      return a satisfies never
  }
}
/** Latest fix-forward owner state of one P0: `pid` is the dispatcher once dispatched, else the claimant. */
export interface FoldedOwner {
  id: string
  stream: string
  /** `needs_owner`: terminal (`p0_needs_owner`), never re-claimed by the dispatcher; `lastError` carries the why. */
  state: 'claimed' | 'dispatched' | 'error' | 'stalled' | 'needs_owner'
  /** The dispatcher once dispatched, else the claimant; for `error` only the faulted supervisor of a fault, else null. */
  pid: number | null
  /** `pid`'s boot-safe identity while it owns the P0 (`claimed` / `dispatched`); null otherwise or on a legacy row. */
  owner: BootIdentity | null
  claimedAt: string
  reclaims: number
  log: string | null
  /** This attempt's byte offset in `log` (its `p0_dispatched` row; null before dispatch or on a legacy row). */
  logOffset: number | null
  lastError: { reason: string; ts: string } | null
  /** Latest `p0_stalled` (kept across later claims so `--status` still shows the stall). */
  lastStall: { reason: string; ts: string } | null
}

function foldOwner(owners: Map<string, FoldedOwner>, r: P0OwnerRecord): void {
  const prev = owners.get(r.id)
  if (r.kind === 'p0_claimed') {
    owners.set(r.id, {
      id: r.id,
      stream: r.stream,
      state: 'claimed',
      pid: r.pid,
      owner: r.owner,
      claimedAt: r.ts,
      reclaims: (prev?.reclaims ?? 0) + (r.reclaim ? 1 : 0),
      log: null,
      logOffset: null,
      lastError: prev?.lastError ?? null,
      lastStall: prev?.lastStall ?? null,
    })
    return
  }
  const cur: FoldedOwner = prev ?? {
    id: r.id,
    stream: r.stream,
    state: 'error',
    pid: null,
    owner: null,
    claimedAt: r.ts,
    reclaims: 0,
    log: null,
    logOffset: null,
    lastError: null,
    lastStall: null,
  }
  // Terminal until the next claim: a fast first attempt's supervisor can ledger p0_needs_owner BEFORE the dispatching
  // parent appends that attempt's own p0_dispatched (claim handover, post-merge-p0-dispatch.mts `awaitStart`).
  // Same race for an infra fault: the faulted attempt's late `p0_dispatched` (same pid) never re-owns the P0.
  const lateFaultStart = cur.state === 'error' && r.kind === 'p0_dispatched' && cur.pid === r.pid
  if ((cur.state === 'needs_owner' && r.kind !== 'p0_needs_owner') || lateFaultStart) {
    if (r.kind === 'p0_dispatched') Object.assign(cur, { log: r.log, logOffset: r.logOffset })
  } else if (r.kind === 'p0_dispatched')
    Object.assign(cur, {
      state: 'dispatched',
      pid: r.pid,
      owner: r.owner,
      log: r.log,
      logOffset: r.logOffset,
    })
  else if (r.kind === 'p0_stalled')
    Object.assign(cur, {
      state: 'stalled',
      pid: null,
      owner: null,
      lastStall: { reason: r.reason, ts: r.ts },
    })
  else if (r.kind === 'p0_needs_owner') {
    const needs = r.files.length ? ` needs=${r.files.join(',')}` : ''
    const lastError = { reason: `${r.reason}${needs}`, ts: r.ts }
    Object.assign(cur, {
      stream: r.stream,
      state: 'needs_owner',
      pid: null,
      owner: null,
      lastError,
    })
  } else if (r.kind === 'p0_attempt_fault') {
    // Unowned and retryable; `pid` = the faulted supervisor (see the late-start guard above).
    const lastError = { reason: `infra fault (${r.fault}): ${r.reason}`, ts: r.ts }
    Object.assign(cur, { stream: r.stream, state: 'error', pid: r.pid, owner: null, lastError })
  } else if (r.kind === 'p0_attempt_failed') {
    // A spent attempt: unowned and retried under the backoff; `pid` keeps the late-start guard above.
    const lastError = { reason: `attempt failed (exit ${r.exit}): ${r.reason}`, ts: r.ts }
    Object.assign(cur, { stream: r.stream, state: 'error', pid: r.pid, owner: null, lastError })
  } else
    Object.assign(cur, {
      state: 'error',
      pid: null,
      owner: null,
      lastError: { reason: r.reason, ts: r.ts },
    })
  owners.set(r.id, cur)
}

/** Current deferral of one P0 (latest p0_deferred not superseded by a later p0_claimed / p0_deferral_lifted). */
export interface FoldedDeferral {
  ticket: string
  reason: string
  ts: string
}

export type FoldedGroup = Omit<P0GroupedRecord, 'kind' | 'id'>
export type FoldedCoalesce = Omit<P0CoalescedRecord, 'kind' | 'id'>
/** A member whose lead closed (`by` = the lead's close) without closing it: unowned until its own next claim. */
export interface FoldedRelease {
  lead: string
  by: string
  ts: string
}

/**
 * A member's grouping only while it still binds: the lead's latest owner state is the very dispatch whose brief
 * named the member (`dispatched`, same pid). A lead reclaim, dispatch error or legacy pid-less row unbinds it.
 */
export function groupBoundToLead(
  group: FoldedGroup | undefined,
  owners: ReadonlyMap<string, FoldedOwner>,
): FoldedGroup | null {
  if (!group || group.leadPid === null) return null
  const o = owners.get(group.lead)
  return o?.state === 'dispatched' && o.pid === group.leadPid ? group : null
}

/** Fold the event log into the current state of every finding, review, P0 owner, P0 deferral and P0 chain. */
export function foldLedger(records: readonly LedgerRecord[]): {
  findings: FoldedFinding[]
  reviews: FoldedReview[]
  owners: Map<string, FoldedOwner>
  deferrals: Map<string, FoldedDeferral>
  chains: Map<string, Omit<P0ChainRecord, 'kind'>>
  groups: Map<string, FoldedGroup>
  released: Map<string, FoldedRelease>
  coalesced: Map<string, FoldedCoalesce>
} {
  const findings = new Map<string, FoldedFinding>()
  const owners = new Map<string, FoldedOwner>()
  const deferrals = new Map<string, FoldedDeferral>()
  const chains = new Map<string, Omit<P0ChainRecord, 'kind'>>()
  const groups = new Map<string, FoldedGroup>()
  const released = new Map<string, FoldedRelease>()
  const coalesced = new Map<string, FoldedCoalesce>()
  for (const r of records) {
    if (isOwnerRecord(r)) {
      foldOwner(owners, r)
      if (r.kind === 'p0_claimed') {
        deferrals.delete(r.id)
        groups.delete(r.id)
        released.delete(r.id)
        coalesced.delete(r.id)
      }
    } else if (r.kind === 'p0_grouped') {
      groups.set(r.id, { lead: r.lead, stream: r.stream, leadPid: r.leadPid, ts: r.ts })
      coalesced.delete(r.id)
    } else if (r.kind === 'p0_coalesced') {
      const { kind: _kind, id: _id, ...wait } = r
      coalesced.set(r.id, wait)
    } else if (r.kind === 'p0_deferred')
      deferrals.set(r.id, { ticket: r.ticket, reason: r.reason, ts: r.ts })
    else if (r.kind === 'p0_deferral_lifted') deferrals.delete(r.id)
    else if (r.kind === 'p0_chain') {
      const { kind: _kind, ...chain } = r
      chains.set(r.id, chain)
    } else if (r.kind === 'finding') {
      // A closed finding stays closed, except a quarantine finding the sweep re-files because its entries are still
      // on main (quarantineResolvedOnMain false): a fresh attempt.
      const prev = findings.get(r.id)
      if (!prev || prev.status !== 'closed' || isQuarantineFinding(r))
        findings.set(r.id, { ...r, closings: [] })
    } else if (r.kind === 'close') {
      const f = findings.get(r.id)
      if (f && !closeAttested(f, r.verdict)) continue
      if (f)
        Object.assign(f, {
          ...{ status: 'closed', closedBy: r.by, closedAt: r.ts },
          closings: [...f.closings, r.by],
        })
      released.delete(r.id)
      coalesced.delete(r.id)
      // A closed lead releases every member still grouped under it (a member closed by the same landing closes
      // through its own `close` row, which ends its release too).
      for (const [id, g] of groups)
        if (g.lead === r.id) {
          groups.delete(id)
          if (findings.get(id)?.status !== 'closed')
            released.set(id, { lead: r.id, by: r.by, ts: r.ts })
        }
    }
  }
  return {
    findings: [...findings.values()],
    // Every review id's state machine (post-merge-review-state.mts); a skip-only id never ran a review.
    reviews: [...foldReviewStates(records).values()].map(x => projectReview(x.attempt)),
    owners,
    deferrals,
    chains,
    groups,
    released,
    coalesced,
  }
}

/** Consecutive newest review outcomes that are all `review_error` before the alarm fires. */
export const BLIND_ERROR_STREAK = 3

export interface ReviewBlindness {
  blind: boolean
  /**
   * Why the alarm fired: `error_streak` (newest >= 3 outcomes all errors), `auth_missing_since_done`, and/or
   * `review_orphaned` (an unreplayed range whose review child vanished without an outcome).
   */
  why: Array<'error_streak' | 'auth_missing_since_done' | 'review_orphaned'>
  /** Ranges whose latest outcome is `review_error`, oldest error first (the `--replay-errors` work list). */
  errored: FoldedReview[]
  /** How many of `errored` are `review_orphaned`. */
  orphaned: number
}

/**
 * The post-merge review blindness alarm: blind when the newest BLIND_ERROR_STREAK outcomes (review_done /
 * review_error, ledger order) are all errors, any `auth_missing` error is newer than the latest review_done, or any
 * unreplayed range is `review_orphaned`.
 * A replayed range's review_done supersedes its error in `errored` (fold: latest outcome per range wins).
 */
export function reviewBlindness(records: readonly LedgerRecord[]): ReviewBlindness {
  const outcomes = records.filter(
    (r): r is ReviewDoneRecord | ReviewErrorRecord =>
      r.kind === 'review_done' || r.kind === 'review_error',
  )
  const why: ReviewBlindness['why'] = []
  const tail = outcomes.slice(-BLIND_ERROR_STREAK)
  if (tail.length === BLIND_ERROR_STREAK && tail.every(r => r.kind === 'review_error'))
    why.push('error_streak')
  const lastDone = outcomes.findLastIndex(r => r.kind === 'review_done')
  if (
    outcomes
      .slice(lastDone + 1)
      .some(r => r.kind === 'review_error' && r.errorClass === 'auth_missing')
  )
    why.push('auth_missing_since_done')
  const errored = foldLedger(records)
    .reviews.filter(r => r.state === 'error')
    .sort((a, b) => String(a.outcomeAt).localeCompare(String(b.outcomeAt)))
  const orphaned = errored.filter(r => r.errorClass === 'review_orphaned').length
  if (orphaned) why.push('review_orphaned')
  return { blind: why.length > 0, why, errored, orphaned }
}

/**
 * Orphaned review starts (pure, through the state machine): every review id whose latest attempt is still `started`,
 * older than its own `backstopSec`, whose log is absent or untouched past that backstop (`logMtimeMs` null = absent).
 */
export function findOrphanedReviews(
  records: readonly LedgerRecord[],
  nowMs: number,
  logMtimeMs: (reviewId: string) => number | null,
): ReviewErrorRecord[] {
  const ts = new Date(nowMs).toISOString()
  const out: ReviewErrorRecord[] = []
  for (const { attempt: s } of foldReviewStates(records).values()) {
    if (s.kind !== 'started') continue
    const backstopMs = s.backstopSec * 1000
    const started = Date.parse(s.startedAt)
    if (!Number.isFinite(started) || nowMs - started <= backstopMs) continue
    const { reviewId, base, head, landed } = s.range
    const mtime = logMtimeMs(reviewId)
    if (mtime !== null && nowMs - mtime <= backstopMs) continue
    out.push({
      kind: 'review_error',
      ...{ reviewId, base, head, landed: [...landed], ts },
      reason: `orphaned: no outcome within ${s.backstopSec}s`,
      errorClass: 'review_orphaned',
      gateFailures: [],
    })
  }
  return out
}

/**
 * The single-flight claim of a replay (`--replay-errors`, auto-replay): a fresh `review_started` for an errored
 * range, appended BEFORE its child spawns. The fold makes the range pending until the replay's own outcome, so no
 * later replay selects it again; a replay child that dies is ledgered `review_orphaned` past `backstopSec`.
 */
export function replayStartedRecord(
  review: FoldedReview,
  backstopSec: number,
  ts: string,
): ReviewStartedRecord {
  const { reviewId, base, head, landed } = review
  return { kind: 'review_started', reviewId, base, head, landed, ts, backstopSec }
}

export const isOpenP0 = (f: FoldedFinding): boolean => f.status === 'open' && f.severity === 'P0'

/**
 * Close an open finding with its fix-forward commit; throws for an unknown or non-open id, and for a verdict that
 * does not match the finding (`fix_reverted` closes a closed one again, by another commit; a quarantine finding closes only on `quarantine_left_main`, every other on `fix`).
 */
export function closeFinding(
  file: string,
  id: string,
  by: string,
  verdict: WrittenCloseVerdict,
): FoldedFinding {
  const { findings } = foldLedger(readLedger(file).records)
  const f = findings.find(x => x.id === id)
  if (!f) throw new Error(`unknown finding id ${id}`)
  if (verdict.kind === 'fix_reverted') {
    if (f.status !== 'closed')
      throw new Error(`finding ${id} is ${f.status}: only a closed one takes a reason`)
    if (f.closings.includes(by)) throw new Error(`finding ${id} is already closed by ${by}`)
  } else if (f.status !== 'open') throw new Error(`finding ${id} is already ${f.status}`)
  if (isQuarantineFinding(f) !== (verdict.kind === 'quarantine_left_main'))
    throw new Error(
      `finding ${id} (${f.ruleId}) cannot close on a ${verdict.kind} verdict: a quarantine finding closes only ` +
        'once quarantineResolvedOnMain holds (its tests/QUARANTINE.json entries left main)',
    )
  const ts = nowIso()
  appendLedger(file, [{ kind: 'close', id, by, verdict, ts }])
  return { ...f, status: 'closed', closedBy: by, closedAt: ts, closings: [...f.closings, by] }
}

/**
 * Open, non-deferred P0s released from a closed lead's group (fold `released`) and not claimed since: the lead's
 * fix never named them, so they are unowned until a dispatch pass claims them (startPostMergeReview starts one at
 * once). A deferred member stays with its structural ticket.
 */
export function releasedP0s(file: string): Map<string, FoldedRelease> {
  const { findings, released, deferrals } = foldLedger(readLedger(file).records)
  const open = new Set(findings.filter(isOpenP0).map(f => f.id))
  return new Map([...released].filter(([id]) => open.has(id) && !deferrals.has(id)))
}
