/**
 * Post-merge Opus review ledger primitives (append-only JSONL; see scripts/lib/post-merge-review.mts for the runner
 * and scripts/check-post-merge-review.mts for the flip/release backstop). Dependency-free on purpose: the backstop
 * checker must not load the reviewer's import graph.
 *
 * Ledger: `<state>/post-merge-reviews.jsonl` (state = the `gate` location of scripts/lib/kovo-state-dir.mts). Each
 * `appendLedger()` is ONE O_APPEND write, so concurrent writers never interleave records. Records:
 *   finding        { id, severity, ruleId, file, line, edge, proof, branch, blame, landed, base, head, status }
 *   close          { id, by }                        (fix-forward commit; check-post-merge-review.mts --close)
 *   review_started { reviewId, base, head, landed, backstopSec } (merge-batch parent, before the detached spawn;
 *                                                     backstopSec = the review driver's own kill backstop)
 *   review_done    { reviewId, verdict, findings, openP0 }
 *   review_error   { reviewId, reason, errorClass }   (crash, timeout, unparsable/degraded review, spawn failure;
 *                                                     errorClass `auth_missing` = Claude CLI login prompt / no auth
 *                                                     source before spawn, `review_orphaned` = a started review
 *                                                     with no outcome and no live log past its backstop, e.g.
 *                                                     killed with the consumer's cgroup; else `review_failed`)
 *   review_skipped { reviewId, base, head, landed, reason } (intentional skip; covers `landed`, never a gap)
 *   p0_claimed        { id, stream, pid, reclaim }    (exclusive fix-forward claim, before the dispatcher spawns)
 *   p0_dispatched     { id, stream, pid, log }        (dispatcher printed its start marker; pid owns the claim)
 *   p0_dispatch_error { id, stream, reason }          (brief lint, dispatcher exit, spawn error: P0 left unowned)
 *   p0_deferred       { id, ticket, reason }          (file under a post-merge-p0-defer.json rule: not claimed, the
 *                                                     finding stays open; a later p0_claimed or
 *                                                     p0_deferral_lifted supersedes it)
 *   p0_deferral_lifted { id, ticket }                (the dispatcher found no live rule for a deferred P0 any more:
 *                                                     the deferral ends even when the P0 is already owned)
 *   p0_grouped        { id, lead, stream, leadPid }   (folded into the lead P0's fix-forward stream by the dispatch
 *                                                     whose brief named it; a later own p0_claimed dissolves it)
 * `foldLedger()` folds the events into current state; a started review without done/error is reported `pending`.
 * `recordOrphanedReviews()` (every reader: `--status`, `--replay-errors`) ledgers each orphaned start once as a
 * `review_error { errorClass: 'review_orphaned' }`, so a silently killed review child is a replayable error.
 * `reviewBlindness()` is the POST_MERGE_REVIEW_BLIND status alarm (merge-queue `--status`) + the replay selection
 * (`check-post-merge-review.mts --replay-errors`): a range whose latest outcome is `review_error` is unreplayed.
 */
import { appendFileSync, existsSync, mkdirSync, readFileSync, statSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { resolveKovoStatePath } from './kovo-state-dir.mts'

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
export interface CloseRecord {
  kind: 'close'
  id: string
  by: string
  ts: string
}
/**
 * `auth_missing`: the reviewer had no Claude auth (login prompt / pre-spawn probe); `review_orphaned`: the review
 * child vanished without an outcome (recordOrphanedReviews); else `review_failed`.
 */
export type ReviewErrorClass = 'auth_missing' | 'review_failed' | 'review_orphaned'
const ERROR_CLASSES: Readonly<Record<ReviewErrorClass, true>> = {
  auth_missing: true,
  review_failed: true,
  review_orphaned: true,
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
}
export type ReviewEventRecord = ReviewStartedRecord | ReviewDoneRecord | ReviewErrorRecord
/** Every intentional post-merge review skip path (merge-batch + startPostMergeReview). */
export type ReviewSkipReason = 'premerge_notes' | 'opus_disabled' | 'no_prod_files'
export interface ReviewSkippedRecord {
  kind: 'review_skipped'
  reviewId: string
  base: string
  head: string
  landed: string[]
  reason: ReviewSkipReason
  ts: string
}

/** Fix-forward ownership of one open P0 (scripts/lib/post-merge-p0-dispatch.mts). */
export type P0OwnerRecord =
  | { kind: 'p0_claimed'; id: string; stream: string; pid: number; reclaim: boolean; ts: string }
  | { kind: 'p0_dispatched'; id: string; stream: string; pid: number; log: string; ts: string }
  | { kind: 'p0_dispatch_error'; id: string; stream: string; reason: string; ts: string }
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
 * A P0 folded into another P0's fix-forward stream (post-merge-p0-group.mts: same review, same file or same edge
 * function). `stream` = the lead's `fix-p0-<lead>`; the member's own later `p0_claimed` dissolves the grouping.
 */
export interface P0GroupedRecord {
  kind: 'p0_grouped'
  id: string
  lead: string
  stream: string
  /**
   * Dispatcher pid of the lead dispatch whose brief named this member. The grouping binds only while the lead's
   * folded owner is that dispatch (`groupBoundToLead`); null = a pre-binding legacy row, never trusted.
   */
  leadPid: number | null
  ts: string
}
export type LedgerRecord =
  | FindingRecord
  | CloseRecord
  | ReviewEventRecord
  | ReviewSkippedRecord
  | P0OwnerRecord
  | P0DeferredRecord
  | P0DeferralLiftedRecord
  | P0ChainRecord
  | P0GroupedRecord
const isOwnerRecord = (r: LedgerRecord): r is P0OwnerRecord =>
  r.kind === 'p0_claimed' || r.kind === 'p0_dispatched' || r.kind === 'p0_dispatch_error'

/**
 * Gate state dir: KOVO_GATE_STATE_DIR, else ~/.config/kovo -- never KOVO_STATE_DIR, the same precedence the ledger
 * writers use (merge-batch stateDirOf -> postMergeReview), so the --fail-on-open backstop reads the live ledger.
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
export function appendLedger(file: string, records: readonly LedgerRecord[]): void {
  if (!records.length) return
  mkdirSync(dirname(file), { recursive: true })
  appendFileSync(file, records.map(r => `${JSON.stringify(r)}\n`).join(''), { mode: 0o600 })
}

/**
 * Parse the ledger; a missing file is empty, an unparsable line is counted (callers fail closed on it). A legacy
 * `review_error` written before `errorClass` existed is normalized to `review_failed`, and a legacy
 * `review_started` without `backstopSec` to LEGACY_REVIEW_BACKSTOP_SEC, here at the parse boundary.
 */
export function readLedger(file: string): { records: LedgerRecord[]; malformed: number } {
  if (!existsSync(file)) return { records: [], malformed: 0 }
  const records: LedgerRecord[] = []
  let malformed = 0
  for (const line of readFileSync(file, 'utf8').split('\n')) {
    if (!line.trim()) continue
    try {
      const r = JSON.parse(line) as LedgerRecord
      if (!r || typeof r !== 'object' || typeof r.kind !== 'string') malformed += 1
      else if (r.kind === 'review_error' && !Object.hasOwn(ERROR_CLASSES, String(r.errorClass)))
        records.push({ ...r, errorClass: 'review_failed' })
      else if (r.kind === 'review_started' && typeof r.backstopSec !== 'number')
        records.push({ ...r, backstopSec: LEGACY_REVIEW_BACKSTOP_SEC })
      else if (r.kind === 'p0_grouped' && typeof r.leadPid !== 'number')
        records.push({ ...r, leadPid: null })
      else records.push(r)
    } catch {
      malformed += 1
    }
  }
  return { records, malformed }
}

export interface FoldedFinding extends Omit<FindingRecord, 'status'> {
  status: FindingStatus
  closedBy?: string
  closedAt?: string
}
export interface FoldedReview {
  reviewId: string
  base: string
  head: string
  landed: string[]
  startedAt: string | null
  /** ts of the latest review_done / review_error (null while pending). */
  outcomeAt: string | null
  state: 'pending' | 'done' | 'error'
  /** Set only while `state === 'error'` (a later review_done supersedes it). */
  errorClass: ReviewErrorClass | null
  reason?: string
  verdict?: string
  /** Tier of the latest outcome (null while pending or when no reviewer tier ran). */
  tier: string | null
}
/** Latest fix-forward owner state of one P0: `pid` is the dispatcher once dispatched, else the claimant. */
export interface FoldedOwner {
  id: string
  stream: string
  state: 'claimed' | 'dispatched' | 'error'
  pid: number | null
  claimedAt: string
  reclaims: number
  log: string | null
  lastError: { reason: string; ts: string } | null
}

function foldOwner(owners: Map<string, FoldedOwner>, r: P0OwnerRecord): void {
  const prev = owners.get(r.id)
  if (r.kind === 'p0_claimed') {
    owners.set(r.id, {
      id: r.id,
      stream: r.stream,
      state: 'claimed',
      pid: r.pid,
      claimedAt: r.ts,
      reclaims: (prev?.reclaims ?? 0) + (r.reclaim ? 1 : 0),
      log: null,
      lastError: prev?.lastError ?? null,
    })
    return
  }
  const cur: FoldedOwner = prev ?? {
    id: r.id,
    stream: r.stream,
    state: 'error',
    pid: null,
    claimedAt: r.ts,
    reclaims: 0,
    log: null,
    lastError: null,
  }
  if (r.kind === 'p0_dispatched')
    Object.assign(cur, { state: 'dispatched', pid: r.pid, log: r.log })
  else Object.assign(cur, { state: 'error', pid: null, lastError: { reason: r.reason, ts: r.ts } })
  owners.set(r.id, cur)
}

/** Current deferral of one P0 (latest p0_deferred not superseded by a later p0_claimed / p0_deferral_lifted). */
export interface FoldedDeferral {
  ticket: string
  reason: string
  ts: string
}

export type FoldedGroup = Omit<P0GroupedRecord, 'kind' | 'id'>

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
} {
  const findings = new Map<string, FoldedFinding>()
  const reviews = new Map<string, FoldedReview>()
  const owners = new Map<string, FoldedOwner>()
  const deferrals = new Map<string, FoldedDeferral>()
  const chains = new Map<string, Omit<P0ChainRecord, 'kind'>>()
  const groups = new Map<string, FoldedGroup>()
  for (const r of records) {
    if (isOwnerRecord(r)) {
      foldOwner(owners, r)
      if (r.kind === 'p0_claimed') {
        deferrals.delete(r.id)
        groups.delete(r.id)
      }
    } else if (r.kind === 'p0_grouped')
      groups.set(r.id, { lead: r.lead, stream: r.stream, leadPid: r.leadPid, ts: r.ts })
    else if (r.kind === 'p0_deferred')
      deferrals.set(r.id, { ticket: r.ticket, reason: r.reason, ts: r.ts })
    else if (r.kind === 'p0_deferral_lifted') deferrals.delete(r.id)
    else if (r.kind === 'p0_chain') {
      const { kind: _kind, ...chain } = r
      chains.set(r.id, chain)
    } else if (r.kind === 'finding') {
      const prev = findings.get(r.id)
      if (!prev || prev.status !== 'closed') findings.set(r.id, { ...r })
    } else if (r.kind === 'close') {
      const f = findings.get(r.id)
      if (f) Object.assign(f, { status: 'closed', closedBy: r.by, closedAt: r.ts })
    } else if (r.kind === 'review_skipped') {
      continue // no review ran: coverage only (findReviewGaps), never a pending/done/error review
    } else {
      const cur = reviews.get(r.reviewId) ?? {
        reviewId: r.reviewId,
        base: r.base,
        head: r.head,
        landed: r.landed,
        startedAt: null,
        outcomeAt: null,
        state: 'pending' as const,
        errorClass: null,
        tier: null,
      }
      if (r.kind === 'review_started') cur.startedAt = r.ts
      else if (r.kind === 'review_done')
        Object.assign(cur, {
          state: 'done',
          verdict: r.verdict,
          outcomeAt: r.ts,
          errorClass: null,
          tier: r.tier ?? null,
        })
      else
        Object.assign(cur, {
          state: 'error',
          reason: r.reason,
          outcomeAt: r.ts,
          errorClass: r.errorClass,
          tier: r.tier ?? null,
        })
      reviews.set(r.reviewId, cur)
    }
  }
  return {
    findings: [...findings.values()],
    reviews: [...reviews.values()],
    owners,
    deferrals,
    chains,
    groups,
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
 * Orphaned review starts (pure): the latest `review_started` of a reviewId with no later done/error/skipped for it,
 * older than its own `backstopSec`, whose log is absent or untouched past that backstop (`logMtimeMs` null = absent).
 */
export function findOrphanedReviews(
  records: readonly LedgerRecord[],
  nowMs: number,
  logMtimeMs: (reviewId: string) => number | null,
): ReviewErrorRecord[] {
  const open = new Map<string, ReviewStartedRecord>()
  for (const r of records) {
    if (r.kind === 'review_started') open.set(r.reviewId, r)
    else if (r.kind === 'review_done' || r.kind === 'review_error' || r.kind === 'review_skipped')
      open.delete(r.reviewId)
  }
  const ts = new Date(nowMs).toISOString()
  const out: ReviewErrorRecord[] = []
  for (const s of open.values()) {
    const backstopMs = s.backstopSec * 1000
    const started = Date.parse(s.ts)
    if (!Number.isFinite(started) || nowMs - started <= backstopMs) continue
    const mtime = logMtimeMs(s.reviewId)
    if (mtime !== null && nowMs - mtime <= backstopMs) continue
    const { reviewId, base, head, landed } = s
    out.push({
      kind: 'review_error',
      ...{ reviewId, base, head, landed, ts },
      reason: `orphaned: no outcome within ${s.backstopSec}s`,
      errorClass: 'review_orphaned',
    })
  }
  return out
}

/**
 * Every ledger reader's entry point (`--status`, `--replay-errors`): read the ledger, append one
 * `review_orphaned` review_error per newly orphaned start (idempotent: the appended error is its outcome), and
 * return the records including those rows.
 */
export function recordOrphanedReviews(
  stateDir: string,
  nowMs: number,
): { records: LedgerRecord[]; malformed: number; orphaned: ReviewErrorRecord[] } {
  const file = ledgerPath(stateDir)
  const { records, malformed } = readLedger(file)
  const orphaned = findOrphanedReviews(
    records,
    nowMs,
    id => statSync(reviewLogPath(stateDir, id), { throwIfNoEntry: false })?.mtimeMs ?? null,
  )
  appendLedger(file, orphaned)
  return { records: [...records, ...orphaned], malformed, orphaned }
}

export const isOpenP0 = (f: FoldedFinding): boolean => f.status === 'open' && f.severity === 'P0'

/** Close an open finding with its fix-forward commit; throws for an unknown or non-open id. */
export function closeFinding(file: string, id: string, by: string): FoldedFinding {
  const { findings } = foldLedger(readLedger(file).records)
  const f = findings.find(x => x.id === id)
  if (!f) throw new Error(`unknown finding id ${id}`)
  if (f.status !== 'open') throw new Error(`finding ${id} is already ${f.status}`)
  const ts = nowIso()
  appendLedger(file, [{ kind: 'close', id, by, ts }])
  return { ...f, status: 'closed', closedBy: by, closedAt: ts }
}
