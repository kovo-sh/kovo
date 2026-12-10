/**
 * Post-merge Opus review ledger primitives (append-only JSONL; see scripts/lib/post-merge-review.mts for the runner
 * and scripts/check-post-merge-review.mts for the flip/release backstop). Dependency-free on purpose: the backstop
 * checker must not load the reviewer's import graph.
 *
 * Ledger: `<state>/post-merge-reviews.jsonl` (state = the `gate` location of scripts/lib/kovo-state-dir.mts). Each
 * `appendLedger()` is ONE O_APPEND write, so concurrent writers never interleave records. Records:
 *   finding        { id, severity, ruleId, file, line, edge, proof, branch, blame, landed, base, head, status }
 *   close          { id, by }                        (fix-forward commit; check-post-merge-review.mts --close)
 *   review_started { reviewId, base, head, landed }   (merge-batch parent, before the detached spawn)
 *   review_done    { reviewId, verdict, findings, openP0 }
 *   review_error   { reviewId, reason }               (crash, timeout, unparsable/degraded review, spawn failure)
 *   review_skipped { reviewId, base, head, landed, reason } (intentional skip; covers `landed`, never a gap)
 *   p0_claimed        { id, stream, pid, reclaim }    (exclusive fix-forward claim, before the dispatcher spawns)
 *   p0_dispatched     { id, stream, pid, log }        (dispatcher printed its start marker; pid owns the claim)
 *   p0_dispatch_error { id, stream, reason }          (brief lint, dispatcher exit, spawn error: P0 left unowned)
 * `foldLedger()` folds the events into current state; a started review without done/error is reported `pending`.
 */
import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs'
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
export interface ReviewEventRecord {
  kind: 'review_started' | 'review_done' | 'review_error'
  reviewId: string
  base: string
  head: string
  landed: string[]
  ts: string
  reason?: string
  verdict?: string
  findings?: number
  openP0?: number
}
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
export type LedgerRecord =
  | FindingRecord
  | CloseRecord
  | ReviewEventRecord
  | ReviewSkippedRecord
  | P0OwnerRecord
const isOwnerRecord = (r: LedgerRecord): r is P0OwnerRecord => r.kind.startsWith('p0_')

/**
 * Gate state dir: KOVO_GATE_STATE_DIR, else ~/.config/kovo -- never KOVO_STATE_DIR, the same precedence the ledger
 * writers use (merge-batch stateDirOf -> postMergeReview), so the --fail-on-open backstop reads the live ledger.
 */
export const resolveStateDir = (env: NodeJS.ProcessEnv = process.env): string =>
  resolveKovoStatePath('gate', env)
export const ledgerPath = (stateDir: string): string => join(stateDir, LEDGER_FILE)
export const p0LogPath = (stateDir: string): string => join(stateDir, 'merge-logs', P0_LOG_FILE)
export const reviewIdFor = (baseSha: string, headSha: string): string =>
  `rv-${baseSha.slice(0, 10)}-${headSha.slice(0, 10)}`
const nowIso = (): string => new Date().toISOString()

/** Append records as ONE O_APPEND write (atomic w.r.t. concurrent appenders on a local filesystem). */
export function appendLedger(file: string, records: readonly LedgerRecord[]): void {
  if (!records.length) return
  mkdirSync(dirname(file), { recursive: true })
  appendFileSync(file, records.map(r => `${JSON.stringify(r)}\n`).join(''), { mode: 0o600 })
}

/** Parse the ledger; a missing file is empty, an unparsable line is counted (callers fail closed on it). */
export function readLedger(file: string): { records: LedgerRecord[]; malformed: number } {
  if (!existsSync(file)) return { records: [], malformed: 0 }
  const records: LedgerRecord[] = []
  let malformed = 0
  for (const line of readFileSync(file, 'utf8').split('\n')) {
    if (!line.trim()) continue
    try {
      const r = JSON.parse(line) as LedgerRecord
      if (r && typeof r === 'object' && typeof r.kind === 'string') records.push(r)
      else malformed += 1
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
  state: 'pending' | 'done' | 'error'
  reason?: string
  verdict?: string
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

/** Fold the event log into the current state of every finding, review and P0 owner. */
export function foldLedger(records: readonly LedgerRecord[]): {
  findings: FoldedFinding[]
  reviews: FoldedReview[]
  owners: Map<string, FoldedOwner>
} {
  const findings = new Map<string, FoldedFinding>()
  const reviews = new Map<string, FoldedReview>()
  const owners = new Map<string, FoldedOwner>()
  for (const r of records) {
    if (isOwnerRecord(r)) foldOwner(owners, r)
    else if (r.kind === 'finding') {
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
        state: 'pending' as const,
      }
      if (r.kind === 'review_started') cur.startedAt = r.ts
      else if (r.kind === 'review_done') Object.assign(cur, { state: 'done', verdict: r.verdict })
      else Object.assign(cur, { state: 'error', reason: r.reason })
      reviews.set(r.reviewId, cur)
    }
  }
  return { findings: [...findings.values()], reviews: [...reviews.values()], owners }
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
