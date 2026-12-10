/**
 * Post-merge Opus review ledger primitives (append-only JSONL; see scripts/lib/post-merge-review.mts for the runner
 * and scripts/check-post-merge-review.mts for the flip/release backstop). Dependency-free on purpose: the backstop
 * checker must not load the reviewer's import graph.
 *
 * Ledger: `<state>/post-merge-reviews.jsonl` (state = KOVO_GATE_STATE_DIR, default ~/.config/kovo). Each
 * `appendLedger()` is ONE O_APPEND write, so concurrent writers never interleave records. Records:
 *   finding        { id, severity, ruleId, file, line, edge, proof, branch, blame, landed, base, head, status }
 *   close          { id, by }                        (fix-forward commit; check-post-merge-review.mts --close)
 *   review_started { reviewId, base, head, landed }   (merge-batch parent, before the detached spawn)
 *   review_done    { reviewId, verdict, findings, openP0 }
 *   review_error   { reviewId, reason }               (crash, timeout, unparsable/degraded review, spawn failure)
 *   review_skipped { reviewId, base, head, landed, reason } (intentional skip; covers `landed`, never a gap)
 * `foldLedger()` folds the events into current state; a started review without done/error is reported `pending`.
 */
import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'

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
export type LedgerRecord = FindingRecord | CloseRecord | ReviewEventRecord | ReviewSkippedRecord

export const resolveStateDir = (env: NodeJS.ProcessEnv = process.env): string =>
  env.KOVO_GATE_STATE_DIR || join(env.HOME || homedir(), '.config', 'kovo')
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

/** Fold the event log into the current state of every finding and review. */
export function foldLedger(records: readonly LedgerRecord[]): {
  findings: FoldedFinding[]
  reviews: FoldedReview[]
} {
  const findings = new Map<string, FoldedFinding>()
  const reviews = new Map<string, FoldedReview>()
  for (const r of records) {
    if (r.kind === 'finding') {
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
  return { findings: [...findings.values()], reviews: [...reviews.values()] }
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
