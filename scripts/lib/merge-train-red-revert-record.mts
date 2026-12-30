/**
 * The red-revert attempt ledger (`<gate state>/red-revert.json`, merge-train-red-revert.mts): record ADT, `--status`
 * line, terminality, and the infra-fault backoff (power-cut recovery G8).
 *
 * An attempt that failed only because the infrastructure gave no verdict (`inconclusive`: a probe re-run or git call
 * ended without one, e.g. the pool node was lost mid-run / `node_lost`; `land_deadline`: the revert's gate stayed
 * transient, merge lock busy / base moving, past the landing budget) is no verdict on the lock. It is ledgered
 * `INFRA_RETRY` (transient) and re-attempted after an exponential backoff (RED_REVERT_RETRY_BASE_MS doubling per
 * consecutive infra retry of the same lock, bounded by RED_REVERT_RETRY_MAX_MS), never a permanent `FAIL_CLOSED`
 * that idles the train until an operator steps in. Each retry logs `RED_REVERT_INFRA_RETRY attempt=<n>` so a repeat is
 * visible (`--status` shows the attempt count). A git call that exits with a non-verdict code (`git_exit`) is the same
 * no-verdict fault: its stderr cannot tell a persisting transient cause (ENOSPC, stale index.lock) from a deterministic
 * one, so a repeated identical answer keeps backing off (bounded) and is retried once the cause clears.
 */
import { join } from 'node:path'
import { writeFileAtomic } from './atomic-write.mts'
import { readFileTextOrNull } from './file-lock.mts'
import type { MergeOutcomeState } from './merge-train-terminal-state.mts'

export const RED_REVERT_RECORD_FILE = 'red-revert.json'
export const RED_REVERT_RECORD_SCHEMA = 'kovo.merge-train.red-revert/v2' // v2: `ticket` is a RevertedTicket
/** First infra-retry backoff; doubles per consecutive infra retry of the same lock. */
const RED_REVERT_RETRY_BASE_MS = 60_000
/** The backoff's bound: a long outage is still re-attempted at least this often. */
const RED_REVERT_RETRY_MAX_MS = 30 * 60_000

export type RedRevertFailReason =
  | 'unsupported_source'
  | 'no_failing_tests'
  | 'unknown_red_sha'
  | 'no_green_bound'
  | 'red_sha_not_red'
  | 'green_bound_not_green'
  /** The lock's failing tests all pass on the CURRENT `<base>` head (CI healed it since the lock): never reverted. */
  | 'head_healed'
  | 'ambiguous'
  | 'inconclusive'
  | 'unmapped_landing'
  /** The culprit is a first-parent commit no landed ticket accounts for (a direct push): never auto-reverted. */
  | 'direct_commit_culprit'
  | 'kernel_culprit'
  | 'revert_conflict'
  | 'revert_branch_exists'
  | 'land_failed'
  /** The revert's gate stayed transient (merge lock busy / base moving) until the landing budget ran out. */
  | 'land_deadline'
  /** Whether the revert landed is unknown: its gate has not reported, or left no row while the base was unreadable. */
  | 'landing_unknown'
  /**
   * A step threw outside the attempt's verdict vocabulary (detail = its message), e.g. the revert gate's merge-batch
   * child failed to spawn: no verdict on the lock, so an infra fault (INFRA_RETRY with the bounded backoff).
   */
  | 'fault'
  /**
   * git exited by itself with a code that is no verdict for the command (128: bad object / stale index.lock / ENOSPC;
   * 129: usage). No verdict on the lock: an infra fault (INFRA_RETRY with the bounded backoff), even when the identical
   * answer repeats, so a transient cause that outlasts one backoff never idles the train once it clears.
   */
  | 'git_exit'

/** The infra-fault reasons: no verdict was reached, so the attempt is retried after a backoff. */
type InfraRetryReason = Extract<
  RedRevertFailReason,
  'inconclusive' | 'land_deadline' | 'git_exit' | 'fault'
>
const isInfraRetryReason = (r: RedRevertFailReason): r is InfraRetryReason =>
  r === 'inconclusive' || r === 'land_deadline' || r === 'git_exit' || r === 'fault'

export interface RecordBase {
  readonly schema: typeof RED_REVERT_RECORD_SCHEMA
  /**
   * sha256(lock id, source, red sha, failing tests): one attempt per lock content under one id. A different writer's
   * lock (new id) is re-attempted, and so is a same-id rewrite naming another red sha / tests list, unless `settled`.
   */
  readonly lockKey: string
  /** The attempted lock's id (`redLockToken`): `searched` and `settled` say nothing about a lock with another id. */
  readonly lockId: string
  readonly source: string
  readonly redSha: string
  readonly tests: readonly string[]
  readonly at: string
  /** `<base>`'s head the attempt ran on ('' when it could not be read). */
  readonly head: string
  /** Every red set (`redSetOf`) this attempt searched on `head`: `tests`, then those its own gates turned up. */
  readonly searched: readonly string[]
  /** Red sets earlier attempts of this lock id on `head` settled: none is searched there again under that id. */
  readonly settled: readonly string[]
}
/** A red set as the ledger compares it. */
export const redSetOf = (tests: readonly string[]): string => [...tests].sort().join(',')

/** One culprit's revert in a gated revert branch, and what became of its ticket. */
export interface JoinedRevert {
  readonly culprit: string
  readonly revertSha: string
  readonly ticket: RevertedTicket
}
interface Failure<R extends RedRevertFailReason> {
  readonly reason: R
  readonly detail: string
  readonly culprit: string | null
}
interface Unread {
  /** The gated branch's reverts (its last one on top) while nobody has read whether it landed; [] otherwise. */
  readonly unread: readonly JoinedRevert[]
}
/** What became of the reverted landing's ticket, which still says `landed` when the revert lands. */
export type RevertedTicket =
  | { readonly kind: 'reopened'; readonly branch: string }
  /** It left `landed` after the bisect mapped it (a new head was queued): nothing to re-open. */
  | { readonly kind: 'moved_on'; readonly branch: string }
  /** The queue could not be written: re-opened on a later wake (`settleOwedReopen`), before any other red-revert. */
  | {
      readonly kind: 'owed'
      readonly branch: string
      readonly sha: string
      readonly reason: string
    }

export type RedRevertRecord =
  | (RecordBase & {
      readonly outcome: 'REVERTED'
      readonly culprit: string
      readonly revertBranch: string
      readonly revertSha: string
      readonly landedSha: string
      readonly ticket: RevertedTicket
      /** The other culprits that landing reverted (two independent reds: neither revert passes its gate alone). */
      readonly joined: readonly JoinedRevert[]
    })
  | (RecordBase & { readonly outcome: 'FAIL_CLOSED' } & Failure<RedRevertFailReason> & Unread)
  /**
   * Killed mid-attempt: no verdict, re-attempted on the next wake. By the stop signal (`reason`: how it surfaced), or
   * outright: `landing_unknown` with its `unread` reverts, as written before every landing (`noteLanding`).
   */
  | (RecordBase & { readonly outcome: 'INTERRUPTED' } & Failure<RedRevertFailReason> & Unread)
  /** An infra fault gave no verdict: re-attempted once `retryAt` passes (`attempt`: consecutive infra retries). */
  | (RecordBase & {
      readonly outcome: 'INFRA_RETRY'
      readonly attempt: number
      readonly retryAt: string
    } & Failure<InfraRetryReason> &
      Unread)

export type RevertedRecord = Extract<RedRevertRecord, { readonly outcome: 'REVERTED' }>
/** An attempt that landed no revert, as far as anyone could read. */
export type UnlandedRecord = Exclude<RedRevertRecord, RevertedRecord>

/** The bounded exponential backoff before infra retry `attempt` + 1 (also the owed red-lock proof's). */
export const infraBackoffMs = (attempt: number) =>
  Math.min(RED_REVERT_RETRY_BASE_MS * 2 ** (attempt - 1), RED_REVERT_RETRY_MAX_MS)

const short = (sha: string) => sha.slice(0, 8)

export function writeRedRevertRecord(stateDir: string, rec: RedRevertRecord): void {
  const file = join(stateDir, RED_REVERT_RECORD_FILE)
  writeFileAtomic(file, `${JSON.stringify(rec, null, 2)}\n`, 0o644)
}

/** The last attempted lock's record (null when none / unreadable: --status shows `-`). */
export function readRedRevertRecord(stateDir: string): RedRevertRecord | null {
  const text = readFileTextOrNull(join(stateDir, RED_REVERT_RECORD_FILE))
  if (text === null) return null
  const rec = JSON.parse(text) as RedRevertRecord | null
  if (rec?.schema !== RED_REVERT_RECORD_SCHEMA) return null
  // A record written before these fields searched one set, on a head and lock id it did not name, for one culprit.
  const { lockId = '', head = '', searched = [], settled = [] } = rec
  const facts = { ...rec, lockId, head, searched, settled }
  return facts.outcome === 'REVERTED'
    ? { ...facts, joined: facts.joined ?? [] }
    : { ...facts, unread: facts.unread ?? [] }
}

/** `--status` line for the last red-revert attempt (null when none was ever made). */
export function redRevertStatusLine(rec: RedRevertRecord | null): string | null {
  if (!rec) return null
  const lock = `lock=${rec.source}@${short(rec.redSha)} tests=${rec.tests.join(',')} at=${rec.at}`
  switch (rec.outcome) {
    case 'REVERTED': {
      const joined = rec.joined.map(
        j => `joined=${short(j.culprit)} ticket=${j.ticket.kind}:${j.ticket.branch} `,
      )
      return (
        `  RED_REVERT_REVERTED culprit=${short(rec.culprit)} ticket=${rec.ticket.kind}:${rec.ticket.branch} ` +
        joined.join('') +
        `revert=${rec.revertBranch}@${short(rec.revertSha)} landed=${short(rec.landedSha)} ${lock}`
      )
    }
    case 'FAIL_CLOSED':
    case 'INTERRUPTED':
    case 'INFRA_RETRY': {
      const retry =
        rec.outcome === 'INFRA_RETRY' ? `attempt=${rec.attempt} retry_at=${rec.retryAt} ` : ''
      const unread = rec.unread.map(r => `ticket=landing_unread:${r.ticket.branch} `).join('')
      return (
        `  RED_REVERT_${rec.outcome} reason=${rec.reason} ${retry}culprit=${rec.culprit ? short(rec.culprit) : '-'} ${unread}` +
        `${lock} detail=${rec.detail}`
      )
    }
    default:
      return assertNeverRecord(rec)
  }
}

function assertNeverRecord(x: never): never {
  throw new Error(`unknown red-revert record ${JSON.stringify(x)}`)
}

/** A ledgered attempt through the shared terminality classifier: only a transient one is re-attempted. */
export function recordState(rec: RedRevertRecord): MergeOutcomeState {
  switch (rec.outcome) {
    case 'REVERTED':
      return { kind: 'landed', status: rec.outcome }
    case 'FAIL_CLOSED':
      return { kind: 'failed', status: rec.reason }
    case 'INTERRUPTED':
    case 'INFRA_RETRY':
      return { kind: 'transient', status: rec.reason, cause: 'no_verdict' }
    default:
      return assertNeverRecord(rec)
  }
}

type Search = Pick<RecordBase, 'lockKey' | 'lockId' | 'head' | 'tests'>

/** Did `prev` run for this very lock id, on this very head? */
const sameLockAndHead = (prev: RedRevertRecord, s: Pick<Search, 'lockId' | 'head'>): boolean =>
  s.head !== '' && prev.head === s.head && prev.lockId === s.lockId

/** Did attempt `prev` cover this search: the same lock content, or the same red set of that lock on the same head? */
const covers = (prev: RedRevertRecord, s: Search): boolean =>
  prev.lockKey === s.lockKey ||
  (sameLockAndHead(prev, s) && prev.searched.includes(redSetOf(s.tests)))

/**
 * The red sets this lock already settled on this head, as `prev` remembers them. Never another lock id's: that attempt
 * may have failed only because its lock was replaced under it (an operator hold), which judged no revert.
 */
export function settledOn(
  prev: RedRevertRecord | null,
  s: Pick<Search, 'lockId' | 'head'>,
): readonly string[] {
  if (!prev || !sameLockAndHead(prev, s)) return []
  return recordState(prev).kind === 'transient'
    ? prev.settled
    : [...new Set([...prev.settled, ...prev.searched])]
}

/** Whether the lane may search now: not a settled lock or red set, nor an infra retry still inside its backoff. */
export function searchDue(prev: RedRevertRecord | null, s: Search, now: string): boolean {
  if (settledOn(prev, s).includes(redSetOf(s.tests))) return false
  if (!prev || !covers(prev, s)) return true
  if (recordState(prev).kind !== 'transient') return false
  return !(prev.outcome === 'INFRA_RETRY' && Date.parse(now) < Date.parse(prev.retryAt))
}

/**
 * The record of an attempt that threw `fail` at `failedAt`: `INTERRUPTED` when the stop signal killed it,
 * `INFRA_RETRY` on an infra fault (the next backoff after `prev`'s consecutive infra retries of the same search, counted
 * from `failedAt`, not from the attempt's start: a long bisect never eats its own backoff), else `FAIL_CLOSED`.
 */
export function failedRecord(
  base: RecordBase,
  fail: Failure<RedRevertFailReason>,
  aborted: boolean,
  prev: RedRevertRecord | null,
  failedAt: string,
): UnlandedRecord {
  const { reason, detail, culprit } = fail
  if (aborted) return { ...base, outcome: 'INTERRUPTED', reason, detail, culprit, unread: [] }
  if (!isInfraRetryReason(reason))
    return { ...base, outcome: 'FAIL_CLOSED', reason, detail, culprit, unread: [] }
  const attempt = prev?.outcome === 'INFRA_RETRY' && covers(prev, base) ? prev.attempt + 1 : 1
  const retryAt = new Date(Date.parse(failedAt) + infraBackoffMs(attempt)).toISOString()
  const retry = { reason, detail, culprit, attempt, retryAt, unread: [] }
  return { ...base, outcome: 'INFRA_RETRY', ...retry }
}

/**
 * Key of the trailer a red-revert commit carries (`Revert-of: <pre>..<culprit>`, full shas): the explicit revert the
 * stale-revert guard exempts and the landed-on-main revert model (landed-on-main.mts) treats as undoing the range.
 */
export const REVERT_OF_TRAILER_KEY = 'Revert-of:'

/** The red-revert trailer line for the landing range `pre..post` (buildRevert in merge-train-red-revert.mts). */
export const revertOfTrailer = (pre: string, post: string) =>
  `${REVERT_OF_TRAILER_KEY} ${pre}..${post}`
