/**
 * What a red-revert owes the tickets it reverted (step 3 of merge-train-red-revert.mts): the culprit's landed ticket, and
 * every joined one, is re-opened as failed / REVERTED_RED, once. The ledger keeps the debt while it cannot be paid:
 *   - the revert landed and the queue could not be written: its ticket stays `owed`;
 *   - nobody could read whether the revert landed (`landing_unknown`): the record keeps the gated reverts (`unread`) until
 *     the base can be read. Holds it: the record becomes REVERTED and its tickets re-open as if the gate had said so.
 *     Does not hold it: nothing landed, nothing is owed.
 */
import { withQueue } from './merge-train-queue-store.mts'
import { assertNever } from './merge-infra-verdict.mts'
import { observeBase } from './merge-train-red-revert-landing.mts'
import {
  type JoinedRevert,
  type RecordBase,
  type RevertedRecord,
  type RevertedTicket,
  type UnlandedRecord,
  readRedRevertRecord,
  writeRedRevertRecord,
} from './merge-train-red-revert-record.mts'

/** Queue status of a landed ticket whose landing was reverted off a red main (orphan-repairable). */
export const REVERTED_RED_STATUS = 'REVERTED_RED'

type OwedTicket = Extract<RevertedTicket, { readonly kind: 'owed' }>

interface ReopenIo {
  readonly queueFile: string
  readonly now: () => string
  readonly log: (line: string) => void
}
interface SettleIo extends ReopenIo {
  readonly repo: string
  readonly base: string
  /** Landings publish to origin: its `<base>` is read too. */
  readonly push: boolean
  readonly stateDir: string
}

const short = (sha: string) => sha.slice(0, 8)

/** The branch a revert of the landing `culprit` is gated on. */
export const revertBranchOf = (culprit: string): string => `agents/revert-${short(culprit)}`

/** A built revert and the ticket it owes a re-open once it is on `<base>`. */
export function owedRevert(
  base: string,
  rev: {
    readonly culprit: string
    readonly sha: string
    readonly why: string
    readonly ticket: { readonly branch: string; readonly sha: string }
  },
): JoinedRevert {
  const { culprit, sha: revertSha, why, ticket } = rev
  const reason =
    `${REVERTED_RED_STATUS}: landing ${short(culprit)} reverted by ${revertSha} on ${base} (${why}); ` +
    `re-land with new commits that re-apply it (git revert ${revertSha}) plus the fix`
  return {
    culprit,
    revertSha,
    ticket: { kind: 'owed', branch: ticket.branch, sha: ticket.sha, reason },
  }
}

/**
 * Re-open the reverted landing's ticket as failed / REVERTED_RED. A queue that cannot be written leaves it `owed`: the
 * revert is on main either way, and a ticket left `landed` is one nobody repairs.
 */
function reopenTicket(d: ReopenIo, owed: OwedTicket, mainSha: string): RevertedTicket {
  const { branch, sha, reason } = owed
  const status = REVERTED_RED_STATUS
  try {
    const kind = withQueue(d.queueFile, q => {
      const e = q.entries.find(x => x.branch === branch && x.sha === sha && x.state === 'landed')
      if (!e) return 'moved_on' as const
      const verdict = { status, failedMainSha: mainSha, logPath: null }
      const failure = { branch, sha, ...verdict, summary: reason }
      Object.assign(e, { state: 'failed', reason, ...verdict })
      Object.assign(e, { failure, claimedBy: null, updatedAt: d.now() })
      return 'reopened' as const
    })
    d.log(`RED_REVERT_TICKET_REOPENED branch=${branch} sha=${short(sha)} outcome=${kind}`)
    return { kind, branch }
  } catch (err) {
    d.log(
      `RED_REVERT_TICKET_REOPEN_OWED branch=${branch} sha=${short(sha)} error=${(err as Error).message} (retried on every wake)`,
    )
    return owed
  }
}

const settled = (d: ReopenIo, r: JoinedRevert, mainSha: string): JoinedRevert =>
  r.ticket.kind === 'owed' ? { ...r, ticket: reopenTicket(d, r.ticket, mainSha) } : r

/** The landed branch's record: its last revert, the ones under it as `joined`, every culprit's ticket re-opened. */
export function revertedRecord(
  d: ReopenIo,
  base: RecordBase,
  reverts: readonly JoinedRevert[],
  landedSha: string,
): RevertedRecord {
  const all = reverts.map(r => settled(d, r, landedSha))
  const last = all.at(-1)
  if (!last) throw new Error('a landed revert branch without a revert')
  const revertBranch = revertBranchOf(last.culprit)
  const joined = all.slice(0, -1)
  return { ...base, outcome: 'REVERTED', ...last, revertBranch, landedSha, joined }
}

const owes = (rec: RevertedRecord): boolean =>
  [rec, ...rec.joined].some(r => r.ticket.kind === 'owed')

/**
 * Pay what the last attempt still owes its tickets (every consumer wake, and before a new attempt replaces the record that
 * remembers it). False: the queue is still not writable, or the base still not readable, so it stays owed.
 */
export function settleOwedReopen(d: SettleIo): boolean {
  const rec = readRedRevertRecord(d.stateDir)
  if (!rec) return true
  if (rec.outcome !== 'REVERTED') return settleUnread(d, rec)
  if (!owes(rec)) return true
  const { ticket } = settled(d, rec, rec.landedSha)
  const joined = rec.joined.map(j => settled(d, j, rec.landedSha))
  const next = { ...rec, ticket, joined }
  writeRedRevertRecord(d.stateDir, next)
  return !owes(next)
}

/** Read the base again for the reverts of an attempt that could not (`landing_unknown`). */
function settleUnread(d: SettleIo, rec: UnlandedRecord): boolean {
  const last = rec.unread.at(-1)
  if (!last) return true
  const seen = observeBase(d.repo, d.base, d.push, last.revertSha)
  const what = `branch=${revertBranchOf(last.culprit)} sha=${short(last.revertSha)}`
  switch (seen.kind) {
    case 'unknown':
      d.log(`RED_REVERT_LANDING_UNREAD ${what} ${seen.detail} (read again on every wake)`)
      return false
    case 'absent':
      d.log(`RED_REVERT_LANDING_OBSERVED ${what} observed=absent`)
      writeRedRevertRecord(d.stateDir, { ...rec, unread: [] })
      return true
    case 'landed': {
      const { schema, lockKey, lockId, source, redSha, tests, at, head, searched } = rec
      const facts = { schema, lockKey, lockId, source, redSha, tests, at, head, searched }
      const base: RecordBase = { ...facts, settled: rec.settled }
      const next = revertedRecord(d, base, rec.unread, seen.landedSha)
      writeRedRevertRecord(d.stateDir, next)
      d.log(
        `RED_REVERT_REVERTED culprit=${rec.unread.map(r => short(r.culprit)).join('+')} revert=${next.revertBranch} landed=${short(next.landedSha)} (read late)`,
      )
      return !owes(next)
    }
    default:
      return assertNever(seen)
  }
}
