/**
 * Merge train: retire superseded re-slices (merge-train-queue.mjs calls these under the queue flock).
 *
 * A re-slice is DECLARED, never inferred from a branch name: its producer passes `resliceOf: <base stream>` (DAG job
 * field `resliceOf`, `merge-train-queue.mjs enqueue --reslice-of`), and enqueue stamps the ticket's `slice`
 * `{ base, n }` (n = 1 + the highest slice of that base already queued; a ticket without one is slice 1 of its own
 * stream). The older slices' tickets and the holds naming them would otherwise stay keyed on the old name forever
 * (a failed old slice even gets an orphan repair). Three settle points, one rule: a retired slice becomes `superseded` / DROPPED with
 * reason `superseded by <branch>` (the operator-drop shape), never while it is in flight (the consumer owns it;
 * its own settlement re-applies the rule), and every hold waiting on a retired / sibling slice is re-pointed.
 *   - enqueue of slice N: older queued / failed slices retire; holds waiting on an older slice now wait on N, and
 *     a retired slice's own hold carries over to N (unless N already has one).
 *   - landing of any slice: every other queued / failed slice retires; holds waiting on a sibling slice re-point
 *     to the landed branch (so they release) and the retired slices' own holds are dropped.
 *   - failure of a slice: it retires at once when a newer slice is live / failed / landed, or a sibling slice
 *     landed while it was queued, so the orphan-repair sweep never repairs a superseded branch.
 * Same-SHA dedup reuses the retire rule: enqueueing a commit another branch already queued (`<x>-r2` re-dispatched
 * at the same head) retires that queued / failed ticket (`superseded by <new>`, SAME_SHA_SUPERSEDED) and inherits
 * its attestations, and is refused while that ticket is in flight or landed, so one commit never runs two gates. A
 * ticket whose landing was reverted is never retired by its own commit: that commit can only "land" as a no-op, so the
 * enqueue is refused and the ticket that drives the repair stays open.
 */
import { revertedHeadAdvice, revertedLandingOf } from './merge-train-head-refusal.mts'
import { entryPriority, TICKET_PRIORITIES, type TicketPriority } from './merge-train-priority.mts'
import { DISPATCH_STREAM_RE, streamKeyOf } from './merge-train-stream-key.mts'

/** A ticket's declared re-slice identity: slice `n` of stream `base`. */
export interface TicketSlice {
  readonly base: string
  readonly n: number
}

/** The queue-ticket fields re-slice retirement reads / writes. */
export interface SliceTicket {
  branch: string
  stream?: string
  state: string
  status?: string | null
  reason?: string
  enqueuedAt?: string
  updatedAt?: string
  claimedBy?: unknown
  /** Declared re-slice identity (stamped at enqueue from `resliceOf`); absent = slice 1 of its own stream. */
  slice?: TicketSlice | null
}
interface SliceHold {
  branch: string
  untilLanded: string
  reason: string
  at: string
}
export interface SliceQueue {
  entries: SliceTicket[]
  holds?: SliceHold[]
}

const RETIRABLE: ReadonlySet<string> = new Set(['queued', 'failed'])
const ownSlice = (streamOrBranch: string) => ({ base: streamKeyOf(streamOrBranch), slice: 1 })
const sliceOf = (e: SliceTicket) =>
  e.slice ? { base: e.slice.base, slice: e.slice.n } : ownSlice(e.stream || e.branch)

/**
 * The slice a ticket enqueued with `resliceOf` takes: slice n+1 of `resliceOf`'s stream, where n is the highest
 * slice of that stream already in the queue (the base stream itself is slice 1). null = no declared re-slice.
 * A branch takes its number once: enqueued again with the same `resliceOf` (a priority bump, a follow-up commit) it
 * keeps it until it landed, so an older slice never climbs above, and retires, a newer one.
 * An invalid `resliceOf` is a usage error (throws), never silently ignored.
 */
export function declaredSlice(
  q: SliceQueue,
  branch: string,
  resliceOf: string | null,
): TicketSlice | null {
  if (resliceOf === null) return null
  const base = streamKeyOf(resliceOf)
  if (!DISPATCH_STREAM_RE.test(base))
    throw new Error(`resliceOf ${JSON.stringify(resliceOf)} is not a stream`)
  const own = q.entries.find(e => e.branch === branch && e.state !== 'landed')?.slice
  if (own?.base === base) return own
  const prior = q.entries.filter(e => e.branch !== branch && sliceOf(e).base === base)
  return { base, n: Math.max(1, ...prior.map(e => sliceOf(e).slice)) + 1 }
}

/** Other tickets of `t`'s stream (same re-slice base), oldest slice first. */
function siblings(q: SliceQueue, t: SliceTicket): SliceTicket[] {
  const { base } = sliceOf(t)
  return q.entries.filter(e => e !== t && e.branch !== t.branch && sliceOf(e).base === base)
}

/** Slice identity of a hold target: its ticket's stream when queued, else the branch name. */
function holdTargetSlice(q: SliceQueue, branch: string) {
  const ticket = q.entries.find(e => e.branch === branch)
  return ticket ? sliceOf(ticket) : ownSlice(branch)
}

const landedBranch = (q: SliceQueue, branch: string) =>
  q.entries.some(e => e.branch === branch && e.state === 'landed')

const inFlight = (q: SliceQueue, branch: string) =>
  q.entries.some(e => e.branch === branch && e.state === 'in_flight')

function retire(losers: readonly SliceTicket[], winner: string, at: string): string[] {
  const reason = `superseded by ${winner}`
  for (const e of losers)
    Object.assign(e, {
      state: 'superseded',
      status: 'DROPPED',
      reason,
      claimedBy: null,
      updatedAt: at,
    })
  return losers.map(e => `RESLICE_SUPERSEDED branch=${e.branch} by=${winner}`)
}

/**
 * Re-point holds waiting on a `targets` branch to `winner`; `carry` moves a retired ticket's own hold to `winner`
 * (no hold of its own yet), else retired tickets' holds are dropped. `winner`'s own hold on the branch it replaces is
 * dropped, never re-pointed at itself. `tag` prefixes the log lines.
 */
function repointHolds(
  q: SliceQueue,
  o: {
    winner: string
    targets: (untilLanded: string) => boolean
    retired: ReadonlySet<string>
    carry: boolean
    tag: string
  },
): string[] {
  const lines: string[] = []
  const kept: SliceHold[] = []
  for (const h of q.holds ?? []) {
    if (h.untilLanded !== o.winner && o.targets(h.untilLanded) && !landedBranch(q, h.untilLanded)) {
      if (h.branch === o.winner) {
        // Re-pointed, the winner would wait for itself for ever. It replaces its target, so the hold is met, unless the
        // target is mid-landing: that landing still settles it.
        if (inFlight(q, h.untilLanded)) kept.push(h)
        else lines.push(`${o.tag}_HOLD_DROPPED branch=${h.branch}`)
        continue
      }
      lines.push(
        `${o.tag}_HOLD_REPOINTED branch=${h.branch} until-landed=${h.untilLanded}->${o.winner}`,
      )
      h.untilLanded = o.winner
    }
    if (!o.retired.has(h.branch)) kept.push(h)
  }
  for (const h of q.holds ?? []) {
    if (!o.retired.has(h.branch)) continue
    const winnerHeld = kept.some(k => k.branch === o.winner)
    if (o.carry && !winnerHeld && h.untilLanded !== o.winner) {
      kept.push({ ...h, branch: o.winner })
      lines.push(
        `${o.tag}_HOLD_CARRIED from=${h.branch} to=${o.winner} until-landed=${h.untilLanded}`,
      )
    } else lines.push(`${o.tag}_HOLD_DROPPED branch=${h.branch}`)
  }
  if (q.holds) q.holds = kept
  return lines
}

/** Hold targets of slice stream `base` whose slice satisfies `waitsOn`. */
const sliceTargets =
  (q: SliceQueue, base: string, waitsOn: (slice: number) => boolean) => (branch: string) => {
    const target = holdTargetSlice(q, branch)
    return target.base === base && waitsOn(target.slice)
  }

/** Enqueue of `ticket`: retire its older non-landed, not-in-flight slices and re-point their holds to it. */
export function retireOlderSlices(q: SliceQueue, ticket: SliceTicket, at: string): string[] {
  const { base, slice } = sliceOf(ticket)
  const older = siblings(q, ticket).filter(e => sliceOf(e).slice < slice)
  const losers = older.filter(e => RETIRABLE.has(e.state))
  const lines = retire(losers, ticket.branch, at)
  const retired = new Set(losers.map(e => e.branch))
  const waitsOn = (s: number) => s < slice
  return [
    ...lines,
    ...repointHolds(q, {
      winner: ticket.branch,
      targets: sliceTargets(q, base, waitsOn),
      retired,
      carry: true,
      tag: 'RESLICE',
    }),
  ]
}

/**
 * A slice just settled (landed or failed): a landed slice retires its queued / failed siblings; a failed slice
 * retires itself when a newer sibling is live or a sibling landed after it was enqueued.
 */
export function retireSettledSlices(q: SliceQueue, ticket: SliceTicket, at: string): string[] {
  const { base, slice } = sliceOf(ticket)
  const others = siblings(q, ticket)
  if (ticket.state === 'landed') {
    const losers = others.filter(e => RETIRABLE.has(e.state))
    const lines = retire(losers, ticket.branch, at)
    const retired = new Set(losers.map(e => e.branch))
    return [
      ...lines,
      ...repointHolds(q, {
        winner: ticket.branch,
        targets: sliceTargets(q, base, () => true),
        retired,
        carry: false,
        tag: 'RESLICE',
      }),
    ]
  }
  if (ticket.state !== 'failed') return []
  const enqueued = Date.parse(ticket.enqueuedAt ?? '')
  const winner =
    others.find(e => e.state === 'landed' && Date.parse(e.updatedAt ?? '') >= enqueued) ??
    others
      .filter(e => sliceOf(e).slice > slice && e.state !== 'superseded')
      .sort((a, b) => sliceOf(b).slice - sliceOf(a).slice)[0]
  if (!winner) return []
  const lines = retire([ticket], winner.branch, at)
  const retired = new Set([ticket.branch])
  const carry = winner.state !== 'landed'
  return [
    ...lines,
    ...repointHolds(q, {
      winner: winner.branch,
      targets: sliceTargets(q, base, s => s === slice),
      retired,
      carry,
      tag: 'RESLICE',
    }),
  ]
}

/** The ticket fields same-SHA dedup reads (merge-train-queue entries). */
export interface ShaTicket extends SliceTicket {
  sha?: string
  landedSha?: string | null
  preflightVerified?: boolean
  opusReviewSha?: string | null
  lease?: unknown
  priority?: unknown
}

/** Attested facts a same-SHA successor inherits (the facts the same-head enqueue path already merges). */
export interface ShaDonorFacts {
  readonly preflightVerified: boolean
  readonly opusReviewSha: string | null
  readonly lease: unknown
  readonly priority: TicketPriority | null
}

/** The successor ticket fields `supersedeSameSha` adds inherited facts to (only ever ADDS, never erases). */
export interface ShaSuccessorFields {
  preflightVerified: boolean
  opusReviewSha: string | null
  lease: unknown
}

/**
 * Same-SHA dedup verdict for enqueueing `sha` under `branch` (`cur`: that branch's own ticket):
 *   - `refused`: another branch's ticket at `sha` is in flight (its gate is running) or landed (already on main);
 *     `ticket` is the enqueue result's refusal (`enqueued: false`, `refused: same_sha_<state> <branch>`); or another
 *     branch's landing of `sha` was reverted (`sameSha: null`: a refusal of the work, no other ticket carries it);
 *   - `admit`: `losers` (other branches' queued / failed tickets at `sha`) retire in favour of `branch`
 *     (`supersedeSameSha`) and `facts` carries their attestations over; none when `cur` is already at `sha`
 *     (the same-head path) or no other ticket carries it.
 */
/** Another branch's ticket carrying the enqueued SHA in flight or already landed. */
export interface SameShaHolder {
  readonly state: 'landed' | 'in_flight'
  readonly holder: string
}

export type SameShaVerdict =
  | {
      readonly kind: 'refused'
      readonly line: string
      readonly ticket: {
        readonly enqueued: false
        readonly refused: string
        /** The other branch's ticket that already carries this SHA (merge-train-enqueue-refusal.mts reads it), if any. */
        readonly sameSha: SameShaHolder | null
      }
    }
  | {
      readonly kind: 'admit'
      readonly branch: string
      readonly sha: string
      readonly losers: readonly ShaTicket[]
      readonly facts: ShaDonorFacts
    }

const NO_FACTS: ShaDonorFacts = Object.freeze({
  preflightVerified: false,
  opusReviewSha: null,
  lease: null,
  priority: null,
})
const rank = (p: TicketPriority) => TICKET_PRIORITIES.indexOf(p)
/** The higher of two priorities (critical > high > normal > low); null = no floor. */
export function higherPriority(a: TicketPriority, floor: TicketPriority | null): TicketPriority {
  return floor !== null && rank(floor) < rank(a) ? floor : a
}

export function sameShaVerdict(
  q: { entries: ShaTicket[] },
  { branch, sha, cur }: { branch: string; sha: string; cur: ShaTicket | undefined },
): SameShaVerdict {
  const admit = (losers: readonly ShaTicket[], facts: ShaDonorFacts): SameShaVerdict => ({
    kind: 'admit',
    branch,
    sha,
    losers,
    facts,
  })
  if (cur?.sha === sha) return admit([], NO_FACTS)
  const others = q.entries.filter(e => e.branch !== branch && e.sha === sha)
  for (const state of ['landed', 'in_flight'] as const) {
    const hit = others.find(e => e.state === state)
    if (hit)
      return {
        kind: 'refused',
        line: `SAME_SHA_REFUSED old=${hit.branch} new=${branch} sha=${sha.slice(0, 12)} state=${state}`,
        ticket: {
          enqueued: false,
          refused: `same_sha_${state} ${hit.branch}`,
          sameSha: { state, holder: hit.branch },
        },
      }
  }
  for (const e of others) {
    const landed = revertedLandingOf(e)
    if (landed === null) continue
    const refused = revertedHeadAdvice(e.branch, landed)
    return {
      kind: 'refused',
      line:
        `SAME_SHA_REFUSED old=${e.branch} new=${branch} sha=${sha.slice(0, 12)} state=${e.state} ` +
        `reason="${refused}"`,
      ticket: { enqueued: false, refused, sameSha: null },
    }
  }
  const losers = others.filter(e => RETIRABLE.has(e.state))
  if (!losers.length) return admit([], NO_FACTS)
  const priorities = losers.map(e => entryPriority(e))
  return admit(losers, {
    preflightVerified: losers.some(e => e.preflightVerified === true),
    opusReviewSha: losers.find(e => e.opusReviewSha)?.opusReviewSha ?? null,
    lease: losers.find(e => e.lease)?.lease ?? null,
    priority: priorities.reduce(higherPriority, priorities[0]),
  })
}

/**
 * Apply an `admit` verdict: add the losers' attested facts to the successor's `fields`, retire the losers as
 * `superseded by <branch>` (the retired-slice record shape) and re-point / carry their holds to `branch`.
 */
export function supersedeSameSha(
  q: SliceQueue,
  verdict: Extract<SameShaVerdict, { kind: 'admit' }>,
  fields: ShaSuccessorFields,
  at: string,
): string[] {
  const { branch, sha, losers, facts } = verdict
  if (!losers.length) return []
  fields.preflightVerified ||= facts.preflightVerified
  fields.opusReviewSha ||= facts.opusReviewSha
  fields.lease ??= facts.lease
  retire(losers, branch, at)
  const retired = new Set(losers.map(e => e.branch))
  return [
    ...losers.map(e => `SAME_SHA_SUPERSEDED old=${e.branch} new=${branch} sha=${sha.slice(0, 12)}`),
    ...repointHolds(q, {
      winner: branch,
      targets: b => retired.has(b),
      retired,
      carry: true,
      tag: 'SAME_SHA',
    }),
  ]
}
