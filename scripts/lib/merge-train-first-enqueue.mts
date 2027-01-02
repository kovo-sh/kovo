/**
 * First-enqueue-to-land (feat-first-enqueue-to-land): a branch's time from its FIRST enqueue to landing, across every
 * re-queue. A re-enqueue replaces the branch's one ticket (merge-train-queue-store.mts `enqueueBranch`, the one enqueue
 * path) and resets its `enqueuedAt`, so time lost to failed gates, flakes, conflicts, pre-enqueue refusals and repairs
 * used to vanish. The ticket now carries:
 *
 *   firstEnqueuedAt  the earliest enqueue of the branch since its last landing (a landed ticket starts fresh)
 *   requeues         one row per re-enqueue of a not-landed ticket: `{ sha, at, prevSha, prevState, prevStatus, cause,
 *                    prevClaimedAt, prevSettledAt }` (the two stamps place the replaced attempt's claim and verdict)
 *   checkAskedAt     when the pre-enqueue check behind `firstEnqueuedAt` was asked for, before any wait for a machine
 *                    (null = that enqueue ran no check); a requeue row carries the same fact of its own enqueue
 *   refusedHead      the last head refused at the pre-enqueue check while this ticket was live (`{ sha, at }` | null)
 *
 * Readers (merge-train-critpath.mts "first enqueue to land", merge-queue-daemon.mjs `--status` `first_e2l_24h`) split
 * each landed branch's first-e2l into attempts: attempt i runs from its enqueue (firstEnqueuedAt, then each row's
 * `at`) to the next enqueue or the landing, and splits into queued (enqueue -> claim), gating (claim -> verdict) and
 * failed_wait (verdict -> next head). Old tickets without `firstEnqueuedAt` count from `enqueuedAt` and are counted
 * as `legacy`; a landed ticket with unparseable or out-of-order stamps is excluded and counted, never guessed.
 * The settle stamp is the ticket's `updatedAt` while it is `failed` / `superseded`.
 *
 * Claim order: `queueAgeStart` reads the same rows for the time a ticket's place and age boost count from, so a
 * conflict repair or a train-side release keeps the branch's place in the queue and its own failure does not. The place
 * counts from `checkAskedAt` where it is known, so a check that waited long for a machine costs no place. The landing
 * time numbers above never read it: they count from the enqueue.
 */

/** Why a not-landed ticket was enqueued again, read off the previous ticket and the new enqueue request. */
export type RequeueCause =
  | { readonly kind: 'gate_failure' }
  | { readonly kind: 'flake' }
  | { readonly kind: 'conflict' }
  | { readonly kind: 'pre_enqueue_refusal'; readonly refusedSha: string }
  | { readonly kind: 'repair' }
  | { readonly kind: 'operator' }
  /** A new head replaced a ticket still queued / in flight: no verdict on the old head yet. */
  | { readonly kind: 'new_head' }
  /** Same head re-queued at settle (`settleRequeue`): a RETRY_STATUSES verdict (conflict deferral, base moved, a
   *  binary split's unresolved member, ...), a neutral verdict (red main, dry run), a refunded infra fault, a
   *  consumer's released claims, or a dead claim reclaimed. */
  | { readonly kind: 'retry' }
  | { readonly kind: 'neutral' }
  | { readonly kind: 'infra_retry' }
  | { readonly kind: 'released' }
  | { readonly kind: 'reclaimed' }

export type RequeueCauseKind = RequeueCause['kind']

export interface RequeueRow {
  readonly sha: string
  readonly at: string
  readonly prevSha: string
  readonly prevState: string
  readonly prevStatus: string | null
  readonly cause: RequeueCause
  /** The replaced attempt's claim; null = never claimed. */
  readonly prevClaimedAt: string | null
  /** The claim stamp of the batch whose retest the replaced attempt had joined; absent = it was claimed with its batch. */
  readonly prevJoinedBatch?: string
  /** The replaced attempt's verdict (failed / superseded); null = still live when replaced. */
  readonly prevSettledAt: string | null
  /** When this enqueue's pre-enqueue check was asked for; null / absent (an older row) = not known. */
  readonly checkAskedAt?: string | null
}

export interface RefusedHead {
  readonly sha: string
  readonly at: string
}

/** The previous ticket fields the carry reads (the queue JSON carries more). */
interface PrevTicket {
  readonly sha: string
  readonly state: string
  readonly status?: string | null
  readonly enqueuedAt?: string
  readonly claimedAt?: string | null
  readonly updatedAt?: string
  readonly firstEnqueuedAt?: string
  readonly checkAskedAt?: string | null
  readonly requeues?: readonly RequeueRow[]
  readonly refusedHead?: RefusedHead | null
}

/** The enqueue request: `flake` = the head's one flake re-arm, `repair` = an orphan repair's bound enqueue. */
export interface RequeueRequest {
  readonly sha: string
  readonly at: string
  readonly flake: boolean
  readonly repair: boolean
  /** When the caller asked for the head's pre-enqueue check, as it states it; null = it ran none. */
  readonly checkAskedAt: string | null
}

const CONFLICT_STATUSES: readonly string[] = ['CONFLICT', 'CONFLICT_DEFERRED', 'STATIC_COLLISION']
const SETTLED_STATES: readonly string[] = ['failed', 'superseded']

/** `asked` when it is an ISO stamp as `toISOString` writes it (stamps sort as text) no later than `at`; else null. */
function askedBy(asked: string | null, at: string): string | null {
  const t = Date.parse(asked ?? '')
  return t <= Date.parse(at) && new Date(t).toISOString() === asked ? asked : null
}

function causeOf(prev: PrevTicket, req: RequeueRequest): RequeueCause {
  if (req.flake) return { kind: 'flake' }
  if (req.repair) return { kind: 'repair' }
  if (prev.refusedHead) return { kind: 'pre_enqueue_refusal', refusedSha: prev.refusedHead.sha }
  if (prev.state === 'superseded') return { kind: 'operator' }
  if (CONFLICT_STATUSES.includes(String(prev.status))) return { kind: 'conflict' }
  if (prev.state === 'failed') return { kind: 'gate_failure' }
  return { kind: 'new_head' }
}

/**
 * The first-enqueue facts of a ticket enqueued over `prev`: a fresh branch or a landed ticket starts fresh; any other
 * ticket keeps its earliest enqueue and gains one requeue row. Callers write every field plus `refusedHead: null`.
 */
export function carryFirstEnqueue(
  prev: PrevTicket | undefined,
  req: RequeueRequest,
): {
  readonly firstEnqueuedAt: string
  readonly checkAskedAt: string | null
  readonly requeues: readonly RequeueRow[]
} {
  const checkAskedAt = askedBy(req.checkAskedAt, req.at)
  if (!prev || prev.state === 'landed')
    return { firstEnqueuedAt: req.at, checkAskedAt, requeues: [] }
  const row: RequeueRow = {
    sha: req.sha,
    at: req.at,
    prevSha: prev.sha,
    prevState: prev.state,
    prevStatus: prev.status ?? null,
    cause: causeOf(prev, req),
    prevClaimedAt: typeof prev.claimedAt === 'string' ? prev.claimedAt : null,
    prevSettledAt: SETTLED_STATES.includes(prev.state) ? (prev.updatedAt ?? null) : null,
    checkAskedAt,
  }
  return {
    firstEnqueuedAt: prev.firstEnqueuedAt ?? prev.enqueuedAt ?? req.at, // legacy ticket: its enqueuedAt
    checkAskedAt: prev.checkAskedAt ?? null,
    requeues: [...(prev.requeues ?? []), row],
  }
}

/** The settle-time re-queue causes (the same head goes back to `queued` without a new enqueue). */
export type SettleRequeueKind = 'retry' | 'neutral' | 'infra_retry' | 'released' | 'reclaimed'

/**
 * Re-queue a claimed ticket at its same head (under the queue flock): appends one `requeues` row stamped `at`, so
 * every latest-enqueue reader (merge-train-e2l.mts `latestEnqueueMs`, pressure, critpath) counts the wait from this
 * re-queue, never the earlier claim. The claim moves into the row (`prevClaimedAt`) and `claimedAt` clears, so the
 * attempt split reads claim -> verdict (`at`) for the settled attempt and the next claim for the next one.
 */
export function settleRequeue(
  e: {
    sha?: unknown
    state?: unknown
    claimedAt?: unknown
    joinedBatch?: unknown
    firstEnqueuedAt?: unknown
    enqueuedAt?: unknown
    requeues?: unknown
  },
  kind: SettleRequeueKind,
  status: string | null,
  at: string,
): void {
  const sha = String(e.sha ?? '')
  const row: RequeueRow = {
    sha,
    at,
    prevSha: sha,
    prevState: String(e.state ?? ''),
    prevStatus: status,
    cause: { kind },
    prevClaimedAt: typeof e.claimedAt === 'string' ? e.claimedAt : null,
    ...(typeof e.joinedBatch === 'string' ? { prevJoinedBatch: e.joinedBatch } : {}),
    prevSettledAt: at,
  }
  const prior = Array.isArray(e.requeues) ? (e.requeues as RequeueRow[]) : []
  if (typeof e.firstEnqueuedAt !== 'string' && typeof e.enqueuedAt === 'string')
    e.firstEnqueuedAt = e.enqueuedAt // legacy ticket: its enqueuedAt starts the first attempt
  e.requeues = [...prior, row]
  e.claimedAt = null
}

/** A head refused at the pre-enqueue check while `cur` is live: the next admitted enqueue names it as its cause. */
export function noteRefusedHead(
  cur: { state: string; refusedHead?: RefusedHead | null } | undefined,
  sha: string,
  at: string,
): void {
  if (!cur || cur.state === 'landed' || cur.refusedHead?.sha === sha) return
  cur.refusedHead = { sha, at }
}

/** The persisted ticket fields the queue age reads (queue JSON; a legacy ticket carries `enqueuedAt` only). */
export interface QueueAged {
  readonly enqueuedAt?: unknown
  readonly firstEnqueuedAt?: unknown
  readonly checkAskedAt?: unknown
  readonly requeues?: unknown
}

function assertNever(x: never): never {
  throw new Error(`merge-train requeue row has an unknown cause ${JSON.stringify(x)}`)
}

/** Does this re-queue keep the ticket's earlier age start (not the branch's own failure, new work or an operator)? */
function carriesQueueAge(row: RequeueRow): boolean {
  const { cause } = row
  switch (cause.kind) {
    case 'conflict':
    case 'released':
    case 'reclaimed':
    case 'infra_retry':
    case 'neutral':
    case 'flake':
    case 'retry': // RETRY_STATUSES only (conflict, base moved, ff race): never the branch's own gate failure
      return true
    case 'gate_failure':
    case 'pre_enqueue_refusal':
    case 'operator':
    case 'new_head':
      return false
    case 'repair':
      return CONFLICT_STATUSES.includes(String(row.prevStatus)) // the verdict re-queued over decides
    default:
      return assertNever(cause)
  }
}

/**
 * When a ticket's queue age starts (ISO): the newest re-queue that does not carry the age through (`carriesQueueAge`),
 * else its first enqueue (legacy ticket: `enqueuedAt`), each counted from when its pre-enqueue check was asked for when
 * that is known. Claim order (merge-train-queue.mjs `dequeueReadyBatch`) and the age boost (merge-train-priority.mts
 * `ticketLane`) both read it: one queue order.
 */
export function queueAgeStart(e: QueueAged): string {
  const rows = Array.isArray(e.requeues) ? (e.requeues as readonly RequeueRow[]) : []
  const stops = rows.filter(r => !carriesQueueAge(r))
  return stops.length > 0
    ? restartedAge(stops)
    : String(e.checkAskedAt ?? e.firstEnqueuedAt ?? e.enqueuedAt)
}

/**
 * The age start of the newest of `stops`: when its check was asked for, but never before the branch's last failure was
 * settled. The same head's check from before that failure belongs to the failed attempt: the re-queue itself counts.
 */
function restartedAge(stops: readonly RequeueRow[]): string {
  const row = stops[stops.length - 1]
  const asked = row.checkAskedAt ?? null
  const requeued = String(row.at) // a row without the stamp must not stop the claim of every other ticket
  if (asked === null) return requeued
  const settled = stops.findLast(r => typeof r.prevSettledAt === 'string')?.prevSettledAt ?? null
  if (settled === null || Date.parse(asked) >= Date.parse(settled)) return asked
  return row.sha !== row.prevSha && Date.parse(settled) <= Date.parse(requeued) ? settled : requeued
}

/**
 * The queued head of `e` is enqueued again at `at`, its check asked for at `asked`: the ticket counts from the earlier
 * request. A request that would make the ticket younger, or one that cannot be read, changes nothing.
 */
export function keepEarliestAsk(
  e: QueueAged & { checkAskedAt?: string | null; requeues?: readonly RequeueRow[] },
  asked: string | null,
  at: string,
): void {
  const checkAskedAt = askedBy(asked, at)
  if (checkAskedAt === null) return
  const rows = e.requeues ?? []
  const stop = rows.findLastIndex(r => !carriesQueueAge(r))
  const earlier =
    stop < 0
      ? { checkAskedAt }
      : { requeues: rows.map((r, i) => (i === stop ? { ...r, checkAskedAt } : r)) }
  if (Date.parse(queueAgeStart({ ...e, ...earlier })) < Date.parse(queueAgeStart(e)))
    Object.assign(e, earlier)
}

// ---------------------------------------------------------------------------------------------------------------
// Readers: first-enqueue-to-land over the landed tickets of a window.
// ---------------------------------------------------------------------------------------------------------------

interface Split {
  readonly queuedSec: number
  readonly gatingSec: number
  readonly failedWaitSec: number
}
interface BranchTiming extends Split {
  readonly branch: string
  readonly e2lSec: number
  readonly causes: readonly RequeueCauseKind[]
}
interface Percentiles {
  readonly p50: number
  readonly p90: number
}
export interface FirstE2lStats {
  /** Tickets landed in the window (timed + excluded). */
  readonly landed: number
  readonly excluded: number
  /** Timed tickets without `firstEnqueuedAt` (counted from `enqueuedAt`). */
  readonly legacy: number
  readonly e2l: Percentiles | null
  readonly split: Split & { readonly totalSec: number }
  /** Landed branches with >= 1 re-queue, and the re-queue rows they carried. */
  readonly requeuedBranches: number
  readonly requeues: number
  readonly causes: ReadonlyArray<{ readonly cause: string; readonly n: number }>
  readonly worst: readonly BranchTiming[]
}

const round = (n: number, d = 1) => Number(n.toFixed(d))
const ms = (v: unknown) => (typeof v === 'string' ? Date.parse(v) : Number.NaN)
const optMs = (v: unknown) => (v === null || v === undefined ? null : ms(v))

function quantile(xs: readonly number[], q: number) {
  const s = [...xs].sort((a, b) => a - b)
  return round(s[Math.min(s.length - 1, Math.floor(s.length * q))])
}

/** One attempt's split; null = stamps out of order or unparseable (NaN fails every comparison). */
function attemptSplit(start: number, claim: number | null, settle: number | null, end: number) {
  const gateFrom = claim ?? settle ?? end
  const gateTo = settle ?? end
  if (!(start <= gateFrom && gateFrom <= gateTo && gateTo <= end)) return null
  return { queued: gateFrom - start, gating: gateTo - gateFrom, failedWait: end - gateTo }
}

function branchTiming(e: Record<string, unknown>, land: number): BranchTiming | null {
  const rows = Array.isArray(e.requeues) ? (e.requeues as Record<string, unknown>[]) : []
  const first = ms(e.firstEnqueuedAt ?? e.enqueuedAt)
  const starts = [first, ...rows.map(r => ms(r?.at))]
  let [queued, gating, failedWait] = [0, 0, 0]
  for (let i = 0; i < starts.length; i++) {
    const last = i === rows.length
    const s = last
      ? attemptSplit(starts[i], optMs(e.claimedAt), land, land)
      : attemptSplit(
          starts[i],
          optMs(rows[i].prevClaimedAt),
          optMs(rows[i].prevSettledAt),
          starts[i + 1],
        )
    if (!s) return null
    queued += s.queued
    gating += s.gating
    failedWait += s.failedWait
  }
  return {
    branch: String(e.branch),
    e2lSec: (land - first) / 1000,
    queuedSec: queued / 1000,
    gatingSec: gating / 1000,
    failedWaitSec: failedWait / 1000,
    causes: rows.map(
      r => String((r?.cause as { kind?: unknown } | undefined)?.kind) as RequeueCauseKind,
    ),
  }
}

/** First-enqueue-to-land over the queue `entries` landed (settle `updatedAt`) in [cutoffMs, nowMs]. */
export function firstEnqueueToLand(
  entries: readonly unknown[],
  cutoffMs: number,
  nowMs: number,
): FirstE2lStats {
  const timed: BranchTiming[] = []
  let [landed, excluded, legacy] = [0, 0, 0]
  for (const raw of entries) {
    const e = (raw ?? {}) as Record<string, unknown>
    if (e.state !== 'landed') continue
    const land = ms(e.updatedAt)
    if (Number.isFinite(land) && (land < cutoffMs || land > nowMs)) continue
    landed++
    const t = Number.isFinite(land) ? branchTiming(e, land) : null
    if (!t) {
      excluded++
      continue
    }
    if (typeof e.firstEnqueuedAt !== 'string') legacy++
    timed.push(t)
  }
  const e2ls = timed.map(t => t.e2lSec)
  const sum = (f: (t: BranchTiming) => number) => round(timed.reduce((a, t) => a + f(t), 0))
  const causes = new Map<string, number>()
  for (const t of timed) for (const c of t.causes) causes.set(c, (causes.get(c) ?? 0) + 1)
  return {
    landed,
    excluded,
    legacy,
    e2l: e2ls.length ? { p50: quantile(e2ls, 0.5), p90: quantile(e2ls, 0.9) } : null,
    split: {
      totalSec: sum(t => t.e2lSec),
      queuedSec: sum(t => t.queuedSec),
      gatingSec: sum(t => t.gatingSec),
      failedWaitSec: sum(t => t.failedWaitSec),
    },
    requeuedBranches: timed.filter(t => t.causes.length > 0).length,
    requeues: timed.reduce((a, t) => a + t.causes.length, 0),
    causes: [...causes.entries()]
      .sort((x, y) => y[1] - x[1] || x[0].localeCompare(y[0]))
      .map(([cause, n]) => ({ cause, n })),
    worst: [...timed].sort((a, b) => b.e2lSec - a.e2lSec).slice(0, 5),
  }
}

const pct = (part: number, total: number) => (total > 0 ? `${round((part / total) * 100)}%` : 'na')
const pp = (p: Percentiles | null) => (p ? `p50=${p.p50}s p90=${p.p90}s` : 'p50=na p90=na')

/** The critpath report section "First enqueue to land". */
export function firstE2lLines(s: FirstE2lStats): string[] {
  const sp = s.split
  return [
    `First enqueue to land over ${s.landed} landed branch(es) (${s.excluded} excluded: unparseable or out-of-order ` +
      `stamps; ${s.legacy} legacy: no firstEnqueuedAt, counted from enqueuedAt):`,
    `  ${'first_e2l'.padEnd(16)} ${pp(s.e2l)}`,
    `  ${'queued'.padEnd(16)} ${round(sp.queuedSec)}s (${pct(sp.queuedSec, sp.totalSec)})`,
    `  ${'gating'.padEnd(16)} ${round(sp.gatingSec)}s (${pct(sp.gatingSec, sp.totalSec)})`,
    `  ${'failed_wait'.padEnd(16)} ${round(sp.failedWaitSec)}s (${pct(sp.failedWaitSec, sp.totalSec)})`,
    `  requeued=${s.requeuedBranches} branch(es), ${s.requeues} re-queue(s): ` +
      (s.causes.map(c => `${c.cause}:${c.n}`).join(' ') || 'none'),
    ...s.worst.map(
      w =>
        `  worst ${w.branch} first_e2l=${round(w.e2lSec)}s queued=${round(w.queuedSec)}s ` +
        `gating=${round(w.gatingSec)}s failed_wait=${round(w.failedWaitSec)}s requeues=${w.causes.length}` +
        (w.causes.length ? ` causes=${w.causes.join(',')}` : ''),
    ),
  ]
}

/** `merge-queue-daemon.mjs --status` line: first-enqueue-to-land over the last 24 h. */
export function firstE2lStatusLine(s: FirstE2lStats): string {
  return `  first_e2l_24h ${pp(s.e2l)} requeued=${s.requeuedBranches} landed=${s.landed} excluded=${s.excluded}`
}
