/**
 * Merge-train priority lane (pure helpers for scripts/lib/merge-train-queue.mjs).
 *
 * A ticket is `critical` > `high` > `normal` > `low` (default `normal`). `critical` = fix-forwards that repair
 * main; `high` = flagship council cutover streams; `low` = background recall / bug-hunt streams. The next batch
 * is the oldest ready tickets of the highest ready lane, up to the same `max` cap for every lane (a lone critical
 * is still a solo batch and never coalesce-waits), so a burst of independent fixes lands in one gate cycle.
 * Starvation guard: when tickets ranked below the previous claimed batch's lane are ready, the next batch is the
 * lane of the OLDEST such ticket, so every lower lane gets a turn after at most one batch per higher lane.
 *
 * Fleet lanes (FLEET-PRIORITY-LANES): `p0|p1|p2|p3` (any case) alias `critical|high|normal|low` everywhere a priority
 * is accepted (kovo-dispatch `--priority` / `--merge-priority`, DAG `priority` / `mergePriority`, the queue CLI,
 * run-batch job `priority`). Age boost: a ticket/job that has waited `KOVO_PRIORITY_AGE_BOOST_SEC` (default 20m;
 * 0 = off) climbs one lane per elapsed interval, never above P0, so P2/P3 work cannot starve behind a P0/P1 flood.
 */

export const TICKET_PRIORITIES = Object.freeze(['critical', 'high', 'normal', 'low'] as const)
export type TicketPriority = (typeof TICKET_PRIORITIES)[number]

function isTicketPriority(v: unknown): v is TicketPriority {
  return (TICKET_PRIORITIES as readonly unknown[]).includes(v)
}

/** 0 = most urgent (`critical`). */
function rank(p: TicketPriority): number {
  return TICKET_PRIORITIES.indexOf(p)
}

/** `p0..p3` fleet aliases, index-aligned with TICKET_PRIORITIES (`p0` = `critical`). */
export const PRIORITY_ALIASES = Object.freeze(['p0', 'p1', 'p2', 'p3'] as const)

/**
 * Canonical lane for a case-insensitive lane name or `p0..p3` alias; any other value is returned unchanged so the
 * caller's own validator reports the operator's original input.
 */
export function normalizeTicketPriority(raw: unknown): unknown {
  if (typeof raw !== 'string') return raw
  const key = raw.trim().toLowerCase()
  const alias = (PRIORITY_ALIASES as readonly string[]).indexOf(key)
  if (alias >= 0) return TICKET_PRIORITIES[alias]
  return isTicketPriority(key) ? key : raw
}

/** Requested priority: `undefined`/`null` -> `null` (keep the previous one); anything else must be legal. */
export function parseTicketPriority(raw: unknown): TicketPriority | null {
  if (raw === undefined || raw === null) return null
  const p = normalizeTicketPriority(raw)
  if (isTicketPriority(p)) return p
  throw new Error(
    `merge-train priority must be one of ${TICKET_PRIORITIES.join('|')} (got '${String(raw)}'); aliases ${PRIORITY_ALIASES.join('|')}`,
  )
}

/** Default age-boost interval: one lane per 20 minutes of waiting. */
export const DEFAULT_PRIORITY_AGE_BOOST_MS = 20 * 60_000

/** `KOVO_PRIORITY_AGE_BOOST_SEC` (non-negative integer seconds; 0 disables the boost) in ms. Invalid -> throws. */
export function priorityAgeBoostMs(
  env: Readonly<Record<string, string | undefined>> = process.env,
): number {
  const raw = env.KOVO_PRIORITY_AGE_BOOST_SEC
  if (raw === undefined || raw.trim() === '') return DEFAULT_PRIORITY_AGE_BOOST_MS
  if (!/^\d{1,7}$/.test(raw.trim()))
    throw new Error(`KOVO_PRIORITY_AGE_BOOST_SEC must be a non-negative integer (got '${raw}')`)
  return Number(raw.trim()) * 1000
}

/**
 * Effective rank (0 = P0) of a `priority` that has waited `waitedMs`: one lane up per `boostMs`, never above P0.
 * `boostMs` 0 disables the boost.
 */
export function effectiveRank(priority: TicketPriority, waitedMs: number, boostMs: number): number {
  const base = rank(priority)
  if (!(boostMs > 0) || !(waitedMs > 0)) return base
  return Math.max(0, base - Math.floor(waitedMs / boostMs))
}

/** Lane of `effectiveRank`. */
export function agedPriority(
  priority: TicketPriority,
  waitedMs: number,
  boostMs: number,
): TicketPriority {
  return TICKET_PRIORITIES[effectiveRank(priority, waitedMs, boostMs)]
}

/** Priority stored on a queue entry. Entries persisted before the field existed are `normal`. */
export function entryPriority(entry: { readonly priority?: unknown }): TicketPriority {
  if (!('priority' in entry) || entry.priority === undefined) return 'normal'
  if (isTicketPriority(entry.priority)) return entry.priority
  throw new Error(`merge-train queue entry has an illegal priority '${String(entry.priority)}'`)
}

export interface LaneSelection<T> {
  readonly lane: TicketPriority
  readonly picked: readonly T[]
}

/** Age-boost inputs for a queue claim: `boostMs` (0 = off) and the queue's logical clock `nowMs`. */
export interface LaneAging {
  readonly boostMs: number
  readonly nowMs: number
}

type QueuedTicket = { readonly priority?: unknown; readonly enqueuedAt?: unknown }

/**
 * Queue logical clock: the newest `enqueuedAt` of any entry (ms; NaN when none parses). A ticket can only starve
 * while NEWER tickets keep arriving and landing ahead of it, so its wait measured against the newest arrival is
 * its starvation age; an idle queue drains through the lane rotation without needing a boost.
 */
export function queueClockMs(entries: readonly QueuedTicket[]): number {
  return entries.reduce((m, e) => {
    const t = Date.parse(String(e.enqueuedAt ?? ''))
    return Number.isFinite(t) && !(t <= m) ? t : m
  }, Number.NaN)
}

/** Effective (age-boosted) lane of a queued ticket under `aging`. */
export function ticketLane(e: QueuedTicket, aging: LaneAging): TicketPriority {
  const at = Date.parse(String(e.enqueuedAt ?? ''))
  const waited = Number.isFinite(at) && Number.isFinite(aging.nowMs) ? aging.nowMs - at : 0
  return agedPriority(entryPriority(e), waited, aging.boostMs)
}

/**
 * Choose the next batch from `ready` (already ordered oldest first) by effective (age-boosted) lane. `lastLane` is
 * the lane of the previous claimed batch (`null` when none was recorded).
 */
export function selectPriorityBatch<T extends QueuedTicket>(
  ready: readonly T[],
  lastLane: TicketPriority | null,
  max: number,
  aging: LaneAging,
): LaneSelection<T> {
  if (ready.length === 0) return { lane: 'normal', picked: [] }
  const laneOf = (e: T) => ticketLane(e, aging)
  // A ticket enqueued as critical (its OWN priority, not age-boosted) always takes the next batch: the anti-starvation
  // rotation must not hand a true P0's turn to a lower lane. Boosted tickets still fill the batch's spare slots.
  const trueP0 = ready.some(e => entryPriority(e) === 'critical')
  const starved =
    lastLane === null || trueP0 ? undefined : ready.find(e => rank(laneOf(e)) > rank(lastLane))
  const lane: TicketPriority = starved
    ? laneOf(starved)
    : ready.map(laneOf).reduce((a, b) => (rank(b) < rank(a) ? b : a))
  // Within the chosen lane, tickets whose OWN priority is that lane go first (stable: oldest first): an age-boosted
  // backlog (e.g. after a red lock) must not crowd a true P0 out of its own lane.
  const inLane = ready.filter(e => laneOf(e) === lane)
  const own = inLane.filter(e => entryPriority(e) === lane)
  const boosted = inLane.filter(e => entryPriority(e) !== lane)
  return { lane, picked: [...own, ...boosted].slice(0, max) }
}

/** Previous lane recorded on the queue file (absent on queues written before the priority lane). */
export function queueLastLane(q: { readonly lastLane?: unknown }): TicketPriority | null {
  if (q.lastLane === undefined || q.lastLane === null) return null
  if (isTicketPriority(q.lastLane)) return q.lastLane
  throw new Error(`merge-train queue has an illegal lastLane '${String(q.lastLane)}'`)
}

/** ` priority=<lane>` log/status tag (empty for normal tickets). */
export function priorityTag(entry: { readonly priority?: unknown }): string {
  const p = entryPriority(entry)
  return p === 'normal' ? '' : ` priority=${p}`
}

/** One `status` line per ticket: `<branch> state=<s> sha=<12>[ priority=<lane>]`. */
export function formatStatusLines(
  entries: readonly {
    readonly branch: string
    readonly sha: string
    readonly state: string
    readonly priority?: unknown
  }[],
): string {
  return entries
    .map(e => `${e.branch} state=${e.state} sha=${e.sha.slice(0, 12)}${priorityTag(e)}\n`)
    .join('')
}
