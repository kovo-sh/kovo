/**
 * Merge-train priority lane (pure helpers for scripts/lib/merge-train-queue.mjs).
 *
 * A ticket is `critical` > `high` > `normal` > `low` (default `normal`). `critical` = fix-forwards that repair
 * main; `high` = flagship council cutover streams; `low` = background recall / bug-hunt streams. The next batch
 * is the oldest ready tickets of the highest ready lane, up to the same `max` cap for every lane (a lone critical
 * is still a solo batch and never coalesce-waits), so a burst of independent fixes lands in one gate cycle.
 * Starvation guard: when tickets ranked below the previous claimed batch's lane are ready, the next batch is the
 * lane of the OLDEST such ticket, so every lower lane gets a turn after at most one batch per higher lane.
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

/** Requested priority: `undefined`/`null` -> `null` (keep the previous one); anything else must be legal. */
export function parseTicketPriority(raw: unknown): TicketPriority | null {
  if (raw === undefined || raw === null) return null
  if (isTicketPriority(raw)) return raw
  throw new Error(
    `merge-train priority must be one of ${TICKET_PRIORITIES.join('|')} (got '${String(raw)}')`,
  )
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

/**
 * Choose the next batch from `ready` (already ordered oldest first). `lastLane` is the lane of the previous
 * claimed batch (`null` when none was recorded).
 */
export function selectPriorityBatch<T extends { readonly priority?: unknown }>(
  ready: readonly T[],
  lastLane: TicketPriority | null,
  max: number,
): LaneSelection<T> {
  if (ready.length === 0) return { lane: 'normal', picked: [] }
  const starved =
    lastLane === null ? undefined : ready.find(e => rank(entryPriority(e)) > rank(lastLane))
  const lane: TicketPriority = starved
    ? entryPriority(starved)
    : ready.map(entryPriority).reduce((a, b) => (rank(b) < rank(a) ? b : a))
  return { lane, picked: ready.filter(e => entryPriority(e) === lane).slice(0, max) }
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
