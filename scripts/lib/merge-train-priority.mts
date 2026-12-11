/**
 * Merge-train priority lane (pure helpers for scripts/lib/merge-train-queue.mjs).
 *
 * A ticket is `critical` or `normal`. When any ready ticket is critical the next batch is the oldest ready
 * criticals up to the same `max` cap as the normal lane (a lone critical is still a solo batch and never
 * coalesce-waits), so a burst of independent fixes lands in one gate cycle. Starvation guard:
 * when the previous claimed batch was critical and normal tickets are ready, the next batch is the normal
 * batch, so criticals and normals round-robin and normals wait at most one critical batch per cycle.
 */

export const TICKET_PRIORITIES = Object.freeze(['critical', 'normal'] as const)
export type TicketPriority = (typeof TICKET_PRIORITIES)[number]

function isTicketPriority(v: unknown): v is TicketPriority {
  return v === 'critical' || v === 'normal'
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
  const critical = ready.filter(e => entryPriority(e) === 'critical')
  const normal = ready.filter(e => entryPriority(e) === 'normal')
  const yieldToNormal = lastLane === 'critical' && normal.length > 0
  if (critical.length > 0 && !yieldToNormal)
    return { lane: 'critical', picked: critical.slice(0, max) }
  return { lane: 'normal', picked: normal.slice(0, max) }
}

/** Previous lane recorded on the queue file (absent on queues written before the priority lane). */
export function queueLastLane(q: { readonly lastLane?: unknown }): TicketPriority | null {
  if (q.lastLane === undefined || q.lastLane === null) return null
  if (isTicketPriority(q.lastLane)) return q.lastLane
  throw new Error(`merge-train queue has an illegal lastLane '${String(q.lastLane)}'`)
}

/** ` priority=critical` log/status tag (empty for normal tickets). */
export function priorityTag(entry: { readonly priority?: unknown }): string {
  return entryPriority(entry) === 'critical' ? ' priority=critical' : ''
}

/** One `status` line per ticket: `<branch> state=<s> sha=<12>[ priority=critical]`. */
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
