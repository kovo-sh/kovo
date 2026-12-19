/**
 * Orphan sweep: a failed ticket whose stream was already rebuilt is not repaired (merge-train-orphan-sweep.mts).
 *
 * A rebuild of stream `<base>` (or `<base>-rN` / `<base>-nrN`) is `<base>-rM` / `<base>-nrM` with M > N (an unsuffixed
 * stream is generation 0). The rebuild is live when a live `kovo-dispatch` declares its stream, or the train holds a
 * queued, in-flight or landed ticket for it: the rebuild owns the change, so repairing the older ticket only spends a
 * dispatch on superseded work. A skip is ledgered on the ticket (`orphanRepairRebuildSkip`, keyed by sha + rebuild
 * stream) so `ORPHAN_REPAIR_SKIPPED reason=rebuild_live` prints once per ticket, never once per sweep tick.
 */
import type { LiveDispatchOwners } from './merge-train-dispatch-owners.mts'
import { streamKeyOf } from './merge-train-stream-key.mts'

/** The skip already reported for a ticket (merge-train-orphan-sweep `QueueEntry.orphanRepairRebuildSkip`). */
export interface RebuildSkip {
  readonly sha: string
  readonly rebuild: string
}
interface RebuildTicket {
  readonly branch: string
  readonly sha: string
  readonly stream: string
  readonly state: string
  orphanRepairRebuildSkip?: RebuildSkip
}

const GENERATION_RE = /^(.+?)(?:-n?r(\d+))?$/
const LIVE_TICKET_STATES: ReadonlySet<string> = new Set(['queued', 'in_flight', 'landed'])

/** `<base>` and rebuild generation of a stream key (unsuffixed = 0). */
function generationOf(stream: string): { readonly base: string; readonly n: number } {
  const m = GENERATION_RE.exec(stream)
  return m ? { base: m[1], n: m[2] === undefined ? 0 : Number(m[2]) } : { base: stream, n: 0 }
}

const newerRebuild = (of: string, candidate: string): boolean => {
  const a = generationOf(of)
  const b = generationOf(candidate)
  return candidate !== of && a.base === b.base && b.n > a.n
}

/**
 * The newest live rebuild stream of `ticket.stream` (a declaring live dispatcher, or a queued / in-flight / landed
 * ticket), or null. A dispatcher with an unreadable job list names no stream here: it never suppresses a repair.
 */
export function liveRebuildOf(
  ticket: { readonly stream: string },
  facts: { readonly live: LiveDispatchOwners; readonly entries: readonly RebuildTicket[] },
): string | null {
  const declared = facts.live.owners.flatMap(o => [...(o.streams ?? [])])
  const queued = facts.entries
    .filter(e => LIVE_TICKET_STATES.has(e.state))
    .map(e => streamKeyOf(e.stream || e.branch))
  const rebuilds = [...declared, ...queued].filter(s => newerRebuild(ticket.stream, s))
  if (rebuilds.length === 0) return null
  return rebuilds.reduce((a, b) => (generationOf(b).n > generationOf(a).n ? b : a))
}

/**
 * Ledger the skip on the ticket under the queue lock; true when it is new for this (sha, rebuild), i.e. the caller
 * prints ORPHAN_REPAIR_SKIPPED now.
 */
export function settleRebuildSkip<Q extends { entries: RebuildTicket[] }>(
  file: string,
  ticket: { readonly branch: string; readonly sha: string },
  rebuild: string,
  withQueue: <T>(file: string, mutate: (q: Q) => T) => T,
): boolean {
  return withQueue(file, q => {
    const e = q.entries.find(x => x.branch === ticket.branch)
    if (!e || e.sha !== ticket.sha) return false
    const prior = e.orphanRepairRebuildSkip
    if (prior?.sha === e.sha && prior.rebuild === rebuild) return false
    e.orphanRepairRebuildSkip = { sha: e.sha, rebuild }
    return true
  })
}
