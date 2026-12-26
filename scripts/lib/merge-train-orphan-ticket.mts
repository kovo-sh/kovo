/**
 * Ticket-content admission for one orphan repair (merge-train-orphan-sweep.mts): the facts a repair dispatch is built
 * from that depend only on the recorded ticket — its kovo-dispatch stream, its replayable landing lease and its
 * merge-train lane. A ticket that fails here fails identically on every sweep (no retry can fix it), so the sweep
 * spends the branch's repair budget on it and surfaces it once as ORPHAN_REPAIR_EXHAUSTED instead of retrying.
 * Transient I/O faults (brief / manifest write, spawn) are not decided here: they stay retryable.
 */
import { isAutofixOwnedLeasePath } from './dispatch-lease-rules.mts'
import { dispatchStreamOf } from './merge-train-stream-key.mts'
import {
  entryPriority,
  keptOperatorReason,
  type CriticalReason,
  type TicketPriority,
} from './merge-train-priority.mts'
import type { QueueEntry, TicketLease } from './merge-train-orphan-sweep.mts'
import type { DerivedLeaseSource, LeaseSource } from './merge-train-lease-source.mts'

export type TicketLeaseRead =
  | { readonly kind: 'lease'; readonly lease: TicketLease | null }
  | { readonly kind: 'invalid'; readonly reason: string }

/**
 * The ticket's recorded lease as a replayable DAG lease: entries naming an autofix-owned file (dispatch-lease-rules.mts
 * `isAutofixOwnedLeasePath`: the merge-regenerated manifests + the timings seed) are dropped, because kovo-dispatch
 * refuses a DAG lease naming one (`autofixOwnedLeaseRefusal`) and the train regenerates them without a lease. A
 * malformed record, or one holding only such entries, is `invalid` (never run unleased). Absent / null = unleased.
 */
export function recordedLease(entry: Pick<QueueEntry, 'lease'>): TicketLeaseRead {
  return replayableLease(entry.lease)
}

function replayableLease(l: TicketLease | null | undefined): TicketLeaseRead {
  if (l === null || l === undefined) return { kind: 'lease', lease: null }
  const globsOk =
    Array.isArray(l?.globs) && l.globs.length > 0 && l.globs.every(g => typeof g === 'string' && g)
  if (!globsOk || typeof l?.allowLedgers !== 'boolean')
    return { kind: 'invalid', reason: `malformed ticket lease ${JSON.stringify(l)}` }
  const globs = l.globs.filter(g => !isAutofixOwnedLeasePath(g))
  if (!globs.length) {
    const reason = `ticket lease ${JSON.stringify(l.globs)} names only train-regenerated files`
    return { kind: 'invalid', reason }
  }
  return { kind: 'lease', lease: { globs, allowLedgers: l.allowLedgers } }
}

export type OrphanTicket =
  | {
      readonly kind: 'dispatchable'
      readonly stream: string
      /** The owner's recorded lease, or the sweep's derived repair scope (typed: never stored as `lease`). */
      readonly lease: LeaseSource | null
      readonly mergePriority: TicketPriority
      /** The operator reason that admitted a `critical` ticket: the repaired head re-enters that lane with it. */
      readonly criticalReason: CriticalReason | null
    }
  | { readonly kind: 'unpreparable'; readonly reason: string }

/**
 * A ticket kovo-dispatch would reject (or repair on another branch) is `unpreparable`, never a doomed spawn. `derived`
 * (merge-train-orphan-derived-lease.mts) is an unleased ticket's repair scope; null = the ticket's recorded lease.
 */
export function orphanTicket(entry: QueueEntry, derived: DerivedLeaseSource | null): OrphanTicket {
  const target = dispatchStreamOf(entry)
  if (!target.ok) return { kind: 'unpreparable', reason: `undispatchable orphan: ${target.reason}` }
  const read = replayableLease(derived ?? entry.lease)
  if (read.kind === 'invalid') return { kind: 'unpreparable', reason: read.reason }
  const lease: LeaseSource | null =
    read.lease === null
      ? null
      : derived
        ? { ...derived, ...read.lease }
        : { kind: 'owner', ...read.lease }
  let mergePriority: TicketPriority
  try {
    mergePriority = entryPriority(entry)
  } catch (err) {
    return { kind: 'unpreparable', reason: err instanceof Error ? err.message : String(err) }
  }
  const criticalReason = keptOperatorReason(entry)
  return { kind: 'dispatchable', stream: target.stream, lease, mergePriority, criticalReason }
}
