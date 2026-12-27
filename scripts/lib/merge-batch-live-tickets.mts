/**
 * merge-batch's pre-publish ticket re-read (split out of the 800-line merge-batch.mjs): which members of a gated tip
 * may no longer publish because the merge-train queue changed while they gated. Two queue views, one per caller:
 *   - `claims` (`--train-queue <file>`: a rolling-train cycle, red fix-forward): the member's ticket must still be
 *     claimed (`in_flight`) at its pinned SHA (merge-train-operator.mts `liveClaimBranches`); an operator drop or a
 *     superseding enqueue mid-gate unclaims it.
 *   - `admission` (`--admission-queue <file>`: the operator fast lane, whose ticket stays `queued` or does not exist):
 *     the same `branchAdmission` check the fast lane runs before spawning, re-run after the gate, so a hold or drop
 *     issued during the gate never lands (an open ticket must still name the pinned SHA).
 *   - `none`: direct CLI runs naming no queue (red-revert's unticketed revert branch, manual runs).
 */
import { assertNever } from './merge-infra-verdict.mts'
import {
  type AdmissionTicket,
  type OperatorHold,
  branchAdmission,
  heldLine,
  liveClaimBranches,
} from './merge-train-operator.mts'

export type PublishLiveness =
  | { readonly kind: 'none' }
  | { readonly kind: 'claims'; readonly file: string }
  | { readonly kind: 'admission'; readonly file: string }

/** The queue view `merge-batch` re-reads before a publish (the CLI rejects naming both files). */
export function publishLiveness(o: {
  readonly trainQueueFile?: string | null
  readonly admissionQueueFile?: string | null
}): PublishLiveness {
  if (o.trainQueueFile && o.admissionQueueFile)
    throw new Error('merge-batch: --train-queue and --admission-queue are mutually exclusive')
  if (o.trainQueueFile) return { kind: 'claims', file: o.trainQueueFile }
  if (o.admissionQueueFile) return { kind: 'admission', file: o.admissionQueueFile }
  return { kind: 'none' }
}

interface QueueDoc {
  readonly entries: ReadonlyArray<AdmissionTicket>
  readonly holds?: readonly OperatorHold[]
}
/** merge-train-queue-store.mts `withQueue`: `fn` over the queue document under the queue flock. */
export type WithQueue = <T>(file: string, fn: (q: QueueDoc) => T) => T

/** Why `name` may not publish at `pin` under the fast lane's admission check, or null when it may. */
function admissionBlock(q: QueueDoc, name: string, pin: string | undefined): string | null {
  const a = branchAdmission(q, name)
  switch (a.kind) {
    case 'held':
      return `operator hold issued (${heldLine(a.hold)})`
    case 'dropped':
      return `ticket dropped (${a.status})`
    case 'open':
      return pin === undefined || a.sha === pin ? null : `ticket re-headed to ${a.sha.slice(0, 8)}`
    case 'no_ticket':
      return null
    default:
      return assertNever(a)
  }
}

/**
 * Members (by name) that may no longer publish, each with the reason; empty: all still live. Throws when the queue
 * re-read faults (the caller fails closed: nothing lands).
 */
export function unpublishableTickets(
  liveness: PublishLiveness,
  pins: Readonly<Record<string, string>>,
  names: readonly string[],
  withQueue: WithQueue,
): Map<string, string> {
  switch (liveness.kind) {
    case 'none':
      return new Map()
    case 'claims': {
      const live = withQueue(liveness.file, q => liveClaimBranches(q, pins))
      return new Map(
        names
          .filter(n => !live.has(n))
          .map(n => [n, 'ticket no longer claimed: dropped or superseded']),
      )
    }
    case 'admission':
      return withQueue(liveness.file, q => {
        const out = new Map<string, string>()
        for (const n of names) {
          const why = admissionBlock(q, n, pins[n])
          if (why !== null) out.set(n, why)
        }
        return out
      })
    default:
      return assertNever(liveness)
  }
}
