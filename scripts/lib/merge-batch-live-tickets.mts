/**
 * merge-batch's pre-publish ticket re-read (split out of the 800-line merge-batch.mjs): which members of a gated tip
 * may no longer publish because the merge-train queue changed while they gated. In every view an operator hold on the
 * branch stops it, unless the hold sweep would drop that hold (merge-train-hold-sweep.mts `landingHold`). Then, per
 * caller, one of two queue views:
 *   - `claims` (`--train-queue <file>`: a rolling-train cycle, red fix-forward): the member's ticket must still be
 *     claimed (`in_flight`) at its pinned SHA (merge-train-operator.mts `liveClaimBranches`); an operator drop or a
 *     superseding enqueue mid-gate unclaims it.
 *   - `admission` (`--admission-queue <file>`: the operator fast lane, whose ticket stays `queued` or does not exist):
 *     the same ticket check the fast lane runs before spawning (`ticketAdmission`), re-run after the gate, so a drop
 *     issued during the gate never lands (an open ticket must still name the pinned SHA).
 * Either way a ticket another process is landing right now (merge-train-landing-note.mts) is not published here too.
 *   - `none`: direct CLI runs naming no queue (red-revert's unticketed revert branch, manual runs).
 */
import { assertNever } from './merge-infra-verdict.mts'
import { landedByAnother } from './merge-train-landing-note.mts'
import { type HoldFacts, landingHold } from './merge-train-hold-sweep.mts'
import { heldLine, liveClaimBranches, ticketAdmission } from './merge-train-operator.mts'
import type { TrainQueue } from './merge-train-queue-store.mts'

type QueueView = { readonly kind: 'claims' | 'admission'; readonly file: string }
type PublishLiveness = { readonly kind: 'none' } | QueueView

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

/** Why `name` may not publish at `pin` under the fast lane's admission check, or null when it may. */
function admissionBlock(q: TrainQueue, name: string, pin: string | undefined): string | null {
  const a = ticketAdmission(q, name)
  switch (a.kind) {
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
 * Members (by name) that may no longer publish by the queue `q`, each with the reason; empty: all still live. Read under
 * the queue lock that notes the landing (merge-train-noted-landing.mts `beginLanding`).
 */
export function unpublishableTickets(
  kind: QueueView['kind'],
  pins: Readonly<Record<string, string>>,
  names: readonly string[],
  q: TrainQueue,
  holdFacts: HoldFacts,
): Map<string, string> {
  const live = liveClaimBranches(q, pins)
  const blocked = (n: string): string | null => {
    if (q.entries.some(e => e.branch === n && landedByAnother(e)))
      return 'another process is landing its ticket'
    const hold = landingHold(q, n, holdFacts)
    if (hold) return `operator hold issued (${heldLine(hold)})`
    switch (kind) {
      case 'claims':
        return live.has(n) ? null : 'ticket no longer claimed: dropped or superseded'
      case 'admission':
        return admissionBlock(q, n, pins[n])
      default:
        return assertNever(kind)
    }
  }
  const out = new Map<string, string>()
  for (const n of names) {
    const why = blocked(n)
    if (why !== null) out.set(n, why)
  }
  return out
}
