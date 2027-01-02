/** What the merge queue says about the ticket of an exclusive claim (kovo-dispatch-queue-claim.mts). Reads only. */
import { isErr, tryResult } from '../../src/server/core/fx/result.ts'
import { type ClaimDeps, Ticket } from './kovo-dispatch-queue-claim.mts'
import { activeHold } from './merge-train-operator.mts'
import { streamKeyOf } from './merge-train-stream-key.mts'

/** A ticket in any other state, also one this version does not know, can still land. */
const SETTLED: ReadonlySet<string> = new Set(['landed', 'failed', 'superseded'])

/** Loaded at the first wait: the queue store imports the dispatcher, which imports the waits. */
export async function claimTickets(
  env: Readonly<Record<string, string | undefined>>,
): Promise<ClaimDeps['ticketOf']> {
  const { queuePath, readQueue } = await import('./merge-train-queue-store.mts')
  return (streams, ours) => {
    const queue = tryResult(
      () => readQueue(queuePath({ ...env })),
      error => error,
    )
    if (isErr(queue)) return Ticket.Unknown
    const [theirs, mine] = [streams, ours].map(all => new Set(all.map(streamKeyOf)))
    const open = queue.value.entries.filter(
      e => theirs!.has(streamKeyOf(e.branch)) && !SETTLED.has(e.state),
    )
    if (open.length === 0) return Ticket.Settled
    const waitsForUs = (branch: string) => {
      const hold = activeHold(queue.value, branch)
      return hold !== null && mine!.has(streamKeyOf(hold.untilLanded))
    }
    return open.every(e => waitsForUs(e.branch)) ? Ticket.AfterOurs : Ticket.MayLand
  }
}
