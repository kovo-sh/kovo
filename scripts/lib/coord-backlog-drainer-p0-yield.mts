/**
 * P0 yield for the coord-backlog drainer (`P0-RECALL-PREEMPT: a`). A p1/p2/p3 backlog row is left open for a later
 * tick (never claimed, never dispatched) while
 *   - its lease overlaps a live P0 stream's lease (a drainer-claimed `p0` row still running or still in the merge
 *     train), so hygiene never collides with a P0 branch between its coding job ending and its landing; or
 *   - it is kernel work and a `critical` merge-train ticket not classified non-kernel has not landed: that ticket's
 *     exact lease is unknown while it merges, so kernel hygiene never contends with it for the kernel files.
 * A live P0 backlog stream holds back only rows whose lease overlaps its own: a disjoint kernel row runs beside it,
 * bounded by the drainer's kernel-stream target (`KOVO_DRAINER_KERNEL_CONCURRENCY`).
 * Queue order only: the >= 50% P0 recall reserve and headroom admission are untouched, and a yield is reported on
 * the drainer's skip channel (`p0_yield: …`).
 */
import type { BacklogItem } from './coord-backlog.mts'
import { entryPriority } from './merge-train-priority.mts'
import { streamKeyOf } from './merge-train-stream-key.mts'

/** A P0 stream that has not landed, by where the drainer observed it. */
export type ActiveP0 =
  | {
      /** A claimed `p0` backlog row whose stream is live (DAG / starting) or holds a live train ticket. */
      readonly source: 'backlog'
      readonly stream: string
      readonly files: readonly string[]
    }
  | {
      /** A queued / in-flight `critical` merge-train ticket (its lease is unknown; `kernel` = not non-kernel). */
      readonly source: 'train'
      readonly stream: string
      readonly kernel: boolean
    }

const LIVE_TICKET = new Set(['queued', 'in_flight'])
const liveTickets = (tickets: readonly object[]) =>
  tickets
    .map(ticket => ticket as Record<string, unknown>)
    .filter(row => LIVE_TICKET.has(String(row.state)))
const ticketStream = (row: Record<string, unknown>) => streamKeyOf(String(row.stream || row.branch))

/** The streams with a queued or in-flight merge-train ticket. */
export const liveTicketStreams = (tickets: readonly object[]): Set<string> =>
  new Set(liveTickets(tickets).map(ticketStream))

/**
 * Live P0 streams from the backlog rows, the raw merge-train tickets, and the streams with a live DAG / starting job.
 * A claimed p0 row with neither a live job nor a live ticket (an abandoned claim) never holds anything back.
 */
export function activeP0Streams(
  backlog: readonly BacklogItem[],
  tickets: readonly object[],
  liveStreams: ReadonlySet<string>,
): ActiveP0[] {
  const ticketed = liveTicketStreams(tickets)
  const rows: ActiveP0[] = backlog
    .filter(item => item.status === 'claimed' && item.priority === 'p0')
    .filter(item => liveStreams.has(item.id) || ticketed.has(item.id))
    .map(item => ({
      source: 'backlog',
      stream: item.id,
      files: item.files,
    }))
  const train: ActiveP0[] = liveTickets(tickets)
    .filter(row => entryPriority(row) === 'critical')
    .map(row => ({
      source: 'train',
      stream: ticketStream(row),
      kernel: row.nonKernel !== true,
    }))
  return [...rows, ...train]
}

/** `p0_yield: …` when `item` must wait for a live P0 stream, else null (p0 rows never yield). */
function p0YieldReason(
  item: BacklogItem,
  active: readonly ActiveP0[],
  lanes: P0YieldLanes,
): string | null {
  if (item.priority === 'p0') return null
  for (const p of active)
    if (p.source === 'backlog' && p.stream !== item.id && lanes.meet(p.files, item.files))
      return `p0_yield: lease overlaps active p0 stream ${p.stream}`
  if (item.allowKernel !== true && !lanes.kernelLease(item.files)) return null
  const kernelP0 = active.find(p => p.source === 'train' && p.kernel)
  return kernelP0 ? `p0_yield: p0 kernel stream ${kernelP0.stream} has not landed` : null
}

/** The drainer's lease-overlap and kernel-lease predicates (coord-backlog-drainer.mts `leasesMeet` / `kernelLease`). */
interface P0YieldLanes {
  readonly meet: (a: readonly string[], b: readonly string[]) => boolean
  readonly kernelLease: (files: readonly string[]) => boolean
}

/** The drainer skip record (`BriefLintSkip` shape) for a row that yields to a live P0 stream, else null. */
export function p0YieldSkip(
  item: BacklogItem,
  active: readonly ActiveP0[],
  lanes: P0YieldLanes,
): { id: string; file: string; reason: string } | null {
  const reason = p0YieldReason(item, active, lanes)
  if (reason === null) return null
  return { id: item.id, file: item.briefPath ?? `<generated ${item.id}.md>`, reason }
}
