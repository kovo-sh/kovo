/**
 * Serial start rule for the QA room's tickets. The drainer starts the next fixes of tickets that room filed only while none
 * of its other tickets is in work (claimed, or a live / starting job) or waits to land (a queued or in-flight merge
 * ticket). Rows that are free to start at the same time still start together, as one wave.
 *
 * A P0 and a wrong confirmation never wait here, but while one is in work the room's other rows do. Rows from anyone else
 * neither wait nor hold. Running jobs are never touched: a row that waits stays open, with a `qa_hygiene_in_flight` skip.
 */
import type { BacklogItem } from './coord-backlog.mts'
import { filedByQa, yieldsAsQa } from './coord-backlog-merge-lane.mts'

/**
 * The QA room's tickets in work or waiting to land. A claim counts by itself: it ends when its fix lands, when the drainer
 * reopens or closes the row, or when a person does.
 */
export const qaInFlight = (
  backlog: readonly BacklogItem[],
  liveStreams: ReadonlySet<string>,
  ticketed: ReadonlySet<string>,
): string[] =>
  backlog
    .filter(filedByQa)
    .filter(i => i.status === 'claimed' || liveStreams.has(i.id) || ticketed.has(i.id))
    .map(i => i.id)

/** The drainer skip record (`BriefLintSkip` shape) for a QA row that must wait its turn, else null. */
export function qaSerialSkip(
  item: BacklogItem,
  inFlight: readonly string[],
): { id: string; file: string; reason: string } | null {
  if (!yieldsAsQa(item)) return null
  const earlier = inFlight.filter(id => id !== item.id)
  if (earlier.length === 0) return null
  const reason = `qa_hygiene_in_flight: ${earlier.join(', ')} in work or waiting to land`
  return { id: item.id, file: item.briefPath ?? `<generated ${item.id}.md>`, reason }
}
