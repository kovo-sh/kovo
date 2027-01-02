/**
 * The merge lane a backlog row's fix asks for. Fixes of tickets the QA room filed land after other rooms' changes, except
 * a P0 and a wrong confirmation; every other row states no lane, so the dispatcher's own default applies.
 */
import type { BacklogItem } from './coord-backlog.mts'
import type { TicketPriority } from './merge-train-priority.mts'

const QA_ROOM = 'qa-bug-hunt-hygiene-ops'

export function mergeLaneFields(
  i: Pick<BacklogItem, 'source' | 'originRooms' | 'priority' | 'defect'>,
): { mergePriority?: TicketPriority } {
  const filedByQa = i.source === QA_ROOM || i.originRooms?.includes(QA_ROOM) === true
  return filedByQa && i.priority !== 'p0' && i.defect !== 'wrong_confirmation'
    ? { mergePriority: 'low' }
    : {}
}
