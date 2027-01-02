/**
 * The merge lane a backlog row's fix asks for. Fixes of tickets the QA room filed land after other rooms' changes, except
 * a P0 and a wrong confirmation; every other row states no lane, so the dispatcher's own default applies.
 */
import type { BacklogItem } from './coord-backlog.mts'
import type { TicketPriority } from './merge-train-priority.mts'

const QA_ROOM = 'qa-bug-hunt-hygiene-ops'

type Filed = Pick<BacklogItem, 'source' | 'originRooms'>
type Ranked = Filed & Pick<BacklogItem, 'priority' | 'defect'>

export const filedByQa = (i: Filed): boolean =>
  i.source === QA_ROOM || i.originRooms?.includes(QA_ROOM) === true

/** A QA-room row that gives way to other work: neither a P0 nor a wrong confirmation. */
export const yieldsAsQa = (i: Ranked): boolean =>
  filedByQa(i) && i.priority !== 'p0' && i.defect !== 'wrong_confirmation'

export const mergeLaneFields = (i: Ranked): { mergePriority?: TicketPriority } =>
  yieldsAsQa(i) ? { mergePriority: 'low' } : {}
