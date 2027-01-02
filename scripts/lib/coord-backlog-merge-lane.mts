/**
 * The merge lane a backlog row's fix asks for. Fixes of the p2 and p3 tickets the QA room filed land after other rooms'
 * changes, except a wrong confirmation; every other row states no lane, so the dispatcher's own default applies.
 */
import type { BacklogItem } from './coord-backlog.mts'
import type { TicketPriority } from './merge-train-priority.mts'

const QA_ROOM = 'qa-bug-hunt-hygiene-ops'

type Filed = Pick<BacklogItem, 'source' | 'originRooms'>
type Ranked = Filed & Pick<BacklogItem, 'priority' | 'defect'>

export const filedByQa = (i: Filed): boolean =>
  i.source === QA_ROOM || i.originRooms?.includes(QA_ROOM) === true

/** A QA-room row that waits its turn to start (the serial start rule): neither a P0 nor a wrong confirmation. */
export const yieldsAsQa = (i: Ranked): boolean =>
  filedByQa(i) && i.priority !== 'p0' && i.defect !== 'wrong_confirmation'

/** Narrower than `yieldsAsQa`: a QA p1 waits its turn to start, but its fix lands in the default lane. */
export const mergeLaneFields = (i: Ranked): { mergePriority?: TicketPriority } =>
  filedByQa(i) && (i.priority === 'p2' || i.priority === 'p3') && i.defect !== 'wrong_confirmation'
    ? { mergePriority: 'low' }
    : {}
