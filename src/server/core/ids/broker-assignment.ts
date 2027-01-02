// @closed-union
/**
 * The id a request is sent under at the broker: the assignment id of its run session, or, for an agent of that session,
 * the two joined. `broker_exchanges.worker_id` stores it. It is never the name of an agent: the compiler refuses a bare
 * name or a plain id where it is asked. Only this file joins the two and parts them again.
 */
declare const brokerAssignmentTag: unique symbol

export type BrokerAssignmentId = string & { readonly [brokerAssignmentTag]: true }

/** Stands between the session's assignment id and the agent's name. Stored rows hold it, so it never changes. */
const AGENT_MARK = '::w:'

/** What the run session itself sends under: the host and the Root. */
export const runSessionAssignment = (sessionAssignmentId: string): BrokerAssignmentId =>
  sessionAssignmentId as BrokerAssignmentId

/** What one agent of the session sends under. */
export const agentAssignment = (sessionAssignmentId: string, agentId: string): BrokerAssignmentId =>
  `${sessionAssignmentId}${AGENT_MARK}${agentId}` as BrokerAssignmentId

/** The id a request already carried through the broker, whose own types are plain text. The text stays as it is. */
export const carriedAssignment = (text: string): BrokerAssignmentId => text as BrokerAssignmentId

/** Who sent a stored request. */
export type Sender =
  | { readonly kind: 'run_session' }
  | { readonly kind: 'agent'; readonly agentId: string }
  | { readonly kind: 'not_recorded' }

/**
 * Reads a `broker_exchanges` row. An old row may hold no `worker_id`, or a text that does not belong to the assignment of
 * the row: then nobody is named. The cut is at that assignment, so an agent name that holds the mark stays whole.
 */
export function senderOf(row: {
  readonly workerId: string | null
  readonly assignmentId: string | null
}): Sender {
  const { workerId, assignmentId } = row
  if (workerId === null || assignmentId === null) return { kind: 'not_recorded' }
  if (workerId === assignmentId) return { kind: 'run_session' }
  const opening = agentAssignment(assignmentId, '')
  return workerId.startsWith(opening)
    ? { kind: 'agent', agentId: workerId.slice(opening.length) }
    : { kind: 'not_recorded' }
}
