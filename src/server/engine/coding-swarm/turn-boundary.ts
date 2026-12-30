/**
 * Everything that happens between two model calls of a session, in its one order:
 *
 *   park (a Root that yielded to its workers) -> `beginTurn` -> abort check -> board delta -> overflow checkpoint and its
 *   resume facts -> turn admission -> worker events -> `[host progress]` line -> the model call.
 *
 * Parking comes before `beginTurn`, so idle time is never recorded as turn latency. Worker events come after the
 * checkpoint, so a fresh conversation always holds the reports no turn has read. Every step only appends: the KV-cached
 * prefix stays byte-identical. A sub-worker runs the same boundary; it never parks and has no worker events.
 */
import type { TurnProgress } from '../../core/budgets/turn-gate.ts'
import * as role from './root-session.ts'
import { renderSwarmBoardEvent, type SwarmBoardEvent } from './swarm-board.ts'
import type { SwarmLlmResponse } from './swarm-llm-types.ts'
import { renderCheckpointResumeFacts } from './worker-checkpoint-state.ts'
import type { WorkerSession } from './worker-checkpoint.ts'
import type { MinimalWorkerOptions } from './worker-session-options.ts'

/** The parts of a session its boundary drives. */
export interface TurnBoundaryDeps {
  readonly o: MinimalWorkerOptions
  readonly session: WorkerSession
  readonly progress: TurnProgress
  readonly swarmCounter: role.SwarmCounter
  /** Turns this worker was served so far. */
  readonly turns: () => number
  /** The run timeline's start of the next turn. */
  readonly beginTurn: () => void
  /** Its latest persisted explore round (`r<N>`), or `null`. */
  readonly latestRound: () => string | null
}

/** What a session was already shown, carried from one boundary to the next. */
export interface TurnBoundaryState {
  /** The checkpoint reset whose resume facts were appended. */
  seenResets: number
  /** The role facts the current conversation was shown. */
  roleProgress: role.RoleProgressState
  /** The worker-event batch the current conversation holds and no turn has acted on. */
  pushedBatch: string | null
}

export const freshTurnBoundary = (): TurnBoundaryState => ({
  seenResets: 0,
  roleProgress: role.FRESH_ROLE_PROGRESS,
  pushedBatch: null,
})

/** Ask the model, or end the session. */
export type TurnBoundaryOutcome =
  | { readonly kind: 'ask' }
  | { readonly kind: 'stop'; readonly reason: 'aborted' | 'budget' }

export async function runRootTurnBoundary(
  d: TurnBoundaryDeps,
  state: TurnBoundaryState,
): Promise<TurnBoundaryOutcome> {
  const { o, session } = d
  await role.parkIfYielded(o.role, o.signal)
  d.beginTurn()
  if (o.signal.aborted) return { kind: 'stop', reason: 'aborted' }
  await deliverBoardDelta(d)
  await session.checkpointIfOverflowing()
  if (session.checkpointResets !== state.seenResets) await appendResumeFacts(d, state)
  if (!o.admitTurn()) return { kind: 'stop', reason: 'budget' }
  await pushWorkerEvents(d, state)
  await appendProgress(d, state)
  return { kind: 'ask' }
}

/** Append the role's unseen board events (one `user` message) and advance the session's board cursor. */
export async function deliverBoardDelta({
  o,
  session,
  swarmCounter,
}: Pick<TurnBoundaryDeps, 'o' | 'session' | 'swarmCounter'>): Promise<readonly SwarmBoardEvent[]> {
  const { cursor, events } = role.unseenBoardEvents(o, session.seenSeq, swarmCounter)
  if (events.length > 0) {
    const title = `Board update (#${session.seenSeq + 1}..#${cursor}):`
    const content = [title, ...events.map(renderSwarmBoardEvent)].join('\n')
    await session.append({ role: 'user', content })
  }
  session.seenSeq = cursor
  return events
}

/**
 * A turn was served with the pushed batch in context. An empty glitch acknowledges nothing: its retries may end in a
 * fresh conversation, which must be given the batch again.
 */
export function acknowledgeWorkerEvents(
  session: role.SwarmSessionRole,
  state: TurnBoundaryState,
  res: Pick<SwarmLlmResponse, 'text' | 'toolCalls'>,
): void {
  if (state.pushedBatch === null || (res.toolCalls.length === 0 && res.text.trim() === '')) return
  role.workerEventsOf(session)?.ackEvents(state.pushedBatch)
  state.pushedBatch = null
}

/** A fresh `<worker>.r<N>` conversation's resume facts; it was shown no role facts and no worker events yet. */
async function appendResumeFacts(
  { session, latestRound }: TurnBoundaryDeps,
  state: TurnBoundaryState,
): Promise<void> {
  state.seenResets = session.checkpointResets
  state.roleProgress = role.FRESH_ROLE_PROGRESS
  state.pushedBatch = null
  const content = renderCheckpointResumeFacts({
    reset: state.seenResets,
    latestRound: latestRound(),
  })
  await session.append({ role: 'user', content }, { metadata: { checkpointResumeFacts: true } })
}

/** Append the unacknowledged worker events, once per conversation. */
async function pushWorkerEvents(
  { o, session, swarmCounter }: TurnBoundaryDeps,
  state: TurnBoundaryState,
): Promise<void> {
  const batch = role.workerEventsOf(o.role)?.peekEvents() ?? null
  if (batch === null || batch.batchId === state.pushedBatch) return
  swarmCounter('root.events.pushed')
  const content = role.renderWorkerEvents(batch)
  await session.append({ role: 'user', content }, { metadata: { workerEvents: batch.batchId } })
  state.pushedBatch = batch.batchId
}

/** The append-only host progress line. A conversation opens with its brief; an unbounded run has only role facts. */
async function appendProgress(
  { o, session, progress, swarmCounter, turns }: TurnBoundaryDeps,
  state: TurnBoundaryState,
): Promise<void> {
  if (session.sessionTurns === 0) return
  const facts = role.roleProgressFacts(o.role, swarmCounter, state.roleProgress)
  state.roleProgress = facts.state
  if (o.runway.kind !== 'bounded' && facts.text === '') return
  const content = `${progress.line(turns())}${facts.text}`
  await session.append({ role: 'user', content }, { metadata: { hostProgress: true } })
}
