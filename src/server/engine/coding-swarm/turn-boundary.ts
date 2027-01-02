/**
 * Everything that happens between two model calls of a session, in its one order:
 *
 *   park (a Root that yielded to its workers) -> `beginTurn` -> abort check -> board delta and wire answers -> overflow checkpoint and its
 *   resume facts -> turn admission -> worker events -> `[host progress]` line -> the model call.
 *
 * Parking comes before `beginTurn`, so idle time is never recorded as turn latency. Worker events come after the
 * checkpoint, so a fresh conversation always holds the reports no turn has read. Every step only appends: the KV-cached
 * prefix stays byte-identical. A sub-worker runs the same boundary; it never parks and has no worker events.
 */
import type { TurnProgress } from '../../core/budgets/turn-gate.ts'
import { parseVariantOperationKey } from '../../core/url/lead-operation-key.ts'
import type { BoardLeadHost, BoardLeadRow } from './board-lead-lifecycle.ts'
import type { LeadWireRow } from './lead-wire-answer.ts'
import { leadStateLabel } from './lead-state-machine.ts'
import {
  formatSealNotices,
  type PolicySealFact,
  type SealNotice,
  type SealNoticeSubject,
} from './policy-seal-facts.ts'
import * as role from './root-session.ts'
import type { RootFrontier } from './root-surface-facts.ts'
import { anchoredRouteOf } from './scoped-operation-spelling.ts'
import type { RouteLedgerTally } from './surface-rows.ts'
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
  /** The run's host-written route ledger past a cursor. */
  readonly readWire: BoardLeadHost['readWire']
}

/** One answer the host recorded on an exact route, as a session is shown it. */
export interface HostWireFeedbackTuple {
  readonly route: string
  /** The persona that sent it (`<persona> lab_fork`: against a fork, never the live target). */
  readonly principal: string
  readonly status: number
  /** `w<N>:r<M>`: who sent it, in which round. */
  readonly roundId: string
}

/** Distinct recorded answers by {@link answerKeyOf}. */
type WireAnswers = Map<string, LeadWireRow>

/** The recorded answers a session follows, folded from the route ledger as it grows. */
interface WireFeedbackState {
  cursor: number
  /** Board head at the latest look: a lead posted since may name a route answered earlier. */
  head: number
  /** The leads' revision at that look: a claim since follows a lead anew, and posts no board event. */
  leadRevision: number
  readonly pending: WireAnswers
  /** In the current conversation already. */
  readonly shown: WireAnswers
  /** `<lead, row or proof>:<round>` of every seal shown beside one in the current conversation. */
  readonly shownSeals: Set<string>
}

/** What a session was already shown, carried from one boundary to the next. */
export interface TurnBoundaryState {
  /** The checkpoint reset whose resume facts were appended. */
  seenResets: number
  /** The role facts the current conversation was shown. */
  roleProgress: role.RoleProgressState
  /** Frontier as of the last worker-event push in this conversation. */
  pushedFrontier: RootFrontier | null
  readonly wire: WireFeedbackState
}

export const freshTurnBoundary = (): TurnBoundaryState => ({
  seenResets: 0,
  roleProgress: role.FRESH_ROLE_PROGRESS,
  pushedFrontier: null,
  wire: {
    ...{ cursor: 0, head: 0, leadRevision: 0 },
    ...{ pending: new Map(), shown: new Map(), shownSeals: new Set() },
  },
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
  await deliverBoardDelta(d, state)
  await session.checkpointIfOverflowing()
  if (session.checkpointResets !== state.seenResets) await appendResumeFacts(d, state)
  if (!o.admitTurn()) return { kind: 'stop', reason: 'budget' }
  const surface = await pushWorkerEvents(d, state)
  await appendProgress(d, state, surface)
  return { kind: 'ask' }
}

/**
 * Append the role's unseen board events (one `user` message) and advance the session's board cursor, then the answers other
 * workers drew on the routes of the leads it follows (one more), then what anyone sealed on the operations it works on (one
 * more).
 */
export async function deliverBoardDelta(
  d: Pick<TurnBoundaryDeps, 'o' | 'session' | 'swarmCounter' | 'readWire'>,
  { wire }: Pick<TurnBoundaryState, 'wire'>,
): Promise<readonly SwarmBoardEvent[]> {
  const { o, session, swarmCounter } = d
  const { cursor, events } = role.unseenBoardEvents(o, session.seenSeq, swarmCounter)
  if (events.length > 0) {
    const title = `Board update (#${session.seenSeq + 1}..#${cursor}):`
    const content = [title, ...events.map(renderSwarmBoardEvent)].join('\n')
    await session.append({ role: 'user', content })
  }
  session.seenSeq = cursor
  const answers = unseenWireAnswers(d, wire)
  const content = formatHostWireFeedbackTuples(answers)
  if (content !== null) {
    swarmCounter('board.wire_feedback_delivered', answers.length)
    await session.append({ role: 'user', content })
  }
  await appendSeals(d, unseenSeals(o, wire.shownSeals))
  return events
}

/** Two rows are one answer when everything but the round that drew them is equal. */
const answerKeyOf = ({ origin, op, persona, answer, universe }: LeadWireRow): string =>
  JSON.stringify([origin, op, persona, answer.status, universe.kind])

/** The exact operation a row was recorded on, with its origin when the lead names one. */
const feedbackTupleOf = (
  { workerId, roundId, origin, op, persona, answer, universe }: LeadWireRow,
  { lead }: BoardLeadRow,
): HostWireFeedbackTuple => {
  const route = parseVariantOperationKey(op)
  const spelled = route === null ? null : anchoredRouteOf({ origin: lead.origin && origin, route })
  return {
    route: spelled ?? op,
    principal: universe.kind === 'fork' ? `${persona} lab_fork` : persona,
    status: answer.status,
    roundId: `${workerId}:${roundId}`,
  }
}

/**
 * The recorded answers of other workers on exactly the routes of the leads this session follows (those it holds, whoever
 * posted them, and those it posted; every lead for the Root), each distinct one once per conversation. An answer nobody's
 * lead names waits for a lead that does. An auditor settles no lead, so it is shown none.
 */
function unseenWireAnswers(
  { o: { board, role: session, workerId }, readWire }: Pick<TurnBoundaryDeps, 'o' | 'readWire'>,
  wire: WireFeedbackState,
): readonly HostWireFeedbackTuple[] {
  if (!role.followsWireAnswers(session)) return []
  const { rows, cursor } = readWire(wire.cursor)
  wire.cursor = cursor
  const known = wire.pending.size
  for (const row of rows) {
    const key = answerKeyOf(row)
    if (row.workerId !== workerId && !wire.shown.has(key) && !wire.pending.has(key))
      wire.pending.set(key, row)
  }
  const { head, leads } = board
  const unmoved = wire.head === head && wire.leadRevision === leads.leadRevision
  if (wire.pending.size === 0 || (wire.pending.size === known && unmoved)) return []
  wire.head = head
  wire.leadRevision = leads.leadRevision
  const followed = board.leads
    .rows()
    .filter(
      ({ lead, state }) =>
        session.kind === 'root' ||
        lead.workerId === workerId ||
        (state.kind === 'claimed' && state.workerId === workerId),
    )
  return followed.flatMap(row =>
    board.leads.rowsOnRoute([...wire.pending.values()], row.lead).map(answer => {
      const key = answerKeyOf(answer)
      wire.pending.delete(key)
      wire.shown.set(key, answer)
      return feedbackTupleOf(answer, row)
    }),
  )
}

/**
 * The access-control seals on the operations this session works on, its own included, each once per subject and conversation:
 * those of the leads it holds or posted, of the row of the open work it is on, and those of other workers where it left a proof
 * open itself. A claim stays with its holder, who decides what is left to prove. The Root reads every seal as a foothold, so it is told beside its own work alone.
 */
function unseenSeals(
  { board: { leads }, role: session, workerId }: TurnBoundaryDeps['o'],
  shown: Set<string>,
): readonly SealNotice[] {
  if (!role.followsWireAnswers(session) || leads.sealedFootholds.length === 0) return []
  const noticeOf = (
    key: string | number,
    subject: SealNoticeSubject,
    standing: readonly PolicySealFact[],
  ): SealNotice[] => {
    const seals = standing.filter(s => !shown.has(`${key}:${s.roundId}`))
    for (const s of seals) shown.add(`${key}:${s.roundId}`)
    return seals.length === 0 ? [] : [{ subject, seals }]
  }
  const ofLeads = leads.rows().flatMap(({ lead, state }) => {
    const isHeld = state.kind === 'claimed' && state.workerId === workerId
    const isOwn =
      lead.workerId === workerId &&
      (state.kind === 'open' || state.kind === 'claimed' || state.kind === 'settled_policy_sealed')
    if (!isHeld && !isOwn) return []
    const subject = { kind: 'lead', seq: lead.seq, state: leadStateLabel(state) } as const
    return noticeOf(lead.seq, subject, leads.seals.onLead(lead))
  })
  const ofRow = leads
    .frontierLeases()
    .flatMap(({ claim, name, workerId: holder }) =>
      holder === workerId && claim.kind === 'operation'
        ? noticeOf(name, { kind: 'frontier_row' }, leads.seals.onOperation(claim))
        : [],
    )
  const isTold = (s: PolicySealFact) => [...shown].some(key => key.endsWith(`:${s.roundId}`))
  const unfollowed = leads.seals.besideProofsOf(workerId).filter(s => !isTold(s))
  return [...ofLeads, ...ofRow, ...noticeOf('proof', { kind: 'own_proof' }, unfollowed)]
}

/**
 * The seals this session drew in a conversation a checkpoint closed and `told` leaves out. Their verdicts left its context
 * with that conversation, and the board it opens on holds no event of its own.
 */
function sealsOfEarlierProofs(
  { board: { leads }, role: session, workerId }: TurnBoundaryDeps['o'],
  told: readonly SealNotice[],
): readonly SealNotice[] {
  if (!role.followsWireAnswers(session)) return []
  const rounds = new Set(told.flatMap(n => n.seals.map(s => s.roundId)))
  const seals = leads.seals.drawnBy(workerId).filter(s => !rounds.has(s.roundId))
  return seals.length === 0 ? [] : [{ subject: { kind: 'earlier_proof' }, seals }]
}

/** Append `notices` as one `user` message (none: nothing). */
async function appendSeals(
  { session, swarmCounter }: Pick<TurnBoundaryDeps, 'session' | 'swarmCounter'>,
  notices: readonly SealNotice[],
): Promise<void> {
  const content = formatSealNotices(notices)
  if (content === null) return
  swarmCounter('board.seal_feedback_delivered', notices.length)
  await session.append({ role: 'user', content })
}

/**
 * The recorded answers as raw facts, one line each (`null`: none): the exact route, who sent it, the status, the round. The
 * host adds no reading of its own, so one persona's 403 never stands for another route, persona or object.
 */
export function formatHostWireFeedbackTuples(
  tuples: readonly HostWireFeedbackTuple[],
): string | null {
  if (tuples.length === 0) return null
  return [
    '[host wire] answers other workers drew on the routes of your leads (each holds for that request alone):',
    ...tuples.map(t => `${t.route}: ${t.principal} ${t.status} (${t.roundId})`),
  ].join('\n')
}

/**
 * A turn was served with the pushed batch in context. An empty glitch (no thinking either) acknowledges nothing: its
 * retries may end in a fresh conversation, which must be given the batch again.
 */
export function acknowledgeWorkerEvents(
  session: role.SwarmSessionRole,
  { text, thinking = '', toolCalls }: Pick<SwarmLlmResponse, 'text' | 'thinking' | 'toolCalls'>,
): void {
  if (toolCalls.length === 0 && text.trim() === '' && thinking.trim() === '') return
  role.workerEventsOf(session)?.eventsRead()
}

/**
 * A fresh `<worker>.r<N>` conversation's resume facts, then the seals it no longer holds, before its first turn can prove one
 * of them again; it was shown no role facts and no worker events yet.
 */
async function appendResumeFacts(d: TurnBoundaryDeps, state: TurnBoundaryState): Promise<void> {
  const { o, session, latestRound } = d
  state.seenResets = session.checkpointResets
  state.roleProgress = role.FRESH_ROLE_PROGRESS
  role.workerEventsOf(o.role)?.conversationOpened()
  state.pushedFrontier = null
  const { pending, shown, shownSeals } = state.wire
  for (const [key, row] of shown) pending.set(key, row)
  shown.clear()
  shownSeals.clear()
  state.wire.head = 0
  const content = renderCheckpointResumeFacts({
    reset: state.seenResets,
    latestRound: latestRound(),
  })
  await session.append({ role: 'user', content }, { metadata: { checkpointResumeFacts: true } })
  const followed = unseenSeals(o, shownSeals)
  await appendSeals(d, [...followed, ...sealsOfEarlierProofs(o, followed)])
}

/** Append the worker events the conversation does not hold yet; the surface tally they were read off (`null`: none pushed). */
async function pushWorkerEvents(
  { o, session, swarmCounter }: TurnBoundaryDeps,
  state: TurnBoundaryState,
): Promise<RouteLedgerTally | null> {
  const events = role.workerEventsOf(o.role)
  const batch = events?.peekEvents() ?? null
  if (batch === null) return null
  swarmCounter('root.events.pushed')
  const content = role.renderWorkerEvents(batch, state.pushedFrontier)
  await session.append({ role: 'user', content }, { metadata: { workerEvents: batch.batchId } })
  events?.eventsShown()
  state.pushedFrontier = batch.frontier
  return batch.surface
}

/** The append-only host progress line. A conversation opens with its brief; an unbounded run has only role facts. */
async function appendProgress(
  { o, session, progress, swarmCounter, turns }: TurnBoundaryDeps,
  state: TurnBoundaryState,
  surface: RouteLedgerTally | null,
): Promise<void> {
  if (session.sessionTurns === 0) return
  const facts = role.roleProgressFacts(o.role, swarmCounter, state.roleProgress, surface)
  state.roleProgress = facts.state
  if (o.runway.kind !== 'bounded' && facts.text === '') return
  const content = `${progress.line(turns())}${facts.text}`
  await session.append({ role: 'user', content }, { metadata: { hostProgress: true } })
}
