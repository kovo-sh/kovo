/** What the continuous loop's stored steps say of a call, a lead or an agent: pure helpers of `loop-timeline-reader.ts`. */
import type { CallDetail, LeadMove } from './loop-call-facts.ts'
import type { AgentRef, LoopSpan } from './loop-span.ts'
import type {
  LeadEvent,
  LoopStepRow,
  SavedToolCall,
  SavedTranscript,
  SavedTurn,
} from './loop-timeline-pages.ts'
import {
  ROOT_AGENT_ID,
  type AgentStart,
  type EndedRecord,
  type StartedRecord,
  type StopReason,
} from './loop-timeline.ts'

export type StoredStep =
  | { readonly kind: 'open'; readonly record: StartedRecord }
  | { readonly kind: 'ended'; readonly record: EndedRecord }

export interface ReadStep {
  readonly stored: StoredStep
  readonly row: LoopStepRow
}

export function append<T>(lists: Map<string, T[]>, key: string, item: T): void {
  const list = lists.get(key)
  if (list) list.push(item)
  else lists.set(key, [item])
}

/** What a tool call's record says of it: nothing for any other step, a call still running, or an older record. */
export function callOf(stored: StoredStep) {
  const none = { result: null, facts: null }
  if (stored.kind === 'open') return none
  const { outcome } = stored.record
  if (outcome.kind === 'failed') return { result: null, facts: outcome.facts }
  if (outcome.kind === 'stopped') return none
  const { result } = outcome
  return result.kind === 'tool_called' || result.kind === 'relayed_tool_called' ? result : none
}

export const factsOf = (stored: StoredStep): CallDetail | null =>
  callOf(stored).facts?.detail ?? null

export function leadEventsOf(
  stored: StoredStep,
): readonly (Pick<LeadEvent, 'kind'> & Pick<LeadMove, 'seq'>)[] {
  const { step } = stored.record
  if (step.kind === 'agent_started')
    return step.lead ? [{ kind: 'worker_started', seq: step.lead.seq }] : []
  if (step.kind === 'agent_stopped')
    return step.unsettled.map(({ seq }) => ({ kind: 'left_unsettled', seq }))
  const detail = factsOf(stored)
  return detail?.kind === 'leads_board' || detail?.kind === 'proof' ? detail.leads : []
}

/** A proof moves leads once it has its verdict, at its end; every other step moves them as it starts. */
export function leadsMovedAt(stored: StoredStep): number {
  const { startedAt } = stored.record
  const isProof = stored.kind === 'ended' && factsOf(stored)?.kind === 'proof'
  return isProof ? startedAt + stored.record.durationMs : startedAt
}

/** Null when a call that ended says nothing of its result: its record is older than results are. */
export function confirmedIn(steps: readonly ReadStep[]): number | null {
  const calls = steps.filter(
    ({ row }) => row.kind === 'tool_called' && row.state.kind === 'succeeded',
  )
  if (calls.some(({ row }) => row.result === null)) return null
  return steps
    .flatMap(({ row: { result } }) =>
      result?.kind === 'confirmed' ? [result, ...result.alsoConfirmed] : [],
    )
    .filter(({ scored }) => scored).length
}

export const refOf = ({ id, name }: AgentRef): AgentRef => ({ id, name })

export const rootFirst = (a: AgentRef, b: AgentRef): number =>
  Number(b.id === ROOT_AGENT_ID) - Number(a.id === ROOT_AGENT_ID)

/** A sub-worker's job: `worker: <area>` (in older records also `prover: lead #12 <route>`). */
export function jobOf({ role, area, route, lead }: AgentStart): string {
  return role === 'prover' && lead
    ? `${role}: lead #${lead.seq} ${route ?? area}`
    : `${role}: ${area}`
}

export const resultOf = (stored: StoredStep) =>
  stored.kind === 'ended' && stored.record.outcome.kind === 'succeeded'
    ? stored.record.outcome.result
    : null

/** `steps` in start order. A failure on the way does not hide what cut the agent off in the end. */
export function cutOffOf({ outcome }: LoopSpan, steps: readonly ReadStep[]): StopReason | null {
  const from = outcome === 'stopped' ? steps : outcome === 'failed' ? steps.slice(-1) : []
  const reasons = from.flatMap(({ row }) =>
    row.state.kind === 'stopped' ? [row.state.reason] : [],
  )
  return reasons.at(-1) ?? null
}

/** A sub-worker with no recorded stop is still at work, or was lost with its host. */
export function unstopped(span: LoopSpan, live: boolean): LoopSpan {
  if (live) {
    const outcome = span.outcome === 'failed' ? 'failed' : 'running'
    return { ...span, outcome, end: { kind: 'running' } }
  }
  const { end } = span
  const lastSeenAt =
    end.kind === 'at' ? end.at : 'lastSeenAt' in end ? end.lastSeenAt : span.startedAt
  return { ...span, outcome: 'failed', end: { kind: 'unknown', lastSeenAt } }
}

export const NO_REPLY = { kind: 'unavailable', reason: 'The model returned no reply.' } as const
export const SHARED_CALL_ID = {
  kind: 'unavailable',
  reason:
    'The model gave two calls of this turn the same ID, so the transcript cannot tell them apart.',
} as const

export function savedCall(
  turn: SavedTranscript<SavedTurn>,
  toolCallId: string,
): SavedTranscript<SavedToolCall> {
  if (turn.kind !== 'saved') return turn
  const call = turn.value.toolCalls.find(({ id }) => id === toolCallId)
  return call
    ? { kind: 'saved', value: call }
    : { kind: 'unavailable', reason: 'The transcript holds no call with this ID.' }
}
