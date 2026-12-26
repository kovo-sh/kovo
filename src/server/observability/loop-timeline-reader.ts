/**
 * Reads the continuous loop's records (`loop-timeline.ts`) back as agent rows, chats and atomic steps. Rows are joined by
 * agent, attempt, turn and tool-call ID, never by time.
 */
import {
  ENDED_EVENT,
  endedSchema,
  nameOf,
  ROOT_AGENT_ID,
  STARTED_EVENT,
  startedSchema,
  SYSTEM_PROMPT_EVENT,
  systemPromptSchema,
  type AgentStart,
  type AgentStop,
  type EndedRecord,
  type LoopStep,
  type ServedModelCall,
  type StartedRecord,
  type StopReason,
  type TranscriptRef,
} from './loop-timeline.ts'
import type { CallDetail, LeadMove, LoopStepResult, SavedFile } from './loop-call-facts.ts'
import {
  NOT_RECORDED,
  type AtomicState,
  type NotRecorded,
  type RunTimelineEvent,
} from './step-record.ts'

type LoopStepState =
  | AtomicState
  | { readonly kind: 'stopped'; readonly durationMs: number; readonly reason: StopReason }

export interface LoopStepRow {
  readonly stepId: string
  readonly kind: LoopStep['kind']
  readonly name: string
  readonly startedAt: number
  /** Whether Kovo managed to run it. */
  readonly state: LoopStepState
  /** What came out of a tool call; null for every other step, and when it was not recorded. */
  readonly result: LoopStepResult | null
}

/** The time a group of steps covers. `unknown`: a step in it never finished, so it has no end. */
export interface LoopSpan {
  readonly kind: 'recorded'
  readonly outcome: 'running' | 'succeeded' | 'failed' | 'stopped'
  readonly startedAt: number
  readonly end:
    | { readonly kind: 'at'; readonly at: number }
    | { readonly kind: 'running' }
    | { readonly kind: 'unknown'; readonly lastSeenAt: number }
}

export interface LoopTurnRow {
  readonly id: string
  readonly name: string
  readonly state: LoopSpan
}

/** An agent as other rows name it. `id` tells the same-named sub-workers of a resumed run apart. */
export interface AgentRef {
  readonly id: string
  readonly name: string
}

/** One agent's summary. Its turns, and their steps, are read on their own. */
interface LoopAgentRow extends AgentRef {
  readonly state: LoopSpan
  /** What cut it off; null when it was not. */
  readonly stop: StopReason | null
  /** Ended by itself: a sub-worker's last reply, or the Root's accepted `finish_scan`. */
  readonly finished: boolean
  /** Confirmations it scored; null when a call's result was not recorded. */
  readonly confirmed: number | null
}

export interface LoopPhase {
  readonly kind: 'loop'
  readonly key: 'continuous_loop'
  readonly name: 'Continuous loop'
  readonly state: LoopSpan | NotRecorded
  /** The Root, then every sub-worker by start time. */
  readonly agents: readonly LoopAgentRow[]
}

/** A part of the durable transcript a step points to, or why it cannot be shown. */
export type SavedTranscript<T> =
  | { readonly kind: 'saved'; readonly value: T }
  | { readonly kind: 'unavailable'; readonly reason: string }

export interface SavedToolCall {
  readonly id: string
  readonly arguments: string
  /** Null when the transcript holds no result for the call. */
  readonly output: string | null
}
/** One model turn as the transcript holds it, with secrets removed. */
export interface SavedTurn {
  readonly reasoning: string
  readonly reply: string
  readonly toolCalls: readonly SavedToolCall[]
}

/** One thing that happened to a lead, and the step it happened in. */
interface LeadEvent {
  readonly kind: LeadMove['kind'] | 'prover_started' | 'left_unsettled'
  readonly at: number
  readonly stepId: string
  readonly agent: AgentRef
}
/** A lead a call moved, and everything recorded about it afterwards. */
export interface LeadHistory extends LeadMove {
  readonly later: readonly LeadEvent[]
}
/** What the pages of a tool call and of a relayed one share. */
interface CallPage {
  /** Null when it was not recorded. */
  readonly facts: CallDetail | null
  readonly leads: readonly LeadHistory[]
}

export type TurnStepDetail =
  | { readonly kind: 'updates_read'; readonly texts: readonly string[] }
  | {
      readonly kind: 'model_asked'
      /** Null when the call returned no response. */
      readonly served: ServedModelCall | null
      readonly saved: SavedTranscript<Pick<SavedTurn, 'reasoning' | 'reply'>>
    }
  | (CallPage & {
      readonly kind: 'tool_called'
      readonly toolCallId: string
      /** The sub-worker this call started, if any. */
      readonly startedAgent: AgentRef | null
      readonly saved: SavedTranscript<SavedToolCall>
      /** The host builtins this shell command called, by start time. */
      readonly relayed: readonly LoopStepRow[]
    })
  | (CallPage & {
      readonly kind: 'relayed_tool_called'
      readonly toolName: string
      readonly argv: readonly string[]
      /** The shell command it ran in; null when nothing says which one. */
      readonly parent: Pick<LoopStepRow, 'stepId' | 'name'> | null
      readonly stdin: SavedFile | null
      readonly output: SavedFile | null
    })

/** A sub-worker's step outside its turns. */
export type AgentLifeDetail =
  | (Pick<AgentStart, 'role' | 'area' | 'brief'> & {
      readonly kind: 'agent_started'
      readonly startedBy: AgentStart['start']['by']
      readonly lead: {
        readonly seq: number
        readonly route: string | null
        /** `agent` is null when this run recorded no such agent. */
        readonly postedBy: { readonly workerId: string; readonly agent: AgentRef | null }
      } | null
    })
  /** Null when it did not open. */
  | { readonly kind: 'workspace_opened'; readonly folder: string | null }
  | AgentStop

export interface AgentLifeStep {
  readonly row: LoopStepRow
  readonly detail: AgentLifeDetail
}

type SavedPrompt =
  | { readonly kind: 'saved'; readonly file: SavedFile }
  | { readonly kind: 'unavailable'; readonly reason: string }

export interface LoopStepPage {
  readonly row: LoopStepRow
  readonly agent: AgentRef
  /** Null for a step outside the agent's turns. */
  readonly turn: Pick<LoopTurnRow, 'id' | 'name'> | null
  readonly detail: TurnStepDetail | AgentLifeDetail
  /** Of a sub-worker's start step, the system prompt it shares with every other one; else null. */
  readonly systemPrompt: SavedPrompt | null
}

interface LoopTurn extends LoopTurnRow {
  readonly stepIds: readonly string[]
}

type StoredStep =
  | { readonly kind: 'open'; readonly record: StartedRecord }
  | { readonly kind: 'ended'; readonly record: EndedRecord }

interface ReadStep {
  readonly stored: StoredStep
  readonly row: LoopStepRow
}

interface ReadAgent {
  readonly row: LoopAgentRow
  /** By start time. */
  readonly steps: readonly ReadStep[]
}

function readRecords(events: readonly RunTimelineEvent[]) {
  const steps = new Map<string, StoredStep>()
  const systemPrompts = new Map<string, SavedFile>()
  const lostByAttempt = new Map<string, number>()
  let unreadableRecords = 0
  for (const event of events) {
    if (event.kind === ENDED_EVENT) {
      const parsed = endedSchema.safeParse(event.detail)
      if (!parsed.success) {
        unreadableRecords += 1
        continue
      }
      const record = parsed.data
      steps.set(record.stepId, { kind: 'ended', record })
      const lost = Math.max(lostByAttempt.get(record.attemptId) ?? 0, record.lostWrites)
      lostByAttempt.set(record.attemptId, lost)
    } else if (event.kind === STARTED_EVENT) {
      const parsed = startedSchema.safeParse(event.detail)
      if (parsed.success) steps.set(parsed.data.stepId, { kind: 'open', record: parsed.data })
      else unreadableRecords += 1
    } else if (event.kind === SYSTEM_PROMPT_EVENT) {
      const parsed = systemPromptSchema.safeParse(event.detail)
      if (parsed.success) systemPrompts.set(parsed.data.systemPromptId, parsed.data.file)
      else unreadableRecords += 1
    }
  }
  const lostWrites = [...lostByAttempt.values()].reduce((sum, lost) => sum + lost, 0)
  return { steps: [...steps.values()], systemPrompts, lostWrites, unreadableRecords }
}

/** The Root is one agent through every attempt; a sub-worker belongs to the attempt that started it. */
const agentKeyOf = (attemptId: string, agentId: string): string =>
  agentId === ROOT_AGENT_ID ? ROOT_AGENT_ID : JSON.stringify([attemptId, agentId])

const callKeyOf = (attemptId: string, toolCallId: string): string =>
  JSON.stringify([attemptId, toolCallId])

const leadKeyOf = (attemptId: string, seq: number): string => JSON.stringify([attemptId, seq])

const turnIdOf = ({ attemptId, agentId, turn }: StartedRecord): string =>
  `turn-${attemptId}-${agentId}-${turn}`

export class LoopReader {
  readonly lostWrites: number
  readonly unreadableRecords: number
  private readonly runIsExecuting: boolean
  private readonly systemPrompts: ReadonlyMap<string, SavedFile>
  private readonly attempts: readonly string[]
  /** By `agentKeyOf`. */
  private readonly agents: ReadonlyMap<string, ReadAgent>
  private readonly steps = new Map<string, ReadStep>()
  /** Each sub-worker the Root started, by the call that did (`callKeyOf`). */
  private readonly startedByCall = new Map<string, AgentRef>()
  /** How many tool calls of the Root share an ID within one attempt. */
  private readonly rootCalls = new Map<string, number>()
  /** By `turnCallKeyOf`: more than one when the model reused a call ID within a turn. */
  private readonly callsOfTurn = new Map<string, ReadStep[]>()
  /** By the step ID of the shell command they ran in. */
  private readonly relayedBy = new Map<string, LoopStepRow[]>()
  /** By `leadKeyOf`, in start order. */
  private readonly leadEvents = new Map<string, LeadEvent[]>()

  /** Only an executing run, in its latest attempt, can have a running step. */
  constructor(events: readonly RunTimelineEvent[], runIsExecuting: boolean) {
    const { steps, systemPrompts, lostWrites, unreadableRecords } = readRecords(events)
    this.lostWrites = lostWrites
    this.unreadableRecords = unreadableRecords
    this.runIsExecuting = runIsExecuting
    this.systemPrompts = systemPrompts
    this.attempts = [...new Set(steps.map(({ record }) => record.attemptId))]
    const byAgent = Map.groupBy(steps, ({ record }) => agentKeyOf(record.attemptId, record.agentId))
    this.agents = new Map([...byAgent].map(([key, own]) => [key, this.readAgent(own)]))
    for (const { row, steps: own } of this.agents.values())
      for (const step of own) {
        this.steps.set(step.row.stepId, step)
        const { attemptId, agentId, step: what } = step.stored.record
        if (what.kind === 'tool_called' && agentId === ROOT_AGENT_ID) {
          const key = callKeyOf(attemptId, what.toolCallId)
          this.rootCalls.set(key, (this.rootCalls.get(key) ?? 0) + 1)
        } else if (what.kind === 'agent_started' && what.start.by === 'root')
          this.startedByCall.set(callKeyOf(attemptId, what.start.toolCallId), refOf(row))
        if (what.kind === 'tool_called')
          append(this.callsOfTurn, turnCallKeyOf(step.stored.record, what.toolCallId), step)
        for (const { kind, seq } of leadEventsOf(step.stored)) {
          const { stepId, startedAt: at } = step.row
          append(this.leadEvents, leadKeyOf(attemptId, seq), {
            kind,
            at,
            stepId,
            agent: refOf(row),
          })
        }
      }
    for (const step of this.steps.values()) {
      const parent = this.shellOf(step.stored.record)
      if (parent) append(this.relayedBy, parent.row.stepId, step.row)
    }
    for (const seen of this.leadEvents.values()) seen.sort((a, b) => a.at - b.at)
  }

  /** The shell command a relayed call ran in; null when nothing says which one, or it is no relayed call. */
  private shellOf(record: StartedRecord): ReadStep | null {
    const { step } = record
    if (step.kind !== 'relayed_tool_called' || step.parentToolCallId === null) return null
    const named = this.callsOfTurn.get(turnCallKeyOf(record, step.parentToolCallId)) ?? []
    return named.length === 1 ? named[0]! : null
  }

  private leadsOf(detail: CallDetail | null, { attemptId, stepId }: StartedRecord): LeadHistory[] {
    if (detail?.kind !== 'leads_board' && detail?.kind !== 'proof') return []
    return detail.leads.map(move => {
      const all = this.leadEvents.get(leadKeyOf(attemptId, move.seq)) ?? []
      return { ...move, later: all.slice(all.findLastIndex(event => event.stepId === stepId) + 1) }
    })
  }

  /** The phase with its agents' summaries: no turn and no step. */
  phase(): LoopPhase {
    const agents = [...this.agents.values()]
      .map(({ row }) => row)
      .sort((a, b) => rootFirst(a, b) || a.state.startedAt - b.state.startedAt)
    const head = { kind: 'loop', key: 'continuous_loop', name: 'Continuous loop' } as const
    return { ...head, state: phaseSpanOf(agents.map(({ state }) => state)), agents }
  }

  /** One agent's turns, and its steps before and after them; null when the run recorded no such agent. */
  chat(agentId: string) {
    const agent = [...this.agents.values()].find(({ row }) => row.id === agentId)
    if (!agent) return null
    const life = agent.steps.filter(({ stored }) => stored.record.turn === null)
    const inTurns = agent.steps.filter(({ stored }) => stored.record.turn !== null)
    const turns = [...Map.groupBy(inTurns, ({ stored }) => turnIdOf(stored.record))].map(
      ([id, steps]): LoopTurn => ({
        id,
        name: this.turnNameOf(steps[0]!.stored.record),
        state: spanOf(steps),
        stepIds: steps.map(({ row }) => row.stepId),
      }),
    )
    const lifeSteps = (closing: boolean): AgentLifeStep[] =>
      life
        .filter(({ row }) => (row.kind === 'agent_stopped') === closing)
        .flatMap(({ row, stored }) => {
          const detail = this.lifeDetailOf(stored)
          return detail ? [{ row, detail }] : []
        })
    return { opening: lifeSteps(false), turns, closing: lifeSteps(true) }
  }

  /** One step with its full detail, or null when the loop recorded no such step. */
  stepPage(
    stepId: string,
    readTurn: (ref: TranscriptRef) => SavedTranscript<SavedTurn>,
  ): LoopStepPage | null {
    const found = this.steps.get(stepId)
    if (!found) return null
    const { stored, row } = found
    const { record } = stored
    const { step } = record
    return {
      row,
      agent: this.refIn(record.attemptId, record.agentId) ?? { id: record.agentId, name: 'Agent' },
      turn: record.turn === null ? null : { id: turnIdOf(record), name: this.turnNameOf(record) },
      detail: this.lifeDetailOf(stored) ?? this.turnDetailOf(stored, readTurn),
      systemPrompt: step.kind === 'agent_started' ? this.promptOf(step.systemPromptId) : null,
    }
  }

  private promptOf(id: string): SavedPrompt {
    const file = this.systemPrompts.get(id)
    return file === undefined
      ? { kind: 'unavailable', reason: 'The system prompt was not recorded.' }
      : { kind: 'saved', file }
  }

  private readAgent(own: readonly StoredStep[]): ReadAgent {
    const { attemptId, agentId } = own[0]!.record
    const attempt = this.attempts.indexOf(attemptId) + 1
    const live = this.runIsExecuting && attempt === this.attempts.length
    const stop = own.find(({ record }) => record.step.kind === 'agent_stopped')
    const steps = own
      .map(stored => ({ stored, row: this.rowOf(stored, stop) }))
      .sort((a, b) => a.row.startedAt - b.row.startedAt)
    const span = spanOf(steps)
    if (agentId === ROOT_AGENT_ID) {
      const turns = new Set(own.map(({ record }) => turnIdOf(record))).size
      const name = `Root (${turns} ${turns === 1 ? 'turn' : 'turns'})`
      const finished = steps.some(({ row }) => row.result?.kind === 'accepted')
      const ending = { stop: cutOffOf(span, steps), finished, confirmed: confirmedIn(steps) }
      return { row: { id: ROOT_AGENT_ID, name, state: span, ...ending }, steps }
    }
    const start = own.find(({ record }) => record.step.kind === 'agent_started')?.record.step
    const name = start?.kind === 'agent_started' ? `${agentId} ${jobOf(start)}` : agentId
    const state = stop ? span : unstopped(span, live)
    return {
      row: {
        id: attempt === 1 ? agentId : `${agentId}~${attempt}`,
        name: this.attempts.length > 1 ? `${name} (attempt ${attempt})` : name,
        ...{ state, stop: cutOffOf(state, steps), confirmed: confirmedIn(steps) },
        finished: stop?.kind === 'ended' && stop.record.outcome.kind === 'succeeded',
      },
      steps,
    }
  }

  private rowOf(stored: StoredStep, stop: StoredStep | undefined): LoopStepRow {
    const { stepId, step, startedAt, attemptId } = stored.record
    const { result } = callOf(stored)
    const name = nameOf(step, factsOf(stored))
    const row = { stepId, kind: step.kind, name, startedAt, result }
    if (stored.kind === 'open') {
      // The agent was cut off with this step still open: what cut the agent off cut the step off.
      if (stop?.kind === 'ended' && stop.record.outcome.kind === 'stopped') {
        const durationMs = Math.max(0, stop.record.startedAt - startedAt)
        return {
          ...row,
          state: { kind: 'stopped', durationMs, reason: stop.record.outcome.reason },
        }
      }
      const running = this.runIsExecuting && !stop && attemptId === this.attempts.at(-1)
      return {
        ...row,
        state: running ? { kind: 'running' } : { kind: 'did_not_finish', label: 'did not finish' },
      }
    }
    const { durationMs, outcome } = stored.record
    switch (outcome.kind) {
      case 'succeeded':
        return { ...row, state: { kind: 'succeeded', durationMs } }
      case 'failed':
        return { ...row, state: { kind: 'failed', durationMs, error: outcome.error } }
      case 'stopped':
        return { ...row, state: { kind: 'stopped', durationMs, reason: outcome.reason } }
    }
  }

  /** A resumed run's Root counts its turns from 1 again: number the attempts to tell them apart. */
  private turnNameOf({ attemptId, agentId, turn }: StartedRecord): string {
    const numbered = agentId === ROOT_AGENT_ID && this.attempts.length > 1
    const attempt = numbered ? ` (attempt ${this.attempts.indexOf(attemptId) + 1})` : ''
    return `Turn ${turn}${attempt}`
  }

  /** An agent as an attempt knew it; null when none was recorded under that ID. */
  private refIn(attemptId: string, agentId: string): AgentRef | null {
    const agent = this.agents.get(agentKeyOf(attemptId, agentId))
    return agent ? refOf(agent.row) : null
  }

  /** Null for a step of a turn. */
  private lifeDetailOf(stored: StoredStep): AgentLifeDetail | null {
    const { step, attemptId } = stored.record
    switch (step.kind) {
      case 'agent_started': {
        const { kind, role, area, route, brief, start, lead } = step
        return {
          ...{ kind, role, area, brief, startedBy: start.by },
          lead: lead && {
            ...{ seq: lead.seq, route },
            postedBy: { workerId: lead.postedBy, agent: this.refIn(attemptId, lead.postedBy) },
          },
        }
      }
      case 'workspace_opened': {
        const result = resultOf(stored)
        return { kind: step.kind, folder: result?.kind === step.kind ? result.folder : null }
      }
      case 'agent_stopped':
        return step
      case 'updates_read':
      case 'model_asked':
      case 'tool_called':
      case 'relayed_tool_called':
        return null
    }
  }

  private turnDetailOf(
    stored: StoredStep,
    readTurn: (ref: TranscriptRef) => SavedTranscript<SavedTurn>,
  ): TurnStepDetail {
    const { step, attemptId, agentId } = stored.record
    const result = resultOf(stored)
    switch (step.kind) {
      case 'model_asked': {
        const served = result?.kind === step.kind ? result.served : null
        if (served === null) return { kind: step.kind, served, saved: NO_REPLY }
        const saved = readTurn(step.reply)
        if (saved.kind !== 'saved') return { kind: step.kind, served, saved }
        const { reasoning, reply } = saved.value
        return { kind: step.kind, served, saved: { kind: 'saved', value: { reasoning, reply } } }
      }
      case 'tool_called': {
        const { toolCallId } = step
        const key = callKeyOf(attemptId, toolCallId)
        // Two calls with one ID: nothing says which of them started the agent.
        const started = agentId === ROOT_AGENT_ID && this.rootCalls.get(key) === 1
        const facts = factsOf(stored)
        return {
          ...{ kind: step.kind, toolCallId, facts, leads: this.leadsOf(facts, stored.record) },
          relayed: this.relayedBy.get(stored.record.stepId) ?? [],
          startedAgent: (started && this.startedByCall.get(key)) || null,
          saved: this.sharesCallId(stored.record, step)
            ? SHARED_CALL_ID
            : savedCall(readTurn(step.turn), toolCallId),
        }
      }
      case 'relayed_tool_called': {
        const { kind, toolName, argv } = step
        const facts = factsOf(stored)
        const parent = this.shellOf(stored.record)?.row
        const texts = callOf(stored).facts?.relayed
        return {
          ...{ kind, toolName, argv, facts, leads: this.leadsOf(facts, stored.record) },
          parent: parent ? { stepId: parent.stepId, name: parent.name } : null,
          ...{ stdin: texts?.stdin ?? null, output: texts?.output ?? null },
        }
      }
      default:
        return { kind: 'updates_read', texts: result?.kind === 'updates_read' ? result.texts : [] }
    }
  }

  /** True when the model reused one call ID within a turn: the transcript then cannot say which call is which. */
  private sharesCallId(
    record: StartedRecord,
    { toolCallId }: Extract<LoopStep, { kind: 'tool_called' }>,
  ): boolean {
    return (this.callsOfTurn.get(turnCallKeyOf(record, toolCallId)) ?? []).length > 1
  }
}

const turnCallKeyOf = (record: StartedRecord, toolCallId: string): string =>
  JSON.stringify([turnIdOf(record), toolCallId])

function append<T>(lists: Map<string, T[]>, key: string, item: T): void {
  const list = lists.get(key)
  if (list) list.push(item)
  else lists.set(key, [item])
}

/** What a tool call's record says of it: nothing for any other step, a call still running, or an older record. */
function callOf(stored: StoredStep) {
  const none = { result: null, facts: null }
  if (stored.kind === 'open') return none
  const { outcome } = stored.record
  if (outcome.kind === 'failed') return { result: null, facts: outcome.facts }
  if (outcome.kind === 'stopped') return none
  const { result } = outcome
  return result.kind === 'tool_called' || result.kind === 'relayed_tool_called' ? result : none
}

const factsOf = (stored: StoredStep): CallDetail | null => callOf(stored).facts?.detail ?? null

function leadEventsOf(
  stored: StoredStep,
): readonly (Pick<LeadEvent, 'kind'> & Pick<LeadMove, 'seq'>)[] {
  const { step } = stored.record
  if (step.kind === 'agent_started')
    return step.lead ? [{ kind: 'prover_started', seq: step.lead.seq }] : []
  if (step.kind === 'agent_stopped')
    return step.unsettled.map(({ seq }) => ({ kind: 'left_unsettled', seq }))
  const detail = factsOf(stored)
  return detail?.kind === 'leads_board' || detail?.kind === 'proof' ? detail.leads : []
}

/** Null when a call that ended says nothing of its result: its record is older than results are. */
function confirmedIn(steps: readonly ReadStep[]): number | null {
  const calls = steps.filter(
    ({ row }) => row.kind === 'tool_called' && row.state.kind === 'succeeded',
  )
  if (calls.some(({ row }) => row.result === null)) return null
  return steps.filter(({ row }) => row.result?.kind === 'confirmed' && row.result.scored).length
}

const refOf = ({ id, name }: AgentRef): AgentRef => ({ id, name })

const rootFirst = (a: AgentRef, b: AgentRef): number =>
  Number(b.id === ROOT_AGENT_ID) - Number(a.id === ROOT_AGENT_ID)

/** A sub-worker's job: `finder: <area>`, or `prover: lead #12 <route>`. */
function jobOf({ role, area, route, lead }: AgentStart): string {
  return role === 'prover' && lead
    ? `${role}: lead #${lead.seq} ${route ?? area}`
    : `${role}: ${area}`
}

const resultOf = (stored: StoredStep) =>
  stored.kind === 'ended' && stored.record.outcome.kind === 'succeeded'
    ? stored.record.outcome.result
    : null

/** `steps` in start order. A failure on the way does not hide what cut the agent off in the end. */
function cutOffOf({ outcome }: LoopSpan, steps: readonly ReadStep[]): StopReason | null {
  const from = outcome === 'stopped' ? steps : outcome === 'failed' ? steps.slice(-1) : []
  const reasons = from.flatMap(({ row }) =>
    row.state.kind === 'stopped' ? [row.state.reason] : [],
  )
  return reasons.at(-1) ?? null
}

/** A sub-worker with no recorded stop is still at work, or was lost with its host. */
function unstopped(span: LoopSpan, live: boolean): LoopSpan {
  if (live) {
    const outcome = span.outcome === 'failed' ? 'failed' : 'running'
    return { ...span, outcome, end: { kind: 'running' } }
  }
  const { end } = span
  const lastSeenAt =
    end.kind === 'at' ? end.at : 'lastSeenAt' in end ? end.lastSeenAt : span.startedAt
  return { ...span, outcome: 'failed', end: { kind: 'unknown', lastSeenAt } }
}

/** `steps` has at least one. */
function spanOf(steps: readonly ReadStep[]): LoopSpan {
  let startedAt = Infinity
  let lastSeenAt = -Infinity
  const seen = new Set<LoopStepState['kind']>()
  for (const { row } of steps) {
    seen.add(row.state.kind)
    startedAt = Math.min(startedAt, row.startedAt)
    const took = 'durationMs' in row.state ? row.state.durationMs : 0
    lastSeenAt = Math.max(lastSeenAt, row.startedAt + took)
  }
  const outcome =
    seen.has('failed') || seen.has('did_not_finish')
      ? 'failed'
      : seen.has('running')
        ? 'running'
        : seen.has('stopped')
          ? 'stopped'
          : 'succeeded'
  const end = seen.has('running')
    ? ({ kind: 'running' } as const)
    : seen.has('did_not_finish')
      ? ({ kind: 'unknown', lastSeenAt } as const)
      : ({ kind: 'at', at: lastSeenAt } as const)
  return { kind: 'recorded', outcome, startedAt, end }
}

/** A failure anywhere marks the phase; a sub-worker that was only cut off does not, so the first agent's end decides. */
function phaseSpanOf(agents: readonly LoopSpan[]): LoopSpan | NotRecorded {
  const first = agents[0]
  if (!first) return NOT_RECORDED
  const has = (outcome: LoopSpan['outcome']) => agents.some(agent => agent.outcome === outcome)
  const outcome = has('failed') ? 'failed' : has('running') ? 'running' : first.outcome
  const running = agents.find(({ end }) => end.kind === 'running')
  const ends = agents.map(({ end, startedAt }) =>
    end.kind === 'at' ? end.at : end.kind === 'unknown' ? end.lastSeenAt : startedAt,
  )
  const last = Math.max(...ends)
  return {
    ...{ kind: 'recorded', outcome },
    startedAt: Math.min(...agents.map(({ startedAt }) => startedAt)),
    end: running
      ? running.end
      : agents.some(({ end }) => end.kind === 'unknown')
        ? { kind: 'unknown', lastSeenAt: last }
        : { kind: 'at', at: last },
  }
}

const NO_REPLY = { kind: 'unavailable', reason: 'The model returned no reply.' } as const
export const SHARED_CALL_ID = {
  kind: 'unavailable',
  reason:
    'The model gave two calls of this turn the same ID, so the transcript cannot tell them apart.',
} as const

function savedCall(
  turn: SavedTranscript<SavedTurn>,
  toolCallId: string,
): SavedTranscript<SavedToolCall> {
  if (turn.kind !== 'saved') return turn
  const call = turn.value.toolCalls.find(({ id }) => id === toolCallId)
  return call
    ? { kind: 'saved', value: call }
    : { kind: 'unavailable', reason: 'The transcript holds no call with this ID.' }
}
