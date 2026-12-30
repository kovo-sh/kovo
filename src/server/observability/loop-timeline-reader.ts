/**
 * Reads the continuous loop's records (`loop-timeline.ts`) back as agent rows, chats and atomic steps. Rows are joined by
 * agent, attempt, turn and tool-call ID, never by time. The shapes it returns are in `loop-timeline-pages.ts`.
 */
import { redact } from '../redact.ts'
import type { CallDetail, SavedFile } from './loop-call-facts.ts'
import { endDetailOf, endRows, type StoredEndStep } from './loop-end-reader.ts'
import {
  END_ENDED_EVENT,
  END_STARTED_EVENT,
  endEndedSchema,
  endStartedSchema,
  type LoopEndDetail,
} from './loop-end.ts'
import { failedTurnsOf, rootDiedIn } from './loop-failed-turns.ts'
import { phaseSpanOf, spanOf, type AgentRef } from './loop-span.ts'
import {
  append,
  callOf,
  confirmedIn,
  cutOffOf,
  factsOf,
  jobOf,
  leadEventsOf,
  leadsMovedAt,
  NO_REPLY,
  refOf,
  resultOf,
  rootFirst,
  savedCall,
  SHARED_CALL_ID,
  unstopped,
  type ReadStep,
  type StoredStep,
} from './loop-step-facts.ts'
import type {
  AgentLifeDetail,
  AgentLifeStep,
  LeadEvent,
  LeadHistory,
  LoopAgentRow,
  LoopEndPage,
  LoopPhase,
  LoopStepPage,
  LoopStepRow,
  LoopTurnRow,
  RemainingAgent,
  SavedPrompt,
  SavedTranscript,
  SavedTurn,
  TurnStepDetail,
} from './loop-timeline-pages.ts'
import {
  ENDED_EVENT,
  endedSchema,
  nameOf,
  ROOT_AGENT_ID,
  STARTED_EVENT,
  startedSchema,
  SYSTEM_PROMPT_EVENT,
  systemPromptSchema,
  type LoopStep,
  type StartedRecord,
  type TranscriptRef,
} from './loop-timeline.ts'
import { cleanTexts, type RunTimelineEvent } from './step-record.ts'

export { SHARED_CALL_ID } from './loop-step-facts.ts'
export type {
  AgentLifeDetail,
  AgentLifeStep,
  FailedTurn,
  LeadHistory,
  LoopEndPage,
  LoopPhase,
  LoopStepPage,
  LoopStepRow,
  LoopTurnRow,
  SavedToolCall,
  SavedTranscript,
  SavedTurn,
  TurnStepDetail,
} from './loop-timeline-pages.ts'

interface LoopTurn extends LoopTurnRow {
  readonly stepIds: readonly string[]
}

interface ReadAgent {
  /** Without its failed turns: which of its calls ran inside another is known once every agent is read. */
  readonly row: Omit<LoopAgentRow, 'failedTurns'>
  /** By start time. */
  readonly steps: readonly ReadStep[]
}

type Clean = (text: string) => string

function readRecords(events: readonly RunTimelineEvent[]) {
  const steps = new Map<string, StoredStep>()
  const systemPrompts = new Map<string, SavedFile>()
  const ends = new Map<string, StoredEndStep>()
  const attempts = new Set<string>()
  const lostByAttempt = new Map<string, number>()
  const noteEnded = ({ attemptId, lostWrites }: { attemptId: string; lostWrites: number }) =>
    lostByAttempt.set(attemptId, Math.max(lostByAttempt.get(attemptId) ?? 0, lostWrites))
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
      attempts.add(record.attemptId)
      noteEnded(record)
    } else if (event.kind === STARTED_EVENT) {
      const parsed = startedSchema.safeParse(event.detail)
      if (parsed.success) {
        steps.set(parsed.data.stepId, { kind: 'open', record: parsed.data })
        attempts.add(parsed.data.attemptId)
      } else unreadableRecords += 1
    } else if (event.kind === SYSTEM_PROMPT_EVENT) {
      const parsed = systemPromptSchema.safeParse(event.detail)
      if (parsed.success) systemPrompts.set(parsed.data.systemPromptId, parsed.data.file)
      else unreadableRecords += 1
    } else if (event.kind === END_ENDED_EVENT) {
      const { data: record } = endEndedSchema.safeParse(event.detail)
      if (record) {
        ends.set(record.stepId, { kind: 'ended', record })
        attempts.add(record.attemptId)
        noteEnded(record)
      } else unreadableRecords += 1
    } else if (event.kind === END_STARTED_EVENT) {
      const { data: record } = endStartedSchema.safeParse(event.detail)
      if (record) {
        ends.set(record.stepId, { kind: 'open', record })
        attempts.add(record.attemptId)
      } else unreadableRecords += 1
    }
  }
  const lostWrites = [...lostByAttempt.values()].reduce((sum, lost) => sum + lost, 0)
  return {
    ...{ steps: [...steps.values()], ends: [...ends.values()], attempts: [...attempts] },
    ...{ systemPrompts, lostWrites, unreadableRecords },
  }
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
  private readonly ends: readonly StoredEndStep[]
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
  /** By `leadKeyOf`, in the order they happened (`leadsMovedAt`). */
  private readonly leadEvents = new Map<string, LeadEvent[]>()

  /** Only an executing run, in its latest attempt, can have a running step. */
  constructor(events: readonly RunTimelineEvent[], runIsExecuting: boolean) {
    const { steps, ends, attempts, ...read } = readRecords(events)
    const { systemPrompts, lostWrites, unreadableRecords } = read
    this.lostWrites = lostWrites
    this.unreadableRecords = unreadableRecords
    this.runIsExecuting = runIsExecuting
    this.systemPrompts = systemPrompts
    this.attempts = attempts
    this.ends = ends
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
          const event = { kind, at: leadsMovedAt(step.stored), stepId: step.row.stepId }
          append(this.leadEvents, leadKeyOf(attemptId, seq), { ...event, agent: refOf(row) })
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

  /** The phase with its agents' summaries: no turn, and no step but the end's. */
  phase(clean: Clean = text => redact(text)): LoopPhase {
    const agents = [...this.agents.values()]
      .map(agent => this.agentRowOf(agent, clean))
      .sort((a, b) => rootFirst(a, b) || a.state.startedAt - b.state.startedAt)
    const head = { kind: 'loop', key: 'continuous_loop', name: 'Continuous loop' } as const
    const ends = endRows(this.ends, this.attempts, this.runIsExecuting, clean)
    return {
      ...head,
      state: phaseSpanOf([...agents, ...ends].map(({ state }) => state)),
      agents,
      ends,
    }
  }

  /** One step of "End the loop", or null when the loop recorded no such step. */
  endPage(stepId: string, clean: Clean): LoopEndPage | null {
    const step = this.ends.find(({ record }) => record.stepId === stepId)
    if (!step) return null
    const { attemptId } = step.record
    for (const { key, name, steps } of endRows(
      ...([this.ends, this.attempts, this.runIsExecuting, clean] as const),
    )) {
      const row = steps.find(candidate => candidate.stepId === stepId)
      if (!row) continue
      const detail = this.endDetailIn(attemptId, endDetailOf(step, clean), clean)
      return { phase: 'end_the_loop', row, parent: { key, name }, detail }
    }
    return null
  }

  private endDetailIn(
    attemptId: string,
    detail: LoopEndDetail | null,
    clean: Clean,
  ): LoopEndPage['detail'] {
    switch (detail?.kind) {
      case undefined:
        return null
      case 'stop_reason_recorded':
        return detail
      case 'remaining_agents_stopped': {
        const agents = detail.agentIds.map((agentId): RemainingAgent => {
          const agent = this.agents.get(agentKeyOf(attemptId, agentId))
          const start = agent?.steps.find(({ row }) => row.kind === 'agent_started')
          const step = start?.stored.record.step
          if (!agent || step?.kind !== 'agent_started')
            return { agentId, row: agent ? this.agentRowOf(agent, clean) : null, work: null }
          const { role, area, route, lead } = step
          const work = cleanTexts({ role, area, route, lead }, clean)
          return { agentId, row: this.agentRowOf(agent, clean), work }
        })
        return { kind: detail.kind, agents }
      }
      case 'open_proofs_settled': {
        const proofs = detail.proofs.map(({ agentId, ...proof }) => ({
          ...{ ...proof, agent: this.refIn(attemptId, agentId)?.name ?? agentId },
        }))
        return { kind: detail.kind, proofs }
      }
      case 'results_saved':
        return { ...detail, replaced: this.savedAfter(attemptId) }
    }
  }

  /** Attempts whose records name the Root alone, each with the transcript that holds every agent of it. */
  rootOnlyAttempts(): {
    readonly attempt: number
    readonly isOnly: boolean
    readonly file: string
  }[] {
    const files = new Map<string, string>()
    const withWorkers = new Set<string>()
    for (const { stored } of this.steps.values()) {
      const { attemptId, agentId, step } = stored.record
      if (agentId !== ROOT_AGENT_ID) withWorkers.add(attemptId)
      else if (step.kind === 'model_asked') files.set(attemptId, step.reply.file)
    }
    return this.attempts.flatMap((attemptId, index) => {
      const file = files.get(attemptId)
      if (file === undefined || withWorkers.has(attemptId)) return []
      return [{ attempt: index + 1, isOnly: this.attempts.length === 1, file }]
    })
  }

  /** Who sent each request of a probe or a proof, by exchange ID. */
  senders(): ReadonlyMap<string, AgentRef> {
    const senders = new Map<string, AgentRef>()
    for (const { row, steps } of this.agents.values())
      for (const { stored } of steps) {
        const facts = factsOf(stored)
        const requests =
          facts?.kind === 'probe'
            ? facts.requests
            : facts?.kind === 'proof' && facts.requests.kind === 'recorded'
              ? [...facts.requests.round1, ...facts.requests.round2]
              : []
        for (const { exchangeId } of requests) senders.set(exchangeId, refOf(row))
      }
    return senders
  }

  private agentRowOf(agent: ReadAgent, clean: Clean): LoopAgentRow {
    const shellOf = ({ stored }: ReadStep) => this.shellOf(stored.record)
    return { ...agent.row, failedTurns: failedTurnsOf(this.turnsOf(agent), shellOf, clean) }
  }

  /** An agent's turns in the order they started. */
  private turnsOf({ steps }: Pick<ReadAgent, 'steps'>) {
    const inTurns = steps.filter(({ stored }) => stored.record.turn !== null)
    return [...Map.groupBy(inTurns, ({ stored }) => turnIdOf(stored.record))].map(([id, own]) => ({
      ...{ id, name: this.turnNameOf(own[0]!.stored.record), steps: own },
    }))
  }

  /** One agent's turns, and its steps before and after them; null when the run recorded no such agent. */
  chat(agentId: string) {
    const agent = [...this.agents.values()].find(({ row }) => row.id === agentId)
    if (!agent) return null
    const life = agent.steps.filter(({ stored }) => stored.record.turn === null)
    const turns = this.turnsOf(agent).map(
      ({ id, name, steps }): LoopTurn => ({
        ...{ id, name, state: spanOf(steps.map(({ row }) => row)) },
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

  private savedAfter(attemptId: string): boolean {
    const later = this.attempts.slice(this.attempts.indexOf(attemptId) + 1)
    return this.ends.some(
      step =>
        step.kind === 'ended' &&
        step.record.detail.kind === 'results_saved' &&
        later.includes(step.record.attemptId),
    )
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
    const span = spanOf(steps.map(({ row }) => row))
    if (agentId === ROOT_AGENT_ID) {
      // A turn the run stopped in right after a restart never reached the model.
      const inTurns = own.filter(({ record }) => record.step.kind !== 'context_restarted')
      const turns = new Set(inTurns.map(({ record }) => turnIdOf(record))).size
      const name = `Root (${turns} ${turns === 1 ? 'turn' : 'turns'})`
      const finished = steps.some(({ row }) => row.result?.kind === 'accepted')
      const stopped = cutOffOf(span, steps)
      const died = !finished && stopped === null && this.rootDied(steps)
      const ending = { stop: stopped, finished, confirmed: confirmedIn(steps), died }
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
        died: stop ? stop.kind === 'ended' && stop.record.outcome.kind === 'failed' : !live,
      },
      steps,
    }
  }

  /** While the loop goes on, the Root may still ask the model again. */
  private rootDied(steps: readonly ReadStep[]): boolean {
    const latest = this.attempts.at(-1)
    const reason = this.ends
      .flatMap(end => (end.kind === 'ended' && end.record.attemptId === latest ? [end.record] : []))
      .map(({ detail }) => (detail.kind === 'stop_reason_recorded' ? detail.reason : null))
      .find(found => found !== null)
    if (this.runIsExecuting && reason === undefined) return false
    return rootDiedIn(this.turnsOf({ steps }).at(-1)?.steps ?? [], reason === 'error')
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
      case 'context_restarted':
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
      case 'context_restarted': {
        const carriedOver = result?.kind === step.kind ? result.carriedOver : null
        return { kind: step.kind, reason: step.reason, carriedOver }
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
