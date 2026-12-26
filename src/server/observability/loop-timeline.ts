/**
 * Run timeline, continuous loop: records what the Root and every sub-worker did in each turn (the text Kovo added, the
 * model call, each tool call), and why each sub-worker started and stopped. `loop-timeline-reader.ts` reads it back.
 *
 * The recorder only observes: it returns the call's own promise, adds no await and changes no message, and a failed trace
 * write is counted, never thrown. Records hold no model reply and no tool argument or output; they name the durable
 * transcript row that does (`TranscriptRef` plus the tool call's ID). Rows are joined by those IDs, never by time.
 */
import { randomUUID } from 'node:crypto'
import { z } from 'zod'
import { isRunRefusal } from '../core/budgets/turn-gate.ts'
import type { HostRuntime } from '../core/fx/host-runtime.ts'
import {
  describeError,
  stepErrorSchema,
  TEXT_WITHHELD,
  type RunTimelineSink,
} from './step-record.ts'

export const STARTED_EVENT = 'timeline.loop_step_started'
export const ENDED_EVENT = 'timeline.loop_step_ended'
export const SYSTEM_PROMPT_EVENT = 'timeline.loop_system_prompt'
export const LOOP_EVENT_KINDS: readonly string[] = [STARTED_EVENT, ENDED_EVENT, SYSTEM_PROMPT_EVENT]
export const ROOT_AGENT_ID = 'root'

const count = z.number().int().nonnegative()

/** The durable transcript row of one model turn. No key may be called `sessionId`: the event redactor blanks it. */
const transcriptRefSchema = z.strictObject({
  /** The transcript file's session ID. */
  file: z.string(),
  /** The agent's own session in that file, and the row's index in it. */
  branch: z.string(),
  index: count,
})
export type TranscriptRef = z.infer<typeof transcriptRefSchema>

/** A text kept in the run's scratch folder, as the run-file viewer names it. */
const savedFileSchema = z.strictObject({ path: z.string(), bytes: count })
export type SavedFile = z.infer<typeof savedFileSchema>

const heldLeadSchema = z.strictObject({ seq: count, route: z.string().nullable() })
/** A board lead an agent held without settling it. */
export type HeldLead = z.infer<typeof heldLeadSchema>

const agentStartSchema = z.strictObject({
  kind: z.literal('agent_started'),
  role: z.enum(['finder', 'prover']),
  area: z.string(),
  /** The request the lead it follows names. */
  route: z.string().nullable(),
  start: z.discriminatedUnion('by', [
    z.strictObject({ by: z.literal('root'), toolCallId: z.string() }),
    /** Kovo starts one prover per open lead. */
    z.strictObject({ by: z.literal('kovo') }),
  ]),
  lead: z.strictObject({ seq: count, postedBy: z.string() }).nullable(),
  brief: z.string(),
  /** Every sub-worker of an attempt has the same system prompt: one file, named by one `SYSTEM_PROMPT_EVENT`. */
  systemPromptId: z.string(),
})
export type AgentStart = z.infer<typeof agentStartSchema>

/** Why a sub-worker stopped, as the engine says it (`WorkerStopCause`). */
const stopCauseSchema = z.discriminatedUnion('kind', [
  z.strictObject({
    kind: z.literal('session_ended'),
    status: z.enum(['finished', 'empty_response']),
  }),
  z.strictObject({ kind: z.literal('stopped_by_root') }),
  z.strictObject({ kind: z.literal('run_stopped'), status: z.enum(['budget', 'aborted']) }),
  z.strictObject({
    kind: z.literal('infra_outage'),
    status: z.enum(['provider_outage', 'isolated_sandbox']),
  }),
  z.strictObject({
    kind: z.literal('worker_error'),
    status: z.enum(['unexpected', 'failed', 'launch_failed']),
  }),
])
type StopCause = z.infer<typeof stopCauseSchema>

const agentStopSchema = z.strictObject({
  kind: z.literal('agent_stopped'),
  cause: stopCauseSchema,
  /** Its last reply, or what it died of. */
  report: z.string(),
  confirmed: z.array(z.strictObject({ oracle: z.string(), receiptId: z.string() })).readonly(),
  unsettled: z.array(heldLeadSchema).readonly(),
})
export type AgentStop = z.infer<typeof agentStopSchema>

const stepSchema = z.discriminatedUnion('kind', [
  agentStartSchema,
  z.strictObject({ kind: z.literal('workspace_opened') }),
  agentStopSchema,
  z.strictObject({ kind: z.literal('updates_read') }),
  z.strictObject({ kind: z.literal('model_asked'), reply: transcriptRefSchema }),
  z.strictObject({
    kind: z.literal('tool_called'),
    toolName: z.string(),
    toolCallId: z.string(),
    /** The model turn that asked for the call. */
    turn: transcriptRefSchema,
  }),
])
export type LoopStep = z.infer<typeof stepSchema>

const servedSchema = z.strictObject({
  model: z.string(),
  finishReason: z.string().nullable(),
  toolCallCount: count,
  inputTokens: count,
  cachedInputTokens: count,
  outputTokens: count,
  costUsd: z.number().nonnegative(),
})
export type ServedModelCall = z.infer<typeof servedSchema>

const resultSchema = z.discriminatedUnion('kind', [
  /** Each message Kovo added since the previous model call, in order. */
  z.strictObject({ kind: z.literal('updates_read'), texts: z.array(z.string()) }),
  z.strictObject({ kind: z.literal('model_asked'), served: servedSchema }),
  z.strictObject({ kind: z.literal('tool_called') }),
  z.strictObject({ kind: z.literal('agent_started') }),
  z.strictObject({ kind: z.literal('workspace_opened'), folder: z.string() }),
  z.strictObject({ kind: z.literal('agent_stopped') }),
])
type LoopResult = z.infer<typeof resultSchema>

const cutOffSchema = z.enum(['run_stopped', 'budget_spent', 'deadline_passed', 'stopped_by_root'])
/** What cut an agent off. */
export type AgentCutOff = z.infer<typeof cutOffSchema>
/** `empty_replies`: the provider kept answering with nothing. */
const stopReasonSchema = z.enum([...cutOffSchema.options, 'empty_replies'])
export type StopReason = z.infer<typeof stopReasonSchema>
const outcomeSchema = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('succeeded'), result: resultSchema }),
  z.strictObject({ kind: z.literal('failed'), error: stepErrorSchema }),
  /** Cut off by the end of the run or by the Root, which is no failure of the step. */
  z.strictObject({ kind: z.literal('stopped'), reason: stopReasonSchema }),
])
type LoopOutcome = z.infer<typeof outcomeSchema>

export const startedSchema = z.strictObject({
  v: z.literal(1),
  stepId: z.string(),
  /** One per bridge session. A resumed run opens another, and names its sub-workers from `w1` again. */
  attemptId: z.string(),
  /** `ROOT_AGENT_ID`, or the sub-worker's ID. */
  agentId: z.string(),
  /**
   * 1-based; null for a sub-worker's start, workspace and stop, which are outside its turns. A model call the provider
   * refused for length is asked again within the same turn.
   */
  turn: z.number().int().positive().nullable(),
  step: stepSchema,
  /** Epoch milliseconds. */
  startedAt: z.number(),
})
/** Repeats the start record, so a lost start write never loses the outcome. */
export const endedSchema = startedSchema.extend({
  /** Monotonic. */
  durationMs: z.number().nonnegative(),
  outcome: outcomeSchema,
  /** Trace writes this attempt had lost by the time of this record. */
  lostWrites: count,
})
export type StartedRecord = z.infer<typeof startedSchema>
export type EndedRecord = z.infer<typeof endedSchema>

export const systemPromptSchema = z.strictObject({
  v: z.literal(1),
  systemPromptId: z.string(),
  file: savedFileSchema,
})

// --- Recording ---------------------------------------------------------------------------------------------------

/** The response fields a model call's record keeps. */
interface ModelResponse {
  readonly model: string
  readonly finishReason: string | null
  readonly toolCalls: readonly unknown[]
  readonly usage: Pick<
    ServedModelCall,
    'inputTokens' | 'cachedInputTokens' | 'outputTokens' | 'costUsd'
  >
}
interface ToolCall {
  readonly id: string
  readonly function: { readonly name: string }
}

/** One agent session's hooks. Each `run` is called once, at once, and its own promise is returned. */
export interface LoopAgentRecorder {
  beginTurn(turn: number): void
  /** `replyIndex`: the transcript index the served reply is appended at. */
  ask<R extends ModelResponse>(replyIndex: number, run: () => Promise<R>): Promise<R>
  tool<T>(call: ToolCall, run: () => Promise<T>): Promise<T>
}

export interface LoopAgent {
  readonly kind: 'root' | 'subworker'
  readonly sessionId: string
  readonly signal: AbortSignal
  /** Removes the run's known secrets from text before it reaches the event writer. */
  readonly scrub: (text: string) => string
}

/** A sub-worker as the host starts it. Its texts are scrubbed here. */
export interface StartedAgent
  extends Omit<LoopAgent, 'kind'>, Omit<AgentStart, 'kind' | 'systemPromptId'> {
  readonly agentId: string
  /** What cut it off; read only once `signal` is aborted. */
  readonly cutOffBy: () => AgentCutOff
  /**
   * Writes the scrubbed system prompt to the run's scratch folder. It stays out of the run's events, whose readers would
   * take the reject codes it explains for ones the run produced.
   */
  readonly savePrompt: (text: string) => SavedFile
}

/** A sub-worker's steps outside its turns. */
export interface LoopAgentLife {
  /** Runs `open` at once and returns its own promise. */
  workspace<T>(open: () => Promise<T>, folderOf: (opened: T) => string): Promise<T>
  /** Closes the agent's records; only the first call counts. */
  stopped(facts: () => Omit<AgentStop, 'kind'>): void
}

/** A message the host appended to an agent's conversation. */
export interface HostMessage {
  readonly sessionId: string
  /** `system` opens a new conversation. */
  readonly role: 'system' | 'user'
  /** Read only for a recorded agent; the caller's exact-secret scrub is already applied. */
  readonly text: () => string
}

export interface LoopTimeline {
  /** Records the start of a sub-worker, before its session exists. */
  startAgent(agent: StartedAgent): LoopAgentLife
  /** Opened after the agent's opening message: Turn-0 records the Root's, `startAgent` a sub-worker's brief. */
  openAgent(agent: LoopAgent): LoopAgentRecorder
  hostMessage(message: HostMessage): void
}

/** The recorder of a sub-worker session that was never announced with `startAgent`. */
export const UNRECORDED_AGENT: LoopAgentRecorder = {
  beginTurn: () => {},
  ask: (_replyIndex, run) => run(),
  tool: (_call, run) => run(),
}

type Clock = Pick<HostRuntime, 'wallNow' | 'monotonicNow'>

/** `transcriptFile`: the session ID of the run session's durable transcript. */
export function openLoopTimeline(
  sink: RunTimelineSink,
  runId: string,
  transcriptFile: string,
  clock: Clock,
): LoopTimeline {
  const writer = new RecordWriter(sink, runId, clock)
  const systemPromptId = randomUUID()
  let systemPromptSaved = false
  /** The live agents by session: a sub-worker leaves when it stops. */
  const agents = new Map<string, AgentRecorder>()
  return {
    startAgent: agent => {
      const { sessionId } = agent
      const recorder = new AgentRecorder(writer, transcriptFile, agent)
      agents.set(sessionId, recorder)
      recorder.started(agent, systemPromptId)
      return {
        workspace: (open, folderOf) => recorder.workspace(open, folderOf),
        stopped: facts => {
          if (agents.get(sessionId) !== recorder) return
          agents.delete(sessionId)
          recorder.stopped(facts)
        },
      }
    },
    openAgent: agent => {
      if (agent.kind === 'root') {
        const cutOffBy = () => 'run_stopped' as const
        const root = { ...agent, agentId: ROOT_AGENT_ID, cutOffBy, savePrompt: null }
        agents.set(agent.sessionId, new AgentRecorder(writer, transcriptFile, root))
      }
      const recorder = agents.get(agent.sessionId)
      recorder?.open()
      return recorder ?? UNRECORDED_AGENT
    },
    hostMessage: message => {
      const recorder = agents.get(message.sessionId)
      if (!recorder) return
      const { savePrompt } = recorder
      if (message.role === 'system' && !systemPromptSaved && savePrompt !== null)
        systemPromptSaved = writer.write(() => [
          SYSTEM_PROMPT_EVENT,
          'The system prompt every sub-worker shares',
          { v: 1, systemPromptId, file: savePrompt(recorder.scrubbed(message.text)) },
        ])
      recorder.hostMessage(message)
    },
  }
}

type Instant = { readonly wall: number; readonly monotonic: number }

/** Writes one bridge session's records and counts the ones it lost. */
class RecordWriter {
  readonly attemptId = randomUUID()
  private readonly sink: RunTimelineSink
  private readonly runId: string
  private readonly clock: Clock
  private lostWrites = 0

  constructor(sink: RunTimelineSink, runId: string, clock: Clock) {
    this.sink = sink
    this.runId = runId
    this.clock = clock
  }

  now(): Instant {
    return { wall: this.clock.wallNow(), monotonic: this.clock.monotonicNow() }
  }

  start(started: StartedRecord): void {
    this.write(() => [STARTED_EVENT, `${labelOf(started)}: started`, started])
  }

  end(startedOf: () => StartedRecord, from: number, outcomeOf: () => LoopOutcome): void {
    const durationMs = Math.max(0, this.clock.monotonicNow() - from)
    this.write(() => {
      const started = startedOf()
      const outcome = outcomeOf()
      const ended: EndedRecord = { ...started, durationMs, outcome, lostWrites: this.lostWrites }
      return [ENDED_EVENT, `${labelOf(started)}: ${outcome.kind}`, ended]
    })
  }

  /** False when the record was lost. */
  write(record: () => [kind: string, message: string, detail: Record<string, unknown>]): boolean {
    try {
      this.sink.event(this.runId, ...record())
      return true
    } catch {
      this.lostWrites += 1 // reported by the attempt's next record; a trace write never fails the run
      return false
    }
  }
}

type RecordedAgent = Omit<LoopAgent, 'kind'> &
  Pick<StartedAgent, 'agentId' | 'cutOffBy'> & {
    /** Null for the Root: Turn-0 records its opening. */
    readonly savePrompt: StartedAgent['savePrompt'] | null
  }

class AgentRecorder implements LoopAgentRecorder {
  private readonly writer: RecordWriter
  private readonly transcriptFile: string
  private readonly agent: RecordedAgent
  private opened = false
  private turn = 1
  private turnFrom: Instant
  /** Host messages the model has not been asked with yet. */
  private unread: string[] = []
  private reply: TranscriptRef

  constructor(writer: RecordWriter, transcriptFile: string, agent: RecordedAgent) {
    this.writer = writer
    this.transcriptFile = transcriptFile
    this.agent = agent
    this.turnFrom = writer.now()
    this.reply = this.refAt(0)
  }

  get agentId(): string {
    return this.agent.agentId
  }

  get savePrompt(): RecordedAgent['savePrompt'] {
    return this.agent.savePrompt
  }

  started({ role, area, route, start, lead, brief }: StartedAgent, systemPromptId: string): void {
    this.instant(
      () => ({
        ...{ kind: 'agent_started', role, start, lead, systemPromptId },
        area: this.scrubbed(() => area),
        route: route === null ? null : this.scrubbed(() => route),
        brief: this.scrubbed(() => brief),
      }),
      () => ({ kind: 'succeeded', result: { kind: 'agent_started' } }),
    )
  }

  workspace<T>(open: () => Promise<T>, folderOf: (opened: T) => string): Promise<T> {
    return this.observe({ kind: 'workspace_opened' }, null, open, opened => ({
      kind: 'workspace_opened',
      folder: this.scrubbed(() => folderOf(opened)),
    }))
  }

  stopped(factsOf: () => Omit<AgentStop, 'kind'>): void {
    let cause: StopCause
    this.instant(
      () => {
        const facts = factsOf()
        cause = facts.cause
        const report = this.scrubbed(() => facts.report)
        const unsettled = facts.unsettled.map(({ seq, route }) => ({
          seq,
          route: route === null ? null : this.scrubbed(() => route),
        }))
        return { kind: 'agent_stopped', ...facts, report, unsettled }
      },
      () => this.stopOutcomeOf(cause),
    )
  }

  /** Messages count from here on: the opening ones are recorded elsewhere. */
  open(): void {
    this.opened = true
    this.turnFrom = this.writer.now()
  }

  hostMessage({ role, text }: HostMessage): void {
    if (!this.opened) return
    if (role === 'system') this.unread = [] // a fresh conversation: the model never reads what the closed one was still owed
    else this.unread.push(this.scrubbed(text))
  }

  beginTurn(turn: number): void {
    this.turn = turn
    this.turnFrom = this.writer.now()
  }

  ask<R extends ModelResponse>(replyIndex: number, run: () => Promise<R>): Promise<R> {
    const texts = this.unread
    this.unread = []
    const updates = this.record({ kind: 'updates_read' }, this.turn, this.turnFrom.wall)
    this.writer.end(
      () => updates,
      this.turnFrom.monotonic,
      () => ({ kind: 'succeeded', result: { kind: 'updates_read', texts } }),
    )
    this.reply = this.refAt(replyIndex)
    return this.observe({ kind: 'model_asked', reply: this.reply }, this.turn, run, res => ({
      kind: 'model_asked',
      served: {
        model: this.agent.scrub(res.model),
        finishReason: res.finishReason,
        toolCallCount: res.toolCalls.length,
        inputTokens: res.usage.inputTokens,
        cachedInputTokens: res.usage.cachedInputTokens,
        outputTokens: res.usage.outputTokens,
        costUsd: res.usage.costUsd,
      },
    }))
  }

  tool<T>(call: ToolCall, run: () => Promise<T>): Promise<T> {
    const step = {
      kind: 'tool_called' as const,
      toolName: this.scrubbed(() => call.function.name),
      toolCallId: call.id,
      turn: this.reply,
    }
    return this.observe(step, this.turn, run, () => ({ kind: 'tool_called' }))
  }

  /** Text without the run's secrets, or a note that it could not be cleaned. */
  scrubbed(text: () => string): string {
    try {
      return this.agent.scrub(text())
    } catch {
      return TEXT_WITHHELD
    }
  }

  private observe<T>(
    step: LoopStep,
    turn: number | null,
    run: () => Promise<T>,
    resultOf: (value: T) => LoopResult,
  ): Promise<T> {
    const { wall, monotonic } = this.writer.now()
    const started = this.record(step, turn, wall)
    this.writer.start(started)
    const end = (outcomeOf: () => LoopOutcome): void =>
      this.writer.end(() => started, monotonic, outcomeOf)
    const fail = (error: unknown): void => end(() => this.failureOf(error))
    let result: Promise<T>
    try {
      result = run()
    } catch (error) {
      fail(error)
      throw error
    }
    // Observed on the side: the caller awaits the original promise, so its rejection stays the caller's to handle.
    void result.then(value => end(() => ({ kind: 'succeeded', result: resultOf(value) })), fail)
    return result
  }

  /** A step outside the turns that takes no time: one record. */
  private instant(stepOf: () => LoopStep, outcomeOf: () => LoopOutcome): void {
    const { wall, monotonic } = this.writer.now()
    this.writer.end(() => this.record(stepOf(), null, wall), monotonic, outcomeOf)
  }

  private failureOf(error: unknown): LoopOutcome {
    if (this.agent.signal.aborted) return { kind: 'stopped', reason: this.agent.cutOffBy() }
    if (isRunRefusal(error)) return { kind: 'stopped', reason: 'budget_spent' }
    return { kind: 'failed', error: describeError(error, this.agent.scrub) }
  }

  private stopOutcomeOf(cause: StopCause): LoopOutcome {
    switch (cause.kind) {
      case 'session_ended':
        return cause.status === 'finished'
          ? { kind: 'succeeded', result: { kind: 'agent_stopped' } }
          : { kind: 'stopped', reason: 'empty_replies' }
      case 'stopped_by_root':
        return { kind: 'stopped', reason: 'stopped_by_root' }
      case 'run_stopped':
        return {
          kind: 'stopped',
          reason: cause.status === 'budget' ? 'budget_spent' : this.agent.cutOffBy(),
        }
      case 'infra_outage':
      case 'worker_error': {
        const { kind: name, status: code } = cause
        return { kind: 'failed', error: { name, code, message: deathOf(code) } }
      }
    }
  }

  private record(step: LoopStep, turn: number | null, startedAt: number): StartedRecord {
    const { attemptId } = this.writer
    const { agentId } = this
    return { v: 1, stepId: randomUUID(), attemptId, agentId, turn, step, startedAt }
  }

  private refAt(index: number): TranscriptRef {
    return { file: this.transcriptFile, branch: this.agent.sessionId, index }
  }
}

/** What a dead agent died of; its report has the full error. */
function deathOf(status: Extract<StopCause, { kind: 'infra_outage' | 'worker_error' }>['status']) {
  switch (status) {
    case 'provider_outage':
      return 'The model provider stopped answering.'
    case 'isolated_sandbox':
      return 'Its sandbox stopped answering.'
    case 'unexpected':
      return 'It hit an unexpected error.'
    case 'failed':
      return 'It hit an error that also ended the run.'
    case 'launch_failed':
      return 'It could not be started.'
  }
}

export function nameOf(step: LoopStep): string {
  switch (step.kind) {
    case 'agent_started':
      return 'start the agent'
    case 'workspace_opened':
      return 'open its workspace'
    case 'agent_stopped':
      return 'stop the agent'
    case 'updates_read':
      return 'read updates from Kovo'
    case 'model_asked':
      return 'ask the model'
    case 'tool_called':
      return step.toolName
  }
}

function labelOf({ agentId, turn, step }: StartedRecord): string {
  const agent = agentId === ROOT_AGENT_ID ? 'Root' : agentId
  return `${agent}${turn === null ? '' : ` turn ${turn}`}, ${nameOf(step)}`
}
