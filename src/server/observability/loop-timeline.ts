/**
 * Run timeline, continuous loop: records what the Root and every sub-worker did in each turn (the text Kovo added, the
 * model call, each tool call), and why each sub-worker started and stopped. `loop-timeline-reader.ts` reads it back.
 *
 * The recorder only observes: it returns the call's own promise, adds no await and changes no message, and a failed trace
 * write is counted, never thrown. Records hold no model reply and no tool argument or output; they name the durable
 * transcript row that does (`TranscriptRef` plus the tool call's ID). A call made inside a shell command has no such row,
 * so its texts are files in the run's scratch folder. Rows are joined by those IDs, never by time.
 */
import { randomUUID } from 'node:crypto'
import { z } from 'zod'
import { isRunRefusal } from '../core/budgets/turn-gate.ts'
import type { HostRuntime } from '../core/fx/host-runtime.ts'
import {
  CallFacts,
  callFactsSchema,
  callResultSchema,
  heldLeadSchema,
  savedFileSchema,
  type CallDetail,
  type CallOutput,
  type RecordedCallFacts,
  type SavedFile,
} from './loop-call-facts.ts'
import { END_ENDED_EVENT, END_STARTED_EVENT, LoopEndRecorder, type LoopEnd } from './loop-end.ts'
import {
  cleanTexts,
  describeError,
  stepErrorSchema,
  TEXT_WITHHELD,
  type RunTimelineSink,
} from './step-record.ts'

export const STARTED_EVENT = 'timeline.loop_step_started'
export const ENDED_EVENT = 'timeline.loop_step_ended'
export const SYSTEM_PROMPT_EVENT = 'timeline.loop_system_prompt'
export const LOOP_EVENT_KINDS: readonly string[] = [
  ...[STARTED_EVENT, ENDED_EVENT, SYSTEM_PROMPT_EVENT],
  ...[END_STARTED_EVENT, END_ENDED_EVENT],
]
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

const agentStartSchema = z.strictObject({
  kind: z.literal('agent_started'),
  /** `finder` and `prover`: only in records of runs older than the one area-worker mode. */
  role: z.enum(['worker', 'finder', 'prover']),
  area: z.string(),
  /** The request the lead it follows names. */
  route: z.string().nullable(),
  start: z.discriminatedUnion('by', [
    z.strictObject({ by: z.literal('root'), toolCallId: z.string() }),
    /** Only in older records: the host then started a prover per open lead. */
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
  /** An attempt sibling proved its lead. */
  z.strictObject({ kind: z.literal('sibling_confirmed') }),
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

/** Why an agent went on in a fresh conversation. */
const restartReasonSchema = z.enum(['context_overflow', 'empty_response_retries'])
export type RestartReason = z.infer<typeof restartReasonSchema>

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
  z.strictObject({ kind: z.literal('context_restarted'), reason: restartReasonSchema }),
  /** A host builtin a shell command called. */
  z.strictObject({
    kind: z.literal('relayed_tool_called'),
    toolName: z.string(),
    argv: z.array(z.string()).readonly(),
    /** The shell call it ran in, of the same agent and turn; null when more or less than one was running. */
    parentToolCallId: z.string().nullable(),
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

/** Null in the records of a run older than these facts. */
const callFields = {
  result: callResultSchema.nullable().default(null),
  facts: callFactsSchema.nullable().default(null),
}
const resultSchema = z.discriminatedUnion('kind', [
  /** Each message Kovo added since the previous model call, in order. */
  z.strictObject({ kind: z.literal('updates_read'), texts: z.array(z.string()) }),
  z.strictObject({ kind: z.literal('model_asked'), served: servedSchema }),
  z.strictObject({ kind: z.literal('tool_called'), ...callFields }),
  z.strictObject({ kind: z.literal('relayed_tool_called'), ...callFields }),
  /** The pointers to its checkpoint the fresh conversation opens with. */
  z.strictObject({ kind: z.literal('context_restarted'), carriedOver: z.string() }),
  z.strictObject({ kind: z.literal('agent_started') }),
  z.strictObject({ kind: z.literal('workspace_opened'), folder: z.string() }),
  z.strictObject({ kind: z.literal('agent_stopped') }),
])
type LoopResult = z.infer<typeof resultSchema>

const cutOffSchema = z.enum([
  'run_stopped',
  'budget_spent',
  'deadline_passed',
  'stopped_by_root',
  'sibling_confirmed',
])
/** What cut an agent off. */
export type AgentCutOff = z.infer<typeof cutOffSchema>
/** `empty_replies`: the provider kept answering with nothing. */
const stopReasonSchema = z.enum([...cutOffSchema.options, 'empty_replies'])
export type StopReason = z.infer<typeof stopReasonSchema>
const outcomeSchema = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('succeeded'), result: resultSchema }),
  /** `facts`: of a tool call only. */
  z.strictObject({ kind: z.literal('failed'), error: stepErrorSchema, facts: callFields.facts }),
  /** Cut off by the end of the run or a stop asked of the agent alone, which is no failure of the step. */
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

/** A host builtin a shell command called, as the relay received it. */
export interface RelayedCall {
  readonly builtin: string
  readonly argv: readonly string[]
  readonly stdin: string | undefined
  /** Keeps a scrubbed text in the run's scratch folder; null when the run has none. */
  readonly save: (name: string, text: string) => SavedFile | null
}

/** One agent session's hooks. Each `run` is called once, at once, and its own promise is returned. */
export interface LoopAgentRecorder {
  beginTurn(turn: number): void
  /** `replyIndex`: the transcript index the served reply is appended at. */
  ask<R extends ModelResponse>(replyIndex: number, run: () => Promise<R>): Promise<R>
  /** `run` says what the call was and did, beyond its output, on the facts it is given. */
  tool<T extends CallOutput | void>(
    call: ToolCall,
    run: (facts: CallFacts) => Promise<T>,
  ): Promise<T>
  relayed<T extends CallOutput>(
    call: RelayedCall,
    run: (facts: CallFacts) => Promise<T>,
  ): Promise<T>
  /** `run` archives the conversation, opens a fresh one, and answers what that one carries over. */
  restart(reason: RestartReason, run: () => Promise<string>): Promise<string>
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
  readonly end: LoopEnd
}

/** The recorder of a sub-worker session that was never announced with `startAgent`. */
export const UNRECORDED_AGENT: LoopAgentRecorder = {
  beginTurn: () => {},
  ask: (_replyIndex, run) => run(),
  tool: (_call, run) => run(new CallFacts()),
  relayed: (_call, run) => run(new CallFacts()),
  restart: (_reason, run) => run(),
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
  const end = new LoopEndRecorder(writer, () =>
    [...agents.values()].map(({ agentId }) => agentId).filter(id => id !== ROOT_AGENT_ID),
  )
  return {
    end,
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
          end.agentStopped(recorder.agentId)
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

const succeededWith = (result: LoopResult): LoopOutcome => ({ kind: 'succeeded', result })

type Instant = { readonly wall: number; readonly monotonic: number }

/** Writes one bridge session's records and counts the ones it lost. */
class RecordWriter {
  readonly attemptId = randomUUID()
  private readonly sink: RunTimelineSink
  private readonly runId: string
  private readonly clock: Clock
  /** Trace writes, and facts, lost so far. */
  lost = 0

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
      const ended: EndedRecord = { ...started, durationMs, outcome, lostWrites: this.lost }
      return [ENDED_EVENT, `${labelOf(started)}: ${outcome.kind}`, ended]
    })
  }

  /** Facts a record had to go without. */
  noteLost(count: number): void {
    this.lost += count
  }

  /** False when the record was lost. */
  write(record: () => [kind: string, message: string, detail: Record<string, unknown>]): boolean {
    try {
      this.sink.event(this.runId, ...record())
      return true
    } catch {
      this.lost += 1 // reported by the attempt's next record; a trace write never fails the run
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
  /** The model's tool calls still being served. */
  private readonly calls = new Set<{ readonly id: string; readonly facts: CallFacts }>()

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
    return this.observe({ kind: 'workspace_opened' }, null, open, opened =>
      succeededWith({
        kind: 'workspace_opened',
        folder: this.scrubbed(() => folderOf(opened)),
      }),
    )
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
    return this.observe({ kind: 'model_asked', reply: this.reply }, this.turn, run, res =>
      succeededWith({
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
      }),
    )
  }

  tool<T extends CallOutput | void>(
    call: ToolCall,
    run: (facts: CallFacts) => Promise<T>,
  ): Promise<T> {
    const kind = 'tool_called'
    const facts = new CallFacts()
    const step = {
      kind,
      toolName: this.scrubbed(() => call.function.name),
      toolCallId: call.id,
      turn: this.reply,
    } as const
    const serving = { id: call.id, facts }
    this.calls.add(serving)
    const factsOf = () => this.recorded(facts, null)
    const result = this.observe(
      step,
      this.turn,
      () => run(facts),
      output => this.callOutcome(kind, facts, output, factsOf()),
      factsOf,
    )
    const settled = (): void => void this.calls.delete(serving)
    void result.then(settled, settled)
    return result
  }

  restart(reason: RestartReason, run: () => Promise<string>): Promise<string> {
    return this.observe({ kind: 'context_restarted', reason }, this.turn, run, carriedOver => {
      this.turnFrom = this.writer.now() // what the model reads next was added by the restart
      const text = this.scrubbed(() => carriedOver)
      return succeededWith({ kind: 'context_restarted', carriedOver: text })
    })
  }

  relayed<T extends CallOutput>(
    { builtin, argv, stdin, save }: RelayedCall,
    run: (facts: CallFacts) => Promise<T>,
  ): Promise<T> {
    const kind = 'relayed_tool_called'
    const facts = new CallFacts()
    const shells = [...this.calls].filter(call => call.facts.detail?.kind === 'shell')
    const step = {
      kind,
      toolName: builtin,
      argv: argv.map(word => this.scrubbed(() => word)),
      parentToolCallId: shells.length === 1 ? shells[0]!.id : null,
    } as const
    const id = randomUUID()
    const factsOf = (output: string | null): RecordedCallFacts => {
      const keep = (name: string, text: string | null | undefined): SavedFile | null => {
        if (!text) return null
        try {
          const clean = this.scrubbed(() => text)
          return save(`${id}-${name}.txt`, clean)
        } catch {
          this.writer.noteLost(1) // the record says the text was not kept
          return null
        }
      }
      const { detail } = facts
      const script = detail?.kind === 'probe' || detail?.kind === 'proof' ? detail.script : null
      return this.recorded(facts, {
        stdin: script === null ? keep('stdin', stdin) : null, // else the script is what it was given
        output: keep('output', output),
      })
    }
    return this.observe(
      step,
      this.turn,
      () => run(facts),
      output => this.callOutcome(kind, facts, output, factsOf(output.text)),
      () => factsOf(null),
    )
  }

  private recorded(facts: CallFacts, relayed: RecordedCallFacts['relayed']): RecordedCallFacts {
    this.writer.noteLost(facts.lost)
    const detail = cleanTexts(facts.detail, text => this.scrubbed(() => text))
    return { detail, relayed }
  }

  private callOutcome(
    kind: 'tool_called' | 'relayed_tool_called',
    collected: CallFacts,
    output: CallOutput | void,
    facts: RecordedCallFacts,
  ): LoopOutcome {
    if (output === undefined) return succeededWith({ kind, result: null, facts })
    const end = cleanTexts(collected.endWith(output), text => this.scrubbed(() => text))
    return end.kind === 'failed'
      ? { kind: 'failed', error: end.error, facts }
      : succeededWith({ kind, result: end.result, facts })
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
    outcomeOf: (value: T) => LoopOutcome,
    factsOf: () => RecordedCallFacts | null = () => null,
  ): Promise<T> {
    const { wall, monotonic } = this.writer.now()
    const started = this.record(step, turn, wall)
    this.writer.start(started)
    const end = (outcome: () => LoopOutcome): void =>
      this.writer.end(() => started, monotonic, outcome)
    const fail = (error: unknown): void => end(() => this.failureOf(error, factsOf))
    let result: Promise<T>
    try {
      result = run()
    } catch (error) {
      fail(error)
      throw error
    }
    // Observed on the side: the caller awaits the original promise, so its rejection stays the caller's to handle.
    void result.then(value => end(() => outcomeOf(value)), fail)
    return result
  }

  /** A step outside the turns that takes no time: one record. */
  private instant(stepOf: () => LoopStep, outcomeOf: () => LoopOutcome): void {
    const { wall, monotonic } = this.writer.now()
    this.writer.end(() => this.record(stepOf(), null, wall), monotonic, outcomeOf)
  }

  private failureOf(error: unknown, factsOf: () => RecordedCallFacts | null): LoopOutcome {
    if (this.agent.signal.aborted) return { kind: 'stopped', reason: this.agent.cutOffBy() }
    if (isRunRefusal(error)) return { kind: 'stopped', reason: 'budget_spent' }
    const described = describeError(error, this.agent.scrub)
    return { kind: 'failed', error: described, facts: factsOf() }
  }

  private stopOutcomeOf(cause: StopCause): LoopOutcome {
    switch (cause.kind) {
      case 'session_ended':
        return cause.status === 'finished'
          ? { kind: 'succeeded', result: { kind: 'agent_stopped' } }
          : { kind: 'stopped', reason: 'empty_replies' }
      case 'stopped_by_root':
      case 'sibling_confirmed':
        return { kind: 'stopped', reason: cause.kind }
      case 'run_stopped':
        return {
          kind: 'stopped',
          reason: cause.status === 'budget' ? 'budget_spent' : this.agent.cutOffBy(),
        }
      case 'infra_outage':
      case 'worker_error': {
        const { kind: name, status: code } = cause
        return { kind: 'failed', error: { name, code, message: deathOf(code) }, facts: null }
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

export function nameOf(step: LoopStep, detail: CallDetail | null): string {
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
    case 'context_restarted':
      return 'restart with a fresh context'
    case 'tool_called':
    case 'relayed_tool_called':
      return detail ? callNameOf(detail) : toolNameOf(step.toolName)
  }
}

/** The Root's control tools: their name alone says what a call does. */
function toolNameOf(toolName: string): string {
  switch (toolName) {
    case 'spawn_worker':
      return 'start a worker'
    case 'wait_for_workers':
      return 'wait for agents'
    case 'message_worker':
      return 'message an agent'
    case 'stop_worker':
      return 'stop an agent'
    case 'finish_scan':
      return 'finish the scan'
    default:
      return toolName
  }
}

function callNameOf(detail: CallDetail): string {
  switch (detail.kind) {
    case 'shell':
      return 'run a shell command'
    case 'probe':
      return 'probe the target'
    case 'proof':
      return ['try to prove a flaw', detail.target].filter(part => part !== null).join(': ')
    case 'role_facts':
      return 'look up role facts'
    case 'leads_board':
      return 'use the leads board'
    case 'code_graph':
      return 'query the code graph'
  }
}

/** What the page calls an agent nothing more is known of. */
export const agentNameOf = (agentId: string): string =>
  agentId === ROOT_AGENT_ID ? 'Root' : agentId

function labelOf({ agentId, turn, step }: StartedRecord): string {
  return `${agentNameOf(agentId)}${turn === null ? '' : ` turn ${turn}`}, ${nameOf(step, null)}`
}
