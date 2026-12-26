/**
 * Run timeline, continuous loop: records what the Root did in every turn (the text Kovo added, the model call, each tool
 * call) and reads those records back as agent, turn and atomic-step rows.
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
  NOT_RECORDED,
  stepErrorSchema,
  TEXT_WITHHELD,
  type AtomicState,
  type NotRecorded,
  type RunTimelineEvent,
  type RunTimelineSink,
} from './step-record.ts'

const STARTED_EVENT = 'timeline.loop_step_started'
const ENDED_EVENT = 'timeline.loop_step_ended'
export const LOOP_EVENT_KINDS: readonly string[] = [STARTED_EVENT, ENDED_EVENT]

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

const stepSchema = z.discriminatedUnion('kind', [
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
type LoopStep = z.infer<typeof stepSchema>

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
])
type LoopResult = z.infer<typeof resultSchema>

const stopReasonSchema = z.enum(['run_stopped', 'budget_spent'])
const outcomeSchema = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('succeeded'), result: resultSchema }),
  z.strictObject({ kind: z.literal('failed'), error: stepErrorSchema }),
  /** Cut off by the end of the run, which is no failure of the step. */
  z.strictObject({ kind: z.literal('stopped'), reason: stopReasonSchema }),
])
type LoopOutcome = z.infer<typeof outcomeSchema>

const startedSchema = z.strictObject({
  v: z.literal(1),
  stepId: z.string(),
  attemptId: z.string(),
  agentId: z.literal('root'),
  /** 1-based. A model call the provider refused for length is asked again within the same turn. */
  turn: z.number().int().positive(),
  step: stepSchema,
  /** Epoch milliseconds. */
  startedAt: z.number(),
})
/** Repeats the start record, so a lost start write never loses the outcome. */
const endedSchema = startedSchema.extend({
  /** Monotonic. */
  durationMs: z.number().nonnegative(),
  outcome: outcomeSchema,
  /** Trace writes this attempt had lost by the time of this record. */
  lostWrites: count,
})
type StartedRecord = z.infer<typeof startedSchema>
type EndedRecord = z.infer<typeof endedSchema>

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

/** A message the host appended to an agent's conversation. */
export interface HostMessage {
  readonly sessionId: string
  /** `system` opens a new conversation. */
  readonly role: 'system' | 'user'
  /** Read only for a recorded agent; the caller's exact-secret scrub is already applied. */
  readonly text: () => string
}

export interface LoopTimeline {
  /** Opened after the agent's opening message, which Turn-0 records. */
  openAgent(agent: LoopAgent): LoopAgentRecorder
  hostMessage(message: HostMessage): void
}

/** Sub-workers are not recorded yet. */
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
  let root: RootRecorder | null = null
  return {
    openAgent: agent => {
      if (agent.kind === 'subworker') return UNRECORDED_AGENT
      root = new RootRecorder({ sink, runId, transcriptFile, clock, agent })
      return root
    },
    hostMessage: message => {
      if (root?.sessionId === message.sessionId) root.hostMessage(message)
    },
  }
}

interface RootRecorderDeps {
  readonly sink: RunTimelineSink
  readonly runId: string
  readonly transcriptFile: string
  readonly clock: Clock
  readonly agent: LoopAgent
}

class RootRecorder implements LoopAgentRecorder {
  private readonly attemptId = randomUUID()
  private readonly d: RootRecorderDeps
  private lostWrites = 0
  private turn = 1
  private turnFrom: { readonly wall: number; readonly monotonic: number }
  /** Host messages the model has not been asked with yet. */
  private unread: string[] = []
  private reply: TranscriptRef

  constructor(d: RootRecorderDeps) {
    this.d = d
    this.turnFrom = this.now()
    this.reply = this.refAt(0)
  }

  get sessionId(): string {
    return this.d.agent.sessionId
  }

  hostMessage({ role, text }: HostMessage): void {
    if (role === 'system') {
      this.unread = [] // a fresh conversation: the model never reads what the closed one was still owed
      return
    }
    try {
      this.unread.push(this.d.agent.scrub(text()))
    } catch {
      this.unread.push(TEXT_WITHHELD)
    }
  }

  beginTurn(turn: number): void {
    this.turn = turn
    this.turnFrom = this.now()
  }

  ask<R extends ModelResponse>(replyIndex: number, run: () => Promise<R>): Promise<R> {
    const texts = this.unread
    this.unread = []
    const updates = this.started({ kind: 'updates_read' }, this.turnFrom.wall)
    this.end(updates, this.turnFrom.monotonic, () => ({
      kind: 'succeeded',
      result: { kind: 'updates_read', texts },
    }))
    this.reply = this.refAt(replyIndex)
    return this.observe({ kind: 'model_asked', reply: this.reply }, run, res => ({
      kind: 'model_asked',
      served: {
        model: this.d.agent.scrub(res.model),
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
      toolName: this.scrubbed(call.function.name),
      toolCallId: call.id,
      turn: this.reply,
    }
    return this.observe(step, run, () => ({ kind: 'tool_called' }))
  }

  private observe<T>(
    step: LoopStep,
    run: () => Promise<T>,
    resultOf: (value: T) => LoopResult,
  ): Promise<T> {
    const { wall, monotonic } = this.now()
    const started = this.started(step, wall)
    this.write(() => [STARTED_EVENT, `${labelOf(started)}: started`, started])
    const fail = (error: unknown): void => this.end(started, monotonic, () => this.failureOf(error))
    let result: Promise<T>
    try {
      result = run()
    } catch (error) {
      fail(error)
      throw error
    }
    // Observed on the side: the caller awaits the original promise, so its rejection stays the caller's to handle.
    void result.then(
      value => this.end(started, monotonic, () => ({ kind: 'succeeded', result: resultOf(value) })),
      fail,
    )
    return result
  }

  private failureOf(error: unknown): LoopOutcome {
    if (this.d.agent.signal.aborted) return { kind: 'stopped', reason: 'run_stopped' }
    if (isRunRefusal(error)) return { kind: 'stopped', reason: 'budget_spent' }
    return { kind: 'failed', error: describeError(error, this.d.agent.scrub) }
  }

  private started(step: LoopStep, startedAt: number): StartedRecord {
    const { attemptId, turn } = this
    return { v: 1, stepId: randomUUID(), attemptId, agentId: 'root', turn, step, startedAt }
  }

  private end(started: StartedRecord, from: number, outcomeOf: () => LoopOutcome): void {
    const durationMs = Math.max(0, this.d.clock.monotonicNow() - from)
    this.write(() => {
      const outcome = outcomeOf()
      const ended: EndedRecord = { ...started, durationMs, outcome, lostWrites: this.lostWrites }
      return [ENDED_EVENT, `${labelOf(started)}: ${outcome.kind}`, ended]
    })
  }

  private write(record: () => [kind: string, message: string, detail: StartedRecord]): void {
    try {
      this.d.sink.event(this.d.runId, ...record())
    } catch {
      this.lostWrites += 1 // reported by the attempt's next record; a trace write never fails the run
    }
  }

  private scrubbed(text: string): string {
    try {
      return this.d.agent.scrub(text)
    } catch {
      return TEXT_WITHHELD
    }
  }

  private refAt(index: number): TranscriptRef {
    return { file: this.d.transcriptFile, branch: this.sessionId, index }
  }

  private now() {
    return { wall: this.d.clock.wallNow(), monotonic: this.d.clock.monotonicNow() }
  }
}

function nameOf(step: LoopStep): string {
  switch (step.kind) {
    case 'updates_read':
      return 'read updates from Kovo'
    case 'model_asked':
      return 'ask the model'
    case 'tool_called':
      return step.toolName
  }
}
const labelOf = ({ turn, step }: StartedRecord): string => `Root turn ${turn}, ${nameOf(step)}`

// --- Reading -----------------------------------------------------------------------------------------------------

type LoopStepState =
  | AtomicState
  | {
      readonly kind: 'stopped'
      readonly durationMs: number
      readonly reason: z.infer<typeof stopReasonSchema>
    }

export interface LoopStepRow {
  readonly stepId: string
  readonly kind: LoopStep['kind']
  readonly name: string
  readonly startedAt: number
  readonly state: LoopStepState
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

/** One agent's summary. Its turns, and their steps, are read on their own. */
interface LoopAgentRow {
  readonly id: 'root'
  readonly name: string
  readonly state: LoopSpan
}

export interface LoopPhase {
  readonly kind: 'loop'
  readonly key: 'continuous_loop'
  readonly name: 'Continuous loop'
  readonly state: LoopSpan | NotRecorded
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

export type LoopStepDetail =
  | { readonly kind: 'updates_read'; readonly texts: readonly string[] }
  | {
      readonly kind: 'model_asked'
      /** Null when the call returned no response. */
      readonly served: ServedModelCall | null
      readonly saved: SavedTranscript<Pick<SavedTurn, 'reasoning' | 'reply'>>
    }
  | {
      readonly kind: 'tool_called'
      readonly toolCallId: string
      readonly saved: SavedTranscript<SavedToolCall>
    }

export interface LoopStepPage {
  readonly row: LoopStepRow
  readonly agent: { readonly id: 'root'; readonly name: 'Root' }
  readonly turn: Pick<LoopTurnRow, 'id' | 'name'>
  readonly detail: LoopStepDetail
}

type StoredStep =
  | { readonly kind: 'open'; readonly record: StartedRecord }
  | { readonly kind: 'ended'; readonly record: EndedRecord }

function readRecords(events: readonly RunTimelineEvent[]) {
  const steps = new Map<string, StoredStep>()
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
    }
  }
  const lostWrites = [...lostByAttempt.values()].reduce((sum, lost) => sum + lost, 0)
  return { steps: [...steps.values()], lostWrites, unreadableRecords }
}

/** Steps by start time. Only an executing run, in its latest attempt, can have a running step. */
function readSteps(events: readonly RunTimelineEvent[], runIsExecuting: boolean) {
  const { steps, ...losses } = readRecords(events)
  const attempts = [...new Set(steps.map(({ record }) => record.attemptId))]
  const latest = runIsExecuting ? attempts.at(-1) : undefined
  const read = steps
    .map(stored => ({ stored, row: rowOf(stored, latest) }))
    .sort((a, b) => a.row.startedAt - b.row.startedAt)
  return { steps: read, attempts, ...losses }
}
type ReadStep = ReturnType<typeof readSteps>['steps'][number]

function rowOf(stored: StoredStep, runningAttempt: string | undefined): LoopStepRow {
  const { stepId, step, startedAt, attemptId } = stored.record
  const row = { stepId, kind: step.kind, name: nameOf(step), startedAt }
  if (stored.kind === 'open') {
    const state: LoopStepState =
      attemptId === runningAttempt
        ? { kind: 'running' }
        : { kind: 'did_not_finish', label: 'did not finish' }
    return { ...row, state }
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

function spanOf(steps: readonly ReadStep[]): LoopSpan | NotRecorded {
  if (!steps.length) return NOT_RECORDED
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

const turnIdOf = ({ record }: StoredStep): string => `turn-${record.attemptId}-${record.turn}`

/** A resumed run opens another attempt whose turns count from 1 again: number the attempts to tell them apart. */
function turnNameOf({ record }: StoredStep, attempts: readonly string[]): string {
  const attempt = attempts.length > 1 ? ` (attempt ${attempts.indexOf(record.attemptId) + 1})` : ''
  return `Turn ${record.turn}${attempt}`
}

/** The phase with its agents' summaries: no turn and no step. */
export function buildLoopPhase(
  events: readonly RunTimelineEvent[],
  runIsExecuting: boolean,
): {
  readonly phase: LoopPhase
  readonly lostWrites: number
  readonly unreadableRecords: number
} {
  const { steps, lostWrites, unreadableRecords } = readSteps(events, runIsExecuting)
  const state = spanOf(steps)
  const turns = new Set(steps.map(({ stored }) => turnIdOf(stored))).size
  const agents: LoopAgentRow[] =
    state.kind === 'recorded'
      ? [{ id: 'root', name: `Root (${turns} ${turns === 1 ? 'turn' : 'turns'})`, state }]
      : []
  const head = { kind: 'loop', key: 'continuous_loop', name: 'Continuous loop' } as const
  return { phase: { ...head, state, agents }, lostWrites, unreadableRecords }
}

/** Every turn of one agent, or null when the run recorded no such agent. */
export function buildAgentTurns(
  events: readonly RunTimelineEvent[],
  runIsExecuting: boolean,
  agentId: string,
): LoopTurnRow[] | null {
  const { steps, attempts } = readSteps(events, runIsExecuting)
  const own = steps.filter(({ stored }) => stored.record.agentId === agentId)
  if (!own.length) return null
  return [...Map.groupBy(own, ({ stored }) => turnIdOf(stored))].flatMap(([id, children]) => {
    const state = spanOf(children)
    if (state.kind !== 'recorded') return []
    return [{ id, name: turnNameOf(children[0]!.stored, attempts), state }]
  })
}

/** Every step of one turn, or null when the run recorded no such turn. */
export function buildTurnSteps(
  events: readonly RunTimelineEvent[],
  runIsExecuting: boolean,
  turnId: string,
): LoopStepRow[] | null {
  const rows = readSteps(events, runIsExecuting)
    .steps.filter(({ stored }) => turnIdOf(stored) === turnId)
    .map(({ row }) => row)
  return rows.length ? rows : null
}

/** One step with its full detail, or null when the loop recorded no such step. */
export function buildLoopStepPage(
  events: readonly RunTimelineEvent[],
  runIsExecuting: boolean,
  stepId: string,
  readTurn: (ref: TranscriptRef) => SavedTranscript<SavedTurn>,
): LoopStepPage | null {
  const { steps, attempts } = readSteps(events, runIsExecuting)
  const found = steps.find(({ row }) => row.stepId === stepId)
  if (!found) return null
  const { stored, row } = found
  return {
    row,
    agent: { id: 'root', name: 'Root' },
    turn: { id: turnIdOf(stored), name: turnNameOf(stored, attempts) },
    detail: detailOf(stored, sharesCallId(stored, steps), readTurn),
  }
}

/** True when the model reused one call ID within a turn: the transcript then cannot say which call is which. */
function sharesCallId({ record }: StoredStep, steps: readonly ReadStep[]): boolean {
  const { step } = record
  if (step.kind !== 'tool_called') return false
  const twins = steps.filter(({ stored }) => {
    const other = stored.record
    return (
      other.step.kind === 'tool_called' &&
      other.step.toolCallId === step.toolCallId &&
      other.step.turn.index === step.turn.index &&
      other.attemptId === record.attemptId
    )
  })
  return twins.length > 1
}

function detailOf(
  stored: StoredStep,
  sharedCallId: boolean,
  readTurn: (ref: TranscriptRef) => SavedTranscript<SavedTurn>,
): LoopStepDetail {
  const { step } = stored.record
  const result =
    stored.kind === 'ended' && stored.record.outcome.kind === 'succeeded'
      ? stored.record.outcome.result
      : null
  switch (step.kind) {
    case 'updates_read':
      return { kind: step.kind, texts: result?.kind === step.kind ? result.texts : [] }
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
      const saved = sharedCallId ? SHARED_CALL_ID : savedCall(readTurn(step.turn), toolCallId)
      return { kind: step.kind, toolCallId, saved }
    }
  }
}

const NO_REPLY = { kind: 'unavailable', reason: 'The model returned no reply.' } as const
const SHARED_CALL_ID = {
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
