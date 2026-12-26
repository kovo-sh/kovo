/**
 * Team-only read API behind the run timeline page:
 *   GET /api/runs/$runId/timeline                    the phase tree; the continuous loop lists its agents only
 *   GET /api/runs/$runId/timeline/agents/$agentId    one agent's chat: its turns with their texts, replies and tool calls;
 *                                                    `?start=&end=` picks turns as `Array.prototype.slice` does
 *   GET /api/runs/$runId/timeline/$stepId            one atomic step with its full detail
 *
 * A run without loop records (it is older than they are) shows its Root from the saved transcript alone. That says what
 * was done and when each turn was saved, but not when anything started: such rows are `from_transcript`.
 *
 * Without the dev setting every request gets the same 404, before the run is looked up.
 */
import { createHash } from 'node:crypto'
import { z } from 'zod'
import { id } from '../../../domain.ts'
import type { SessionId } from '../../../shared/brands.ts'
import { loadRunPersonaKeyring } from '../../boundary/custody/vault.ts'
import { isRunTimelineEnabled } from '../../core/config/index.ts'
import { parseSessionId } from '../../core/ids/custody-ids.ts'
import { requireRedactionKeyring } from '../../core/result/stage-result.ts'
import { isRootConversationId } from '../../engine/coding-swarm/types.ts'
import {
  buildAgentTurns,
  buildLoopStepPage,
  buildTurnSteps,
  LOOP_EVENT_KINDS,
  type LoopPhase,
  type LoopStepDetail,
  type LoopStepPage as RecordedStepPage,
  type LoopStepRow,
  type LoopTurnRow,
  type SavedToolCall,
  type SavedTranscript,
  type SavedTurn,
  type ServedModelCall,
  type TranscriptRef,
} from '../../observability/loop-timeline.ts'
import {
  buildPostLoopStepPage,
  type PostLoopStepPage as RecordedPostLoopPage,
} from '../../observability/post-loop-timeline.ts'
import {
  buildRunTimeline,
  buildTimelineStepPage,
  RUN_TIMELINE_EVENT_KINDS,
  type RunTimeline as RecordedTimeline,
  type RunTimelineEvent,
  type TimelineStepPage as Turn0StepPage,
} from '../../observability/run-timeline-tracer.ts'
import { TEXT_WITHHELD } from '../../observability/step-record.ts'
import { redact, redactJsonValue, type NamedSecret } from '../../redact.ts'
import {
  createSessionQuery,
  SessionDbUnreadableError,
  type SessionToolCall,
  type SessionTurn,
} from '../../session-query/index.ts'
import type { Store } from '../../store.ts'

export type { LoopSpan, LoopStepRow } from '../../observability/loop-timeline.ts'

/** What the saved transcript says about time. Null: not recorded. */
interface SavedTimes {
  readonly kind: 'from_transcript'
  /** Epoch milliseconds at which the row was saved, which is after the work it holds. Never a start time. */
  readonly savedAt: number | null
  /** Of a turn or its reply: how long the model call took. Of a tool call: how long the tool ran. */
  readonly durationMs: number | null
}
/** A step known from the saved transcript alone. */
interface SavedStepRow extends Pick<LoopStepRow, 'stepId' | 'name'> {
  readonly kind: 'model_asked' | 'tool_called'
  readonly startedAt: null
  readonly state: SavedTimes & { readonly outcome: 'returned' | 'returned_error' | 'no_result' }
}
type OrSaved<T extends { readonly state: unknown }> = Omit<T, 'state'> & {
  readonly state: T['state'] | typeof FROM_TRANSCRIPT
}
type LoopPhaseRow = Omit<OrSaved<LoopPhase>, 'agents'> & {
  readonly agents: readonly OrSaved<LoopPhase['agents'][number]>[]
}
const FROM_TRANSCRIPT = { kind: 'from_transcript', label: 'times not recorded' } as const

export interface RunTimeline extends Omit<RecordedTimeline, 'phases'> {
  readonly phases: readonly (
    | Exclude<RecordedTimeline['phases'][number], LoopPhase>
    | LoopPhaseRow
  )[]
}
/** A post-loop step page names its run, so a proof attempt can link to its recorded request. */
export type TimelineStepPage = Turn0StepPage | (RecordedPostLoopPage & { readonly runId: string })
export interface LoopStepPage extends Omit<RecordedStepPage, 'row'> {
  readonly row: LoopStepRow | SavedStepRow
}

/** One step of a chat turn: its page's detail, except that a tool call's output stays on that page. */
export interface ChatStep {
  readonly row: LoopStepPage['row']
  readonly detail:
    | Exclude<LoopStepDetail, { kind: 'tool_called' }>
    | {
        readonly kind: 'tool_called'
        readonly saved: SavedTranscript<Pick<SavedToolCall, 'arguments'>>
      }
}
export interface ChatTurn extends Pick<LoopTurnRow, 'name'> {
  /** `from_transcript`: Kovo's messages of this turn were not recorded either. */
  readonly state: LoopTurnRow['state'] | SavedTimes
  /** 1-based place among all of the agent's turns. A resumed run counts on, while turn names start again. */
  readonly position: number
  readonly steps: readonly ChatStep[]
}
/** Consecutive turns of one agent, oldest first. */
export interface AgentChat {
  /** Every turn the agent has, returned here or not. */
  readonly turnCount: number
  readonly turns: readonly ChatTurn[]
}

export type RunTimelineQuery =
  | { readonly kind: 'timeline'; readonly runId: string }
  | {
      readonly kind: 'agent'
      readonly runId: string
      readonly agentId: string
      /** The query parameters as sent; null when absent. */
      readonly start: string | null
      readonly end: string | null
    }
  | { readonly kind: 'step'; readonly runId: string; readonly stepId: string }

const HEADERS = { 'cache-control': 'no-store' }
const refuse = (status: 400 | 404, text: string) => new Response(text, { status, headers: HEADERS })

/** `openStore` runs only once the setting and the run ID have passed. */
export function runTimelineResponse(openStore: () => Store, query: RunTimelineQuery): Response {
  if (!isRunTimelineEnabled()) return refuse(404, 'Not found.')
  const { runId } = query
  if (!id.safeParse(runId).success) return refuse(400, 'Invalid run ID.')
  const store = openStore()
  let run: ReturnType<Store['run']>
  try {
    run = store.run(runId)
    store.getRunTenant(runId)
  } catch {
    return refuse(404, 'Run not found.') // same answer for a missing run and another tenant's run
  }
  const events = store.eventsOfKinds(runId, RUN_TIMELINE_EVENT_KINDS)
  const executing = run.status === 'running'
  const hasLoopRecords = events.some(({ kind }) => LOOP_EVENT_KINDS.includes(kind))
  const secretsOf = secretsReader(store, run)
  const clean = (text: string): string => {
    const secrets = secretsOf()
    return secrets === null ? TEXT_WITHHELD : redact(text, secrets)
  }
  const answer = (body: object | null, missing: string): Response =>
    body === null ? refuse(404, missing) : Response.json({ runId, ...body }, { headers: HEADERS })
  switch (query.kind) {
    case 'timeline': {
      const timeline = buildRunTimeline(events, executing, clean)
      return answer(
        hasLoopRecords ? timeline : withSavedRoot(timeline, readSavedRoot(store, runId)),
        'Run not found.',
      )
    }
    case 'agent': {
      const range = z.tuple([turnOffset, turnOffset]).safeParse([query.start, query.end])
      if (!range.success) return refuse(400, 'Invalid turn range.')
      const { agentId } = query
      const readTurn = savedTurnReader(store.directory, secretsOf)
      const chat = hasLoopRecords
        ? buildAgentChat(events, executing, agentId, range.data, readTurn)
        : savedRootChat(readSavedRoot(store, runId), agentId, range.data, secretsOf)
      return answer(chat, 'Agent not found.')
    }
    case 'step': {
      const page =
        buildTimelineStepPage(events, executing, query.stepId) ??
        buildPostLoopStepPage(events, query.stepId, clean) ??
        (hasLoopRecords
          ? buildLoopStepPage(
              ...([events, executing, query.stepId] as const),
              savedTurnReader(store.directory, secretsOf),
            )
          : savedStepPage(readSavedRoot(store, runId), query.stepId, secretsOf))
      return answer(page, 'Step not found.')
    }
  }
}

/** One `slice` argument; absent means that end of the chat. */
const turnOffset = z
  .string()
  .transform(Number)
  .pipe(z.number().int())
  .nullable()
  .transform(offset => offset ?? undefined)

const turnKeySchema = z.object({ attemptId: z.string(), turn: z.number() })

/** The chosen turns of one agent, or null when the run recorded no such agent. */
function buildAgentChat(
  events: readonly RunTimelineEvent[],
  executing: boolean,
  agentId: string,
  range: readonly [start: number | undefined, end: number | undefined],
  readTurn: (ref: TranscriptRef) => SavedTranscript<SavedTurn>,
): AgentChat | null {
  const all = buildAgentTurns(events, executing, agentId)
  if (!all) return null
  // Each turn is then read from its own records, so a page costs its own turns and not the whole run once per step.
  const groups = Map.groupBy(events, ({ detail }) => {
    const key = turnKeySchema.safeParse(detail)
    return key.success ? `${key.data.attemptId} ${key.data.turn}` : null
  })
  const recordsOf = new Map(
    [...groups.values()].flatMap(records =>
      (buildAgentTurns(records, false, agentId) ?? []).map(turn => [turn.id, records] as const),
    ),
  )
  const turns = all
    .map((turn, index) => ({ ...turn, position: index + 1 }))
    .slice(...range)
    .map(({ id: turnId, name, state, position }): ChatTurn => {
      const records = recordsOf.get(turnId) ?? []
      const running = state.end.kind === 'running'
      const steps = (buildTurnSteps(records, running, turnId) ?? []).flatMap(({ stepId }) => {
        const page = buildLoopStepPage(records, running, stepId, readTurn)
        return page ? [chatStepOf(page.row, page.detail)] : []
      })
      return { position, name, state, steps }
    })
  return { turnCount: all.length, turns }
}

function chatStepOf(row: ChatStep['row'], detail: LoopStepDetail): ChatStep {
  if (detail.kind !== 'tool_called') return { row, detail }
  const { kind, saved } = detail
  if (saved.kind !== 'saved') return { row, detail: { kind, saved } }
  const value = { arguments: saved.value.arguments }
  return { row, detail: { kind, saved: { kind: 'saved', value } } }
}

const unavailable = (reason: string) => ({ kind: 'unavailable', reason }) as const

const available = <T>(value: T): SavedTranscript<T> => ({ kind: 'saved', value })
const WITHHELD = unavailable('Withheld: the run’s secrets could not be loaded to redact it.')

/** The run's current secrets, loaded once and only when needed. Null: they could not be, so nothing may be shown. */
type SecretsOf = () => NamedSecret[] | null
function secretsReader(
  store: Store,
  run: { readonly id: string; readonly projectId: string },
): SecretsOf {
  let secrets: NamedSecret[] | null | undefined
  return () => {
    if (secrets !== undefined) return secrets
    try {
      secrets = requireRedactionKeyring([loadRunPersonaKeyring(store, run)], 'run timeline')
    } catch {
      secrets = null
    }
    return secrets
  }
}

/** Reads model turns of the durable transcript, redacted again with the run's current keyring; one request reads each once. */
function savedTurnReader(
  directory: string,
  secretsOf: SecretsOf,
): (ref: TranscriptRef) => SavedTranscript<SavedTurn> {
  const read = new Map<string, SavedTranscript<SavedTurn>>()
  return ref => {
    const key = JSON.stringify([ref.file, ref.branch, ref.index])
    const known = read.get(key)
    if (known) return known
    const secrets = secretsOf()
    if (secrets === null) return WITHHELD
    const saved = readSavedTurn(directory, ref, secrets)
    read.set(key, saved)
    return saved
  }
}

function readSavedTurn(
  directory: string,
  ref: TranscriptRef,
  secrets: NamedSecret[],
): SavedTranscript<SavedTurn> {
  const sessionId = parseSessionId(ref.file)
  if (sessionId === null) return unavailable('The record names no valid transcript.')
  let session
  try {
    const at = { branchId: ref.branch, branchTurn: ref.index }
    session = createSessionQuery(directory).turn(sessionId, at)
  } catch {
    return unavailable('The saved transcript could not be read.')
  }
  const turn = session.kind === 'read' ? session.turns[0] : undefined
  if (!turn)
    return unavailable(
      'This turn is not in the saved transcript. A running turn is saved when the next one starts.',
    )
  return available(redactedTurn(turn, secrets))
}

function redactedTurn(turn: SessionTurn, secrets: NamedSecret[]): SavedTurn {
  const clean = (text: string): string => redact(text, secrets)
  const argumentsOf = (value: unknown): string => {
    const redacted = redactJsonValue(value, secrets)
    return clean(typeof redacted === 'string' ? redacted : JSON.stringify(redacted, null, 2))
  }
  return {
    reasoning: clean(turn.thinking.join('\n')),
    reply: clean(turn.text.join('\n')),
    toolCalls: turn.toolCalls.map(({ id: callId, arguments: args, result }) => ({
      id: callId,
      arguments: argumentsOf(args),
      output: result.kind === 'returned' ? clean(result.text) : null,
    })),
  }
}

// --- Runs without loop records: the Root from the saved transcript ---------------------------------------------------

/** One Root turn and the transcript file it is in. */
interface RootTurn {
  readonly file: SessionId
  readonly turn: SessionTurn
}
interface SavedRoot {
  /** Oldest first. */
  readonly turns: readonly RootTurn[]
  /** Transcripts and transcript rows that could not be read: turns may be missing. */
  readonly unreadable: number
}

function readSavedRoot(store: Store, runId: string): SavedRoot {
  const sessions: RootTurn[][] = []
  let unreadable = 0
  for (const name of store.session.collectRunCleanupFiles(runId).sessionIds) {
    const file = parseSessionId(name)
    if (file === null) {
      unreadable += 1
      continue
    }
    try {
      const session = createSessionQuery(store.directory).session(file)
      if (session.kind === 'absent') continue
      unreadable += session.unreadableRows
      // One file holds every agent of the run, each under `<runId>:<conversation ID>`.
      const own = session.turns.filter(
        ({ branchId }) =>
          branchId?.startsWith(`${runId}:`) &&
          isRootConversationId(branchId.slice(runId.length + 1)),
      )
      if (own.length) sessions.push(own.map(turn => ({ file, turn })))
    } catch (error) {
      if (!(error instanceof SessionDbUnreadableError)) throw error
      unreadable += 1
    }
  }
  const savedAt = ([first]: RootTurn[]) => first?.turn.timestamp ?? 0
  return { turns: sessions.sort((a, b) => savedAt(a) - savedAt(b)).flat(), unreadable }
}

function withSavedRoot(timeline: RecordedTimeline, { turns, unreadable }: SavedRoot): RunTimeline {
  const count = turns.length
  const name = `Root (${count} ${count === 1 ? 'turn' : 'turns'})`
  const saved = {
    state: FROM_TRANSCRIPT,
    agents: [{ id: 'root', name, state: FROM_TRANSCRIPT }],
  } as const
  return {
    ...timeline,
    unreadableRecords: timeline.unreadableRecords + unreadable,
    phases: timeline.phases.map(phase =>
      phase.kind === 'loop' && count > 0 ? { ...phase, ...saved } : phase,
    ),
  }
}

const savedTurnName = (index: number): string => `Turn ${index + 1}`

function savedRootChat(
  { turns }: SavedRoot,
  agentId: string,
  range: readonly [start: number | undefined, end: number | undefined],
  secretsOf: SecretsOf,
): AgentChat | null {
  if (agentId !== 'root' || !turns.length) return null
  const chosen = turns
    .map((saved, index) => ({ saved, index }))
    .slice(...range)
    .map(({ saved, index }): ChatTurn => {
      const { timestamp, durationMs } = saved.turn
      return {
        position: index + 1,
        name: savedTurnName(index),
        state: { kind: 'from_transcript', savedAt: timestamp, durationMs },
        steps: savedSteps(saved, secretsOf()).map(({ row, detail }) => chatStepOf(row, detail)),
      }
    })
  return { turnCount: turns.length, turns: chosen }
}

function savedStepPage(
  { turns }: SavedRoot,
  stepId: string,
  secretsOf: SecretsOf,
): LoopStepPage | null {
  const index = turns.findIndex(saved =>
    [null, ...saved.turn.toolCalls.keys()].some(call => savedStepId(saved, call) === stepId),
  )
  const saved = turns[index]
  const step = saved && savedSteps(saved, secretsOf()).find(({ row }) => row.stepId === stepId)
  if (!step) return null
  return {
    ...step,
    agent: { id: 'root', name: 'Root' },
    turn: { id: `saved-turn-${index + 1}`, name: savedTurnName(index) },
  }
}

/** The same for every read of a transcript. A digest, because call IDs may hold characters a URL path cannot. */
function savedStepId({ file, turn }: RootTurn, callIndex: number | null): string {
  const call = callIndex === null ? null : [callIndex, turn.toolCalls[callIndex]?.id]
  const key = JSON.stringify([file, turn.entryId, turn.turn, call])
  return `saved-${createHash('sha256').update(key).digest('hex')}`
}

/** A turn's reply, then its tool calls in the order the model gave them. `secrets` null withholds every text. */
function savedSteps(
  saved: RootTurn,
  secrets: NamedSecret[] | null,
): { readonly row: SavedStepRow; readonly detail: LoopStepDetail }[] {
  const { turn } = saved
  const clean = (text: string): string => (secrets ? redact(text, secrets) : '(withheld)')
  const texts = secrets && redactedTurn(turn, secrets)
  const reply = {
    row: {
      stepId: savedStepId(saved, null),
      kind: 'model_asked',
      name: 'ask the model',
      startedAt: null,
      state: {
        kind: 'from_transcript',
        outcome: 'returned',
        savedAt: turn.timestamp,
        durationMs: turn.durationMs,
      },
    },
    detail: {
      kind: 'model_asked',
      served: servedOf(turn, clean),
      saved: texts ? available({ reasoning: texts.reasoning, reply: texts.reply }) : WITHHELD,
    },
  } as const
  const calls = turn.toolCalls.map((call, index) => {
    const twin = turn.toolCalls.some((other, at) => at !== index && other.id === call.id)
    const text = texts?.toolCalls[index]
    return {
      row: {
        stepId: savedStepId(saved, index),
        kind: 'tool_called',
        name: clean(call.name),
        startedAt: null,
        state: savedCallState(call),
      },
      detail: {
        kind: 'tool_called',
        toolCallId: clean(call.id),
        saved: twin ? SHARED_CALL_ID : text ? available(text) : WITHHELD,
      },
    } as const
  })
  return [reply, ...calls]
}

const SHARED_CALL_ID = {
  kind: 'unavailable',
  reason:
    'The model gave two calls of this turn the same ID, so the transcript cannot tell them apart.',
} as const

function savedCallState({ result }: SessionToolCall): SavedStepRow['state'] {
  const kind = 'from_transcript'
  if (result.kind === 'pending')
    return { kind, outcome: 'no_result', savedAt: null, durationMs: null }
  const { isError, timestamp: savedAt, durationMs } = result
  return { kind, outcome: isError ? 'returned_error' : 'returned', savedAt, durationMs }
}

/** Null when the transcript does not say which model answered or what it used. */
function servedOf(
  { model, usage, stopReason, toolCalls }: SessionTurn,
  clean: (text: string) => string,
): ServedModelCall | null {
  if (model === null || usage === null) return null
  return {
    model: clean(model),
    finishReason: stopReason,
    toolCallCount: toolCalls.length,
    // The record counts the cached prefix as input; the transcript reader keeps it apart.
    inputTokens: usage.inputTokens + usage.cacheReadTokens + usage.cacheWriteTokens,
    cachedInputTokens: usage.cacheReadTokens,
    outputTokens: usage.outputTokens,
    costUsd: usage.costUsd,
  }
}
