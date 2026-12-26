/**
 * Team-only read API behind the run timeline page:
 *   GET /api/runs/$runId/timeline                    the phase tree; the continuous loop lists its agents only
 *   GET /api/runs/$runId/timeline/agents/$agentId    one agent's chat: its turns with their texts, replies and tool calls;
 *                                                    `?start=&end=` picks turns as `Array.prototype.slice` does
 *   GET /api/runs/$runId/timeline/$stepId            one atomic step with its full detail
 *
 * Without the dev setting every request gets the same 404, before the run is looked up.
 */
import { z } from 'zod'
import { id } from '../../../domain.ts'
import { loadRunPersonaKeyring } from '../../boundary/custody/vault.ts'
import { isRunTimelineEnabled } from '../../core/config/index.ts'
import { parseSessionId } from '../../core/ids/custody-ids.ts'
import { requireRedactionKeyring } from '../../core/result/stage-result.ts'
import {
  buildAgentTurns,
  buildLoopStepPage,
  buildTurnSteps,
  type LoopStepDetail,
  type LoopStepRow,
  type LoopTurnRow,
  type SavedToolCall,
  type SavedTranscript,
  type SavedTurn,
  type TranscriptRef,
} from '../../observability/loop-timeline.ts'
import {
  buildRunTimeline,
  buildTimelineStepPage,
  RUN_TIMELINE_EVENT_KINDS,
  type RunTimelineEvent,
} from '../../observability/run-timeline-tracer.ts'
import { redact, redactJsonValue, type NamedSecret } from '../../redact.ts'
import { createSessionQuery } from '../../session-query/index.ts'
import type { Store } from '../../store.ts'

export type { LoopSpan, LoopStepPage, LoopStepRow } from '../../observability/loop-timeline.ts'
export type { RunTimeline, TimelineStepPage } from '../../observability/run-timeline-tracer.ts'

/** One step of a chat turn: its page's detail, except that a tool call's output stays on that page. */
export interface ChatStep {
  readonly row: LoopStepRow
  readonly detail:
    | Exclude<LoopStepDetail, { kind: 'tool_called' }>
    | {
        readonly kind: 'tool_called'
        readonly saved: SavedTranscript<Pick<SavedToolCall, 'arguments'>>
      }
}
export interface ChatTurn extends Pick<LoopTurnRow, 'name' | 'state'> {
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
  const answer = (body: object | null, missing: string): Response =>
    body === null ? refuse(404, missing) : Response.json({ runId, ...body }, { headers: HEADERS })
  switch (query.kind) {
    case 'timeline':
      return answer(buildRunTimeline(events, executing), 'Run not found.')
    case 'agent': {
      const range = z.tuple([turnOffset, turnOffset]).safeParse([query.start, query.end])
      if (!range.success) return refuse(400, 'Invalid turn range.')
      const readTurn = savedTurnReader(store, run)
      const chat = buildAgentChat(events, executing, query.agentId, range.data, readTurn)
      return answer(chat, 'Agent not found.')
    }
    case 'step': {
      const page =
        buildTimelineStepPage(events, executing, query.stepId) ??
        buildLoopStepPage(events, executing, query.stepId, savedTurnReader(store, run))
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

function chatStepOf(row: LoopStepRow, detail: LoopStepDetail): ChatStep {
  if (detail.kind !== 'tool_called') return { row, detail }
  const { kind, saved } = detail
  if (saved.kind !== 'saved') return { row, detail: { kind, saved } }
  const value = { arguments: saved.value.arguments }
  return { row, detail: { kind, saved: { kind: 'saved', value } } }
}

const unavailable = (reason: string) => ({ kind: 'unavailable', reason }) as const

/** Reads model turns of the durable transcript, redacted again with the run's current keyring; one request reads each once. */
function savedTurnReader(
  store: Store,
  run: { readonly id: string; readonly projectId: string },
): (ref: TranscriptRef) => SavedTranscript<SavedTurn> {
  let secrets: NamedSecret[] | null = null
  const read = new Map<string, SavedTranscript<SavedTurn>>()
  return ref => {
    const key = JSON.stringify([ref.file, ref.branch, ref.index])
    const known = read.get(key)
    if (known) return known
    try {
      secrets ??= requireRedactionKeyring([loadRunPersonaKeyring(store, run)], 'run timeline')
    } catch {
      return unavailable('Withheld: the run’s secrets could not be loaded to redact it.')
    }
    const saved = readSavedTurn(store.directory, ref, secrets)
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
  const clean = (text: string): string => redact(text, secrets)
  const argumentsOf = (value: unknown): string => {
    const redacted = redactJsonValue(value, secrets)
    return clean(typeof redacted === 'string' ? redacted : JSON.stringify(redacted, null, 2))
  }
  const saved: SavedTurn = {
    reasoning: clean(turn.thinking.join('\n')),
    reply: clean(turn.text.join('\n')),
    toolCalls: turn.toolCalls.map(({ id: callId, arguments: args, result }) => ({
      id: callId,
      arguments: argumentsOf(args),
      output: result.kind === 'returned' ? clean(result.text) : null,
    })),
  }
  return { kind: 'saved', value: saved }
}
