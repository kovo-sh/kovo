/**
 * Team-only read API behind the run timeline page:
 *   GET /api/runs/$runId/timeline                    the phase tree; the continuous loop lists its agents only
 *   GET /api/runs/$runId/timeline/agents/$agentId    one agent's chat: its turns with their texts, replies and tool calls;
 *                                                    `?start=&end=` picks turns as `Array.prototype.slice` does
 *   GET /api/runs/$runId/timeline/$stepId            one atomic step with its full detail
 *
 * A run without loop records (it is older than they are) shows its agents from the saved transcript alone. That says what
 * was done and when each turn was saved, but not when anything started: such rows are `from_transcript`.
 *
 * What a call did (`result`, `facts`) is redacted again with the run's current keyring, as its transcript texts are.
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
import {
  readSurfaceCheckpoint,
  untestedIn,
} from '../../engine/coding-swarm/seam-surface-checkpoint.ts'
import { isRootConversationId } from '../../engine/coding-swarm/types.ts'
import {
  LoopReader,
  SHARED_CALL_ID,
  type AgentLifeStep,
  type LoopEndPage as RecordedEndPage,
  type LoopPhase,
  type LoopStepPage as RecordedStepPage,
  type LoopStepRow,
  type LoopTurnRow,
  type SavedToolCall,
  type SavedTranscript,
  type SavedTurn,
  type TurnStepDetail,
} from '../../observability/loop-timeline-reader.ts'
import {
  LOOP_EVENT_KINDS,
  type ServedModelCall,
  type TranscriptRef,
} from '../../observability/loop-timeline.ts'
import type { AgentRef } from '../../observability/loop-span.ts'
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
import { cleanTexts, TEXT_WITHHELD } from '../../observability/step-record.ts'
import { redact, redactJsonValue, type NamedSecret } from '../../redact.ts'
import {
  createSessionQuery,
  SessionDbUnreadableError,
  type SessionToolCall,
  type SessionTurn,
} from '../../session-query/index.ts'
import type { Store } from '../../store.ts'

export type { LoopSpan } from '../../observability/loop-span.ts'
export type { AgentLifeStep, LoopStepRow } from '../../observability/loop-timeline-reader.ts'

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
  readonly result: null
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
type EndDetail = NonNullable<RecordedEndPage['detail']>
type SavedEnd = Extract<EndDetail, { kind: 'results_saved' }>
/** One atomic step of "End the loop", with the endpoints it left untested. */
export interface LoopEndPage extends Omit<RecordedEndPage, 'detail'> {
  readonly detail:
    | Exclude<EndDetail, SavedEnd>
    | (Pick<SavedEnd, 'kind' | 'unsettled'> & {
        readonly untested: SavedTranscript<readonly string[]>
      })
    | null
}
/** A post-loop step page names its run, so a proof attempt can link to its recorded request. */
export type TimelineStepPage =
  | Turn0StepPage
  | LoopEndPage
  | (RecordedPostLoopPage & { readonly runId: string })
export interface LoopStepPage extends Omit<RecordedStepPage, 'row'> {
  readonly row: LoopStepRow | SavedStepRow
  /** How long each request of the step took, in milliseconds, by exchange ID; none for one no longer saved. */
  readonly requestMs: Readonly<Record<string, number>>
}

/** One step of a chat turn: its page's detail, except that a tool call's output stays on that page. */
export interface ChatStep {
  readonly row: LoopStepPage['row']
  readonly detail:
    | Exclude<TurnStepDetail, { kind: 'tool_called' | 'relayed_tool_called' }>
    | {
        readonly kind: 'tool_called'
        readonly startedAgent: AgentRef | null
        readonly saved: SavedTranscript<Pick<SavedToolCall, 'arguments'>>
      }
    | {
        readonly kind: 'relayed_tool_called'
        readonly argv: readonly string[]
        /** The card of the shell command it ran in; null when nothing says which one. */
        readonly parentStepId: string | null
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
  /** A sub-worker's steps before its first turn and after its last one, whichever turns are returned. */
  readonly opening: readonly AgentLifeStep[]
  readonly closing: readonly AgentLifeStep[]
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
        hasLoopRecords ? timeline : withSavedAgents(timeline, readSavedAgents(store, runId)),
        'Run not found.',
      )
    }
    case 'agent': {
      const range = z.tuple([turnOffset, turnOffset]).safeParse([query.start, query.end])
      if (!range.success) return refuse(400, 'Invalid turn range.')
      const { agentId } = query
      const readTurn = savedTurnReader(store.directory, secretsOf)
      const chat = hasLoopRecords
        ? buildAgentChat(new LoopReader(events, executing), agentId, range.data, readTurn, clean)
        : savedAgentChat(readSavedAgents(store, runId), agentId, range.data, secretsOf)
      return answer(chat, 'Agent not found.')
    }
    case 'step': {
      const page =
        buildTimelineStepPage(events, executing, query.stepId) ??
        buildPostLoopStepPage(events, query.stepId, clean) ??
        loopEndPage(store, runId, new LoopReader(events, executing), query.stepId, clean) ??
        (hasLoopRecords
          ? recordedStepPage(
              store,
              runId,
              new LoopReader(events, executing).stepPage(
                query.stepId,
                savedTurnReader(store.directory, secretsOf),
              ),
              clean,
            )
          : savedStepPage(readSavedAgents(store, runId), query.stepId, secretsOf))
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

type TurnRange = readonly [start: number | undefined, end: number | undefined]

type Clean = (text: string) => string

const cleanRow = (row: LoopStepRow, clean: Clean): LoopStepRow => ({
  ...row,
  name: clean(row.name),
  result: cleanTexts(row.result, clean),
  state:
    row.state.kind === 'failed'
      ? { ...row.state, error: cleanTexts(row.state.error, clean) }
      : row.state,
})

/** `page` with the facts of its call, or what its restart carried over, cleaned; any other step has none. */
function cleanPage(page: RecordedStepPage, clean: Clean): RecordedStepPage {
  const { row, detail } = page
  if (detail.kind === 'context_restarted') {
    const { carriedOver } = detail
    const text = carriedOver === null ? null : clean(carriedOver)
    return { ...page, row: cleanRow(row, clean), detail: { ...detail, carriedOver: text } }
  }
  return detail.kind === 'tool_called' || detail.kind === 'relayed_tool_called'
    ? { ...page, row: cleanRow(row, clean), detail: cleanCall(detail, clean) }
    : page
}

function recordedStepPage(
  store: Store,
  runId: string,
  recorded: RecordedStepPage | null,
  clean: Clean,
): LoopStepPage | null {
  if (!recorded) return null
  const page = cleanPage(recorded, clean)
  const facts = 'facts' in page.detail ? page.detail.facts : null
  return { ...page, requestMs: requestMsOf(store, runId, facts) }
}

function loopEndPage(
  store: Store,
  runId: string,
  loop: LoopReader,
  stepId: string,
  clean: Clean,
): LoopEndPage | null {
  const page = loop.endPage(stepId, clean)
  if (!page) return null
  const { detail } = page
  if (detail?.kind !== 'results_saved') return { ...page, detail }
  const { kind, unsettled } = detail
  return { ...page, detail: { kind, unsettled, untested: untestedOf(store, runId, detail, clean) } }
}

/** The endpoints nothing was ever sent to, from the surface the run saved. */
function untestedOf(
  store: Store,
  runId: string,
  { untestedCount, replaced }: SavedEnd,
  clean: Clean,
): SavedTranscript<readonly string[]> {
  if (untestedCount === null) return unavailable('The run’s list of endpoints was not saved.')
  const counted = `${untestedCount} when the loop ended`
  if (replaced)
    return unavailable(`${counted}. A later attempt of this run has saved its own list since.`)
  const read = readSurfaceCheckpoint({ db: store.client, runId })
  if (read.kind !== 'loaded') return unavailable(`${counted}. The saved list could not be read.`)
  const endpoints = untestedIn(read.surface).map(({ identity: { origin, operation } }) =>
    clean(`${operation.key} on ${origin}`),
  )
  return available(endpoints)
}

type CallStepDetail = Extract<TurnStepDetail, { kind: 'tool_called' | 'relayed_tool_called' }>

/** A direct call's transcript texts are already clean. */
function cleanCall(detail: CallStepDetail, clean: Clean): CallStepDetail {
  const facts = cleanTexts(detail.facts, clean)
  const leads = cleanTexts(detail.leads, clean)
  return detail.kind === 'tool_called'
    ? { ...detail, facts, leads, relayed: detail.relayed.map(row => cleanRow(row, clean)) }
    : { ...detail, facts, leads, argv: cleanTexts(detail.argv, clean) }
}

function requestMsOf(store: Store, runId: string, facts: CallStepDetail['facts']) {
  const requests =
    facts?.kind === 'probe'
      ? facts.requests
      : facts?.kind === 'proof' && facts.requests.kind === 'recorded'
        ? [...facts.requests.round1, ...facts.requests.round2]
        : []
  if (!requests.length) return {}
  const read = store.client.prepare(
    'SELECT duration_ms AS ms FROM broker_exchanges WHERE run_id = ? AND id = ?',
  )
  return Object.fromEntries(
    requests.flatMap(({ exchangeId }) => {
      const ms = read.get(runId, exchangeId)?.ms
      return typeof ms === 'number' ? [[exchangeId, ms]] : []
    }),
  )
}

/** The chosen turns of one agent, or null when the run recorded no such agent. */
function buildAgentChat(
  loop: LoopReader,
  agentId: string,
  range: TurnRange,
  readTurn: (ref: TranscriptRef) => SavedTranscript<SavedTurn>,
  clean: Clean,
): AgentChat | null {
  const chat = loop.chat(agentId)
  if (!chat) return null
  const { opening, closing } = chat
  const turns = chat.turns
    .map((turn, index) => ({ ...turn, position: index + 1 }))
    .slice(...range)
    .map(({ name, state, position, stepIds }): ChatTurn => {
      const steps = stepIds.flatMap(stepId => {
        const page = loop.stepPage(stepId, readTurn)
        if (!page) return []
        const { row, detail } = cleanPage(page, clean)
        return isTurnStep(detail) ? [chatStepOf(row, detail)] : []
      })
      return { position, name, state, steps }
    })
  return { turnCount: chat.turns.length, turns, opening, closing }
}

function isTurnStep(detail: RecordedStepPage['detail']): detail is TurnStepDetail {
  switch (detail.kind) {
    case 'updates_read':
    case 'model_asked':
    case 'context_restarted':
    case 'tool_called':
    case 'relayed_tool_called':
      return true
    case 'agent_started':
    case 'workspace_opened':
    case 'agent_stopped':
      return false
  }
}

function chatStepOf(row: ChatStep['row'], detail: TurnStepDetail): ChatStep {
  if (detail.kind === 'relayed_tool_called') {
    const { kind, argv, parent } = detail
    return { row, detail: { kind, argv, parentStepId: parent?.stepId ?? null } }
  }
  if (detail.kind !== 'tool_called') return { row, detail }
  const { kind, startedAgent, saved } = detail
  if (saved.kind !== 'saved') return { row, detail: { kind, startedAgent, saved } }
  const value = { arguments: saved.value.arguments }
  return { row, detail: { kind, startedAgent, saved: { kind: 'saved', value } } }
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

// --- Runs without loop records: every agent from the saved transcript ------------------------------------------------

/** One turn and the transcript file it is in. */
interface SavedAgentTurn {
  readonly file: SessionId
  readonly turn: SessionTurn
}
interface SavedAgent extends AgentRef {
  /** Oldest first. */
  readonly turns: readonly SavedAgentTurn[]
}
interface SavedAgents {
  /** The Root, then the sub-workers in the order the host numbered them: nothing says when one started. */
  readonly agents: readonly SavedAgent[]
  /** Transcripts and transcript rows that could not be read: turns may be missing. */
  readonly unreadable: number
}

function readSavedAgents(store: Store, runId: string): SavedAgents {
  const sessions: SavedAgentTurn[][] = []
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
      const own = session.turns.filter(({ branchId }) => branchId?.startsWith(`${runId}:`))
      if (own.length) sessions.push(own.map(turn => ({ file, turn })))
    } catch (error) {
      if (!(error instanceof SessionDbUnreadableError)) throw error
      unreadable += 1
    }
  }
  const savedAt = ([first]: SavedAgentTurn[]) => first?.turn.timestamp ?? 0
  sessions.sort((a, b) => savedAt(a) - savedAt(b))
  const root: SavedAgentTurn[] = []
  /** Per sub-worker ID, one list per file: a resumed run names its sub-workers from `w1` again. */
  const workers = new Map<string, SavedAgentTurn[][]>()
  for (const session of sessions) {
    const byAgent = Map.groupBy(session, ({ turn }) => {
      // A fresh-context restart adds `.r<n>` to the agent's conversation ID.
      const conversation = turn.branchId!.slice(runId.length + 1)
      return isRootConversationId(conversation) ? null : conversation.split('.', 1)[0]!
    })
    for (const [workerId, turns] of byAgent) {
      if (workerId === null) root.push(...turns)
      else workers.set(workerId, [...(workers.get(workerId) ?? []), turns])
    }
  }
  const named = (agentId: string, label: string, turns: SavedAgentTurn[]): SavedAgent => {
    const { length } = turns
    return { id: agentId, name: `${label} (${length} ${length === 1 ? 'turn' : 'turns'})`, turns }
  }
  const byNumber = new Intl.Collator('en', { numeric: true })
  const agents = [
    ...(root.length ? [named('root', 'Root', root)] : []),
    ...[...workers]
      .sort(([a], [b]) => byNumber.compare(a, b))
      .flatMap(([workerId, lists]) =>
        lists.map((turns, index) =>
          index === 0
            ? named(workerId, workerId, turns)
            : named(`${workerId}~${index + 1}`, `${workerId}, again`, turns),
        ),
      ),
  ]
  return { agents, unreadable }
}

function withSavedAgents(
  timeline: RecordedTimeline,
  { agents, unreadable }: SavedAgents,
): RunTimeline {
  const rows = agents.map(({ id: agentId, name }) => ({
    ...{ id: agentId, name, state: FROM_TRANSCRIPT },
    ...{ stop: null, finished: false, confirmed: null },
  }))
  return {
    ...timeline,
    unreadableRecords: timeline.unreadableRecords + unreadable,
    phases: timeline.phases.map(phase =>
      phase.kind === 'loop' && rows.length
        ? { ...phase, state: FROM_TRANSCRIPT, agents: rows }
        : phase,
    ),
  }
}

const savedTurnName = (index: number): string => `Turn ${index + 1}`

function savedAgentChat(
  { agents }: SavedAgents,
  agentId: string,
  range: TurnRange,
  secretsOf: SecretsOf,
): AgentChat | null {
  const agent = agents.find(candidate => candidate.id === agentId)
  if (!agent) return null
  const turns = agent.turns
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
  return { turnCount: agent.turns.length, turns, opening: [], closing: [] }
}

function savedStepPage(
  { agents }: SavedAgents,
  stepId: string,
  secretsOf: SecretsOf,
): LoopStepPage | null {
  for (const { id: agentId, name, turns } of agents) {
    const index = turns.findIndex(saved =>
      [null, ...saved.turn.toolCalls.keys()].some(call => savedStepId(saved, call) === stepId),
    )
    const saved = turns[index]
    const step = saved && savedSteps(saved, secretsOf()).find(({ row }) => row.stepId === stepId)
    if (!step) continue
    return {
      ...step,
      agent: { id: agentId, name },
      turn: { id: `saved-turn-${index + 1}`, name: savedTurnName(index) },
      systemPrompt: null,
      requestMs: {},
    }
  }
  return null
}

/** The same for every read of a transcript. A digest, because call IDs may hold characters a URL path cannot. */
function savedStepId({ file, turn }: SavedAgentTurn, callIndex: number | null): string {
  const call = callIndex === null ? null : [callIndex, turn.toolCalls[callIndex]?.id]
  const key = JSON.stringify([file, turn.entryId, turn.turn, call])
  return `saved-${createHash('sha256').update(key).digest('hex')}`
}

/** A turn's reply, then its tool calls in the order the model gave them. `secrets` null withholds every text. */
function savedSteps(
  saved: SavedAgentTurn,
  secrets: NamedSecret[] | null,
): { readonly row: SavedStepRow; readonly detail: TurnStepDetail }[] {
  const { turn } = saved
  const clean = (text: string): string => (secrets ? redact(text, secrets) : '(withheld)')
  const texts = secrets && redactedTurn(turn, secrets)
  const reply = {
    row: {
      stepId: savedStepId(saved, null),
      kind: 'model_asked',
      name: 'ask the model',
      startedAt: null,
      result: null,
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
        result: null,
        state: savedCallState(call),
      },
      detail: {
        kind: 'tool_called',
        toolCallId: clean(call.id),
        startedAgent: null,
        ...{ facts: null, leads: [], relayed: [] },
        saved: twin ? SHARED_CALL_ID : text ? available(text) : WITHHELD,
      },
    } as const
  })
  return [reply, ...calls]
}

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
