/**
 * Read API behind the run viewer's timeline pages (`tools/run-viewer/`); Kovo's own web app does not serve it:
 *   GET /api/runs/$runId/timeline                    the phase tree; the continuous loop lists its agents only
 *   GET /api/runs/$runId/timeline/agents/$agentId    one agent's chat: its turns with their texts, replies and tool calls;
 *                                                    `?start=&end=` picks turns as `Array.prototype.slice` does
 *                                                    An `$agentId` may also be the `reviewId` of a post-loop review
 *   GET /api/runs/$runId/timeline/$stepId            one atomic step with its full detail
 *
 * An agent without loop records (its run, or its attempt, is older than they are) is read from the saved transcript alone.
 * That says what was done and when each turn was saved, but not when anything started: such rows are `from_transcript`.
 *
 * What a call did (`result`, `facts`) is redacted again with the run's current keyring, as its transcript texts are.
 */
import { z } from 'zod'
import { id } from '../../../domain.ts'
import { assertNever } from '../../../shared/run-status.ts'
import {
  readSurfaceCheckpoint,
  untestedIn,
} from '../../engine/coding-swarm/seam-surface-checkpoint.ts'
import {
  LoopReader,
  type AgentLifeStep,
  type LoopEndPage as RecordedEndPage,
  type LoopPhase,
  type LoopStepPage as RecordedStepPage,
  type LoopStepRow,
  type LoopTurnRow,
  type SavedToolCall,
  type SavedTranscript,
  type TurnStepDetail,
} from '../../observability/loop-timeline-reader.ts'
import { LOOP_EVENT_KINDS } from '../../observability/loop-timeline.ts'
import type { AgentRef } from '../../observability/loop-span.ts'
import {
  buildPostLoopStepPage,
  type PostLoopStepPage as RecordedPostLoopPage,
} from '../../observability/post-loop-timeline.ts'
import type { PostLoopPassStepPage } from '../../observability/post-loop-pass-page.ts'
import type { PostLoopResultPage } from '../../observability/post-loop-results.ts'
import {
  buildRunTimeline,
  buildTimelineStepPage,
  RUN_TIMELINE_EVENT_KINDS,
  type RunTimeline as RecordedTimeline,
  type RunTimelineEvent,
  type TimelineStepPage as Turn0StepPage,
} from '../../observability/run-timeline-tracer.ts'
import { cleanTexts, TEXT_WITHHELD } from '../../observability/step-record.ts'
import { redact } from '../../redact.ts'
import type { Store } from '../../store.ts'
import type { WireLeadDrop } from '../../verify/leads/lead-admission.ts'
import type { LeadSkipReason } from '../../verify/policy-corroboration/unified-intake.ts'
import {
  aboutAttempts,
  reviewChat,
  reviewCallPage,
  reviewTurnKinds,
  type AttemptContext,
  type ReviewContext,
  type ReviewOutline,
} from './run-timeline-review.ts'
import {
  available,
  chatStepOf,
  readSavedAgents,
  readUnrecordedAgents,
  savedAgentChat,
  savedStepPage,
  secretsReader,
  unavailable,
  withSavedAgents,
  withSavedTurns,
  type FromTranscript,
  type ReadTurn,
  type TurnRange,
} from './run-timeline-saved.ts'

export type { ReviewOutline } from './run-timeline-review.ts'
export type { LeadRejectClass } from '../../../lead.ts'
/** Why a rejected proof attempt did not become a lead. */
export type DropReason = WireLeadDrop
/** Why a lead of the review's plan went to no reviewer. */
export type SkipReason = LeadSkipReason
export type { LoopSpan } from '../../observability/loop-span.ts'
export type {
  AgentLifeStep,
  FailedTurn,
  LoopStepRow,
} from '../../observability/loop-timeline-reader.ts'

/** What the saved transcript says about time. Null: not recorded. */
interface SavedTimes {
  readonly kind: 'from_transcript'
  /** Epoch milliseconds at which the row was saved, which is after the work it holds. Never a start time. */
  readonly savedAt: number | null
  /** Of a turn or its reply: how long the model call took. Of a tool call: how long the tool ran. */
  readonly durationMs: number | null
}
/** A step known from the saved transcript alone. */
export interface SavedStepRow extends Pick<LoopStepRow, 'stepId' | 'name'> {
  readonly result: null
  readonly kind: 'model_asked' | 'tool_called'
  readonly startedAt: null
  readonly state: SavedTimes & { readonly outcome: 'returned' | 'returned_error' | 'no_result' }
}
type OrSaved<T extends { readonly state: unknown }> = Omit<T, 'state'> & {
  readonly state: T['state'] | FromTranscript
}
type LoopPhaseRow = Omit<OrSaved<LoopPhase>, 'agents'> & {
  readonly agents: readonly OrSaved<LoopPhase['agents'][number]>[]
}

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
/** A step page of the post-loop review names its run, so a proof attempt can link to its recorded request. */
export type TimelineStepPage =
  | Turn0StepPage
  | LoopEndPage
  | ((
      | (RecordedPostLoopPage & { readonly about: AttemptContext })
      | PostLoopPassStepPage
      | PostLoopResultPage
    ) & { readonly runId: string })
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
    /** A reviewer's verdict that Kovo returned for correction. */
    | {
        readonly kind: 'verdict_sent_back'
        /** What Kovo answered. */
        readonly reason: string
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
  /** A sub-worker's steps before its first turn and after its last one, whichever turns are returned. */
  readonly opening: readonly AgentLifeStep[]
  readonly closing: readonly AgentLifeStep[]
  /** What surrounds the turns of a post-loop reviewer; null for an agent of the loop. */
  readonly review: ReviewOutline | null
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

/** `openStore` runs only once the run ID has passed. */
export function runTimelineResponse(openStore: () => Store, query: RunTimelineQuery): Response {
  const { runId } = query
  if (!id.safeParse(runId).success) return refuse(400, 'Invalid run ID.')
  const store = openStore()
  const found = store.findRun(runId) // a failed read is thrown: a page that hears "not found" stops asking
  if (!found.ok) return refuse(404, 'Run not found.')
  const run = found.value
  const tenant = store.findRunTenant(runId)
  if (!tenant.ok)
    switch (tenant.error.kind) {
      case 'run_not_found':
      case 'run_of_other_tenant': // the same answer, so nobody learns that another tenant has this run
        return refuse(404, 'Run not found.')
      default:
        return assertNever(tenant.error)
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
  const loop = () => new LoopReader(events, executing)
  const review: ReviewContext = { store, runId, events, executing, clean, secretsOf, loop }
  switch (query.kind) {
    case 'timeline': {
      const timeline = buildRunTimeline(events, executing, clean, reviewTurnKinds(review))
      const saved = hasLoopRecords
        ? readUnrecordedAgents(store, runId, loop())
        : readSavedAgents(store, runId)
      return answer(withSavedAgents(timeline, saved), 'Run not found.')
    }
    case 'agent': {
      const range = z.tuple([turnOffset, turnOffset]).safeParse([query.start, query.end])
      if (!range.success) return refuse(400, 'Invalid turn range.')
      const { agentId } = query
      const reader = hasLoopRecords ? loop() : null
      const chat =
        reviewChat(review, agentId, range.data) ??
        (reader
          ? (withSavedTurns(store.directory, secretsOf, readTurn =>
              buildAgentChat(reader, agentId, range.data, readTurn, clean),
            ) ??
            savedAgentChat(
              ...([readUnrecordedAgents(store, runId, reader), agentId] as const),
              ...([range.data, secretsOf] as const),
            ))
          : savedAgentChat(readSavedAgents(store, runId), agentId, range.data, secretsOf))
      return answer(chat, 'Agent not found.')
    }
    case 'step':
      return answer(stepPageOf(review, query.stepId, hasLoopRecords), 'Step not found.')
  }
}

/** The page of any phase's step, or null when the run recorded no such step. */
function stepPageOf(
  context: ReviewContext,
  stepId: string,
  hasLoopRecords: boolean,
): object | null {
  const { store, runId, events, executing, clean, secretsOf } = context
  const turn0 = buildTimelineStepPage(events, executing, stepId)
  if (turn0) return turn0
  const postLoop = buildPostLoopStepPage(events, stepId, clean, executing)
  if (postLoop)
    return 'parent' in postLoop && postLoop.parent.key === 'choose_leads'
      ? { ...postLoop, about: aboutAttempts(context, postLoop.detail) }
      : postLoop
  const loop = context.loop()
  return (
    loopEndPage(store, runId, loop, stepId, clean) ??
    (hasLoopRecords
      ? recordedStepPage(
          store,
          runId,
          withSavedTurns(store.directory, secretsOf, readTurn => loop.stepPage(stepId, readTurn)),
          clean,
        )
      : null) ??
    reviewCallPage(context, stepId) ??
    savedStepPage(
      hasLoopRecords ? readUnrecordedAgents(store, runId, loop) : readSavedAgents(store, runId),
      stepId,
      secretsOf,
    )
  )
}

/** One `slice` argument; absent means that end of the chat. */
const turnOffset = z
  .string()
  .transform(Number)
  .pipe(z.number().int())
  .nullable()
  .transform(offset => offset ?? undefined)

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
  readTurn: ReadTurn,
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
  return { turnCount: chat.turns.length, turns, opening, closing, review: null }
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
