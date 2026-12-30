/**
 * A post-loop reviewer's conversation as the side chat shows it: its turns in the shape of a loop agent's, and around them
 * the case file, the verdict, the second model's fact check, and (for the team only) where the lead came from.
 */
import type { LeadRejectClass } from '../../../lead.ts'
import { parseSessionId } from '../../core/ids/custody-ids.ts'
import type { AgentRef } from '../../observability/loop-span.ts'
import type { LoopReader, SavedTranscript } from '../../observability/loop-timeline-reader.ts'
import type { LeadReviewRow } from '../../observability/post-loop-passes.ts'
import type {
  ReviewTurnKind,
  ReviewTurnKindOf,
} from '../../observability/post-loop-review-pieces.ts'
import type { PostLoopReviewPage } from '../../observability/post-loop-review-page.ts'
import {
  buildPostLoopPhase,
  buildPostLoopStepPage,
  type PostLoopStepDetail,
} from '../../observability/post-loop-timeline.ts'
import type { LeadOrigin, TranscriptRow } from '../../observability/post-loop-verdict-records.ts'
import type { NotRecorded, RunTimelineEvent } from '../../observability/step-record.ts'
import { reviewTranscriptDir } from '../../orchestration/reviewer-conversation.ts'
import { createSessionQuery, SessionDbUnreadableError } from '../../session-query/index.ts'
import type { Store } from '../../store.ts'
import { readRejectCode } from '../../verify/leads/reject-lattice.ts'
import type { AgentChat, ChatStep, ChatTurn, LoopStepPage } from './run-timeline.ts'
import {
  available,
  chatStepOf,
  savedStepPage,
  savedSteps,
  unavailable,
  type SavedAgentTurn,
  type SecretsOf,
  type TurnRange,
} from './run-timeline-saved.ts'
import { reviewTurnKindOf } from './run-timeline-turn-kinds.ts'

/** What one request knows of the run it asks about. */
export interface ReviewContext {
  readonly store: Store
  readonly runId: string
  readonly events: readonly RunTimelineEvent[]
  readonly executing: boolean
  readonly clean: (text: string) => string
  readonly secretsOf: SecretsOf
  readonly loop: () => LoopReader
}

/** Where a lead came from. The reviewer never saw it. */
interface ReviewedLeadOrigin {
  readonly kind: 'recorded'
  /** `id` opens the agent's chat; null when nothing says which of the loop's agents it was. */
  readonly agent: { readonly id: string | null; readonly name: string } | null
  readonly from: LeadOrigin['from']
  /** The page that lists every rejected attempt of the same close. */
  readonly attemptsStepId: string | null
}

/** What surrounds a reviewer's turns. */
export interface ReviewOutline
  extends
    Pick<PostLoopReviewPage, 'opening' | 'second' | 'verdict' | 'factCheck'>,
    Pick<LeadReviewRow, 'result' | 'advisoryFlaw'> {
  /** Verdicts sent back are in the turns that gave them. False: an older run did not record them. */
  readonly sentBackRecorded: boolean
  readonly teamOnly: ReviewedLeadOrigin | NotRecorded
}

/** What the page of the rejected attempts adds to their record. */
export interface AttemptContext {
  /** Who sent an attempt's request, by exchange ID; none when the loop did not record it. */
  readonly agents: Readonly<Record<string, AgentRef>>
  /** What each reject code means, by code; none for a code no registry knows. */
  readonly rejectClasses: Readonly<Record<string, LeadRejectClass>>
}

type AttemptsChecked = Extract<PostLoopStepDetail, { kind: 'attempts_checked' }>
const attemptsOf = ({ decisions }: AttemptsChecked) =>
  decisions.kind === 'decided' ? decisions.attempts : []

type StepDetail = Extract<
  NonNullable<ReturnType<typeof buildPostLoopStepPage>>,
  { readonly detail: unknown }
>['detail']

/** Empty for a step that checked no attempt. */
export function aboutAttempts({ loop }: ReviewContext, detail: StepDetail): AttemptContext {
  if (detail?.kind !== 'attempts_checked') return { agents: {}, rejectClasses: {} }
  const senders = loop().senders()
  const attempts = attemptsOf(detail)
  return {
    agents: Object.fromEntries(
      attempts.flatMap(({ probeExchangeId: id }) => {
        const agent = id === null ? undefined : senders.get(id)
        return id !== null && agent ? [[id, agent]] : []
      }),
    ),
    rejectClasses: Object.fromEntries(
      attempts.flatMap(({ reasonCode }) => {
        const reading = readRejectCode(reasonCode)
        return reading.kind === 'registered' ? [[reasonCode, reading.cls]] : []
      }),
    ),
  }
}

const nameOf = ({ operation }: LeadReviewRow): string => `review: ${operation ?? 'a lead'}`

/** The chosen turns of the review `reviewId` names, or null when no close recorded it. */
export function reviewChat(
  context: ReviewContext,
  reviewId: string,
  range: TurnRange,
): AgentChat | null {
  const { events, clean, executing } = context
  const page = buildPostLoopStepPage(events, reviewId, clean, executing)
  if (!page || !('opening' in page)) return null
  const { row, opening, second, verdict, factCheck, sentBack } = page
  const turns = page.turns.map((turn, index) => ({ turn, index })).slice(...range)
  const names = new Set(turns.map(({ turn }) => turn.transcript.file))
  const files = new Map([...names].map(name => [name, readReviewFile(context, name)]))
  return {
    turnCount: page.turns.length,
    turns: turns.map(({ turn, index }) => {
      const saved = turnIn(files.get(turn.transcript.file)!, turn.transcript)
      return chatTurnOf(context, page, turn, saved, index)
    }),
    ...{ opening: [], closing: [] },
    review: {
      ...{ opening, second, verdict, factCheck },
      ...{ result: row.result, advisoryFlaw: row.advisoryFlaw },
      sentBackRecorded: Array.isArray(sentBack),
      teamOnly: originOf(context, reviewId, row),
    },
  }
}

type ReviewTurn = PostLoopReviewPage['turns'][number]

function chatTurnOf(
  context: ReviewContext,
  { row: { reviewId }, sentBack }: PostLoopReviewPage,
  { startedAt, durationMs, transcript, hostMessages, outcome }: ReviewTurn,
  saved: SavedTranscript<SavedAgentTurn>,
  index: number,
): ChatTurn {
  const [reply, ...calls] =
    saved.kind === 'saved' ? savedSteps(saved.value, context.secretsOf()) : []
  const ownId = `${reviewId}.turn-${index + 1}`
  const timed = { startedAt, result: null } as const
  const updates: ChatStep = {
    row: {
      ...{ stepId: `${ownId}.updates`, kind: 'updates_read', name: 'read the updates', ...timed },
      state: { kind: 'succeeded', durationMs: 0 },
    },
    detail: { kind: 'updates_read', texts: hostMessages },
  }
  const model: ChatStep = {
    row: {
      ...{ stepId: reply?.row.stepId ?? ownId, kind: 'model_asked', name: 'ask the model' },
      ...timed,
      state:
        outcome.kind === 'failed'
          ? { kind: 'failed', durationMs, error: outcome.error }
          : { kind: 'succeeded', durationMs },
    },
    detail: {
      kind: 'model_asked',
      served: servedOf(outcome),
      saved:
        reply?.detail.kind === 'model_asked'
          ? reply.detail.saved
          : unavailable(saved.kind === 'saved' ? 'The reply was not saved.' : saved.reason),
    },
  }
  const returned = (Array.isArray(sentBack) ? sentBack : []).filter(
    ({ transcript: { file, branch, index: at } }) =>
      file === transcript.file && branch === transcript.branch && at === transcript.index,
  )
  const cards = calls.map(({ row, detail }): ChatStep => {
    const step = chatStepOf(row, detail)
    if (detail.kind !== 'tool_called' || step.detail.kind !== 'tool_called') return step
    const back = returned.find(({ callId }) => callId === detail.toolCallId)
    return back
      ? {
          row,
          detail: { kind: 'verdict_sent_back', reason: back.reason, saved: step.detail.saved },
        }
      : step
  })
  const shown = new Set(
    calls.map(({ detail }) => (detail.kind === 'tool_called' ? detail.toolCallId : null)),
  )
  // The record says it was sent back even when the transcript lost the call.
  const lost = returned
    .filter(({ callId }) => !shown.has(callId))
    .map(({ at, reason }, place): ChatStep => ({
      row: {
        ...{ stepId: `${ownId}.sent-back-${place + 1}`, kind: 'tool_called', result: null },
        ...{ name: 'submit a verdict', startedAt: at },
        state: { kind: 'succeeded', durationMs: 0 },
      },
      detail: {
        ...{ kind: 'verdict_sent_back', reason },
        saved: unavailable('The verdict itself is not in the saved transcript.'),
      },
    }))
  return {
    ...{ position: index + 1, name: `Turn ${index + 1}` },
    state: {
      ...{ kind: 'recorded', outcome: outcome.kind === 'failed' ? 'failed' : 'succeeded' },
      ...{ startedAt, end: { kind: 'at', at: startedAt + durationMs } },
    },
    steps: [...(hostMessages.length ? [updates] : []), model, ...cards, ...lost],
  }
}

function servedOf(outcome: ReviewTurn['outcome']) {
  if (outcome.kind === 'failed') return null
  const { kind: _kind, ...served } = outcome
  return served
}

type ReviewFile = SavedTranscript<{
  readonly turns: readonly SavedAgentTurn[]
  readonly unreadable: number
}>

/**
 * Every reviewer turn of one transcript, oldest first. A saved step's ID holds its turn's place in the whole file, so the
 * chat and the step page both read it here: a read of one turn alone would give that turn other step IDs.
 */
function readReviewFile({ store, runId }: ReviewContext, name: string): ReviewFile {
  const file = parseSessionId(name)
  if (file === null) return unavailable('The record names no valid transcript.')
  try {
    const read = createSessionQuery(reviewTranscriptDir(store.directory, runId)).session(file)
    return available(
      read.kind === 'read'
        ? { turns: read.turns.map(turn => ({ file, turn })), unreadable: read.unreadableRows }
        : { turns: [], unreadable: 0 },
    )
  } catch (error) {
    if (!(error instanceof SessionDbUnreadableError)) throw error
    return unavailable('The saved transcript could not be read.')
  }
}

function turnIn(
  saved: ReviewFile,
  { branch, index }: TranscriptRow,
): SavedTranscript<SavedAgentTurn> {
  if (saved.kind !== 'saved') return saved
  const found = saved.value.turns.find(
    ({ turn }) => turn.branchId === branch && turn.branchTurn === index,
  )
  return found ? available(found) : unavailable('This turn is not in the saved transcript.')
}

/** What each saved turn of a reviewer did. A transcript is read once, when its first turn is asked for. */
export function reviewTurnKinds(context: ReviewContext): ReviewTurnKindOf {
  const kindsIn = (name: string): ReadonlyMap<string, ReviewTurnKind> => {
    const saved = readReviewFile(context, name)
    const turns = saved.kind === 'saved' ? saved.value.turns : []
    return new Map(
      turns.map(({ turn }) => [
        JSON.stringify([turn.branchId, turn.branchTurn]),
        reviewTurnKindOf(turn.toolCalls),
      ]),
    )
  }
  const files = new Map<string, ReturnType<typeof kindsIn>>()
  return ({ file, branch, index }) => {
    const kinds = files.get(file) ?? kindsIn(file)
    files.set(file, kinds)
    return kinds.get(JSON.stringify([branch, index])) ?? 'not_recorded'
  }
}

/** The page of one tool call of a reviewer, or null when no reviewer made it. */
export function reviewCallPage(context: ReviewContext, stepId: string): LoopStepPage | null {
  const { events, clean, secretsOf } = context
  if (!stepId.startsWith('saved-')) return null
  for (const { attemptId, leads } of buildPostLoopPhase(events, clean).phase.passes) {
    const saved = readReviewFile(context, attemptId)
    if (saved.kind !== 'saved') continue // the chat says that this transcript cannot be read
    const byBranch = Map.groupBy(saved.value.turns, ({ turn }) => turn.branchId)
    const agents = leads.flatMap(lead => {
      // A retried review has a second conversation, saved under a branch of its own.
      const branches = [...new Set(lead.turns.map(({ branch }) => branch))]
      const turns = branches.flatMap(branch => byBranch.get(branch) ?? [])
      return lead.reviewId === null ? [] : [{ id: lead.reviewId, name: nameOf(lead), turns }]
    })
    const page = savedStepPage({ agents, unreadable: saved.value.unreadable }, stepId, secretsOf)
    if (page) return page
  }
  return null
}

function originOf(
  { events, clean, loop }: ReviewContext,
  reviewId: string,
  { teamOnly: { origin } }: LeadReviewRow,
): ReviewOutline['teamOnly'] {
  if ('kind' in origin) return origin
  const { agent, from } = origin
  const { phase } = buildPostLoopPhase(events, clean)
  const attemptsStepId =
    phase.steps
      .flatMap(({ steps }) => steps)
      .find(row => row.kind === 'attempts_checked' && reviewId.startsWith(`${row.attemptId}.`))
      ?.stepId ?? null
  const reader = loop()
  const known = (): AgentRef | null => {
    switch (from.kind) {
      case 'board_post': {
        // The post names `w1 (prover)`; a resumed run may have had several `w1`.
        const handle = agent?.split(' ', 1)[0]
        const named = reader.phase(clean).agents.filter(({ id }) => id.split('~', 1)[0] === handle)
        return named.length === 1 ? named[0]! : null
      }
      case 'recorded_request':
        return reader.senders().get(from.exchangeId) ?? null
      case 'rejected_attempts': {
        const page = attemptsStepId && buildPostLoopStepPage(events, attemptsStepId, clean)
        if (!page || !('detail' in page) || page.detail?.kind !== 'attempts_checked') return null
        const own = attemptsOf(page.detail).find(
          ({ kisSnapshotId }) => kisSnapshotId === from.kisSnapshotIds[0],
        )
        return reader.senders().get(own?.probeExchangeId ?? '') ?? null
      }
    }
  }
  const ref = known()
  return {
    ...{ kind: 'recorded', from, attemptsStepId },
    agent: ref
      ? { id: ref.id, name: clean(ref.name) }
      : agent === null
        ? null
        : { id: null, name: agent },
  }
}
