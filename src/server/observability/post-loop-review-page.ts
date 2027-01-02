/**
 * Run timeline, post-loop review, reading: one lead's whole review, a Tier 2 or a Tier 3 one. What the reviewer was
 * shown, its turns, the verdicts it gave, and the second model's fact check. Pure over the stored records.
 */
import {
  allOf,
  lastOf,
  leadRows,
  readReviewBodies,
  type LeadReviewRow,
} from './post-loop-passes.ts'
import { cleanTexts, type BodyOf, type Clean, type ReviewBody } from './post-loop-review.ts'
import { reviewPartsIn } from './post-loop-review-steps.ts'
import type {
  CitedLines,
  FactCheck,
  FactCheckAnswer,
  FactCheckPrompt,
  SentBackVerdict,
  ReviewConclusion,
  RecordedVerdict,
} from './post-loop-verdict-records.ts'
import { reviewConclusionOf } from './post-loop-verdict-records.ts'
import {
  NOT_RECORDED,
  type NotRecorded,
  type RunTimelineEvent,
  type StepError,
} from './step-record.ts'

interface FactCheckExchange {
  readonly kind: 'recorded'
  readonly startedAt: number
  /** Null: it did not finish. */
  readonly durationMs: number | null
  readonly citations: readonly CitedLines[]
  /** Empty when no model was asked. */
  readonly prompts: readonly FactCheckPrompt[]
  readonly answers: readonly {
    readonly startedAt: number
    readonly durationMs: number
    readonly answer: FactCheckAnswer
  }[]
  /** Only `consistent` keeps the verdict; a drop carries its exact reason. */
  readonly outcome:
    | FactCheck
    | { readonly kind: 'failed'; readonly error: StepError }
    | { readonly kind: 'did_not_finish' }
}

/** The second review of a case whose first reviewer had not seen every line or fact its sibling reviews brought. */
interface SecondReview {
  readonly startedAt: number
  /** The case file it started from; its instructions are the first review's. */
  readonly caseFile: string
  /** How many of the page's turns are the first review's. The others are the second one's. */
  readonly firstTurnCount: number
  /** Whose answer the case settled on. Null: on neither, because it was cut off, failed or is still running. */
  readonly decidedBy: 'first' | 'second' | 'not_recorded' | null
}

export interface PostLoopReviewPage {
  readonly phase: 'post_loop_review'
  readonly kind: 'lead_review'
  readonly row: LeadReviewRow
  /** The two messages the reviewer started from. */
  readonly opening: { readonly system: string; readonly caseFile: string } | NotRecorded
  readonly turns: readonly Pick<
    BodyOf<'review_turn'>,
    'startedAt' | 'durationMs' | 'transcript' | 'hostMessages' | 'outcome'
  >[]
  /** Null: the case was reviewed once. */
  readonly second: SecondReview | null
  /** Verdicts Kovo sent back for correction, oldest first. */
  readonly sentBack: readonly SentBackVerdict[] | NotRecorded
  /** The verdict the review settled on. Null when it ended without one. */
  readonly verdict: RecordedVerdict | NotRecorded | null
  /** Null when no flaw reached the check. */
  readonly factCheck: FactCheckExchange | NotRecorded | null
}

/** The check of the last verdict that reached one; an earlier one's finding is what `sentBack` says of its verdict. */
function factCheckOf(records: readonly ReviewBody[], settled: FactCheck | null) {
  const own = records.slice(records.findLastIndex(({ kind }) => kind === 'fact_check_opened'))
  const opened = lastOf(own, 'fact_check_opened')
  if (!opened) return settled === null ? null : NOT_RECORDED
  const ended = lastOf(own, 'fact_check_ended')
  const exchange: FactCheckExchange = {
    kind: 'recorded',
    startedAt: opened.startedAt,
    durationMs: ended?.durationMs ?? null,
    citations: opened.citations,
    prompts: allOf(own, 'fact_check_asked').map(({ prompt }) => prompt),
    answers: allOf(own, 'fact_check_answered').map(({ startedAt, durationMs, answer }) => ({
      ...{ startedAt, durationMs, answer },
    })),
    outcome: ended?.outcome ?? { kind: 'did_not_finish' },
  }
  return exchange
}

/** Whether a review with this result rests on a verdict the reviewer gave. */
function restsOnVerdict(kind: LeadReviewRow['result']['kind']): boolean {
  switch (kind) {
    case 'flaw_seen_live':
    case 'flaw_source_only':
    case 'no_violation':
    case 'not_enough_evidence':
    case 'verdict_dropped':
      return true
    case 'skipped':
    case 'merged':
    case 'not_reached':
    case 'running':
    case 'did_not_finish':
    case 'interrupted':
    case 'failed_unusable_reply':
    case 'failed_budget':
    case 'failed_model':
    case 'failed_request_size':
    case 'failed_host':
    case 'failed_timeout':
      return false
  }
}

/**
 * Whose answer a reopened case settled on. The first one was a standing conviction or acquittal, so any other settled
 * answer is the second's. One of those two is the second's only if it gave it, and a conviction only if every line it cited
 * resolved (and, in a run that still checked convictions, its own fact check kept it): when the second review ended without a
 * usable answer, the first one stands.
 */
function decidedByOf(
  { result }: LeadReviewRow,
  firstRecords: readonly ReviewBody[],
  secondRecords: readonly ReviewBody[],
  recordsVerdicts: boolean,
): SecondReview['decidedBy'] {
  if (!restsOnVerdict(result.kind)) return null
  const concludedIn = (records: readonly ReviewBody[]): ReviewConclusion | null => {
    const last = lastOf(records, 'verdict_given')
    return last === undefined ? null : reviewConclusionOf(last.verdict)
  }
  if (result.kind === 'no_violation') {
    if (!recordsVerdicts) return 'not_recorded'
    return concludedIn(secondRecords) === 'no_violation' ? 'second' : 'first'
  }
  // A close that recorded no verdicts reopened acquittals alone, so its flaw is the second's too.
  if (result.kind !== 'flaw_seen_live' || concludedIn(firstRecords) !== 'violation') return 'second'
  const given = lastOf(secondRecords, 'verdict_given')?.verdict
  const checked = lastOf(secondRecords, 'fact_check_ended')?.outcome.kind ?? 'consistent'
  const stands =
    given !== undefined &&
    reviewConclusionOf(given) === 'violation' &&
    given.citations.every(({ check }) => check?.kind === 'verified') &&
    checked === 'consistent'
  return stands ? 'second' : 'first'
}

/**
 * The review `reviewId` names (`LeadReviewRow.reviewId`), or null when no close recorded it. `liveAttempt` names the close
 * that is still under way, if any.
 */
export function buildReviewPage(
  events: readonly RunTimelineEvent[],
  reviewId: string,
  clean: Clean,
  liveAttempt: string | null,
): PostLoopReviewPage | null {
  for (const [attemptId, bodies] of readReviewBodies(events).attempts) {
    const row = leadRows(attemptId, bodies, attemptId === liveAttempt).find(
      lead => lead.reviewId === reviewId,
    )
    if (!row) continue
    const parts = row.packetSha256 === null ? [] : reviewPartsIn(bodies)(row.packetSha256)
    const first = parts[0]?.records ?? []
    const { reopening: reopened = null, records: later = [] } = parts.slice(1).at(-1) ?? {}
    const own = [...first, ...later]
    const files = lastOf(bodies, 'case_files_written')
    const file = files?.cases.find(({ packetSha256 }) => packetSha256 === row.packetSha256)
    const system = file && files?.systems[file.system]
    const sentBack = allOf(own, 'verdict_sent_back').map(({ at, transcript, callId, reason }) => ({
      ...{ at, transcript, callId, reason },
    }))
    // Every close that records verdicts records where its leads came from, before the first one.
    const recordsVerdicts = lastOf(bodies, 'lead_origins') !== undefined
    const decidedBy = reopened ? decidedByOf(row, first, later, recordsVerdicts) : null
    // A second review that decided nothing may still have given a verdict, which the case does not rest on.
    const deciding = decidedBy === 'first' ? first : own
    const turns = allOf(own, 'review_turn')
    const page: PostLoopReviewPage = {
      ...{ phase: 'post_loop_review', kind: 'lead_review', row },
      opening:
        file === undefined || system === undefined
          ? NOT_RECORDED
          : { system, caseFile: file.caseFile },
      turns: turns.map(({ startedAt, durationMs, transcript, hostMessages, outcome }) => ({
        ...{ startedAt, durationMs, transcript, hostMessages, outcome },
      })),
      second: reopened
        ? {
            ...{ startedAt: reopened.at, caseFile: reopened.caseFile, decidedBy },
            firstTurnCount: allOf(first, 'review_turn').length,
          }
        : null,
      sentBack: recordsVerdicts || sentBack.length > 0 ? sentBack : NOT_RECORDED,
      verdict:
        lastOf(deciding, 'verdict_given')?.verdict ??
        (restsOnVerdict(row.result.kind) ? NOT_RECORDED : null),
      factCheck: factCheckOf(deciding, decidedBy === 'first' ? null : row.factCheck),
    }
    return cleanTexts(page, clean)
  }
  return null
}
