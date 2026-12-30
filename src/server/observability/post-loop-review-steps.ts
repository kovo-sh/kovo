/**
 * Run timeline, post-loop review, reading: what one lead's review spent its time on. Its reviews and fact checks as they
 * were recorded, and between them the waits: the time in which none of the review's own work ran. Pure over the records.
 *
 * `review_settled` names the first packet, and its duration covers both reviews and every wait. It says when the whole
 * review ended, never how long the first one took.
 */
import type { BodyOf, ReviewBody, ReviewResult } from './post-loop-review.ts'
import { reviewPieces, type ReviewPiece, type ReviewTurnKindOf } from './post-loop-review-pieces.ts'

type StepEnd =
  | { readonly kind: 'at'; readonly at: number }
  | { readonly kind: 'running' }
  /** Nothing recorded its end. */
  | { readonly kind: 'unknown'; readonly lastSeenAt: number }

/** What a reviewer concluded. `other`: a label this reader does not know. */
type OwnVerdict = 'violation' | 'no_violation' | 'not_enough_evidence' | 'other'

interface WorkStep {
  readonly kind: 'first_review' | 'second_review' | 'fact_check'
  readonly startedAt: number
  readonly end: StepEnd
  readonly state: 'finished' | 'failed' | 'did_not_finish' | 'running'
  /** Where the chat shows it: a part of the page, and the turn to open at when the page does not have that part. */
  readonly place: { readonly part: string; readonly turn: number }
  /** The last verdict this review itself gave, whatever the case settled on. Null: none yet, none recorded, or a fact check. */
  readonly verdict: OwnVerdict | null
  /** What its time went to; empty for a fact check, and for a review at its first turn. */
  readonly pieces: readonly ReviewPiece[]
}
interface WaitStep {
  readonly kind: 'waiting'
  /** `unclear`: the records do not say what came next. */
  readonly until: 'loop_end' | 'second_review' | 'final_result' | 'unclear'
  readonly startedAt: number
  readonly end: StepEnd
}
/** In whole milliseconds, by start. Every moment of the review is in a wait or in at least one work step, never in both. */
export type ReviewStep = WorkStep | WaitStep

type Reopening = BodyOf<'review_reopened'>
/** One conversation over a case, with the records under its packet. */
interface ReviewPart {
  /** Null for the first review. */
  readonly reopening: Reopening | null
  readonly records: readonly ReviewBody[]
}

function ownVerdictOf(label: string): OwnVerdict {
  switch (label) {
    case 'EXPLICIT_RESTRICTION_VIOLATED':
      return 'violation'
    case 'INTENTIONALLY_OPEN_OR_UNSPECIFIED':
      return 'no_violation'
    case 'INSUFFICIENT_EVIDENCE':
      return 'not_enough_evidence'
    default:
      return 'other'
  }
}

const timeOf = (body: ReviewBody): number =>
  'startedAt' in body ? body.startedAt : 'at' in body ? body.at : Infinity

/**
 * The first review of each case and those it was reopened for, oldest first. A case can be asked again under the very same
 * packet, so a record belongs to the last review of its packet that had started by then.
 */
export function reviewPartsIn(bodies: readonly ReviewBody[]): (packet: string) => ReviewPart[] {
  type Part = ReviewPart & { readonly records: ReviewBody[] }
  const parts = new Map<string, Part[]>()
  const reopenedOf = new Map<string, Part[]>()
  const under = (packet: string): Part[] => {
    const own = parts.get(packet) ?? [{ reopening: null, records: [] }]
    parts.set(packet, own)
    return own
  }
  for (const body of bodies) {
    if (!('packetSha256' in body)) continue
    const own = under(body.packetSha256)
    if (body.kind === 'review_reopened') {
      const part: Part = { reopening: body, records: [] }
      own.push(part)
      reopenedOf.set(body.reopens, [...(reopenedOf.get(body.reopens) ?? []), part])
      continue
    }
    const at = timeOf(body)
    own.findLast(({ reopening }) => reopening === null || reopening.at <= at)!.records.push(body)
  }
  return packet => [under(packet)[0]!, ...(reopenedOf.get(packet) ?? [])]
}

const endOf = ({ startedAt, durationMs }: { startedAt: number; durationMs: number }): number =>
  Math.round(startedAt + durationMs)

/** What the newest record of a review says is going on after it. */
function activityAfter(records: readonly ReviewBody[]): 'reviewing' | 'checking' | 'nothing' {
  for (const { kind } of records.toReversed())
    switch (kind) {
      case 'review_turn':
      case 'verdict_sent_back':
        return 'reviewing'
      case 'fact_check_opened':
      case 'fact_check_asked':
      case 'fact_check_answered':
        return 'checking'
      case 'verdict_given':
      case 'fact_check_ended':
        return 'nothing'
      default: // the review's own start and end
    }
  return 'reviewing'
}

interface ReviewSpan {
  readonly startedAt: number
  /** Null: it has not settled. */
  readonly durationMs: number | null
  readonly result: ReviewResult['kind'] | 'running' | 'did_not_finish'
}

/** Empty for a review with no recorded turn, as every one of an older run is, unless it is at its first turn now. */
export function reviewSteps(
  parts: readonly ReviewPart[],
  span: ReviewSpan,
  loopEndedAt: number | null,
  kindOf: ReviewTurnKindOf,
): readonly ReviewStep[] {
  const from = Math.round(span.startedAt)
  const isRunning = span.result === 'running'
  const settledAt =
    span.durationMs === null ? null : endOf({ ...span, durationMs: span.durationMs })
  const isCut =
    span.result === 'interrupted' ||
    span.result === 'failed_timeout' ||
    span.result === 'did_not_finish'
  const lastPart = parts.at(-1)!
  const activity = activityAfter(lastPart.records)
  const isLeftReviewing = activity === 'reviewing' && !isRunning
  const within = (at: number) => Math.min(settledAt ?? Infinity, Math.max(from, at))

  const work: WorkStep[] = []
  let turnCount = 0
  for (const [index, part] of parts.entries()) {
    const { reopening, records } = part
    const isLast = part === lastPart
    const nextAt = parts[index + 1]?.reopening?.at ?? settledAt
    const turns: BodyOf<'review_turn'>[] = []
    const checks: WorkStep[] = []
    let verdict: OwnVerdict | null = null
    for (const body of records) {
      if (body.kind === 'review_turn') turns.push(body)
      else if (body.kind === 'verdict_given') verdict = ownVerdictOf(body.verdict.label)
      else if (body.kind === 'fact_check_opened') {
        const startedAt = Math.round(body.startedAt)
        // An answer the abort cut off left no end of its own: the review's end is where it stopped.
        const end: StepEnd =
          isLast && isRunning
            ? { kind: 'running' }
            : nextAt === null
              ? { kind: 'unknown', lastSeenAt: startedAt }
              : { kind: 'at', at: Math.round(nextAt) }
        checks.push({
          ...{ kind: 'fact_check', startedAt, end },
          state: end.kind === 'running' ? 'running' : 'did_not_finish',
          place: {
            part: factCheckPart(body.startedAt),
            turn: Math.max(1, turnCount + turns.length),
          },
          ...{ verdict: null, pieces: [] },
        })
      } else if (checks.length && body.kind === 'fact_check_ended')
        checks.push({
          ...checks.pop()!,
          end: { kind: 'at', at: endOf(body) },
          state: body.outcome.kind === 'failed' ? 'failed' : 'finished',
        })
      else if (checks.at(-1)?.end.kind === 'unknown' && body.kind === 'fact_check_answered')
        checks.push({ ...checks.pop()!, end: { kind: 'unknown', lastSeenAt: endOf(body) } })
    }
    const isUnderWay = isLast && isRunning && activity === 'reviewing'
    if (turns.length || isUnderWay) {
      const firstTurnAt = turns.length ? Math.min(...turns.map(turn => turn.startedAt)) : null
      const startedAt = reopening === null ? from : Math.round(firstTurnAt ?? reopening.at)
      const isLeft = isLast && isLeftReviewing
      const endedAt = isUnderWay ? null : Math.max(...turns.map(endOf))
      const whole = {
        startedAt: within(startedAt),
        endedAt: endedAt === null ? null : within(Math.max(startedAt, endedAt)),
      }
      const firstTurn = turnCount + 1
      const pieces = reviewPieces(
        whole,
        turns.map((turn, place) => ({
          ...{ kind: kindOf(turn.transcript), isFailed: turn.outcome.kind === 'failed' },
          ...{ startedAt: Math.round(turn.startedAt), endedAt: endOf(turn) },
          turn: firstTurn + place,
        })),
        checks.flatMap(({ startedAt: checkedAt, end }) =>
          end.kind === 'at' ? [{ startedAt: checkedAt, endedAt: end.at }] : [],
        ),
      )
      work.push({
        ...{ kind: reopening === null ? 'first_review' : 'second_review', startedAt },
        end: endedAt === null ? { kind: 'running' } : { kind: 'at', at: endedAt },
        state: isUnderWay
          ? 'running'
          : turns.at(-1)!.outcome.kind === 'failed'
            ? 'failed'
            : isLeft && isCut
              ? 'did_not_finish'
              : isLeft && span.result.startsWith('failed_')
                ? 'failed'
                : 'finished',
        place:
          reopening === null
            ? { part: FIRST_REVIEW_PART, turn: 1 }
            : { part: secondReviewPart(reopening.at), turn: firstTurn },
        // A review at work again after a verdict was sent back may still change it.
        ...{ verdict: isUnderWay ? null : verdict, pieces },
      })
    }
    work.push(...checks)
    // The chat shows the first review and the last one after it.
    if (index === 0) turnCount = turns.length
  }
  if (!work.some(({ kind }) => kind !== 'fact_check')) return []

  const steps = work
    .map((step): WorkStep => {
      const { startedAt, end } = step
      return {
        ...{ ...step, startedAt: within(startedAt) },
        end: end.kind === 'at' ? { kind: 'at', at: within(Math.max(startedAt, end.at)) } : end,
      }
    })
    .sort((a, b) => a.startedAt - b.startedAt)
  return [
    ...steps,
    ...waitsBetween(steps, { from, settledAt, isRunning, loopEndedAt }, isLeftReviewing && isCut),
  ].sort((a, b) => a.startedAt - b.startedAt)
}

/** `isLastUnclear`: the reviewer may still have been at work after its last record. */
function waitsBetween(
  steps: readonly WorkStep[],
  span: {
    readonly from: number
    readonly settledAt: number | null
    readonly isRunning: boolean
    readonly loopEndedAt: number | null
  },
  isLastUnclear: boolean,
): WaitStep[] {
  const { from, settledAt, isRunning } = span
  const loopEndedAt = Math.round(span.loopEndedAt ?? -Infinity)
  const waits: WaitStep[] = []
  /** `to` null: until now. */
  const wait = (until: WaitStep['until'], startedAt: number, to: number | null) => {
    if (to === null) waits.push({ kind: 'waiting', until, startedAt, end: { kind: 'running' } })
    else if (to > startedAt)
      waits.push({ kind: 'waiting', until, startedAt, end: { kind: 'at', at: to } })
  }
  const waitPastLoop = (until: WaitStep['until'], startedAt: number, to: number | null) => {
    const loopEnd = Math.max(startedAt, Math.min(loopEndedAt, to ?? Infinity))
    wait('loop_end', startedAt, loopEnd)
    wait(until, loopEnd, to)
  }
  /** The work seen so far has no gap before this. */
  let coveredTo = from
  for (const [index, { kind, startedAt, end }] of steps.entries()) {
    // Only a second review waits for something: what else came next does not say what held it up.
    if (kind === 'second_review' && index > 0) waitPastLoop('second_review', coveredTo, startedAt)
    else wait('unclear', coveredTo, startedAt)
    if (end.kind === 'running') return waits
    coveredTo = Math.max(coveredTo, startedAt, end.kind === 'at' ? end.at : end.lastSeenAt)
  }
  if (isRunning) waitPastLoop('unclear', coveredTo, null)
  else if (settledAt !== null && isLastUnclear) wait('unclear', coveredTo, settledAt)
  else if (settledAt !== null) waitPastLoop('final_result', coveredTo, settledAt)
  return waits
}

/** The names the chat gives its parts. */
const FIRST_REVIEW_PART = 'first'
const secondReviewPart = (reopenedAt: number): string => `second-${reopenedAt}`
const factCheckPart = (startedAt: number): string => `check-${startedAt}`
