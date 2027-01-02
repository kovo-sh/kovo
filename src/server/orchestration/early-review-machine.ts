/**
 * What the early review of a lead can be, what can happen to it, and what follows. `early-reviews.ts` keeps the state, one per
 * lead. In `Starting` and `Reviewing` the run keeps money for the case; to leave them is to give it back.
 */
import {
  type AnyOf,
  events,
  ignore,
  live,
  liveMachine,
  nothing,
  oneOf,
  states,
  words,
} from '../interlock/machine.ts'
import type { ReviewedCase } from '../verify/policy-corroboration/conviction-cache.ts'
import type { AnsweredFirstReview } from '../verify/policy-corroboration/first-review.ts'

/** One conversation about a case. */
export interface EarlyReview {
  /** What its conversation needs beside it is let go of when that ends. */
  sealed: ReviewedCase
  /** The first request of its conversation. */
  readonly requestBytes: number
  /** The sealed effect it argues (`canonicalSealedEffectKeyOf`): no other lead opens a review of it. */
  readonly canonicalEffectKey: string
  readonly cut: AbortController
  /** `null`: it was cut or failed. Never rejects. */
  readonly ended: Promise<AnsweredFirstReview | null>
}

export const RecordedBy = words({
  scan: 'The early review records itself how it ended.',
  close: 'The close pass uses it, and records how its case ended.',
})
const Answer = words({
  none: 'It was cut, or it failed.',
  conviction: 'It convicted.',
  other: 'It acquitted, or decided nothing.',
})
const held = { review: live<EarlyReview>('sealed'), recordedBy: oneOf(RecordedBy) }

export const Early = states('orchestration.early-review.Early', {
  /** The lead has no early review. */
  None: {},
  /** Its case is paid, and the reviewer is being asked for. */
  Starting: {},
  /** The conversation waits for its turn, or is under way. */
  Reviewing: held,
  /** It answered, with no conviction. */
  Answered: held,
  Convicted: held,
  /** It was cut, failed or was superseded, so it answers nothing. */
  GivenUp: held,
})
export type Early = AnyOf<typeof Early>
type Held = Exclude<Early, { kind: 'None' | 'Starting' }>

export const On = events('orchestration.early-review.On', {
  Paid: {},
  NotStarted: {},
  Started: { review: live<EarlyReview>('sealed') },
  Ended: { answer: oneOf(Answer) },
  /** The close pass argues the same case, and takes this review for it. */
  Claimed: {},
  /** The close pass was offered every case it argues. */
  PassPlanned: {},
  /** Tier 1 proved the operation. */
  Confirmed: {},
  RunOver: {},
})

type No = 'not_now' | 'no_answer'
const giveUp = (s: Held): Early => Early.GivenUp(s)
const over = (): Early => Early.None()
const begun = { Paid: 'not_now', NotStarted: 'not_now', Started: 'not_now', RunOver: over } as const
const answered = { ...begun, Ended: ignore, PassPlanned: ignore, Confirmed: giveUp } as const

export const earlyReview = liveMachine<typeof Early, typeof On, No, object>(Early, On, {
  None: {
    work: nothing,
    on: {
      Paid: () => Early.Starting(),
      ...{ NotStarted: 'not_now', Started: 'not_now', Claimed: 'no_answer' },
      ...{ Ended: ignore, PassPlanned: ignore, Confirmed: ignore, RunOver: ignore },
    },
  },
  Starting: {
    work: nothing,
    on: {
      ...{ Paid: 'not_now', NotStarted: over, RunOver: over, Claimed: 'no_answer' },
      Started: (_, { review }) => Early.Reviewing({ review, recordedBy: RecordedBy.scan }),
      ...{ Ended: ignore, PassPlanned: ignore, Confirmed: ignore },
    },
  },
  Reviewing: {
    work: nothing,
    on: {
      ...begun,
      Ended: (s, { answer }) => {
        if (answer === 'none') return giveUp(s)
        return answer === 'conviction' ? Early.Convicted(s) : Early.Answered(s)
      },
      Claimed: ({ review }) => Early.Reviewing({ review, recordedBy: RecordedBy.close }),
      PassPlanned: s => (s.recordedBy === RecordedBy.close ? ignore : giveUp(s)),
      Confirmed: giveUp,
    },
  },
  Answered: {
    work: nothing,
    on: {
      ...answered,
      Claimed: ({ review }) => Early.Answered({ review, recordedBy: RecordedBy.close }),
    },
  },
  Convicted: {
    work: nothing,
    on: {
      ...answered,
      Claimed: ({ review }) => Early.Convicted({ review, recordedBy: RecordedBy.close }),
    },
  },
  GivenUp: {
    work: nothing,
    on: { ...begun, Ended: ignore, PassPlanned: ignore, Confirmed: ignore, Claimed: 'no_answer' },
  },
})

export const isPaid = ({ kind }: Early): boolean => kind === 'Starting' || kind === 'Reviewing'
