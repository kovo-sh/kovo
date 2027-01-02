/**
 * The early reviews of a run, one per lead: the one place that pays for a case during the scan and gives its money back. The
 * coordinator decides which case is reviewed and when; what a review is at any moment is said by `early-review-machine.ts`.
 */
import { isErr, type Result } from '../core/fx/result.ts'
import type { SeamTrace } from '../core/ports/run-graph.ts'
import type { JudgingAccount } from '../engine/llm-spend-ledger.ts'
import { keep } from '../interlock/memory.ts'
import type { ReviewTimeline } from '../observability/post-loop-review.ts'
import type { AttorneyBurstPacer } from '../verify/policy-corroboration/attorney-burst-pacer.ts'
import type { BriefedCase } from '../verify/policy-corroboration/attorney-runner.ts'
import { reviewedCaseOf } from '../verify/policy-corroboration/conviction-cache.ts'
import {
  argueFirstReview,
  type AnsweredFirstReview,
  type FirstReviews,
} from '../verify/policy-corroboration/first-review.ts'
import type { PinnedRepo } from '../verify/policy-corroboration/intake-pin.ts'
import { LEXICAL_SPAN_LIVENESS } from '../verify/policy-corroboration/lexical-liveness.ts'
import { canonicalSealedEffectKeyOf } from '../verify/policy-corroboration/sealed-effect-claims.ts'
import { Early, earlyReview, type EarlyReview, isPaid, On } from './early-review-machine.ts'
import type { JudgedVerdicts } from './judged-verdicts.ts'
import type { Tier2AttorneyBinding } from './run-session-judged.ts'

export type BoundAttorney = Extract<Tier2AttorneyBinding, { readonly kind: 'bound' }>

/** The reviewer of the whole run, and how many of its early conversations are open at once. */
export interface Reviewer {
  readonly attorney: BoundAttorney
  readonly lanes: AttorneyBurstPacer
}

export type NoReviewer =
  /** None can run, and the close records why. */
  { readonly kind: 'unavailable' } | { readonly kind: 'failed'; readonly error: unknown }

/** What came of a case that was to be reviewed now. `not_paid`: what is left does not pay for it beside the open ones. */
export type Opened = { readonly kind: 'under_review' | 'not_paid' } | NoReviewer

/** `null` once `signal` aborts, whatever `work` does then. */
async function untilAborted<T>(signal: AbortSignal, work: Promise<T>): Promise<T | null> {
  if (signal.aborted) return null
  const aborted = Promise.withResolvers<null>()
  const onAbort = (): void => aborted.resolve(null)
  signal.addEventListener('abort', onAbort, { once: true })
  try {
    return await Promise.race([work, aborted.promise])
  } finally {
    signal.removeEventListener('abort', onAbort)
  }
}

export function createEarlyReviews({
  money,
  verdicts,
  timeline,
  trace,
  stream,
  onEnded,
  onFault,
}: {
  readonly money: Pick<JudgingAccount, 'tryOpen' | 'ended'>
  /** Where a conviction is stored as soon as it is given. */
  readonly verdicts: Pick<JudgedVerdicts, 'recordEarly' | 'withdraw'>
  readonly timeline: ReviewTimeline
  readonly trace: Pick<SeamTrace, 'count'>
  /** Every conversation answers to it. */
  readonly stream: AbortSignal
  /** A review is over. Called before its money is given back: the main part waits for the case this one makes room for. */
  readonly onEnded: () => void
  readonly onFault: (error: unknown) => void
}) {
  const states = keep(earlyReview, {
    born: Early.None(),
    together: (leadId, from, to) => {
      if (!isPaid(from) || isPaid(to)) return
      if (from.kind === 'Reviewing') onEnded()
      money.ended(leadId)
    },
    tools: {},
    crashed: (_leadId, error) => onFault(error),
  })
  let queued = 0

  /** Sends what only this file sends, in an order that is always right: a refusal is a bug. */
  const step = (leadId: string, event: Parameters<typeof states.send>[1]): void => {
    const sent = states.send(leadId, event)
    if (isErr(sent)) throw new Error(`Early review of ${leadId}: ${event.kind} ${sent.error}`)
  }
  const all = () =>
    states.known().flatMap(leadId => {
      const now = states.read(leadId)
      return 'review' in now ? [now] : []
    })

  /** A store fault is reported, and leaves the verdict to the close. */
  const stored = (write: () => void): void => {
    try {
      write()
    } catch (error) {
      onFault(error)
    }
  }

  const argue = async (
    sealed: BriefedCase,
    signal: AbortSignal,
    repo: PinnedRepo,
    { attorney: { port }, lanes }: Reviewer,
  ): Promise<AnsweredFirstReview | null> => {
    if (!(await lanes.admit(queued++))) return null
    let answered: AnsweredFirstReview | null = null
    try {
      if (signal.aborted) return null
      timeline.opened(sealed)
      trace.count('policy.review.streamed.opened')
      const pass = { repo, attorney: port, liveness: LEXICAL_SPAN_LIVENESS, timeline, signal }
      answered = await untilAborted(signal, argueFirstReview(pass, sealed))
      return answered
    } finally {
      lanes.release(answered === null ? 'neutral' : 'healthy')
    }
  }

  const begin = (
    sealed: BriefedCase,
    repo: PinnedRepo,
    reviewer: Reviewer,
  ): Pick<EarlyReview, 'cut' | 'ended'> => {
    const { leadId } = sealed
    const cut = new AbortController()
    const signal = AbortSignal.any([stream, cut.signal])
    const ended = argue(sealed, signal, repo, reviewer)
      .catch((error: unknown) => {
        timeline.threw(sealed, error)
        onFault(error)
        return null
      })
      .then(answered => {
        const verdict = answered?.review.verdict
        const answer =
          verdict === undefined ? 'none' : verdict.tier === 'judged' ? 'conviction' : 'other'
        step(leadId, On.Ended({ answer }))
        const now = states.read(leadId)
        if ('review' in now) now.review.sealed = reviewedCaseOf(sealed)
        // One the close took over is settled there, on the final evidence.
        if (now.kind === 'Convicted' && now.recordedBy === 'scan' && verdict?.tier === 'judged')
          stored(() => verdicts.recordEarly(now.review.sealed, verdict, repo.intakeHeadSha))
        if (now.kind === 'GivenUp' && now.recordedBy === 'scan')
          timeline.settled(
            sealed,
            signal.aborted ? { kind: 'aborted', reason: signal.reason } : { kind: 'faulted' },
          )
        return answered
      })
    return { cut, ended }
  }

  const firstReviews: FirstReviews = {
    claim: ({ lead }) => {
      const now = states.read(lead.id)
      const askedAgain =
        lead.operatorDisposition === 'reverify_requested' &&
        'review' in now &&
        now.review.sealed.lead.operatorDisposition !== 'reverify_requested'
      if (askedAgain || isErr(states.send(lead.id, On.Claimed())) || !('review' in now)) return null
      trace.count('policy.review.streamed.claimed')
      const { sealed, ended } = now.review
      return { sealed, ended }
    },
    releaseUnclaimed: () => {
      for (const { kind, review } of all()) {
        step(review.sealed.leadId, On.PassPlanned())
        if (kind === 'Reviewing' && states.read(review.sealed.leadId).kind === 'GivenUp')
          review.cut.abort(new Error('The final evidence argues this case no more'))
      }
    },
  }

  return {
    firstReviews,
    /** Every review there was, whatever came of it. */
    all,
    has: (leadId: string): boolean => states.read(leadId).kind !== 'None',
    /** Pay for the case and review it; `bind` is asked for the reviewer only once it is paid. */
    open: (
      sealed: BriefedCase,
      requestBytes: number,
      repo: PinnedRepo,
      bind: () => Result<Reviewer, NoReviewer>,
    ): Opened => {
      const { leadId, lead, effect, entry } = sealed
      // Before it is paid: between the payment and the start nothing may throw.
      const canonicalEffectKey = canonicalSealedEffectKeyOf(lead, effect, entry.storedSink)
      if (!money.tryOpen(leadId, requestBytes)) return { kind: 'not_paid' }
      step(leadId, On.Paid())
      const bound = bind()
      if (isErr(bound)) {
        step(leadId, On.NotStarted())
        return bound.error
      }
      const review = {
        sealed,
        requestBytes,
        canonicalEffectKey,
        ...begin(sealed, repo, bound.value),
      }
      step(leadId, On.Started({ review }))
      return { kind: 'under_review' }
    },
    /** The case that waited is not reviewed at all. */
    notNeeded: ({ leadId }: BriefedCase): void => money.ended(leadId),
    /** Tier 1 proved the operations of these leads: no review of them counts any more. */
    supersede: (isProven: (review: EarlyReview) => boolean): void => {
      for (const { kind, review } of all()) {
        if (kind === 'GivenUp' || !isProven(review)) continue
        step(review.sealed.leadId, On.Confirmed())
        stored(() => verdicts.withdraw(review.sealed.leadId))
        trace.count('policy.review.streamed.superseded')
        review.cut.abort(new Error('Tier 1 confirmed the operation'))
      }
    },
    /** Once `stream` was aborted: waits for every review to end, and forgets them. */
    end: async (): Promise<void> => {
      await Promise.all(all().map(({ review }) => review.ended))
      for (const leadId of states.known()) step(leadId, On.RunOver())
    },
  }
}
