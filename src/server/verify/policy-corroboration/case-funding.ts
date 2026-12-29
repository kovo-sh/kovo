/**
 * Whether the run's budget pays for judging a case. Only the host knows prices and what is set aside, so the pass asks its
 * caller (`orchestration/judging-money.ts`): it orders its cases by `seriousnessOf`, and one that is `not_paid` opens no
 * conversation and settles `unsettled.not_paid`. How a case is judged does not depend on it.
 */
import type { BriefedCase } from './attorney-runner.ts'

export interface CaseFunding {
  /** Higher is judged first. */
  readonly seriousnessOf: (c: BriefedCase) => number
  /** Resolves once the case is paid for, lower `rank` first, or cannot be. */
  readonly ask: (
    c: BriefedCase,
    rank: number,
    signal: AbortSignal,
  ) => Promise<'paid' | 'not_paid' | 'aborted'>
  /** The conversation of a paid case is over. */
  readonly ended: (c: BriefedCase) => void
}

/** A pass no run pays for (every offline replay): each case is judged, in intake order. */
export const EVERY_CASE_PAID: CaseFunding = {
  seriousnessOf: () => 0,
  ask: async (_c, _rank, signal) => (signal.aborted ? 'aborted' : 'paid'),
  ended: () => undefined,
}
