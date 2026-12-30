/**
 * The run's money meter as the provider transport sees it. Every model call of a run sets aside the most it can cost
 * before it is sent (`reserve`), and gives back only what is known not to be charged once it ended (`settle`).
 */

/** Run event: the main part of the scan ended because only the money kept back for judging was left. */
export const MAIN_PART_STOPPED_AT_BUDGET_EVENT = 'run.main_part_stopped_at_budget'
/** Run event: possible findings the budget could not pay to judge (`{ notJudged, leads }`). */
export const JUDGING_SHORT_OF_MONEY_EVENT = 'run.judging_short_of_money'
/** Run event: OpenRouter's price list could not be read, so calls go at the profile's own price until it can. */
export const PRICE_LOOKUP_FAILED_EVENT = 'llm.price_lookup_failed'

/** What is known about the charge of a call that ended. */
export type LlmCharge =
  /** The provider never got the request, or answered with an error instead of a reply. */
  | { readonly kind: 'not_charged' }
  /** The provider's own final count. */
  | { readonly kind: 'known'; readonly usd: number; readonly tokens: number }
  /** Cut off, or ended without a count: `usd` is the best estimate, the rest of the hold stays set aside. */
  | { readonly kind: 'unknown'; readonly usd: number; readonly tokens: number }

/** The money set aside for one call. */
export interface LlmCallHold {
  /** Set the hold to the exact request's most; throws `LlmCallOverBudgetError` when it grew past what is left. */
  resize(maxUsd: number): void
  /** The request is about to leave: from here on only `settle` ends the hold. */
  sent(): void
  /** The first settlement counts; later ones do nothing. */
  settle(charge: LlmCharge): void
  /** The attempt is over: a hold whose request never left goes back in full. */
  release(): void
}

/** USD per million tokens. */
export interface LlmCallRates {
  readonly inputPerMtok: number
  readonly outputPerMtok: number
}

/** What the run knows of the prices OpenRouter lists, shared by all its calls. */
export interface LlmPriceList {
  /** The dearest rates of the last look-up that worked, per model and the `only`/`ignore` routing it was asked for. */
  readonly known: Map<string, LlmCallRates>
  /** The look-up under way, under the same key. One that failed is not kept: a later call asks again. */
  readonly asking: Map<string, Promise<LlmCallRates | null>>
  /** Leaves a trace on the run. `why` is an HTTP status or an error class, never a message. */
  lookupFailed(model: string, why: string): void
}

/** Who spends: the scan itself, or the judging of what it found, which money is kept back for. */
export type LlmSpendPart = 'main' | 'judging'

export interface LlmSpendMeter {
  /**
   * Set `maxUsd` aside. While calls under way may still give enough back, it waits for them (`signal` ends the wait);
   * a call that cannot fit any more throws `LlmCallOverBudgetError`. A call of the main part leaves the money kept back
   * for judging, and also waits for judgings under way, which give back what they did not need.
   */
  reserve(maxUsd: number, signal: AbortSignal | undefined): Promise<LlmCallHold>
  readonly prices: LlmPriceList
}

/** What the run store answers to a reservation. */
export type LlmReservation =
  | { readonly kind: 'reserved' }
  | {
      readonly kind: 'over_budget'
      readonly spentUsd: number
      readonly reservedUsd: number
      readonly budgetUsd: number
    }
