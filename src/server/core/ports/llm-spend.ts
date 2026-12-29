/**
 * The run's money meter as the provider transport sees it. Every model call of a run sets aside the most it can cost
 * before it is sent (`reserve`), and gives back only what is known not to be charged once it ended (`settle`).
 */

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

export interface LlmSpendMeter {
  /**
   * Set `maxUsd` aside. While calls under way may still give enough back, it waits for them (`signal` ends the wait);
   * a call that cannot fit any more throws `LlmCallOverBudgetError`.
   */
  reserve(maxUsd: number, signal: AbortSignal | undefined): Promise<LlmCallHold>
  /** Dearest listed upstream rates per model, looked up once per run. */
  readonly listedRates: Map<string, Promise<LlmCallRates | null>>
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
