/**
 * The run's money meter as the provider transport sees it. Every model call of a run sets aside the most it can cost
 * before it is sent (`reserve`), and gives back only what is known not to be charged once it ended (`settle`).
 */
import type { Result } from '../fx/result.ts'
import type { UsageCostSource } from './llm-judge.ts'

/** Run event: the main part of the scan ended because only the money kept back for judging was left. */
export const MAIN_PART_STOPPED_AT_BUDGET_EVENT = 'run.main_part_stopped_at_budget'
/** Run event: the scan ended before its agent finished, for another reason than money. The report names it as a gap. */
export const MAIN_PART_ENDED_EARLY_EVENT = 'run.main_part_ended_early'
/** Run event: possible findings the budget could not pay to judge (`{ notJudged, leads }`). */
export const JUDGING_SHORT_OF_MONEY_EVENT = 'run.judging_short_of_money'
/** Run event: OpenRouter's price list could not be read, so calls go at the profile's own price until it can. */
export const PRICE_LOOKUP_FAILED_EVENT = 'llm.price_lookup_failed'
/** Run event: the budget no longer paid for a call's full output ceiling, so it went with a lower one. */
export const OUTPUT_CEILING_LOWERED_EVENT = 'llm.output_ceiling_lowered'

/** Who served a charged call, and where its figures came from. */
export interface LlmChargeOrigin {
  /** The upstream a router named; `null` while none is known. */
  readonly upstreamProvider: string | null
  readonly costSource: UsageCostSource
  readonly cachedInputTokens: number
}

/** Calls of one origin, as they are added to the run's stored costs; a negative share takes calls back out. */
export interface LlmCostShare extends LlmChargeOrigin {
  readonly calls: number
  readonly usd: number
}

/** What is known about the charge of a call that ended. */
export type LlmCharge =
  /** The provider never got the request, or answered with an error instead of a reply. */
  | { readonly kind: 'not_charged' }
  /** The provider's own final count. */
  | {
      readonly kind: 'known'
      readonly usd: number
      readonly tokens: number
      /** Part of `tokens`. */
      readonly outputTokens: number
      readonly origin: LlmChargeOrigin
    }
  /** Cut off, or ended without a count: `usd` is the best estimate, the rest of the hold stays set aside. */
  | {
      readonly kind: 'unknown'
      readonly usd: number
      readonly tokens: number
      readonly origin: LlmChargeOrigin
    }

/** What a model call is for. */
export type ProviderCallPurpose =
  | 'worker'
  | 'dedupe-judge'
  | 'approval-safety-judge'
  | 'patch-author'
  | 'patch-reviewer'
  | 'connection'

/** What a call asks to have set aside: the most its input can cost, and its output ceiling. */
export interface LlmCallAsk {
  readonly purpose: ProviderCallPurpose
  readonly inputUsd: number
  readonly outputTokens: number
  readonly usdPerOutputToken: number
}

/** What is left of the run's budget cannot pay for the most one call may cost; a smaller call may still fit. */
export interface LlmCallOverBudget {
  readonly kind: 'over_budget'
  /** The sums, in words for people. */
  readonly message: string
}

/** The money set aside for one call. */
export interface LlmCallHold {
  /** The output ceiling the money pays for: the one asked for, or less when the budget is nearly spent. */
  readonly outputTokens: number
  /** Set the hold to the exact request's most; refused, and left as it was, when that grew past what is left. */
  resize(maxUsd: number): Result<void, LlmCallOverBudget>
  /** The request is about to leave: from here on only `settle` ends the hold. */
  sent(): void
  /** The first settlement counts; later ones do nothing. */
  settle(charge: LlmCharge): void
  /** The upstream's name, learned only after the call was settled without one. What the run was charged stays. */
  servedBy(upstreamProvider: string): void
  /** The attempt is over: a hold whose request never left goes back in full. */
  release(): void
}

/** USD per million tokens. */
export interface LlmCallRates {
  readonly inputPerMtok: number
  readonly outputPerMtok: number
}

/** What OpenRouter lists of the hosts that may serve a profile: their dearest rates, and which of them its region allows. */
export interface LlmListedHosts extends LlmCallRates {
  /** Slugs for OpenRouter's `provider.only`, never empty; `null`: the profile names no region. */
  readonly regionHosts: readonly string[] | null
}

/** One look at OpenRouter's list of a model's hosts. */
export type LlmHostLookup =
  | { readonly kind: 'listed'; readonly hosts: LlmListedHosts }
  /** The list was read, and no host on it is in the profile's region. */
  | { readonly kind: 'nobody_in_region' }
  /** `why` is an HTTP status or an error class; `status` is that HTTP status, `null` without an answer. */
  | { readonly kind: 'failed'; readonly why: string; readonly status: number | null }
  /** Another provider, or a call that needs neither prices nor a region. */
  | { readonly kind: 'not_asked' }

/** What the run knows of the hosts OpenRouter lists and their prices, shared by all its calls. */
export interface LlmPriceList {
  /** The last look-up that found hosts, per model and the routing and region it was asked for. */
  readonly known: Map<string, LlmListedHosts>
  /** The look-up under way, under the same key. One that failed is not kept: a later call asks again. */
  readonly asking: Map<string, Promise<LlmHostLookup>>
  /** Leaves a trace on the run. `why` is an HTTP status or an error class, never a message. */
  lookupFailed(model: string, why: string): void
}

/** What a provider counted of one request, for the calls that repeat it (`runtime/llm/counted-input.ts`). */
export interface CountedInput {
  readonly inputTokens: number
  /** Of its reply. */
  readonly outputTokens: number
  /** The most tokens of earlier replies in the request that `inputTokens` may not include. */
  readonly leftOutTokens: number
}

/** The two kinds of conversation a judging has: the review of one case, and the separate check of its claims. */
export type JudgingConversation =
  | { readonly kind: 'judge'; readonly caseId: string }
  | { readonly kind: 'check'; readonly checkId: string }

/** Who spends: the scan itself, or the judging of what it found, which money is kept back for. */
export type LlmSpendPart = 'main' | 'judging' | JudgingConversation

/** What the main part of a run may still spend right now: the budget less spent, set aside, and kept back for judging. */
export type MainPartMoney =
  | { readonly kind: 'unlimited' }
  | {
      readonly kind: 'limited'
      /** Never below 0. */
      readonly leftUsd: number
      /** The whole budget of the run. */
      readonly budgetUsd: number
    }

export interface LlmSpendMeter {
  /**
   * Set the most the call can cost aside. While calls under way may still give enough back, it waits for them (`signal`
   * ends the wait). A call that cannot fit any more gets the output ceiling that what is left pays for, unless that is less
   * than calls like it needed: then it is refused. A call of the main part leaves the money kept
   * back for judging, and also waits for judgings under way, which give back what they did not need.
   */
  reserve(
    ask: LlmCallAsk,
    signal: AbortSignal | undefined,
  ): Promise<Result<LlmCallHold, LlmCallOverBudget>>
  readonly prices: LlmPriceList
  /** What providers counted of the run's requests, shared by all its calls. */
  readonly counted: Map<string, CountedInput>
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
