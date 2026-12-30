/**
 * Governor-saturation spillover of the provider circuit router (`provider-circuit.ts`): a conversation without a warm
 * pin goes to a healthy lower-priority sibling with a free permit instead of queueing behind the lead's local semaphore.
 * A warm conversation moves at most once, and only when its last permit wait outlasted a cold prefill on the sibling.
 */
import { sameModelFamily } from '../../../domain.ts'
import {
  estimatedColdPrefillMs,
  SATURATED_PIN_SHIFT_PREFILL_TOKENS_PER_SECOND,
} from '../../core/budgets/run-safety-budgets-llm.ts'
import type { LlmConcurrencyGovernorSnapshot } from './llm-concurrency-governor.ts'

/** Whether one more call to a profile would queue for a permit. */
export type ProviderSaturationCheck = (profileId: string) => boolean

export const neverSaturated: ProviderSaturationCheck = () => false

/**
 * Whether a governor has no permit free for one more call. `unasked` counts the calls already routed to the profile that
 * have not reached its semaphore yet, so conversations opened together do not all see the same free permit.
 */
export function isGovernorSaturated(
  { limit, inFlight, queued }: LlmConcurrencyGovernorSnapshot,
  unasked = 0,
): boolean {
  return queued > 0 || inFlight + unasked >= limit
}

/** What a conversation's last turn observed, in host facts. */
export interface PinCongestion {
  /** How long its last granted call queued for a local permit. */
  readonly lastPermitWaitMs: number
  /** The prompt its pin last served, which a sibling has to prefill from cold. */
  readonly servedPromptTokens: number
}

/** A warm conversation moved off its saturated primary at this turn boundary. */
export interface ProviderSaturationShift extends PinCongestion {
  readonly fromProfileId: string
  readonly toProfileId: string
  readonly estimatedColdPrefillMs: number
}

interface SpillCandidate {
  readonly id: string
  readonly model?: string
}

/** Congestion never changes the model; a candidate that names none is not known to differ. */
const mayServeSameModel = (a: SpillCandidate, b: SpillCandidate): boolean =>
  a.model === undefined || b.model === undefined || sameModelFamily(a.model, b.model)

/**
 * The shift of a warm conversation off `pinned` while its governor is saturated: only when its last permit wait cost more
 * than a cold prefill, and only to the first eligible sibling of the same model with a free permit. `null` keeps the pin.
 */
export function saturatedPinShift(
  routable: readonly SpillCandidate[],
  pinned: SpillCandidate,
  congestion: PinCongestion,
  isSaturated: ProviderSaturationCheck,
  isEligible: (profileId: string) => boolean,
): ProviderSaturationShift | null {
  const coldPrefillMs = estimatedColdPrefillMs(
    congestion.servedPromptTokens,
    SATURATED_PIN_SHIFT_PREFILL_TOKENS_PER_SECOND,
  )
  if (congestion.lastPermitWaitMs <= coldPrefillMs || !isSaturated(pinned.id)) return null
  const target = routable.find(
    c =>
      c.id !== pinned.id &&
      sameModelFamily(c.model, pinned.model) &&
      isEligible(c.id) &&
      !isSaturated(c.id),
  )
  if (target === undefined) return null
  return {
    ...congestion,
    fromProfileId: pinned.id,
    toProfileId: target.id,
    estimatedColdPrefillMs: coldPrefillMs,
  }
}

/** Lead with the first healthy unsaturated same-model sibling when the lead is saturated; priority order stays when there is none. */
export function spillSaturatedLead<T extends SpillCandidate>(
  routable: readonly T[],
  isSaturated: ProviderSaturationCheck,
  isHealthy: (profileId: string) => boolean,
): T[] {
  const [lead, ...siblings] = routable
  if (lead === undefined || !isSaturated(lead.id)) return [...routable]
  const target = siblings.find(
    c => mayServeSameModel(c, lead) && isHealthy(c.id) && !isSaturated(c.id),
  )
  return target === undefined ? [...routable] : [target, ...routable.filter(c => c !== target)]
}
