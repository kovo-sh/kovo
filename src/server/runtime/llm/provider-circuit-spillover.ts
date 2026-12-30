/**
 * Governor-saturation spillover of the provider circuit router (`provider-circuit.ts`): a conversation without a warm
 * pin goes to a healthy lower-priority sibling with a free permit instead of queueing behind the lead's local semaphore.
 */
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

/** Lead with the first healthy unsaturated sibling when the lead is saturated; priority order stays when there is none. */
export function spillSaturatedLead<T extends { readonly id: string }>(
  routable: readonly T[],
  isSaturated: ProviderSaturationCheck,
  isHealthy: (profileId: string) => boolean,
): T[] {
  const [lead, ...siblings] = routable
  if (lead === undefined || !isSaturated(lead.id)) return [...routable]
  const target = siblings.find(c => isHealthy(c.id) && !isSaturated(c.id))
  return target === undefined ? [...routable] : [target, ...routable.filter(c => c !== target)]
}
