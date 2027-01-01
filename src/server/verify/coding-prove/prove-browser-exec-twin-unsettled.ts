/** The typed cause of a `browser_exec_twin_hydration_unsettled` reject (`layer: verify`): raw host facts, never a verdict. */
import type { TwinHydrationUnsettledFacts } from './prove-reject-facts-types.ts'
import type { BrowserAttestationRecord } from './prove-round-state.ts'

/** Why the silence of `twin` is unobserved (`silenceUnobserved` holds of it): only an isolated visit has a hydration outcome. */
export function twinHydrationUnsettledFactsOf({
  hydration,
  startedAtMs,
  endedAtMs,
}: BrowserAttestationRecord): TwinHydrationUnsettledFacts {
  const kind = 'twin_hydration_unsettled'
  return hydration === undefined || hydration === null
    ? { kind, subCause: 'live_page_closed_silent', elapsedMs: endedAtMs - startedAtMs }
    : { kind, subCause: 'unsettled_isolated_visit', elapsedMs: hydration.elapsedMs }
}
