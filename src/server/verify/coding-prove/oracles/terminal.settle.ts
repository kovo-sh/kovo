/**
 * `terminal` route settlement (`layer: verify`), also the settlement of an unrouted oracle no per-oracle module claims
 * (`prove-host-settlement.ts`): the same-surface revocation mode settles through kernel `evaluateUniversalImpact`
 * (`prove-temporal-revocation-settlement.ts`), `browser_csrf` through its per-oracle handler (`evaluateBrowserCsrf` over
 * the round's `kovo.crossSite` recording), every other round through the terminal / OOB fallback
 * (`prove-terminal-settlement.ts`).
 */
import type { ProofScriptInput } from '../../../core/ports/kovo-scan-runtime.ts'
import type { RouteSettle } from '../oracle-module-contract.ts'
import { settleCrossSiteRound, settlesCrossSite } from '../prove-cross-site-settlement.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import type { RoundExecutionResult, RoundState } from '../prove-round-state.ts'
import {
  settlesTemporalSameSurface,
  settleTemporalSameSurface,
} from '../prove-temporal-revocation-settlement.ts'
import { settleTerminalFallback } from '../prove-terminal-settlement.ts'
import { armTemporalDiffSynthesis } from '../prove-temporal-diff-synthesis.ts'

/** The terminal round settlement of `input` (a routed `terminal` arm or an unclaimed unrouted oracle). */
export async function settleTerminalRound(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<RoundExecutionResult> {
  if (settlesTemporalSameSurface(input)) {
    // A `kovo.diff`-anchored revocation round's host legs (Hook 2 anonymous control, ordered replay) go out first.
    await armTemporalDiffSynthesis(core, state)
    return settleTemporalSameSurface(core, state, input)
  }
  if (settlesCrossSite(input)) return settleCrossSiteRound(core, state, input)
  return settleTerminalFallback(core, state, input)
}

export const settle: RouteSettle = async ({ core, state, input }) =>
  settleTerminalRound(core, state, input)
