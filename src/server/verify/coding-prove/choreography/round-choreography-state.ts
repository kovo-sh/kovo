/**
 * What the host's own sends remember about one round (`layer: verify`; `RoundState.choreography`), as fields of the round
 * instead of module maps keyed on its identity. It lives and dies with its round. A sub-round opens its own
 * (`subRoundOf`): it demands its own arms, and a memo of the parent never answers for it (`measuredLimits` alone is shared).
 */
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import type { CsrfSurfaceOutcome } from './csrf-surface-custody.ts'
import { CandidateTranscriptOverlay } from './transcript-overlay.ts'

/**
 * What the round learned from asking for a probe's page with made-up credentials, then as a guest of the start page
 * (`guest-visit.ts`). `settled`: the target answered, and `isPublic` when either read was served the owner's planted value,
 * so any visitor can open the page. `unobserved`: a send failed, or the target answered it `429` / `5xx`, so whether any
 * visitor can open the page is unknown (`reason`: why).
 */
export type MadeUpTwinOutcome =
  | { readonly kind: 'settled'; readonly exchangeId: string; readonly isPublic: boolean }
  | { readonly kind: 'unobserved'; readonly probeExchangeId: string; readonly reason: string }

export interface RoundChoreographyState {
  /** The arms the round's current probe bracket dispatched, by demand (`choreography/control-arm-builders.ts`). */
  readonly armDemands: Map<string, Promise<RecordedProveExchange>>
  /** The round's CSRF warm-ups, by (universe, origin) (`csrf-surface-custody.ts`). */
  readonly csrfSurfaces: Map<string, Promise<CsrfSurfaceOutcome>>
  /** Which universal candidate sent which host control, and the view each one settles over. */
  readonly transcript: CandidateTranscriptOverlay
  /** The operations a `raw429` hop of the round measured (`prove-rate-limit-probe.ts` `hopRetryAfterPolicyOf`). */
  readonly measuredLimits: Set<string>
  /** The one made-up twin asked per probe, by the probe's exchange id (`anon-control.ts` `sendMadeUpTwin`). */
  readonly madeUpTwins: Map<string, MadeUpTwinOutcome>
  /** The exchange a settlement found inside its burst window (`burstContaminatedBy`; `null`: none voided one). */
  burstIntruder: string | null
}

export const newRoundChoreographyState = (): RoundChoreographyState => ({
  armDemands: new Map(),
  csrfSurfaces: new Map(),
  transcript: new CandidateTranscriptOverlay(),
  measuredLimits: new Set(),
  madeUpTwins: new Map(),
  burstIntruder: null,
})
