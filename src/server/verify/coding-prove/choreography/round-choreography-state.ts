/**
 * What the host's own sends remember about one round (`layer: verify`; `RoundState.choreography`), as fields of the round
 * instead of module maps keyed on its identity. It lives and dies with its round. A sub-round opens its own
 * (`subRoundOf`): it demands its own arms, and a memo of the parent never answers for it.
 */
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import type { CsrfSurfaceOutcome } from './csrf-surface-custody.ts'
import { CandidateTranscriptOverlay } from './transcript-overlay.ts'

export interface RoundChoreographyState {
  /** The arms the round's current probe bracket dispatched, by demand (`choreography/control-arm-builders.ts`). */
  readonly armDemands: Map<string, Promise<RecordedProveExchange>>
  /** The round's CSRF warm-ups, by (universe, origin) (`csrf-surface-custody.ts`). */
  readonly csrfSurfaces: Map<string, Promise<CsrfSurfaceOutcome>>
  /** Which universal candidate sent which host control, and the view each one settles over. */
  readonly transcript: CandidateTranscriptOverlay
}

export const newRoundChoreographyState = (): RoundChoreographyState => ({
  armDemands: new Map(),
  csrfSurfaces: new Map(),
  transcript: new CandidateTranscriptOverlay(),
})
