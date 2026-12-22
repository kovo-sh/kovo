/**
 * P2-2C P-2b: replays one tenancy-pinned parity corpus capsule through the P-2a `tenancy_canary` causal effect.
 *
 * The capsule's exact v1 oracle input (`corpusTenancyInput`, the faithful `kernel-parity-pin` `tenancyVerdict` port) goes
 * through the ONE shared lossless mapper (`scripts/lib/legacy-tenancy-canary-causal.ts`, also used by the offline
 * Proof-GT legacy v1 replay): every arm the v1 input lacks is a typed `unmapped` outcome, never a guess.
 */
import {
  replayTenancyCanaryInput,
  type TenancyCausalReplay,
} from '../../scripts/lib/legacy-tenancy-canary-causal.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './ep-corpus-tenancy-input.ts'

export {
  replayTenancyCanaryInput,
  type TenancyCausalReplay,
  type TenancyReplayUnmapped,
} from '../../scripts/lib/legacy-tenancy-canary-causal.ts'

/** The causal `tenancy_canary` verdict of one pinned corpus capsule (see the module doc). */
export const replayTenancyCanaryCausal = (c: PinnedCorpusCase): TenancyCausalReplay =>
  replayTenancyCanaryInput(corpusTenancyInput(c))
