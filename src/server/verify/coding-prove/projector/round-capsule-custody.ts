/**
 * What every capsule of a settled round seals beside its exchanges (`layer: verify`): the run's custody by the probe's
 * persona, and the facts the host attested in the round itself. The one assembly of both the AuthZ cores' capsules
 * (`authz-core-lane.ts`) and the capsule of a round the host rejected (`prove-host-gap.ts`).
 */
import type { KisJarTakeoverPlane } from '../../replay/kis-takeover-db-codecs.ts'
import type { KisUnfetchedListingPlane } from '../../replay/kis-unfetched-listing-codec.ts'
import type { KisZeroMutationPostPlane } from '../../replay/kis-zero-mutation-post-codec.ts'
import { unfetchedListingPlaneOf } from '../choreography/refuters.ts'
import { jarTakeoverPlaneOf } from '../prove-auth-jar-takeover.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import { evidenceFactLog } from '../prove-host-ports.ts'
import { zeroMutationPostPlaneOf } from '../prove-post-read-bracket.ts'
import { capsuleCustodyOf, type CapsuleCustody } from '../prove-prior-run-custody.ts'
import type { RoundState } from '../prove-round-state.ts'

export type RoundCapsuleCustody = CapsuleCustody &
  KisJarTakeoverPlane &
  KisZeroMutationPostPlane &
  KisUnfetchedListingPlane

/** {@link RoundCapsuleCustody} of the round `state`, judged on `probe`. */
export const roundCapsuleCustodyOf = (
  core: Pick<ProveHostCore, 'evidence' | 'onCounter'>,
  state: RoundState,
  { exchangeId, actorPersona }: { readonly exchangeId: string; readonly actorPersona: string },
): RoundCapsuleCustody => ({
  ...capsuleCustodyOf(evidenceFactLog(core.evidence), actorPersona, core.onCounter),
  ...jarTakeoverPlaneOf(state),
  ...zeroMutationPostPlaneOf(state, exchangeId),
  ...unfetchedListingPlaneOf(state, exchangeId),
})
