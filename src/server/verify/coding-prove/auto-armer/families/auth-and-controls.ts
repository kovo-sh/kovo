/**
 * Auth & controls auto-armer family (`layer: verify`, C105 W0): host-brokered negative controls shared by every
 * settlement that needs one.
 *
 * `armThirdTenantDenialControl` is the ONE live entry to the third-tenant `peer_denied` control
 * (`armForeignTenantPeerControl`): a principal of a THIRD tenant (neither the owner's nor the prober's, by host persona
 * custody) on the probe's exact request, reused when recorded after `anchorSeq` (a recorded served one voids it) or
 * replayed once through the shared `foreignPeerReplayPort`. The kernel still judges every control it is handed.
 */
import {
  armForeignTenantPeerControl,
  type ForeignPeerControlInput,
  type ForeignPeerControlOutcome,
} from '../../prove-causal-arm-broker.ts'
import type { ProveHostCore } from '../../prove-host-core.ts'
import type { RoundState } from '../../prove-round-state.ts'
import { foreignPeerReplayPort } from '../../support/prove-armer-helpers.ts'

/** Arms the third-tenant denial control of `input.probe` on `state` (a replay joins the round as `role: 'control'`). */
export function armThirdTenantDenialControl(
  core: ProveHostCore,
  state: RoundState,
  input: ForeignPeerControlInput,
): Promise<ForeignPeerControlOutcome> {
  return armForeignTenantPeerControl(foreignPeerReplayPort(core, state), input)
}
