/**
 * Auth & controls auto-armer family (`layer: verify`, C105 W0): host-brokered negative controls shared by every
 * settlement that needs one.
 *
 * `armThirdTenantDenialControl` is the ONE live entry to the third-tenant `peer_denied` control
 * (`armForeignTenantPeerControl`): a principal of a THIRD tenant (neither the owner's nor the prober's, by host persona
 * custody) on the probe's exact request, reused when recorded after `anchorSeq` (a recorded served one voids it) or
 * replayed once through the shared `foreignPeerReplayPort`. The kernel still judges every control it is handed.
 *
 * `armAnonReplayControl` is the anonymous same-operation control arm of the unified negative-control planner
 * (`prove-neg-control-planner.ts`): the host's protocol-faithful anonymous replay of the probe (`ensureAnonControl`),
 * placed on the plan's side of the probe and keeping only the plan's host-minted secrets verbatim.
 */
import {
  armForeignTenantPeerControl,
  type ForeignPeerControlInput,
  type ForeignPeerControlOutcome,
} from '../../tactics/third-tenant-control.tactic.ts'
import type { AnonControlPlan } from '../../choreography/control-arm-builders.ts'
import type { NegControlArm } from '../../prove-neg-control-planner.ts'
import { ensureAnonControl } from '../../prove-host-dispatch.ts'
import type { ProveHostCore } from '../../prove-host-core.ts'
import type { RecordedProveExchange } from '../../prove-rejection-diagnostics.ts'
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

/** Arms the anonymous replay control of `probe` on `state` under `plan` (a no-op when a placed one is recorded). */
export function armAnonReplayControl(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedProveExchange,
  plan: AnonControlPlan,
): Promise<void> {
  return ensureAnonControl(core, state, probe, plan)
}

/** The planner's anonymous replay arm of `probe` under `plan` (frozen: a planned arm is never edited in flight). */
export const anonReplayArm = (probe: RecordedProveExchange, plan: AnonControlPlan): NegControlArm =>
  Object.freeze({ kind: 'anon_replay', probe, plan })
