/** Host preparation of `egress_exfil` (`layer: verify`): drains the round's OOB broker callbacks at round close. */
import type { ArmPrepare } from '../oracle-module-contract.ts'
import { drainOobRound } from '../oob-round-drain.ts'
import {
  egressRoundOf,
  type EgressDrain,
  type EgressRound,
} from '../projector/builders/egress-exfil.ts'
import { openOobDrainWindow } from '../prove-oob-custody.ts'
import { effectiveRoundSignal } from '../prove-round-lifecycle.ts'
import type { RoundState } from '../prove-round-state.ts'

/**
 * Drains the broker until both arms called back (registered OOB drain window), stamps the watch close on the broker
 * port's clock, then re-reads EVERY round token's run-scoped callbacks (digest-only `watchedSecretEchoes`).
 */
function drainEgressArms(
  state: RoundState,
  { port, facts, probe, control }: Extract<EgressRound, { kind: 'bound' }>,
): Promise<EgressDrain> {
  return drainOobRound({
    ...{ port, roundTokens: state.oobMints.map(m => m.token), probeOrigin: probe.origin },
    armMints: state.oobMints.filter(m => m.token === probe.token || m.token === control.token),
    drain: openOobDrainWindow(effectiveRoundSignal(state.signal)),
    closeWatch: () => port.collector(() => facts).custodyOf(probe.token),
    settle: { run: () => null, pendingMs: () => null },
  })
}

/** A round whose arms never bound has nothing to drain: its builder names the gap. */
export const prepare: ArmPrepare = async ctx => {
  const round = egressRoundOf(ctx)
  return round.kind === 'gap'
    ? { kind: 'transcript' }
    : { kind: 'oob_drain', drain: await drainEgressArms(ctx.state, round) }
}
