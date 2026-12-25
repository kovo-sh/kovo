/** Host preparation of `egress_exfil` (`layer: verify`): drains the round's OOB broker callbacks at round close. */
import type { ArmPrepare } from '../oracle-module-contract.ts'
import { drainOobRound } from '../oob-round-drain.ts'
import {
  egressRoundOf,
  type EgressDrain,
  type EgressEvidence,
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

/** A round whose arms never bound has nothing to drain; a bound one is read again once its callbacks drained. */
export const prepare: ArmPrepare<EgressEvidence> = async ctx => {
  const bound = egressRoundOf(ctx)
  if (bound.kind === 'gap') return { kind: 'ready', evidence: bound }
  const drain = await drainEgressArms(ctx.state, bound)
  const round = egressRoundOf(ctx)
  return {
    kind: 'ready',
    evidence: round.kind === 'gap' ? round : { kind: 'drained', round, drain },
  }
}
