/** Host preparation of `egress_exfil` (`layer: verify`): drains the round's OOB broker callbacks at round close. */
import type { ArmPrepare } from '../oracle-module-contract.ts'
import { drainOobRound, openOobDrainWindow } from '../oob/custody-session.ts'
import {
  egressRoundOf,
  type EgressDrain,
  type EgressEvidence,
  type EgressRound,
} from '../projector/builders/egress-exfil.ts'
import { replaySilentDrainLive } from '../prove-auto-fork.ts'
import { effectiveRoundSignal } from '../prove-round-lifecycle.ts'
import type { RoundState } from '../prove-round-state.ts'

/**
 * Drains the broker until both arms called back (registered OOB drain window), then snapshots EVERY round token's
 * run-scoped callbacks (digest-only `watchedSecretEchoes`) and the watch close at one broker-clock instant.
 */
function drainEgressArms(
  state: RoundState,
  { port, facts, probe, control }: Extract<EgressRound, { kind: 'bound' }>,
): Promise<EgressDrain> {
  const roundTokens = state.oobMints.map(m => m.token)
  return drainOobRound({
    ...{ port, probeOrigin: probe.origin },
    armMints: state.oobMints.filter(m => m.token === probe.token || m.token === control.token),
    drain: openOobDrainWindow(effectiveRoundSignal(state.signal)),
    capture: () => {
      const custody = port.snapshot(roundTokens, facts)
      const read = custody.custodyOf(probe.token)
      if (read.kind === 'absent') return { kind: 'custody_absent', reason: read.reason }
      const { observedUntilMs } = read.custody
      return {
        kind: 'captured',
        watch: { observedUntilMs, callbacks: custody.callbacksOn(roundTokens) },
      }
    },
    settle: { run: () => null, pendingMs: () => null },
  })
}

/** A round whose arms never bound has nothing to drain; a bound one is read again once its callbacks drained. */
export const prepare: ArmPrepare<EgressEvidence> = async ctx => {
  const bound = egressRoundOf(ctx)
  if (bound.kind === 'gap') return { kind: 'ready', evidence: bound }
  const drain = await drainEgressArms(ctx.state, bound)
  replaySilentDrainLive(ctx.core, ctx.state)
  const round = egressRoundOf(ctx)
  return {
    kind: 'ready',
    evidence: round.kind === 'gap' ? round : { kind: 'drained', round, drain },
  }
}
