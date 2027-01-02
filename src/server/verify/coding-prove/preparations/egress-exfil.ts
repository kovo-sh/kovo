/**
 * Host preparation of `egress_exfil` (`layer: verify`): drains the round's OOB broker callbacks at round close, then asks
 * whether the sender may read the canary that arrived anyway (`choreography/sender-read.ts`).
 */
import { hash } from 'node:crypto'
import type { PlaceRead } from '../../../kernel/causal/place-read.ts'
import type { ControlAnswer } from '../../../kernel/causal/ruled-out.ts'
import { askSenderRead } from '../choreography/sender-read.ts'
import type { ArmPrepare, ProjectorSettlementContext } from '../oracle-module-contract.ts'
import { drainOobRound, openOobDrainWindow } from '../oob/custody-session.ts'
import {
  egressRoundOf,
  placeReadOf,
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

/** Reads the seeded canary that the probe's own callback carried at its own address, as the probe's sender. */
async function readBySenderOf(
  ctx: ProjectorSettlementContext,
  { probe, cited }: Extract<EgressRound, { kind: 'bound' }>,
  drain: EgressDrain,
): Promise<ControlAnswer<PlaceRead>> {
  const { core, state } = ctx
  const exchangeOf = (id: string | undefined) => state.exchanges.find(e => e.exchangeId === id)
  const [seed, sent] = [exchangeOf(cited[0]), exchangeOf(probe.exchangeId)]
  const arrived = new Set(
    drain.kind !== 'drained'
      ? []
      : drain.callbacks.flatMap(c =>
          c.token === probe.token ? (c.watchedSecretEchoes ?? []).map(e => e.secretSha256) : [],
        ),
  )
  const canary = state.canaries.find(
    c => c.kind === 'victimCanary' && arrived.has(hash('sha256', c.plaintext, 'hex')),
  )
  if (seed === undefined || sent === undefined || canary === undefined)
    return { kind: 'not_sent', why: 'effect_not_seen' }
  const answer = await askSenderRead(core, state, canary.plaintext, seed, sent)
  core.onCounter?.(`coding_prove.egress_exfil.sender_read.${answer.kind}`)
  return answer.kind === 'answered'
    ? { kind: 'answered', exchange: placeReadOf(ctx, answer.exchange) }
    : answer
}

/** A round whose arms never bound has nothing to drain; a bound one is read again once its callbacks drained. */
export const prepare: ArmPrepare<EgressEvidence> = async ctx => {
  const bound = egressRoundOf(ctx)
  if (bound.kind === 'gap') return { kind: 'ready', evidence: bound }
  const drain = await drainEgressArms(ctx.state, bound)
  const readBySender = await readBySenderOf(ctx, bound, drain)
  replaySilentDrainLive(ctx.core, ctx.state)
  const round = egressRoundOf(ctx)
  return {
    kind: 'ready',
    evidence: round.kind === 'gap' ? round : { kind: 'drained', round, drain, readBySender },
  }
}
