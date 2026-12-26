/**
 * Law: `evaluate(round) === evaluate(round + F)` for every information-disjoint traffic `F` on another lab fork.
 *
 * State stays on its fork, so no grant, role write or read there changes the round's verdict or its reject code, live or
 * replayed. The law holds for disjoint traffic only: a value shown on one fork can be presented on another, and that
 * traffic is the clean-twin fuzzer's (Family BC), not this law's.
 */
import {
  corpusTenancyInput,
  injectAfterWindow,
  injectBeforeProbe,
  spreadHostOrder,
} from '../../../tests/helpers/ep-corpus-tenancy-input.ts'
import { mapTenancyExchanges } from '../../../tests/helpers/tenancy-exchange-map.ts'
import type { Rng } from '../seeded-rng.mts'
import { storeRoundTrip } from './kis-store.mts'
import { holds, violated, type AlgebraicLaw, type LawCase } from './law.mts'
import {
  captureRound,
  disjointHop,
  drawRound,
  liveVerdict,
  onUniverse,
  replayVerdict,
  showVerdict,
  stratumOf,
} from './tenancy-corpus.mts'

const ROUND_FORK = { kind: 'fork', forkId: 'law-fork-round' } as const
const OTHER_FORK = { kind: 'fork', forkId: 'law-fork-other' } as const

function drawOn(
  hopFork: typeof ROUND_FORK | typeof OTHER_FORK,
  asProber: boolean,
  rng: Rng,
  index: number,
): LawCase {
  const c = drawRound(rng, index)
  const input = corpusTenancyInput(c)
  const round = {
    ...input,
    ...mapTenancyExchanges(spreadHostOrder(input), x => onUniverse(x, ROUND_FORK)),
  }
  const probe = round.probeExchange
  const inWindow = typeof probe.seq === 'number'
  const parts = Array.from({ length: rng.int(1, 6) }, (_, n) => {
    const { label, hop } = disjointHop(rng, n)
    const { actorPersona, actorTenant, actorRole, requestHeaders } = probe
    const actor = asProber ? { actorPersona, actorTenant, actorRole, requestHeaders } : {}
    const before = inWindow && rng.bool(0.7)
    return {
      label: `${before ? 'in-window' : 'post-window'} ${label}`,
      before,
      hop: onUniverse({ ...hop, ...actor }, hopFork),
    }
  })
  const base = liveVerdict(round)
  return {
    base: c.id,
    parts: parts.map(p => p.label),
    judge: kept => {
      const at = (before: boolean) =>
        kept.map(i => parts[i]!).flatMap(p => (p.before === before ? [p.hop] : []))
      let mixed = round
      if (at(true).length > 0) mixed = { ...round, ...injectBeforeProbe(mixed, at(true)) }
      if (at(false).length > 0) mixed = { ...round, ...injectAfterWindow(mixed, at(false)) }
      const { live, captured } = captureRound(mixed)
      if (showVerdict(live) !== showVerdict(base))
        return violated('live_verdict_moved', `${showVerdict(base)} -> ${showVerdict(live)}`)
      const replay = replayVerdict(storeRoundTrip(captured).snapshot)
      if (showVerdict(replay) !== showVerdict(base))
        return violated('replay_verdict_moved', `${showVerdict(base)} -> ${showVerdict(replay)}`)
      return holds(stratumOf(base))
    },
  }
}

export const law: AlgebraicLaw = {
  id: 'foreign-fork-invariance',
  statement: 'information-disjoint traffic on another lab fork never moves a verdict',
  strata: ['confirmed', 'rejected'],
  draw: (rng, index) => drawOn(OTHER_FORK, false, rng, index),
  // The prober's own grants on the round's own fork: state the round can see.
  brokenSeam: (rng, index) => drawOn(ROUND_FORK, true, rng, index),
}
