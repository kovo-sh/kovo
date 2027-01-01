/**
 * What a finished proof round asks for next, and the plan an attempt runs with (`layer: verify`, pure over host facts).
 *
 * The replays come in one order, {@link STEPS}. An attempt asks only for a step after its own, so each step runs at most
 * once. A script may catch a refusal and go on, so an attempt can meet several reasons at once: it asks for the earliest,
 * and the replay finds out for itself whether a later one is still needed. Only a harmless-sibling replay leaves the round
 * it replayed standing, so that ask alone carries what the round asks for after it.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { entropyServes, type ForkNeed } from '../../core/ports/fork-entropy.ts'
import { pinCanonicalRound } from './prove-auto-fork.ts'
import type {
  RoundForkLedger,
  SecondOriginHops,
  SiblingReplayPass,
} from './prove-fork-round-ledger.ts'
import type { RoundHoldPlan } from './prove-quiet-window.ts'
import { NO_REPLAY, type QuietLeaseAsk } from './prove-window-race.ts'

const STEPS = [
  'first',
  'independent_boot',
  'live_target',
  'race_twins',
  'harmless_sibling',
  'quiet_lease',
] as const
type RoundStep = (typeof STEPS)[number]

export type NextReplay =
  | QuietLeaseAsk
  /** It needs a boot, or a container, of its own, and a fork it was served has none. */
  | { readonly kind: 'independent_boot' }
  /** A plane only the live target serves was refused because the host forked the round (`prove-auto-fork.ts`). */
  | { readonly kind: 'live_target' }
  /** It met a race only twins on their own fresh forks can run (`prove-twin-race.ts`). */
  | { readonly kind: 'race_twins'; readonly secondOrigin: SecondOriginHops }
  /** A stored execution lacked only its clean twin (`prove-browser-exec-sibling-replay.ts`). */
  | { readonly kind: 'harmless_sibling'; readonly otherwise: QuietLeaseAsk }

/** How one attempt of a proof round runs. */
export interface RoundPlan {
  readonly step: RoundStep
  /**
   * Where its HTTP hops run: its own fork wherever one can be checked out, pinned to the live target, or its whole script
   * once per race twin, each on that twin's own fresh fork (`race_twins_second_origin`: with its hops to a second
   * approved origin live).
   */
  readonly hops: 'auto_fork' | 'canonical' | 'race_twins' | 'race_twins_second_origin'
  /** Which forks may serve it. */
  readonly boot: RoundForkLedger['boot']
  readonly hold: RoundHoldPlan
  readonly sibling: SiblingReplayPass
}

export function applyRoundPlan({ hops, boot, sibling }: RoundPlan, fork: RoundForkLedger): void {
  fork.boot = boot
  fork.sibling = sibling
  switch (hops) {
    case 'auto_fork':
      return
    case 'canonical':
      return pinCanonicalRound(fork)
    case 'race_twins':
    case 'race_twins_second_origin': {
      const secondOrigin = hops === 'race_twins' ? 'refused' : 'live'
      fork.raceTwins = { kind: 'replaying', secondOrigin, pass: null, runs: [], plan: null }
      return
    }
    default:
      return assertNever(hops, 'RoundPlan')
  }
}

/**
 * The forks that may serve a replay of a round that came to `need` them: the replay checks them out before its script
 * mints again, and a race replay before its script runs at all.
 */
export function replayBootOf(need: ForkNeed): RoundPlan['boot'] {
  switch (need.kind) {
    case 'fresh_state':
      return 'by_need'
    case 'independent_boot':
      return 'independent_only'
    case 'cold_restart_container':
      return 'restartable_container'
    default:
      return assertNever(need, 'ForkNeed')
  }
}

/** What a closed, unconfirmed round that ran as `ran` and came to `need` its forks asks for (`quiet`: of its windows). */
export function nextReplayOf(
  ran: RoundStep,
  { served, canonicalDemanded, raceTwins, sibling }: RoundForkLedger,
  need: ForkNeed,
  quiet: QuietLeaseAsk,
): NextReplay {
  const isAhead = (step: RoundStep): boolean => STEPS.indexOf(step) > STEPS.indexOf(ran)
  const isLive = isAhead('live_target') && canonicalDemanded
  // A demanded live replay needs no fork, so it never waits on a boot that may fail. An independent boot may still reach
  // the first hop only the live target serves, so the live replay is asked for after it too.
  if (isAhead('independent_boot') && !isLive && served.some(e => !entropyServes(e, need)))
    return { kind: 'independent_boot' }
  if (isLive) return { kind: 'live_target' }
  if (isAhead('race_twins') && raceTwins.kind === 'demanded')
    return { kind: 'race_twins', secondOrigin: raceTwins.secondOrigin }
  const otherwise = isAhead('quiet_lease') ? quiet : NO_REPLAY
  return isAhead('harmless_sibling') && sibling.kind === 'demanded'
    ? { kind: 'harmless_sibling', otherwise }
    : otherwise
}
