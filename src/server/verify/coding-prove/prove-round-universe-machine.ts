/**
 * Which copy of the target one round's wire is on, what can happen to it, and what follows (`layer: verify`). The round's
 * ledger (`RoundForkLedger`) keeps the state, one for each round, from its first hop until its copy is given back.
 *
 *   uncommitted --live hop--> live
 *   uncommitted --proof round's first hop / kovo.fork--> prove_auto_fork --settlement--> fork_settling
 *   prove_auto_fork | fork_settling | explore_fork --round over--> fork_spent
 *   fork_settling --twin transition: main fork left--> fork_spent --twin fork installed--> prove_auto_fork
 *   uncommitted --twins / explore kovo.fork entry--> fork_scope --scope closed--> fork_spent
 *   fork_scope (twins, attested unforkable target) --> twins_live --scope closed--> live
 *   uncommitted | live --explore checkout installed--> explore_fork
 * A round once on a fork never dials the live target again (only a twin transition ever leaves `fork_spent`).
 */
import type { ForkOobPeers } from '../../core/ports/fork-oob-peers.ts'
import type { PermanentlyUnforkableWitness } from '../../core/ports/target-forkability.ts'
import {
  type AnyOf,
  events,
  type Field,
  ignore,
  live,
  liveMachine,
  nothing,
  oneOf,
  states,
  words,
} from '../../interlock/machine.ts'
import type { ForkCheckout } from './prove-fork-checkout.ts'
import type { CopyDial, ForkHopDial } from './prove-fork-round-ledger.ts'
import type { ProveForkRoleWitnesses, ProveForkUniverse } from './prove-host-ports.ts'
import type { OriginStateEpochLedger } from './prove-origin-state-epoch.ts'

/** The plan of a round that rides the live target: it has no fork universe, or a plane no fork serves pinned it there. */
export interface CanonicalForkPlan {
  readonly kind: 'shared_recon_readonly'
  /** The attestation that the target can never fork, once a proof round read it (`null`: unread, or no such fact). */
  readonly unforkable: PermanentlyUnforkableWitness | null
}
/** The round's one checkout, which its concurrent first hops share; its fork is the round's to give back. */
interface StartedCheckout {
  readonly kind: 'fork_checkout'
  readonly checkout: Promise<ForkCheckout>
}
/** How the round gets its own fork, of explore and proof rounds alike. */
export type RoundForkPlan =
  | CanonicalForkPlan
  /** The first canonical-origin hop checks one out. */
  | { readonly kind: 'fork_on_first_hop' }
  | StartedCheckout
  /** The round is over and gave its fork up: a straggling hop fails closed, never reaching the shared target. */
  | { readonly kind: 'fork_released' }

export const CANONICAL_FORK_PLAN: CanonicalForkPlan = Object.freeze({
  kind: 'shared_recon_readonly',
  unforkable: null,
})
/** Whether the round still has, waits for or will take a fork of its own. */
export const plansFork = ({ kind }: RoundForkPlan): boolean =>
  kind === 'fork_on_first_hop' || kind === 'fork_checkout'
const FORK_RELEASED: RoundForkPlan = Object.freeze({ kind: 'fork_released' })

/** Whose callbacks are those of the fork the round dialed last. It outlives that fork: its sensors are read later. */
type DialedPeers = { readonly kind: 'none' } | ForkOobPeers

const ForkEntry = words({
  auto: 'The host forked the round on its first hop.',
  explicit: 'The script asked for the fork with kovo.fork.',
})
const Asks = words({
  nothing: 'The round needs no replay on the live target.',
  live_target: 'A plane only the live target serves was refused because the host forked the round.',
})
const tick: Field<number> = {
  read: raw => {
    if (typeof raw === 'number') return raw
    throw new Error(`Not a host tick: ${JSON.stringify(raw)}`)
  },
}

const any = {
  plan: live<RoundForkPlan>('kind'),
  asks: oneOf(Asks),
  peers: live<DialedPeers>('kind'),
}
const started = live<StartedCheckout>('checkout')
const copy = {
  entry: oneOf(ForkEntry),
  fork: live<ProveForkUniverse>('forkId'),
  dial: live<ForkHopDial>('role'),
  /** The denials seen on this fork alone (closed with it). */
  roles: live<ProveForkRoleWitnesses>('witnesses'),
  /** The grant epochs opened on this fork alone (dropped with it: its grants never touched another universe). */
  epochs: live<OriginStateEpochLedger>('openEpochs'),
  /** The round's last host tick before the fork was installed: every hop of the round is sent after it. */
  installedAt: tick,
}

const Universe = states('verify.coding-prove.prove-round-universe.Universe', {
  /** No hop dialed yet. */
  uncommitted: any,
  /** A hop captured the live dial (its response may still be in flight), so a later fork entry refuses. */
  live: any,
  /** A proof round's one fork is installed: every hop dials it and its DB brackets read it. */
  prove_auto_fork: { ...any, ...copy, plan: started },
  /** The settlement's controls and readbacks dial that fork. */
  fork_settling: { ...any, ...copy, plan: started },
  /** Inside a twins scope, or an explore round's `kovo.fork`. On the canonical dial it is between two forks: a hop refuses. */
  fork_scope: { ...any, dial: live<{ readonly kind: 'canonical' } | CopyDial>('kind') },
  /** A twins scope running on a target attested as never forkable. */
  twins_live: any,
  /** An explore round's fork is installed: every canonical-origin hop dials it. */
  explore_fork: { ...any, plan: started, dial: live<CopyDial>('fsSentinel') },
  /** The round's fork is over (left, disposed or released): no later hop reaches any universe. */
  fork_spent: any,
})
export type RoundUniverseState = AnyOf<typeof Universe>
type In<K extends RoundUniverseState['kind']> = Extract<RoundUniverseState, { kind: K }>
type Unforked = In<'uncommitted' | 'live' | 'fork_scope' | 'twins_live' | 'fork_spent'>
type OnProofFork = In<'prove_auto_fork' | 'fork_settling'>

export const On = events('verify.coding-prove.prove-round-universe.On', {
  /** A hop took the live dial. */
  DialedLive: {},
  /** A plane no fork serves, or a fork that could not be had, keeps the round on the live target. */
  Pinned: { plan: live<CanonicalForkPlan>('unforkable') },
  /** The target's attestation was read for `was`, the plan the round had then. */
  Attested: {
    was: live<CanonicalForkPlan>('unforkable'),
    plan: live<CanonicalForkPlan>('unforkable'),
  },
  CheckoutStarted: { checkout: live<Promise<ForkCheckout>>('then') },
  ProofForkInstalled: { ...copy, peers: live<ForkOobPeers>('kind') },
  ExploreForkInstalled: { dial: live<CopyDial>('fsSentinel'), peers: live<ForkOobPeers>('kind') },
  /** `kovo.fork` joined the round's fork: the script asked for the isolation itself. */
  JoinedByScript: {},
  /** A plane only the live target serves was refused. */
  LiveRefused: {},
  SettlementStarted: {},
  /** An explicit checkout failed, or the round left its main fork for a twin's. */
  ForkLost: {},
  ScopeOpened: {},
  ScopeDialed: { dial: live<CopyDial>('fsSentinel'), peers: live<ForkOobPeers>('kind') },
  ScopeForkEnded: {},
  TwinsOnLive: {},
  ScopeClosed: {},
  /** The round is over: whatever fork it has, or still waits for, is given back. */
  RoundOver: {},
})
export type On = AnyOf<typeof On>

const NOT_NOW = 'cannot happen in this state'
type No = typeof NOT_NOW

/** What every state knows. */
type Carried = Pick<In<'uncommitted'>, 'plan' | 'asks' | 'peers'>
const spent = (s: Carried): RoundUniverseState => Universe.fork_spent(s)

/** What changes the plan of a round on no fork of its own, and leaves it where it is. */
const planned = <S extends Unforked>(again: (s: S) => RoundUniverseState) =>
  ({
    Pinned: (s: S, { plan }: { readonly plan: CanonicalForkPlan }) =>
      plansFork(s.plan) ? again({ ...s, plan }) : ignore,
    Attested: (s: S, e: { readonly was: CanonicalForkPlan; readonly plan: CanonicalForkPlan }) =>
      s.plan === e.was ? again({ ...s, plan: e.plan }) : ignore,
    RoundOver: (s: S) => (plansFork(s.plan) ? again({ ...s, plan: FORK_RELEASED }) : ignore),
  }) as const
const checkingOut =
  <S extends Unforked>(again: (s: S) => RoundUniverseState) =>
  (s: S, { checkout }: { readonly checkout: Promise<ForkCheckout> }) =>
    s.plan.kind === 'fork_released'
      ? NOT_NOW
      : again({ ...s, plan: { kind: 'fork_checkout', checkout } })

type Copy = Extract<On, { kind: 'ProofForkInstalled' }>
const onProofFork = (s: Unforked, { entry, fork, dial, roles, epochs, installedAt, peers }: Copy) =>
  s.plan.kind === 'fork_checkout'
    ? Universe.prove_auto_fork({
        ...{ plan: s.plan, asks: s.asks, peers },
        ...{ entry, fork, dial, roles, epochs, installedAt },
      })
    : NOT_NOW
type ExploreCopy = Extract<On, { kind: 'ExploreForkInstalled' }>
const onExploreFork = ({ plan, asks }: Unforked, { dial, peers }: ExploreCopy) =>
  plan.kind === 'fork_checkout' ? Universe.explore_fork({ plan, asks, dial, peers }) : NOT_NOW

const others = {
  // The callers look before they send one of these: where no state says otherwise, it is a bug of ours.
  CheckoutStarted: NOT_NOW,
  ProofForkInstalled: NOT_NOW,
  ExploreForkInstalled: NOT_NOW,
  JoinedByScript: NOT_NOW,
  ForkLost: NOT_NOW,
  ScopeOpened: NOT_NOW,
  ScopeDialed: NOT_NOW,
  TwinsOnLive: NOT_NOW,
  // These say nothing of a state that does not name them.
  DialedLive: ignore,
  LiveRefused: ignore,
  SettlementStarted: ignore,
  ScopeForkEnded: ignore,
  ScopeClosed: ignore,
} as const

const over = (s: Carried) => spent({ ...s, plan: FORK_RELEASED })
const onFork = <S extends OnProofFork>(again: (s: S) => RoundUniverseState) =>
  ({
    ...others,
    Pinned: ignore,
    Attested: ignore,
    JoinedByScript: (s: S) => again({ ...s, entry: ForkEntry.explicit }),
    LiveRefused: (s: S) =>
      s.entry === ForkEntry.auto ? again({ ...s, asks: Asks.live_target }) : ignore,
    RoundOver: over,
  }) as const

export const roundUniverse = liveMachine<typeof Universe, typeof On, No, object>(Universe, On, {
  uncommitted: {
    work: nothing,
    on: {
      ...others,
      ...planned<In<'uncommitted'>>(Universe.uncommitted),
      DialedLive: s => Universe.live(s),
      CheckoutStarted: checkingOut<In<'uncommitted'>>(Universe.uncommitted),
      ProofForkInstalled: onProofFork,
      ExploreForkInstalled: onExploreFork,
      /** Its checkout is on its way, started by the host. */
      LiveRefused: s =>
        s.plan.kind === 'fork_checkout'
          ? Universe.uncommitted({ ...s, asks: Asks.live_target })
          : ignore,
      ForkLost: spent,
      ScopeOpened: s => Universe.fork_scope({ ...s, dial: { kind: 'canonical' } }),
    },
  },
  live: {
    work: nothing,
    on: {
      ...others,
      ...planned<In<'live'>>(Universe.live),
      // An explore round that reached another origin first still takes its fork for the target.
      CheckoutStarted: checkingOut<In<'live'>>(Universe.live),
      ExploreForkInstalled: onExploreFork,
    },
  },
  prove_auto_fork: {
    work: nothing,
    on: {
      ...onFork<In<'prove_auto_fork'>>(Universe.prove_auto_fork),
      SettlementStarted: s => Universe.fork_settling(s),
    },
  },
  fork_settling: {
    work: nothing,
    on: { ...onFork<In<'fork_settling'>>(Universe.fork_settling), ForkLost: spent },
  },
  fork_scope: {
    work: nothing,
    on: {
      ...others,
      ...planned<In<'fork_scope'>>(Universe.fork_scope),
      ScopeDialed: (s, { dial, peers }) => Universe.fork_scope({ ...s, dial, peers }),
      ScopeForkEnded: s => Universe.fork_scope({ ...s, dial: { kind: 'canonical' } }),
      TwinsOnLive: s => Universe.twins_live(s),
      ScopeClosed: spent,
    },
  },
  twins_live: {
    work: nothing,
    on: {
      ...others,
      ...planned<In<'twins_live'>>(Universe.twins_live),
      ScopeClosed: s => Universe.live(s),
    },
  },
  explore_fork: {
    work: nothing,
    on: {
      ...others,
      Pinned: ignore,
      Attested: ignore,
      RoundOver: over,
    },
  },
  fork_spent: {
    work: nothing,
    on: {
      ...others,
      ...planned<In<'fork_spent'>>(Universe.fork_spent),
      // The twin fork of a settling round that left its main one.
      CheckoutStarted: checkingOut<In<'fork_spent'>>(Universe.fork_spent),
      ProofForkInstalled: onProofFork,
    },
  },
})

/** A round that sent nothing yet. */
export const openUniverse = (plan: RoundForkPlan): RoundUniverseState =>
  Universe.uncommitted({ plan, asks: Asks.nothing, peers: { kind: 'none' } })
/** A reader outside any round reads the live target. */
export const LIVE_UNIVERSE: RoundUniverseState = Universe.live(openUniverse(CANONICAL_FORK_PLAN))

/** Whether a plane only the live target serves was refused because the host forked this proof round. */
export const asksForLive = ({ asks }: RoundUniverseState): boolean => asks === Asks.live_target
