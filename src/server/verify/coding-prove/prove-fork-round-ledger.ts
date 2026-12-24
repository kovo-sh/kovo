/**
 * The round fork ledger (`RoundState.fork`, `layer: verify`): ONE exhaustive {@link RoundUniverseState} for the universe
 * a round's wire is committed to, beside the explore auto-fork plan ({@link ExploreForkState}) and the round's recorded
 * fork scopes. The union replaces four loose mutable members (`entered`, `used`, `active`, `phase`) whose cross product
 * admitted states no transition ever reaches (a held probe fork while a scope is still entered, a live round on an
 * active fork dial, ...); every reader and transition switches on `kind` with `assertNever`.
 *
 * Transitions (each in `prove-fork-universe.ts`, which owns the semantics):
 *   uncommitted --live hop--> live
 *   uncommitted --kovo.fork / twins entry--> fork_scope --scope closed--> fork_held (proof round) | fork_spent
 *   fork_scope (twins, attested unforkable target) --> twins_live --scope closed--> live
 *   fork_held --settlement--> fork_settling --round drained--> fork_spent
 *   uncommitted | live --explore checkout installed--> explore_fork --explore released--> fork_spent
 * A round once on a fork never dials the live target again (`fork_spent` is terminal for its wire).
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { RuntimeForkDial } from '../../core/ports/kovo-scan-runtime-http.ts'
import type { ForkCheckout } from './prove-fork-checkout.ts'
import { newForkSentinelLedger, type ForkSentinelLedger } from './prove-fork-sentinel.ts'
import type { PreparedExchange } from './prove-prepared-exchange.ts'
import type { ProveDbSnapshotPort, ProveForkUniverse } from './prove-host-ports.ts'

/** The fork role one `kovo.prove({ twins })` twin rides: a race burst / serial twin, or a prerequisite sibling. */
export type TwinForkRole = 'race_parallel' | 'race_serial' | 'twin_sibling'

/**
 * What a fork-dialed exchange was: an auto-forked explore round hop, a probe-fork hop, a `kovo.prove({ twins })` twin
 * hop, or a chain ablation decoy on its sibling.
 */
export type ForkScopeRole = 'explore' | 'probe' | TwinForkRole | 'ablation'

/** A hop dial that reaches one host-checked-out fork universe. */
export interface ForkHopDial {
  readonly kind: 'fork'
  readonly role: ForkScopeRole
  readonly fork: RuntimeForkDial
}

/** Where one prepared hop's socket dials: the live target, or one host-checked-out fork universe. */
export type HopDial = { readonly kind: 'canonical' } | ForkHopDial

export const CANONICAL_DIAL: HopDial = Object.freeze({ kind: 'canonical' })

/**
 * The explore round's fork lifecycle (`RoundForkLedger.explore`). `shared_recon_readonly`: no fork universe (and every
 * proof round, which never reads it). `fork_on_first_hop`: the round's first canonical-origin `kovo.http` hop checks
 * one fork out, or takes its worker's idle one (memoized, so concurrent hops share it; `null` until then; a failed
 * checkout turns the round `shared_recon_readonly`); `fork_released`: the round drained and gave its fork up, so a
 * straggling hop fails closed instead of reaching the shared target as a reserved persona.
 */
export type ExploreForkState =
  | { readonly kind: 'shared_recon_readonly' }
  | { readonly kind: 'fork_on_first_hop'; readonly checkout: Promise<ForkCheckout> | null }
  | { readonly kind: 'fork_released' }

export const SHARED_EXPLORE_FORK: ExploreForkState = Object.freeze({
  kind: 'shared_recon_readonly',
})

/** Whether the round already drained (`releaseRoundFork`): a scope that outlives it disposes its own fork. */
export type RoundLife = 'open' | 'released'

/**
 * The one universe a round's wire is committed to (module doc):
 *   - `uncommitted`: no hop dialed yet;
 *   - `live`: a hop captured the live dial (its response may still be in flight), so a later fork entry refuses;
 *   - `fork_scope`: inside the round's one `kovo.fork` / twins scope; `dial` is the scope's current fork (`null` while
 *     a checkout is pending or between two twins: a hop then refuses);
 *   - `twins_live`: a twins scope running on a target attested as never forkable;
 *   - `explore_fork`: an explore round's auto-fork is installed, every canonical-origin hop dials it;
 *   - `fork_held`: a proof round's probe scope closed, its fork kept for the host settlement (no hop dials it);
 *   - `fork_settling`: the settlement's controls and readbacks dial the held probe fork;
 *   - `fork_spent`: the round's fork scope is over (disposed or released): no later hop reaches any universe.
 */
export type RoundUniverseState =
  | { readonly kind: 'uncommitted'; readonly life: RoundLife }
  | { readonly kind: 'live' }
  | {
      readonly kind: 'fork_scope'
      readonly dial: ForkHopDial | null
      /** The scope's probe fork (`null`: twins, whose forks the scope disposes itself, or no checkout yet). */
      readonly probe: ProveForkUniverse | null
      readonly life: RoundLife
    }
  | { readonly kind: 'twins_live' }
  | { readonly kind: 'explore_fork'; readonly dial: ForkHopDial }
  | { readonly kind: 'fork_held'; readonly fork: ProveForkUniverse; readonly dial: ForkHopDial }
  | { readonly kind: 'fork_settling'; readonly fork: ProveForkUniverse; readonly dial: ForkHopDial }
  | { readonly kind: 'fork_spent' }

/** One recorded round exchange that dialed a fork. */
export interface ForkScopedExchange {
  readonly exchangeId: string
  readonly forkId: string
  readonly role: ForkScopeRole
}

/** One answered probe-fork hop: the verbatim prepared request a sibling replays and the status it must reproduce. */
export interface ForkProbeSend {
  readonly hop: PreparedExchange
  readonly status: number
}

/**
 * The round's fork ledger (`RoundState.fork`): the universe its wire is committed to, and which recorded exchanges
 * dialed a fork. A round that enters a fork runs its WHOLE wire on forks: the entry must precede the round's first
 * exchange, and once used, no hop of the round (a later script hop, a host settlement replay or cleanup) dials the live
 * target again, so no host arm ever pairs a fork exchange with a live one.
 */
export interface RoundForkLedger {
  /** The universe the round is committed to ({@link RoundUniverseState}). */
  universe: RoundUniverseState
  readonly scopes: ForkScopedExchange[]
  /** The active probe fork's answered hops in record order (cleared when the script's fork scope closes). */
  readonly probeSends: ForkProbeSend[]
  /** An explore round's auto-fork lifecycle ({@link ExploreForkState}); `shared_recon_readonly` in a proof round. */
  explore: ExploreForkState
  /** The round's planted FS sentinels and the universe their drop listings read (`prove-fork-sentinel.ts`). */
  readonly sentinels: ForkSentinelLedger
}

/** A fresh round fork ledger on the canonical dial, opening with `explore`. */
export const newRoundForkLedger = (explore: ExploreForkState): RoundForkLedger => ({
  universe: { kind: 'uncommitted', life: 'open' },
  scopes: [],
  probeSends: [],
  explore,
  sentinels: newForkSentinelLedger(),
})

/** A ledger for a round state no fork universe backs (`newRoundExecLedgers`): shared recon custody. */
export const newSharedRoundForkLedger = (): RoundForkLedger =>
  newRoundForkLedger(SHARED_EXPLORE_FORK)

/** Where a new hop of the round dials now (the canonical dial unless a fork dial is active). */
export function activeDialOf({ universe }: Pick<RoundForkLedger, 'universe'>): HopDial {
  switch (universe.kind) {
    case 'fork_scope':
      return universe.dial ?? CANONICAL_DIAL
    case 'explore_fork':
    case 'fork_settling':
      return universe.dial
    case 'uncommitted':
    case 'live':
    case 'twins_live':
    case 'fork_held':
    case 'fork_spent':
      return CANONICAL_DIAL
    default:
      return assertNever(universe, 'RoundUniverseState')
  }
}

/** Which universe the round committed its wire to: none yet, the live target, or a fork. */
export type RoundUniverseUse = 'none' | 'live' | 'fork'

export function roundUniverseUseOf({
  universe,
}: Pick<RoundForkLedger, 'universe'>): RoundUniverseUse {
  switch (universe.kind) {
    case 'uncommitted':
      return 'none'
    case 'live':
    case 'twins_live':
      return 'live'
    case 'fork_scope':
    case 'explore_fork':
    case 'fork_held':
    case 'fork_settling':
    case 'fork_spent':
      return 'fork'
    default:
      return assertNever(universe, 'RoundUniverseState')
  }
}

/** Whether the round is inside its one `kovo.fork` / twins scope (a nested entry refuses). */
export function forkScopeEntered({ universe }: Pick<RoundForkLedger, 'universe'>): boolean {
  return universe.kind === 'fork_scope' || universe.kind === 'twins_live'
}

/**
 * The DB snapshot port of the universe the round's wire is committed to (CF-01: a fork round never reads the live lab
 * DB). `canonical`: the run's live port serves the round. `probe_fork`: the round's ONE probe fork (`kovo.fork` in a
 * proof round, from its scope through its settlement) serves it through the fork's own port. `none`: every other fork
 * universe (explore, twins, ablation siblings, a released fork), whose rows no bracket may pair with its wire.
 */
export type RoundDbUniverse =
  | { readonly kind: 'canonical' }
  | { readonly kind: 'probe_fork'; readonly forkId: string; readonly port: ProveDbSnapshotPort }
  | { readonly kind: 'none' }

const NO_DB_UNIVERSE: RoundDbUniverse = Object.freeze({ kind: 'none' })

export function roundDbUniverseOf({
  universe,
}: Pick<RoundForkLedger, 'universe'>): RoundDbUniverse {
  switch (universe.kind) {
    case 'uncommitted':
    case 'live':
    case 'twins_live':
      return { kind: 'canonical' }
    case 'fork_scope':
      return universe.probe === null || universe.life === 'released'
        ? NO_DB_UNIVERSE
        : { kind: 'probe_fork', forkId: universe.probe.forkId, port: universe.probe.dbSnapshots }
    case 'fork_held':
    case 'fork_settling':
      return { kind: 'probe_fork', forkId: universe.fork.forkId, port: universe.fork.dbSnapshots }
    case 'explore_fork':
    case 'fork_spent':
      return NO_DB_UNIVERSE
    default:
      return assertNever(universe, 'RoundUniverseState')
  }
}
