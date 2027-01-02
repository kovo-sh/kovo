/**
 * The ownership types of a run's lab fork pool (`layer: runtime`, types only; the machine is `lab-fork-pool.ts`).
 *
 *   - A fork is one {@link SupplyFork} from its launch to the end of its teardown, in exactly one state at a time; after
 *     a teardown that left something behind its {@link ForkLease} stays in the pool's retained set.
 *   - A run is one {@link RunPoolPhase}. Leaving `ready` always goes through `retiring` or `disposing`, whose `done`
 *     includes the engine's `dropStarted`: a started universe is never merely forgotten.
 */
import type { LabForkId } from '../../../shared/brands.ts'
import type { ContractScope } from '../../core/contracts/index.ts'
import type {
  CheckedOutForkEntropy,
  ForkCheckoutOutcome,
  ForkNeed,
} from '../../core/ports/fork-entropy.ts'
import type {
  ForkServedFrom,
  StandingUnforkableReason,
} from '../../core/ports/target-forkability.ts'
import type { LabForkStandbyLoad, LabForkStandbySizing } from '../../run-safety-budgets.ts'
import type { DbPlantExecutor } from './db-plant.ts'
import type { ForkEntropyGrade } from './lab-fork-memory.ts'
import type { ForkReadmission } from './lab-fork-pg-route.ts'
import type {
  ContainerSpawnMeter,
  LabForkFault,
  RefusedFinding,
  S0Finding,
  S0Ledger,
  S0Reading,
} from './lab-s0-forkability.ts'

/** What one teardown attempt left. `faults` are failures that left nothing behind (a drain hook, a closed handle). */
export type ForkReapOutcome =
  | { readonly kind: 'gone'; readonly faults: readonly unknown[] }
  | {
      readonly kind: 'retained'
      readonly remaining: readonly string[]
      readonly errors: readonly unknown[]
    }

/** Whether every container of a fork's set runs now, as the engine answers. */
export type ForkVitality =
  | { readonly kind: 'alive' }
  | { readonly kind: 'dead'; readonly container: string; readonly detail: string }

/** Work that uses a fork's containers: ended and awaited before any of them is removed. */
export type ForkTeardownHook = () => Promise<void> | void

/** The part of a fork's lifetime its users bind their own work to. */
export interface ForkLifetime {
  /** Aborts as the fork's teardown starts. */
  readonly signal: AbortSignal
  /**
   * Run `hook` once, after {@link signal} aborted and before the first removal, which waits for it: a hook whose peer
   * may never answer bounds its own wait. One registered after the teardown started runs at once.
   */
  onBeforeTeardown(hook: ForkTeardownHook): void
}

export interface ForkLifetimeScope extends ForkLifetime {
  /** Drain the hooks, then reap. Single-flight; `gone` is final, and after `retained` the next call reaps again. */
  close(): Promise<ForkReapOutcome>
}

/** One launched fork with everything its owner needs to hand it over or end it. */
export interface ForkLease<F extends PooledUniverse> {
  readonly universe: F
  /** Whether the isolation it launched under still holds on the live stack. */
  readonly readmit: (signal: AbortSignal) => Promise<ForkReadmission>
  /** Whether its own containers still run; rejects when the engine gives no answer. */
  readonly vitality: (signal: AbortSignal) => Promise<ForkVitality>
  readonly lifetime: ForkLifetimeScope
}

/** What the pool reads of a router's fork universe. */
export interface PooledUniverse {
  readonly forkId: LabForkId
  /** What it was started from: a checkout that needs an independent boot never gets a template clone. */
  readonly entropy: CheckedOutForkEntropy
}

/** A fork as its caller holds it. */
export type PooledFork<F extends PooledUniverse> = F & {
  /** What its checkout was served from. */
  readonly servedFrom: ForkServedFrom
  /** How long the two checks of the hand-over that delivered THIS fork took; they overlap (telemetry only). */
  readonly vitalityMs: number
  readonly readmitMs: number
  readonly lifetime: ForkLifetime
  /** Tear the fork down; rejects with every failure. Something left behind is retried by the next call or `disposeRun`. */
  dispose(): Promise<void>
}

/** One checkout's refusal: always a fault of the moment, never a standing reason. */
export type ForkCheckoutRefusal = {
  readonly kind: 'unavailable'
  readonly reason: LabForkFault
  /** What the host saw, verbatim ({@link forkRefusal}); absent when the refusal read nothing more than its reason. */
  readonly detail?: string
}

export type ForkUnavailable = {
  readonly kind: 'unavailable'
  readonly reason: StandingUnforkableReason | LabForkFault
  /** As {@link ForkCheckoutRefusal.detail}. */
  readonly detail?: string
}

export type PoolForkOutcome<
  F extends PooledUniverse,
  N extends ForkNeed = ForkNeed,
> = ForkCheckoutOutcome<N, PooledFork<F>, ForkUnavailable>

/** `ready` only once a standby armed (or went to a live caller). */
export type PoolPrewarmOutcome =
  | { readonly kind: 'ready' }
  | ForkUnavailable
  | { readonly kind: 'aborted' }

export type PoolLaunchOutcome<F extends PooledUniverse> =
  | { readonly kind: 'launched'; readonly lease: ForkLease<F> }
  | ForkCheckoutRefusal

/** A router's started universe; a start that cannot fork answers its `RefusedFinding`. */
export interface StartedUniverse {
  readonly kind: 'ready'
}

/** The template a fork was launched for: equal ids launch interchangeable forks. */
export interface ForkTemplateKey {
  readonly id: string
}

/** What the pool knows of a run when it sizes its stock; the engine adds the host and fork facts. */
export type ForkSupplyDemand = Omit<
  LabForkStandbyLoad,
  'forkMemoryBytes' | 'hostAvailableBytes' | 'hostCpus' | 'forkCpus'
>

/** How one router starts, launches and drops a run's universe. */
export interface ForkPoolEngine<
  S extends StartedUniverse,
  K extends ForkTemplateKey,
  F extends PooledUniverse,
> {
  /** Error prefix (`lab fork`). */
  readonly label: string
  /** Monotonic milliseconds: times fork boots and checkout arrivals, which size the stock. */
  now(): number
  /** Start the run's universe; every container it launches goes through `meter`. */
  start(runId: string, signal: AbortSignal, meter: ContainerSpawnMeter): Promise<S | RefusedFinding>
  /** The frozen `S_0` readings, shared with every other router of the runner. */
  readonly s0: S0Ledger
  /** The origin of the run's current target, or `undefined` while it has none. */
  originOf(runId: string): string | undefined
  /** The executor the `S_0` survey reads the engine through. */
  readonly exec: Pick<DbPlantExecutor, 'run' | 'listSqliteFiles'>
  /** Whether the started universe can be forked, read through `exec` alone (no container is started). */
  survey(runId: string, started: S, exec: DbPlantExecutor, signal: AbortSignal): Promise<S0Finding>
  /** The run's current launch template key, or `undefined` while it has no target. */
  keyOf(runId: string): K | undefined
  /** The grade the run serves `need` at now: `template_clone` only while its VM template is usable. */
  gradeOf(runId: string, started: S, key: K, need: ForkNeed): ForkEntropyGrade
  /** The stock of `grade` the run keeps on `key`'s template under `demand`, and whether the host carries another boot. */
  sizing(
    runId: string,
    started: S,
    key: K,
    grade: ForkEntropyGrade,
    demand: ForkSupplyDemand,
  ): LabForkStandbySizing
  /**
   * Launch one fork of `grade` on `key`'s template; a thrown launch has already torn down what it started. One asked for
   * a `template_clone` may answer an independent boot (its own `entropy` says so), never the other way round.
   */
  launch(
    runId: string,
    started: S,
    key: K,
    grade: ForkEntropyGrade,
    signal: AbortSignal,
  ): Promise<PoolLaunchOutcome<F>>
  /** Drop what the run's start left behind (also one that never became ready). Called more than once: idempotent. */
  dropStarted(runId: string): Promise<void>
}

/** The prewarm signal the standbys are maintained for, armed with its abort listener. */
export type StandbyArm =
  | { readonly kind: 'unarmed' }
  | { readonly kind: 'armed'; readonly signal: AbortSignal; readonly disarm: () => void }

/**
 * Whether the run's queue may boot stock. `paused`: the latest boot failed, so only waiting checkouts boot until a boot
 * works, a checkout arrives or a prewarm arms.
 */
export type BootGate =
  | { readonly kind: 'open' }
  | { readonly kind: 'paused'; readonly cause: BootFault }

export type BootFault = ForkCheckoutRefusal | { readonly kind: 'failed'; readonly error: unknown }

/**
 * How long each finished boot of the run took, by grade (absent: none finished yet): that grade's checkout arrivals are
 * counted over their p90. A clone's milliseconds say nothing of an independent boot's seconds.
 */
export type FinishedBootMs = Map<ForkEntropyGrade, number[]>

/** `ready`: stock. `checking`: in a hand-over. `active`: its caller's. `reaping`: in a teardown attempt. */
export interface BootedFork<K extends ForkTemplateKey, F extends PooledUniverse> {
  readonly kind: 'ready' | 'checking' | 'active' | 'reaping'
  readonly key: K
  /**
   * The grade of stock and demand it counts towards. A cold boot in place of one failed clone of a run that still clones
   * is `template_clone` here: it goes to the checkout that clone was for. An `independent_boot` always is one.
   */
  readonly grade: ForkEntropyGrade
  readonly lease: ForkLease<F>
}

/** One fork of a run, by the only owner it has now. */
export type SupplyFork<K extends ForkTemplateKey, F extends PooledUniverse> =
  | {
      readonly kind: 'launching'
      readonly key: K
      /** What was asked for; the booted fork's own `entropy` says what came. */
      readonly grade: ForkEntropyGrade
      readonly cancel: AbortController
    }
  | BootedFork<K, F>

/** How the checks before a delivery ended; anything but `delivered` leaves the lease with its owner. */
export type ForkHandOver<F extends PooledUniverse> =
  | { readonly kind: 'delivered'; readonly fork: PooledFork<F> }
  | { readonly kind: 'refused'; readonly refusal: ForkCheckoutRefusal }
  | Extract<ForkVitality, { kind: 'dead' }>

/** One checkout waiting in the queue. */
export interface ForkWaiter<K extends ForkTemplateKey, F extends PooledUniverse> {
  /** Its place among every launch and checkout of the queue: a boot numbered below it was not launched for it. */
  readonly askedAt: number
  /** The launch numbers of the forks that had booted for stock when it asked. */
  readonly bootedStock: ReadonlySet<number>
  readonly key: K
  readonly need: ForkNeed
  readonly signal: AbortSignal
  /** What boots launched before it asked threw while it waited. */
  readonly failed: unknown[]
  resolve(outcome: PoolForkOutcome<F>): void
  reject(error: unknown): void
}

/** What a run keeps from its start to its end, whichever phase it is in; its identity is the run's. */
export interface RunLife {
  readonly lifetime: AbortController
  /** The run's canonical origin when its start began: only that target can be attested. */
  readonly origin: string | undefined
  /** The containers its start and `S_0` survey launched. */
  readonly meter: ContainerSpawnMeter
  /** The contract scope of the run its first caller belongs to: the pool's timers and queue serve several runs. */
  readonly contracts: ContractScope | null
  /** Every `fork` call and attestation still running. */
  readonly callers: Set<Promise<void>>
  /** What a caller still holding the run is answered once it ended. */
  ended: ForkCheckoutRefusal
}

export interface StartingRun<
  S extends StartedUniverse,
  K extends ForkTemplateKey,
  F extends PooledUniverse,
> {
  readonly kind: 'starting'
  readonly life: RunLife
  readonly opened: Promise<OpenedRun<S, K, F>>
}

/** How a start settled. A refused one is already dropped; an `orphaned` one is dropped by the disposal it raced. */
export type OpenedRun<
  S extends StartedUniverse,
  K extends ForkTemplateKey,
  F extends PooledUniverse,
> =
  | { readonly kind: 'ready'; readonly run: ReadyRun<S, K, F> }
  | { readonly kind: 'refused'; readonly reading: S0Reading }
  | { readonly kind: 'orphaned'; readonly started: S }

export interface ReadyRun<
  S extends StartedUniverse,
  K extends ForkTemplateKey,
  F extends PooledUniverse,
> {
  readonly kind: 'ready'
  readonly life: RunLife
  readonly origin: string
  readonly started: S
  /** Every fork of the run by launch number, oldest first. */
  readonly supply: Map<number, SupplyFork<K, F>>
  /** Checkouts waiting for a fork, oldest first. */
  readonly waiters: ForkWaiter<K, F>[]
  /** Every launch, hand-over and background teardown. */
  readonly work: Set<Promise<void>>
  /** Faults of background teardowns that left nothing behind: `disposeRun` rejects with them. */
  readonly failures: unknown[]
  /** The `S_0` attestation in flight, shared by every caller. */
  attesting: Promise<S0Reading> | null
  readonly finishedBootMs: FinishedBootMs
  /** When the checkouts of the run arrived, as far back as its slowest finished boot; all of a grade with none. */
  arrivals: { readonly at: number; readonly grade: ForkEntropyGrade }[]
  /** Forks handed to a caller so far. */
  delivered: number
  arm: StandbyArm
  gate: BootGate
  /** Settles at the queue's next pass (or the run's end): what a prewarm waits on between two looks. */
  changed: PromiseWithResolvers<void>
}

/** A run whose universe is being dropped: every call is answered `refusal` until `done`. */
export interface EndingRun<Kind extends 'retiring' | 'disposing'> {
  readonly kind: Kind
  readonly refusal: ForkCheckoutRefusal
  readonly done: Promise<void>
}

export type RunPoolPhase<
  S extends StartedUniverse,
  K extends ForkTemplateKey,
  F extends PooledUniverse,
> = StartingRun<S, K, F> | ReadyRun<S, K, F> | EndingRun<'retiring'> | EndingRun<'disposing'>
