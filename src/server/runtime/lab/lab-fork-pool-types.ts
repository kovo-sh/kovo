/**
 * The ownership types of a run's lab fork pool (`layer: runtime`, types only; the machine is `lab-fork-pool.ts`).
 *
 *   - A fork is one {@link ForkLease}, held by exactly one owner at a time: a standby slot, a claim (a hand-over in
 *     progress), the caller it was delivered to, or the pool's retained set after a teardown that left something behind.
 *   - A run is one {@link RunPoolPhase}. Leaving `ready` always goes through `retiring` or `disposing`, whose `done`
 *     includes the engine's `dropStarted`: a started universe is never merely forgotten.
 */
import type { StandingUnforkableReason } from '../../core/ports/target-forkability.ts'
import type { LabForkStandbyLoad } from '../../run-safety-budgets.ts'
import type { DbPlantExecutor } from './db-plant.ts'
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
  readonly forkId: string
}

/** A fork as its caller holds it. */
export type PooledFork<F extends PooledUniverse> = F & {
  readonly lifetime: ForkLifetime
  /** Ask before reusing a fork that idled between rounds: its containers may have died since. */
  isAlive(signal: AbortSignal): Promise<ForkVitality>
  /** Tear the fork down; rejects with every failure. Something left behind is retried by the next call or `disposeRun`. */
  dispose(): Promise<void>
}

/** One checkout's refusal: always a fault of the moment, never a standing reason. */
export type ForkCheckoutRefusal = { readonly kind: 'unavailable'; readonly reason: LabForkFault }

export type ForkUnavailable = {
  readonly kind: 'unavailable'
  readonly reason: StandingUnforkableReason | LabForkFault
}

export type PoolForkOutcome<F extends PooledUniverse> =
  | { readonly kind: 'forked'; readonly fork: PooledFork<F> }
  | ForkUnavailable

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

/** What the pool knows of a run when it sizes the standbys; the engine adds the memory facts. */
export type StandbyDemand = Pick<LabForkStandbyLoad, 'observedBootMs' | 'demand' | 'readyStandbys'>

/** How one router starts, launches and drops a run's universe. */
export interface ForkPoolEngine<
  S extends StartedUniverse,
  K extends ForkTemplateKey,
  F extends PooledUniverse,
> {
  /** Error prefix (`lab fork`). */
  readonly label: string
  /** Monotonic milliseconds: times each fork boot, which sets the standby depth. */
  now(): number
  /** Start the run's universe; every container it launches goes through `meter`. */
  start(runId: string, signal: AbortSignal, meter: ContainerSpawnMeter): Promise<S | RefusedFinding>
  /** The frozen `S_0` readings, shared with every other router of the runner. */
  readonly s0: S0Ledger
  /** The origin of the run's current target, or `undefined` while it has none. */
  originOf(runId: string): string | undefined
  /** The container id of the primary Kovo launched for the run, or `undefined` while it has none. */
  primaryIdOf(runId: string): string | undefined
  /** The executor the `S_0` survey reads the engine through. */
  readonly exec: Pick<DbPlantExecutor, 'run'>
  /** Whether the started universe can be forked, read through `exec` alone (no container is started). */
  survey(runId: string, started: S, exec: DbPlantExecutor, signal: AbortSignal): Promise<S0Finding>
  /** The run's current launch template key, or `undefined` while it has no target. */
  keyOf(runId: string): K | undefined
  /** Warm standbys the run keeps on `key`'s template under `demand`, bounded by memory. */
  standbyDepth(runId: string, started: S, key: K, demand: StandbyDemand): number
  /** Launch one fork on `key`'s template; a thrown launch has already torn down what it started. */
  launch(runId: string, started: S, key: K, signal: AbortSignal): Promise<PoolLaunchOutcome<F>>
  /** Drop what the run's start left behind (`null`: it never became ready). Called more than once: idempotent. */
  dropStarted(runId: string, started: S | null): Promise<void>
}

/** The prewarm signal the standbys are maintained for, armed with its abort listener. */
export type StandbyArm =
  | { readonly kind: 'unarmed' }
  | { readonly kind: 'armed'; readonly signal: AbortSignal; readonly disarm: () => void }

/**
 * Whether refill may launch: `pool_drained` pauses it until the next standby arms, is delivered or prewarm arms (a
 * drained DB pool is never polled); `disabled` stops it until a cold launch works again.
 */
export type StandbyRefill =
  | { readonly kind: 'enabled' }
  | { readonly kind: 'pool_drained' }
  | { readonly kind: 'disabled'; readonly cause: StandbyDisabled }

export type StandbyDisabled =
  | { readonly kind: 'unavailable'; readonly reason: LabForkFault }
  | { readonly kind: 'failed'; readonly error: unknown }

export type StandbySlotState<K extends ForkTemplateKey, F extends PooledUniverse> =
  | {
      readonly kind: 'warming'
      readonly key: K
      readonly cancel: AbortController
      readonly ready: Promise<PoolLaunchOutcome<F>>
    }
  | { readonly kind: 'ready'; readonly key: K; readonly lease: ForkLease<F> }

/** What a run keeps from its start to its end, whichever phase it is in; its identity is the run's. */
export interface RunLife {
  readonly lifetime: AbortController
  /** The run's canonical origin when its start began: only that target can be attested. */
  readonly origin: string | undefined
  /** The containers its start and `S_0` survey launched. */
  readonly meter: ContainerSpawnMeter
  /** Every `fork` call and attestation still running. */
  readonly callers: Set<Promise<void>>
  /** `fork` calls not answered yet: with the delivered leases, the run's live demand. */
  waiting: number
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
  /** Idle standbys by slot id, oldest first. */
  readonly standbys: Map<number, StandbySlotState<K, F>>
  /** Standbys a caller took and has not been handed yet: each still holds its slot, so nothing replaces it early. */
  readonly claims: Map<number, StandbySlotState<K, F>>
  /** Forks their callers hold, by fork id. */
  readonly leases: Map<string, ForkLease<F>>
  /** Every standby launch and background teardown. */
  readonly work: Set<Promise<void>>
  /** Faults of background teardowns that left nothing behind: `disposeRun` rejects with them. */
  readonly failures: unknown[]
  /** Checkouts running now. */
  checkouts: number
  nextSlot: number
  /** The `S_0` attestation in flight, shared by every caller. */
  attesting: Promise<S0Reading> | null
  /** How long the latest fork boot took (`null`: none finished yet). */
  observedBootMs: number | null
  arm: StandbyArm
  refill: StandbyRefill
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
