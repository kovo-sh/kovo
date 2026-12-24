/**
 * One run-scoped fork state machine shared by the booted-lab router (`lab-fork-router.ts`) and the attach router
 * (`lab-attach-fork.ts`, `layer: runtime`, sandbox-lab only). The engine (how a universe starts, how one fork
 * launches, what the run's start leaves behind) stays in each router; the lifetime, single-flight and teardown order
 * live here once.
 *
 *   - Single-flight start: `prewarm` and `fork` enter one run entry synchronously and share its ONE `started` promise,
 *     bound to the run's `lifetime` (never a single caller's signal). A rejected start is retried by the next caller
 *     while the run holds no fork and no standby.
 *   - Disposal is single-flight, never a tombstone: while a run is `disposing`, `fork` answers `run_disposed` and
 *     `prewarm` returns at once; concurrent `disposeRun` calls share one promise. Teardown aborts the lifetime, waits
 *     for the start and every in-flight launch (so no engine snapshot races the drop), disposes every idle standby and
 *     every registered fork, then drops what the start left (`dropStarted`), and removes the entry so the same run id
 *     starts cleanly again (pause / resume).
 *   - Frozen forkability: the run's `S_0` attestation (`lab-s0-forkability.ts`) runs once its universe started and before
 *     any fork launches, single-flight on the run's lifetime. An attested value lives in the ledger both routers share,
 *     not in a run: `disposeRun` and `disposeAll` keep it; the end of the run (`run-disposers.ts`) or another boot of
 *     its lab drops it, and so does a patch swap of the primary for `no_lab_db`: the patched container is launched from
 *     other code, so it is surveyed itself. Whichever router attests a run first settles it for the other.
 *     `permanently_unforkable` answers every later call without starting anything. An `unsettled` one freezes nothing:
 *     its caller gets the fault and the next caller asks again (a start it refused is dropped and started again, and so
 *     is one whose primary was replaced since: `fork_primary_drifted`). A reading is frozen for the origin it was
 *     attested of: a run without a target now, or with another one, never answers it. A run whose target is another one
 *     releases its standbys, and once it holds no fork it is dropped: the next caller starts the new target's universe. Once a
 *     target is frozen `forkable`, no start, launch or re-admission can answer a standing reason (`checkoutFaultOf`).
 *   - Warm standby: `prewarm(signal)` keeps `resolveLabForkStandbyDepth` forks warm while `signal` is live: one, or two
 *     once the run's latest fork boot measured slow (`LAB_FORK_STANDBY_BUDGET`), so back-to-back rounds overlap the
 *     refill. A warming launch holds its slot until it settles, so ready + warming standbys never exceed the depth.
 *     `fork` takes a matching ready standby out synchronously and re-admits it (the live stack may have changed since
 *     it launched: a refused one is disposed and the next standby tried), then refills; else it claims the oldest
 *     matching unclaimed warming one, re-admitted likewise before it is handed over; else it launches cold, through a
 *     fresh admission (no cap on checked-out forks). Standbys launched for a stale template key are discarded. When the
 *     prewarm signal aborts, unclaimed warming launches are cancelled and idle ready ones disposed. A standby launch
 *     that is `unavailable` or fails disables refill (never a spin loop): `prewarm` resolves that `unavailable` reason,
 *     or rejects with the failure, unless another standby arms; its claimant launches cold once, and the next fork
 *     launched cold re-enables refill. `prewarm` resolves `ready` once the first standby fork armed.
 *   - A cold launch is re-admitted likewise once healthy, before its caller gets it: the stack may have changed while it
 *     booted. A refused one is disposed and the refusal answered.
 *   - A launch whose volume clone failed ({@link LabVolumeCloneError}, already torn down) is the typed `unavailable`
 *     `fork_volume_clone_failed`, its engine error logged.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { resolveLabForkStandbyDepth } from '../../run-safety-budgets.ts'
import type { DbPlantExecutor } from './db-plant.ts'
import type { LabForkOutcome, LabForkPrewarmOutcome, LabForkUniverse } from './lab-fork-router.ts'
import type { ForkReadmission } from './lab-fork-pg-route.ts'
import {
  attestS0Forkability,
  canonicalOrigin,
  checkoutFaultOf,
  ContainerSpawnMeter,
  unsettled,
} from './lab-s0-forkability.ts'
import type {
  LabForkFault,
  RefusedFinding,
  S0Finding,
  S0Ledger,
  S0Reading,
  UnsettledFinding,
} from './lab-s0-forkability.ts'
import type {
  LaunchedFork,
  ReadySlot,
  StandbyArm,
  StandbyClaimant,
  StandbyDisabled,
  StandbyRefill,
  StandbySettled,
  StandbySlot,
  WarmingSlot,
} from './lab-fork-standby-slot.ts'
import { untilAborted } from './until-aborted.ts'
import { LabVolumeCloneError } from './lab-fork-volume-clone.ts'

export type LabForkUnavailable = Extract<LabForkOutcome, { readonly kind: 'unavailable' }>

/** One checkout's refusal: always a fault of the moment, never a standing reason. */
export type LabForkCheckoutRefusal = {
  readonly kind: 'unavailable'
  readonly reason: LabForkFault
}

/** A router's started universe (`ready`); a start that cannot fork answers its `RefusedFinding`. */
export interface LabForkStarted {
  readonly kind: 'ready'
}

/** The template a standby fork was launched for: equal ids launch interchangeable forks. */
export interface LabForkStandbyKey {
  readonly id: string
}

export type LabForkLaunchOutcome =
  | ({ readonly kind: 'forked' } & LaunchedFork)
  | LabForkCheckoutRefusal

/** How one router starts, launches and drops a run's universe (`S`: its started universe). */
export interface LabForkRunEngine<S extends LabForkStarted, K extends LabForkStandbyKey> {
  /** Teardown error prefix (`lab fork`, `lab attach fork`). */
  readonly label: string
  /** Monotonic milliseconds: times each fork boot, which sets the run's standby depth. */
  now(): number
  /** Start the run's universe; every container it launches goes through `meter`. */
  start(runId: string, signal: AbortSignal, meter: ContainerSpawnMeter): Promise<S | RefusedFinding>
  /** The frozen `S_0` readings, shared with every other router of the runner. */
  readonly s0: S0Ledger
  /** The origin of the run's current target, or `undefined` while it has none: a frozen reading is of one origin. */
  originOf(runId: string): string | undefined
  /** The container id of the primary Kovo launched for the run, or `undefined` while it has none. */
  primaryIdOf(runId: string): string | undefined
  /** The executor the `S_0` survey reads the engine through. */
  readonly exec: Pick<DbPlantExecutor, 'run'>
  /** Whether the started universe can be forked, read through `exec` alone (no container is started). */
  survey(
    runId: string,
    started: S,
    exec: Pick<DbPlantExecutor, 'run'>,
    signal: AbortSignal,
  ): Promise<S0Finding>
  /** The run's current launch template key, or `undefined` while it has no target. */
  keyOf(runId: string): K | undefined
  /** Launch one fork on `key`'s template; a thrown launch has already torn down what it started. */
  launch(runId: string, started: S, key: K, signal: AbortSignal): Promise<LabForkLaunchOutcome>
  /** Drop what the run's start left behind (`started` is `null` when the start never became ready). */
  dropStarted(runId: string, started: S | null): Promise<void>
}

interface LiveRun<S extends LabForkStarted, K> {
  readonly kind: 'live'
  readonly lifetime: AbortController
  readonly started: Promise<S | RefusedFinding>
  /** The run's canonical origin when its start began (`undefined`: it had no target): only that target can be attested. */
  readonly origin: string | undefined
  /** The containers its start and `S_0` survey launched. */
  readonly meter: ContainerSpawnMeter
  /** The `S_0` attestation in flight, shared by every caller. */
  attesting: Promise<S0Reading> | null
  readonly forks: Map<string, LabForkUniverse>
  /** Every `fork` call and attestation still running: `disposeRun` awaits them all. */
  readonly callers: Set<Promise<unknown>>
  /** Every checkout, standby launch and background teardown on the started universe, which outlives them all. */
  readonly inflight: Set<Promise<unknown>>
  /** Background teardown failures (stale / idle standby disposal), rethrown by `disposeRun`. */
  readonly failures: unknown[]
  /** Every standby, oldest first: at most the run's depth, each warming launch included until it settles. */
  readonly standbys: Set<StandbySlot<K>>
  /** How long the run's latest fork boot took (`null`: none finished yet). */
  observedBootMs: number | null
  arm: StandbyArm
  refill: StandbyRefill
  /** What a caller still holding the run is answered once it is no longer live. */
  ended: LabForkCheckoutRefusal
}

type RunEntry<S extends LabForkStarted, K> =
  | LiveRun<S, K>
  | {
      readonly kind: 'disposing'
      readonly promise: Promise<void>
      /** What every call is answered meanwhile. */
      readonly refusal: LabForkCheckoutRefusal
    }

/** What the run's current origin names. */
type CurrentTarget =
  | { readonly kind: 'none' }
  | { readonly kind: 'named'; readonly origin: string }
  | { readonly kind: 'nameless'; readonly finding: UnsettledFinding }

const REFILL_ENABLED = { kind: 'enabled' } as const
const READY = { kind: 'ready' } as const
const ABORTED = { kind: 'aborted' } as const
const RUN_DISPOSED = { kind: 'unavailable', reason: 'run_disposed' } as const
const TEMPLATE_RETARGETING = { kind: 'unavailable', reason: 'template_retargeting' } as const
const PRIMARY_DRIFTED = { kind: 'unavailable', reason: 'fork_primary_drifted' } as const
const CLONE_FAILED = { kind: 'unavailable', reason: 'fork_volume_clone_failed' } as const

/** How a caller's claim on the warming standby ended: its fork, a thrown launch, or no fork (none claimed / refused). */
type ClaimedLaunch =
  | { readonly kind: 'forked'; readonly outcome: LabForkOutcome }
  | { readonly kind: 'failed'; readonly error: unknown }
  | { readonly kind: 'none' }

const NO_CLAIM = { kind: 'none' } as const

export const throwAll = (failures: readonly unknown[], message: string): void => {
  if (failures.length === 1) throw failures[0]
  if (failures.length > 1) throw new AggregateError(failures, message)
}

const errDetail = (err: unknown): string => (err instanceof Error ? err.message : String(err))

const rejectionsOf = (settled: readonly PromiseSettledResult<unknown>[]): unknown[] =>
  settled.flatMap(s => (s.status === 'rejected' ? [s.reason as unknown] : []))

/** Teardown runs after the run's lifetime may have aborted: volume / file removal is never cut short by it. */
export const TEARDOWN_SIGNAL = new AbortController().signal

export class LabForkRunState<S extends LabForkStarted, K extends LabForkStandbyKey> {
  readonly #engine: LabForkRunEngine<S, K>
  readonly #runs = new Map<string, RunEntry<S, K>>()

  constructor(engine: LabForkRunEngine<S, K>) {
    this.#engine = engine
  }

  /** Whether the run has a live (not disposing) entry. */
  isLive(runId: string): boolean {
    return this.#runs.get(runId)?.kind === 'live'
  }

  /**
   * The run's frozen `S_0` forkability, attested on the first call (which starts the run's universe). An `unsettled`
   * reading proves nothing about the target and the next call asks again; only the caller's own abort rejects.
   */
  async forkability(runId: string, signal: AbortSignal): Promise<S0Reading> {
    signal.throwIfAborted()
    const target = this.#targetOf(runId)
    if (target.kind === 'nameless') return target.finding
    try {
      const frozen = this.#frozen(runId)
      if (frozen !== undefined) return frozen
      const entry = this.#runs.get(runId)
      if (entry?.kind === 'disposing')
        return unsettled(entry.refusal.reason, `run ${runId} is being disposed`)
      return await untilAborted(this.#attest(runId, this.#ensureRun(runId)), signal)
    } catch (error) {
      signal.throwIfAborted()
      return unsettled('not_started', errDetail(error))
    }
  }

  /** The run's current target; an origin that names none (`nameless`) is a fault of every call, never a rejection. */
  #targetOf(runId: string): CurrentTarget {
    const origin = this.#engine.originOf(runId)
    if (origin === undefined) return { kind: 'none' }
    try {
      return { kind: 'named', origin: canonicalOrigin(origin) }
    } catch (error) {
      return { kind: 'nameless', finding: unsettled('not_started', errDetail(error)) }
    }
  }

  /** The canonical origin of the run's current target, if it has one that names it. */
  #originOf(runId: string): string | undefined {
    const target = this.#targetOf(runId)
    return target.kind === 'named' ? target.origin : undefined
  }

  /** Why no fork can be asked for now, whatever the run does: its origin names no target, or its target is unforkable. */
  #refusal(runId: string): LabForkUnavailable | null {
    const target = this.#targetOf(runId)
    return target.kind === 'nameless'
      ? { kind: 'unavailable', reason: target.finding.fault }
      : this.#standing(runId)
  }

  /** The reading frozen for the run's current target, if any; one a patch swap superseded is dropped with its start. */
  #frozen(runId: string): S0Reading | undefined {
    const origin = this.#originOf(runId)
    if (origin === undefined) return undefined
    const frozen = this.#engine.s0.get({ runId, origin })
    if (frozen === undefined || !this.#superseded(runId, frozen)) return frozen
    this.#engine.s0.release({ runId, origin })
    const entry = this.#runs.get(runId)
    if (entry?.kind === 'live') this.#forget(runId, entry) // its start answered of the replaced primary
    return undefined
  }

  /** Whether `reading` is a "no database" of a primary the run has since replaced (away for a moment replaces nothing). */
  #superseded(runId: string, reading: S0Reading): boolean {
    if (reading.kind !== 'attested' || reading.value.kind !== 'permanently_unforkable') return false
    const { standingReason, topology } = reading.value
    if (standingReason !== 'no_lab_db') return false
    const current = this.#engine.primaryIdOf(runId)
    return current !== undefined && current !== topology.primary.containerId
  }

  /** The refusal a permanently unforkable target answers every call with, or null. */
  #standing(runId: string): LabForkUnavailable | null {
    const frozen = this.#frozen(runId)
    return frozen?.kind === 'attested' && frozen.value.kind === 'permanently_unforkable'
      ? { kind: 'unavailable', reason: frozen.value.standingReason }
      : null
  }

  /** The frozen reading, else the one attestation in flight; rejects with the start's or the survey's failure. */
  #attest(runId: string, run: LiveRun<S, K>): Promise<S0Reading> {
    const frozen = this.#frozen(runId)
    if (frozen !== undefined) return Promise.resolve(frozen)
    if (run.attesting !== null) return run.attesting
    const attesting = this.#attestOnce(runId, run)
    run.attesting = attesting
    run.callers.add(attesting)
    const settle = (): void => {
      run.attesting = null
      run.callers.delete(attesting)
    }
    attesting.then(settle, settle)
    return attesting
  }

  async #attestOnce(runId: string, run: LiveRun<S, K>): Promise<S0Reading> {
    const started = await run.started
    const { origin, lifetime } = run
    const { signal } = lifetime
    if (signal.aborted) return unsettled('run_disposed', `run ${runId} is being disposed`)
    if (started.kind === 'unsettled') return started
    const engine = this.#engine
    const ready = started.kind === 'ready' ? started : null
    const moved = async (): Promise<S0Reading> => {
      const frozen = origin !== undefined && engine.s0.get({ runId, origin }) !== undefined
      // An attested target that is only away (a patch swap) keeps its universe; one replaced by another does not.
      if (!frozen || this.#originOf(runId) !== undefined) {
        this.#releaseStandbys(run)
        await this.#retire(runId, run, ready, TEMPLATE_RETARGETING)
      }
      return unsettled('template_retargeting', `run ${runId} has another target now`)
    }
    if (origin === undefined || this.#originOf(runId) !== origin) return moved()
    let reading: S0Reading
    try {
      reading = await attestS0Forkability({
        exec: this.#engine.exec,
        meter: run.meter,
        survey: async exec =>
          started.kind === 'ready' ? this.#engine.survey(runId, started, exec, signal) : started,
        signal,
      })
    } catch (error) {
      if (!signal.aborted) throw error
      return unsettled('run_disposed', `run ${runId} is being disposed`)
    }
    if (reading.kind === 'attested') {
      if (this.#originOf(runId) !== origin) return moved()
      if (!this.#superseded(runId, reading)) return engine.s0.freeze({ runId, origin }, reading)
      this.#forget(runId, run)
      return unsettled('fork_primary_drifted', `the primary of run ${runId} was replaced`)
    }
    // The start read a primary that is gone: every later survey of it would answer the same.
    if (reading.fault === 'fork_primary_drifted' && ready !== null)
      await this.#retire(runId, run, ready, PRIMARY_DRIFTED)
    return reading
  }

  /**
   * Drop the started universe of an idle run, so that the next caller starts afresh; every call is answered `refusal`
   * meanwhile. A run still in use is left alone, and one being disposed is dropped by its teardown.
   */
  async #retire(
    runId: string,
    run: LiveRun<S, K>,
    started: S | null,
    refusal: LabForkCheckoutRefusal,
  ): Promise<void> {
    if (!this.#idle(runId, run)) return
    this.#disarm(run)
    run.ended = refusal
    await this.#end(runId, refusal, () => this.#drop(runId, started, run.failures))
  }

  /** Whether the run is still the live entry, and nothing uses its universe: no fork, standby, launch or teardown. */
  #idle(runId: string, run: LiveRun<S, K>): boolean {
    const used = run.forks.size + run.standbys.size + run.inflight.size
    return this.#live(runId, run) && used === 0
  }

  /** Replace the run's entry by its teardown, and remove it once that settled. */
  #end(
    runId: string,
    refusal: LabForkCheckoutRefusal,
    teardown: () => Promise<void>,
  ): Promise<void> {
    const promise = Promise.resolve()
      .then(teardown)
      .finally(() => {
        if (this.#runs.get(runId) === ending) this.#runs.delete(runId)
      })
    const ending = { kind: 'disposing', promise, refusal } as const
    this.#runs.set(runId, ending)
    return promise
  }

  /** Drop what the run's start left, then throw its failure with the `earlier` ones. */
  async #drop(runId: string, started: S | null, earlier: readonly unknown[]): Promise<void> {
    const { label } = this.#engine
    const failures = [...earlier]
    await this.#engine
      .dropStarted(runId, started)
      .catch((error: unknown) => void failures.push(error))
    throwAll(failures, `${label} teardown of run ${runId} failed`)
  }

  /** Remove the run's live entry, unless it was replaced or is being disposed: the next caller starts it again. */
  #forget(runId: string, run: LiveRun<S, K>): void {
    if (!this.#idle(runId, run)) return
    this.#disarm(run)
    this.#runs.delete(runId)
  }

  /**
   * The run's start; one that is refused by a fault or rejects first drops what it left behind (its universe may
   * have started before the fault), so the retry never meets it.
   */
  async #start(
    runId: string,
    signal: AbortSignal,
    meter: ContainerSpawnMeter,
  ): Promise<S | RefusedFinding> {
    let started: S | RefusedFinding
    try {
      started = await this.#engine.start(runId, signal, meter)
    } catch (error) {
      await this.#engine.dropStarted(runId, null).catch((dropError: unknown) => {
        const message = `${this.#engine.label}: start of run ${runId} and its drop both failed`
        throw new AggregateError([error, dropError], message)
      })
      throw error
    }
    if (started.kind === 'unsettled') await this.#engine.dropStarted(runId, null)
    return started
  }

  /** The run's started universe once its target is attested forkable, else why this call cannot fork. */
  async #open(runId: string, run: LiveRun<S, K>): Promise<S | LabForkUnavailable> {
    const reading = await this.#attest(runId, run)
    if (reading.kind === 'unsettled') return { kind: 'unavailable', reason: reading.fault }
    const standing = this.#standing(runId)
    if (standing !== null) return standing
    const started = await run.started
    switch (started.kind) {
      case 'standing':
        return { kind: 'unavailable', reason: checkoutFaultOf(started.reason) }
      case 'unsettled':
        return { kind: 'unavailable', reason: started.fault }
      default:
        return started
    }
  }

  /**
   * Start the run's single-flight universe and keep its warm standby while `standbySignal` is unaborted.
   * Resolves `ready` once a standby fork armed (or went to a live claimant), `unavailable` when the start or a standby
   * launch cannot fork (or the run is disposed), `aborted` once the standby is released; rejects with a start or
   * standby launch failure. A later call re-arms the standby on its own signal.
   */
  async prewarm(runId: string, standbySignal: AbortSignal): Promise<LabForkPrewarmOutcome> {
    if (standbySignal.aborted) return ABORTED
    const refusal = this.#refusal(runId)
    if (refusal !== null) return refusal
    const entry = this.#runs.get(runId)
    if (entry?.kind === 'disposing') return entry.refusal
    const run = this.#ensureRun(runId)
    this.#arm(run, standbySignal)
    let started: S | LabForkUnavailable
    try {
      started = await untilAborted(this.#open(runId, run), standbySignal)
    } catch (error) {
      if (standbySignal.aborted) return ABORTED
      throw error
    }
    if (started.kind === 'unavailable') return started
    // Each round awaits one real standby launch: a dropped one (stale template, replaced slot) is re-evaluated.
    for (;;) {
      if (standbySignal.aborted) return ABORTED
      if (!this.#live(runId, run)) return run.ended
      if (!this.#standbyLive(run)) return ABORTED // disarmed: a later prewarm's signal released the standby
      this.#refill(runId, run, started)
      const warming: Promise<StandbySettled>[] = []
      for (const slot of run.standbys) {
        if (slot.state === 'ready') return READY
        warming.push(slot.promise)
      }
      if (warming.length === 0) {
        if (run.refill.kind === 'disabled') return this.#disabledOutcome(runId, run.refill.cause)
        return TEMPLATE_RETARGETING // live, armed and enabled: only a template-less run launches nothing
      }
      // A settled launch already left `standbys`, so a dropped one is never awaited twice.
      if ((await Promise.race(warming)) === 'delivered') return READY
    }
  }

  #disabledOutcome(runId: string, cause: StandbyDisabled): LabForkPrewarmOutcome {
    switch (cause.kind) {
      case 'unavailable':
        return { kind: 'unavailable', reason: cause.reason }
      case 'failed':
        throw new Error(`${this.#engine.label}: standby launch for run ${runId} failed`, {
          cause: cause.error,
        })
      default:
        return assertNever(cause)
    }
  }

  async fork(runId: string, signal: AbortSignal): Promise<LabForkOutcome> {
    const refusal = this.#refusal(runId)
    if (refusal !== null) return refusal
    const entry = this.#runs.get(runId)
    if (entry?.kind === 'disposing') return entry.refusal
    const run = this.#ensureRun(runId)
    const pending = this.#forkIn(runId, run, signal)
    run.callers.add(pending)
    try {
      return await pending
    } finally {
      run.callers.delete(pending)
    }
  }

  /**
   * Aborts the run's lifetime (start, every launch, the standby), waits for all of them to settle, disposes every idle
   * standby and every registered fork, then drops what the start left; concurrent calls share one teardown.
   */
  disposeRun(runId: string): Promise<void> {
    const entry = this.#runs.get(runId)
    if (entry === undefined) return Promise.resolve()
    if (entry.kind === 'disposing') return entry.promise
    return this.#end(runId, RUN_DISPOSED, () => this.#teardown(runId, entry))
  }

  async disposeAll(): Promise<void> {
    const settled = await Promise.allSettled([...this.#runs.keys()].map(id => this.disposeRun(id)))
    throwAll(rejectionsOf(settled), `${this.#engine.label} disposeAll failed`)
  }

  #ensureRun(runId: string): LiveRun<S, K> {
    const existing = this.#runs.get(runId)
    if (existing?.kind === 'live') return existing
    const lifetime = new AbortController()
    const meter = new ContainerSpawnMeter()
    const run: LiveRun<S, K> = {
      kind: 'live',
      lifetime,
      origin: this.#originOf(runId), // read before the start is
      started: this.#start(runId, lifetime.signal, meter),
      meter,
      attesting: null,
      forks: new Map(),
      callers: new Set(),
      inflight: new Set(),
      failures: [],
      standbys: new Set(),
      observedBootMs: null,
      arm: { kind: 'unarmed' },
      refill: REFILL_ENABLED,
      ended: RUN_DISPOSED,
    }
    this.#runs.set(runId, run)
    // A start that failed or was refused by a fault left nothing (`#start`): the next caller retries it (each caller sees
    // the rejection or the fault itself). A standing refusal stays until it is frozen or the run is disposed.
    const retry = (): void => this.#forget(runId, run)
    run.started.then(started => {
      if (started.kind === 'unsettled') retry()
    }, retry)
    return run
  }

  #live(runId: string, run: LiveRun<S, K>): boolean {
    return this.#runs.get(runId) === run
  }

  #standbyLive(run: LiveRun<S, K>): boolean {
    return run.arm.kind === 'armed' && !run.arm.signal.aborted
  }

  #arm(run: LiveRun<S, K>, signal: AbortSignal): void {
    this.#disarm(run)
    const onAbort = (): void => this.#releaseStandbys(run)
    signal.addEventListener('abort', onAbort, { once: true })
    run.arm = {
      kind: 'armed',
      signal,
      disarm: () => signal.removeEventListener('abort', onAbort),
    }
  }

  #disarm(run: LiveRun<S, K>): void {
    if (run.arm.kind === 'armed') run.arm.disarm()
    run.arm = { kind: 'unarmed' }
  }

  /**
   * The prewarm signal aborted, or the run has another target: stop refilling, cancel unclaimed warming launches,
   * dispose idle ready forks.
   */
  #releaseStandbys(run: LiveRun<S, K>): void {
    this.#disarm(run)
    for (const slot of [...run.standbys]) this.#release(run, slot, 'lab fork standby released')
  }

  /** Drop one standby nobody claimed: cancel its warming launch or dispose its ready fork. */
  #release(run: LiveRun<S, K>, slot: StandbySlot<K>, reason: string): void {
    switch (slot.state) {
      case 'warming':
        if (slot.claimant !== null) return // the claimed launch finishes for its caller
        run.standbys.delete(slot)
        slot.cancel.abort(new Error(reason))
        return
      case 'ready':
        run.standbys.delete(slot)
        this.#track(run, slot.fork.dispose())
        return
      default:
        return assertNever(slot)
    }
  }

  /** Take the oldest ready standby launched for `key` out of the run (synchronous: no two callers get one fork). */
  #takeReady(run: LiveRun<S, K>, key: K): ReadySlot<K> | undefined {
    for (const slot of run.standbys) {
      if (slot.state !== 'ready' || slot.key.id !== key.id) continue
      run.standbys.delete(slot)
      return slot
    }
    return undefined
  }

  /** The oldest warming standby launched for `key` that no caller holds. */
  #unclaimedWarming(run: LiveRun<S, K>, key: K): WarmingSlot<K> | undefined {
    for (const slot of run.standbys)
      if (slot.state === 'warming' && slot.claimant === null && slot.key.id === key.id) return slot
    return undefined
  }

  /** Track a background teardown: `disposeRun` awaits it and rethrows its failure. */
  #track(run: LiveRun<S, K>, teardown: Promise<void>): void {
    const tracked = teardown.catch((error: unknown) => void run.failures.push(error))
    run.inflight.add(tracked)
    void tracked.finally(() => run.inflight.delete(tracked))
  }

  /** Register a fork the caller now owns: its `dispose` unregisters it. */
  #register(run: LiveRun<S, K>, fork: LabForkUniverse): LabForkUniverse {
    run.forks.set(fork.forkId, fork)
    return { ...fork, dispose: () => fork.dispose().finally(() => run.forks.delete(fork.forkId)) }
  }

  async #forkIn(runId: string, run: LiveRun<S, K>, signal: AbortSignal): Promise<LabForkOutcome> {
    const started = await untilAborted(this.#open(runId, run), signal)
    if (started.kind === 'unavailable') return started
    if (!this.#live(runId, run)) return run.ended
    const checkout = this.#checkout(runId, run, started, signal)
    run.inflight.add(checkout)
    try {
      return await checkout
    } finally {
      run.inflight.delete(checkout)
    }
  }

  /** One fork off the started universe: a standby if one is admitted, else a cold launch. */
  async #checkout(
    runId: string,
    run: LiveRun<S, K>,
    started: S,
    signal: AbortSignal,
  ): Promise<LabForkOutcome> {
    // Read after the (possibly long) universe start: a patch swap meanwhile retargets the template.
    const key = this.#engine.keyOf(runId)
    if (key === undefined) return TEMPLATE_RETARGETING
    for (const slot of [...run.standbys])
      if (slot.key.id !== key.id) this.#release(run, slot, 'lab fork standby template changed')
    for (let slot = this.#takeReady(run, key); slot; slot = this.#takeReady(run, key)) {
      if ((await this.#readmit(run, slot, signal)).kind === 'admitted') {
        if (!this.#live(runId, run)) {
          await slot.fork.dispose()
          return RUN_DISPOSED
        }
        const fork = this.#register(run, slot.fork)
        this.#refill(runId, run, started)
        return { kind: 'forked', fork }
      }
      // No longer isolated: the next standby, or the cold launch below, answers its own admission.
      this.#track(run, slot.fork.dispose())
    }
    let claimed: ClaimedLaunch = NO_CLAIM
    const warming = this.#unclaimedWarming(run, key)
    if (warming !== undefined) {
      claimed = await this.#claimLaunch(run, warming, signal)
      if (claimed.kind === 'forked') return claimed.outcome
      if (!this.#live(runId, run)) return RUN_DISPOSED
    }
    const launchSignal = AbortSignal.any([signal, run.lifetime.signal])
    const outcome = await this.#launch(runId, run, started, key, launchSignal).catch(
      (error: unknown) => {
        if (claimed.kind !== 'failed' || launchSignal.aborted) throw error
        const message = `${this.#engine.label}: standby launch and its cold retry both failed`
        throw new AggregateError([claimed.error, error], message)
      },
    )
    if (outcome.kind === 'unavailable') {
      // The retry launched nothing (a pool still refilling): the standby's thrown failure stays the cause.
      if (claimed.kind === 'failed') throw claimed.error
      return outcome
    }
    const verdict = this.#live(runId, run)
      ? await this.#readmit(run, outcome, signal)
      : RUN_DISPOSED
    if (verdict.kind === 'unavailable' || !this.#live(runId, run)) {
      await outcome.fork.dispose()
      return verdict.kind === 'unavailable' ? verdict : RUN_DISPOSED
    }
    const fork = this.#register(run, outcome.fork)
    // A cold launch worked: an earlier standby failure no longer describes the engine (one refill per fork, no spin).
    run.refill = REFILL_ENABLED
    this.#refill(runId, run, started)
    return { kind: 'forked', fork }
  }

  /** {@link #claim}, its failure kept for the caller's cold retry; an aborted caller or disposed run still rejects. */
  async #claimLaunch(
    run: LiveRun<S, K>,
    slot: WarmingSlot<K>,
    signal: AbortSignal,
  ): Promise<ClaimedLaunch> {
    try {
      const outcome = await this.#claim(run, slot, signal)
      return outcome.kind === 'forked' ? { kind: 'forked', outcome } : NO_CLAIM
    } catch (error) {
      if (signal.aborted || run.lifetime.signal.aborted) throw error
      return { kind: 'failed', error }
    }
  }

  /** Launch one fork, timing its boot; a failed volume clone (the launch already tore itself down) is a typed refusal, never a throw. */
  async #launch(
    runId: string,
    run: LiveRun<S, K>,
    started: S,
    key: K,
    signal: AbortSignal,
  ): Promise<LabForkLaunchOutcome> {
    try {
      const startedAt = this.#engine.now()
      const outcome = await this.#engine.launch(runId, started, key, signal)
      // Only a fork that booted measures a boot: a refusal answers early, whatever the app's own boot costs.
      if (outcome.kind === 'forked') run.observedBootMs = this.#engine.now() - startedAt
      return outcome
    } catch (error) {
      if (!(error instanceof LabVolumeCloneError)) throw error
      console.warn(`[lab] ${this.#engine.label} of run ${runId} refused: ${error.message}`)
      return CLONE_FAILED
    }
  }

  /** Re-admit a launched fork before it is handed over; a failed check (or an aborted caller) disposes it and rejects. */
  async #readmit(
    run: LiveRun<S, K>,
    launched: LaunchedFork,
    signal: AbortSignal,
  ): Promise<ForkReadmission> {
    try {
      return await launched.readmit(AbortSignal.any([signal, run.lifetime.signal]))
    } catch (error) {
      this.#track(run, launched.fork.dispose())
      throw error
    }
  }

  /**
   * Re-admit a just-launched warming standby for its claimant while the run still holds it, so the claimant's abort
   * keeps handing the launch back; a new claimant that took over meanwhile gets its own check.
   */
  async #readmitForClaimant(
    run: LiveRun<S, K>,
    slot: WarmingSlot<K>,
    launched: LaunchedFork,
  ): Promise<ForkReadmission> {
    for (;;) {
      const { claimant } = slot
      if (claimant === null || run.lifetime.signal.aborted) return { kind: 'admitted' }
      const bound = AbortSignal.any([claimant.signal, run.lifetime.signal])
      try {
        const verdict = await launched.readmit(bound)
        if (verdict.kind === 'unavailable' || slot.claimant === claimant) return verdict
      } catch (error) {
        if (!bound.aborted) throw error
      }
    }
  }

  /** Hand the warming standby to this caller; its abort hands the launch back to the run. */
  #claim(run: LiveRun<S, K>, slot: WarmingSlot<K>, signal: AbortSignal): Promise<LabForkOutcome> {
    return new Promise<LabForkOutcome>((resolve, reject) => {
      if (signal.aborted) return reject(signal.reason as unknown)
      const onAbort = (): void => {
        if (slot.claimant !== claimant) return
        slot.claimant = null
        // Unclaimed again with no live prewarm signal: nothing wants the launch any more.
        if (run.standbys.has(slot) && !this.#standbyLive(run))
          this.#release(run, slot, 'lab fork standby released')
        reject(signal.reason as unknown)
      }
      const claimant: StandbyClaimant = {
        signal,
        resolve: outcome => {
          signal.removeEventListener('abort', onAbort)
          resolve(outcome)
        },
        reject: err => {
          signal.removeEventListener('abort', onAbort)
          reject(err)
        },
      }
      slot.claimant = claimant
      signal.addEventListener('abort', onAbort, { once: true })
    })
  }

  /** Launch standby forks up to the run's depth while the prewarm signal is live. */
  #refill(runId: string, run: LiveRun<S, K>, started: S): void {
    if (!this.#live(runId, run) || !this.#standbyLive(run) || run.refill.kind === 'disabled') return
    const key = this.#engine.keyOf(runId)
    if (key === undefined) return
    const depth = resolveLabForkStandbyDepth(run.observedBootMs)
    while (run.standbys.size < depth) this.#launchStandby(runId, run, started, key)
  }

  #launchStandby(runId: string, run: LiveRun<S, K>, started: S, key: K): void {
    const cancel = new AbortController()
    const signal = AbortSignal.any([run.lifetime.signal, cancel.signal])
    const promise = this.#launch(runId, run, started, key, signal).then(
      outcome => this.#settleStandby(runId, run, started, slot, outcome),
      (error: unknown) => this.#failStandby(run, slot, error),
    )
    const slot: WarmingSlot<K> = { state: 'warming', key, cancel, promise, claimant: null }
    run.standbys.add(slot)
    run.inflight.add(promise)
    void promise.finally(() => run.inflight.delete(promise))
  }

  async #settleStandby(
    runId: string,
    run: LiveRun<S, K>,
    started: S,
    slot: WarmingSlot<K>,
    launched: LabForkLaunchOutcome,
  ): Promise<StandbySettled> {
    let outcome = launched
    if (launched.kind === 'forked') {
      let verdict: ForkReadmission
      try {
        verdict = await this.#readmitForClaimant(run, slot, launched)
      } catch (error) {
        await this.#disposeOrphan(run, launched.fork)
        return this.#failStandby(run, slot, error)
      }
      if (verdict.kind === 'unavailable') {
        await this.#disposeOrphan(run, launched.fork)
        outcome = verdict
      }
    }
    const current = run.standbys.delete(slot)
    const { claimant } = slot
    slot.claimant = null
    if (outcome.kind === 'unavailable') {
      run.refill = { kind: 'disabled', cause: { kind: 'unavailable', reason: outcome.reason } }
      claimant?.resolve(outcome)
      return 'dropped'
    }
    const { fork } = outcome
    const live = this.#live(runId, run)
    if (claimant !== null && !claimant.signal.aborted) {
      if (!live) {
        await this.#disposeOrphan(run, fork)
        claimant.resolve(RUN_DISPOSED)
        return 'dropped'
      }
      claimant.resolve({ kind: 'forked', fork: this.#register(run, fork) })
      this.#refill(runId, run, started)
      return 'delivered'
    }
    if (
      live &&
      current &&
      this.#standbyLive(run) &&
      this.#engine.keyOf(runId)?.id === slot.key.id
    ) {
      run.standbys.add({ state: 'ready', key: slot.key, fork, readmit: outcome.readmit })
      this.#refill(runId, run, started) // this boot may just have measured slow: arm the second standby
      return 'delivered'
    }
    await this.#disposeOrphan(run, fork)
    return 'dropped'
  }

  #failStandby(run: LiveRun<S, K>, slot: WarmingSlot<K>, error: unknown): StandbySettled {
    run.standbys.delete(slot)
    const { claimant } = slot
    slot.claimant = null
    if (claimant !== null) claimant.reject(error)
    // A cancelled (released / stale / disposed) launch tore itself down: that abort is not an engine failure.
    if (slot.cancel.signal.aborted || run.lifetime.signal.aborted) return 'dropped'
    run.refill = { kind: 'disabled', cause: { kind: 'failed', error } }
    return 'dropped'
  }

  /** A standby fork nobody claimed and the run no longer wants: tear it down, recording any failure. */
  async #disposeOrphan(run: LiveRun<S, K>, fork: LabForkUniverse): Promise<void> {
    await fork.dispose().catch((error: unknown) => void run.failures.push(error))
  }

  async #teardown(runId: string, run: LiveRun<S, K>): Promise<void> {
    const { label } = this.#engine
    run.lifetime.abort(new Error(`${label} run ${runId} disposed`))
    this.#disarm(run)
    await Promise.allSettled([run.started])
    // Settling launches may track more teardown: wait until nothing is in flight.
    while (run.callers.size + run.inflight.size > 0)
      await Promise.allSettled([...run.callers, ...run.inflight])
    // Every warming launch has settled, so only ready standbys are left.
    const idle = [...run.standbys].flatMap(slot => (slot.state === 'ready' ? [slot.fork] : []))
    run.standbys.clear()
    const settled = await Promise.allSettled(
      [...idle, ...run.forks.values()].map(fork => fork.dispose()),
    )
    run.forks.clear()
    const failures = [...run.failures, ...rejectionsOf(settled)]
    const started = await run.started.then(
      s => (s.kind === 'standing' || s.kind === 'unsettled' ? null : s),
      () => null,
    )
    await this.#drop(runId, started, failures)
  }
}
