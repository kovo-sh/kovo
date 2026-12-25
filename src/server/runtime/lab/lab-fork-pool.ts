/**
 * A run's pool of lab forks (`layer: runtime`, sandbox-lab only): one state machine over a router's engine
 * ({@link ForkPoolEngine}) that starts a run's universe, keeps warm standby forks and owns every fork until it is gone.
 *
 *   - Start: `prewarm`, `fork` and `forkability` share one start, bound to the run's lifetime and never to one caller's
 *     signal. A start that fails or is refused is dropped before anyone is answered, so the next caller starts afresh.
 *   - Forkability: the `S_0` reading (`lab-s0-forkability.ts`) is attested once per target and frozen in the ledger the
 *     routers share. An unsettled one freezes nothing. A target that is permanently unforkable, replaced, or whose
 *     primary drifted retires the universe once no caller uses it. The caller that retires it still gets its answer: a
 *     teardown that fails is reported by the next `disposeRun`.
 *   - Hand-over: every fork, standby or cold, is delivered only after its live-stack re-admission AND its own
 *     containers' vitality were read. A standby that fails either is closed and the next one tried, then a cold launch.
 *     Its replacement launches only after a healthy delivery: until then the taken standby still holds its slot.
 *   - Caller abort: a standby the caller had taken goes back to the run while the run still wants it.
 *   - Teardown: closing a lease aborts its lifetime, drains every hook bound to it, and only then reaps. One that left
 *     something behind stays retained, across the run's own end, until a later `dispose` or `disposeRun` reaps it.
 *   - `disposeRun` aborts the start and every launch, waits for all callers and launches, closes every lease, then drops
 *     the started universe. The run id can start again afterwards.
 */
import { channel } from 'node:diagnostics_channel'
import { assertNever } from '../../../shared/run-status.ts'
import type { DbPlantExecutor } from './db-plant.ts'
import { hold } from './lab-fork-lifetime.ts'
import type {
  ForkCheckoutRefusal,
  ForkLease,
  ForkPoolEngine,
  ForkReapOutcome,
  ForkTemplateKey,
  ForkUnavailable,
  ForkVitality,
  OpenedRun,
  PooledFork,
  PooledUniverse,
  PoolForkOutcome,
  PoolLaunchOutcome,
  PoolPrewarmOutcome,
  ReadyRun,
  RunLife,
  RunPoolPhase,
  StandbyDisabled,
  StandbySlotState,
  StartedUniverse,
  StartingRun,
} from './lab-fork-pool-types.ts'
import { LabVolumeCloneError } from './lab-fork-volume-clone.ts'
import {
  attestS0Forkability,
  canonicalOrigin,
  checkoutFaultOf,
  ContainerSpawnMeter,
  unsettled,
} from './lab-s0-forkability.ts'
import type { RefusedFinding, S0Finding, S0Reading } from './lab-s0-forkability.ts'
import { untilAborted } from './until-aborted.ts'

const READY = { kind: 'ready' } as const
const ABORTED = { kind: 'aborted' } as const
const ENABLED = { kind: 'enabled' } as const
const UNARMED = { kind: 'unarmed' } as const
const RUN_DISPOSED = { kind: 'unavailable', reason: 'run_disposed' } as const
const TEMPLATE_RETARGETING = { kind: 'unavailable', reason: 'template_retargeting' } as const
const PRIMARY_DRIFTED = { kind: 'unavailable', reason: 'fork_primary_drifted' } as const
const CLONE_FAILED = { kind: 'unavailable', reason: 'fork_volume_clone_failed' } as const

/** One message per fork delivered after its containers were read alive: `{ runId, forkId }`. */
const handoverAlive = channel('lab.fork.handover_alive')

const errDetail = (err: unknown): string => (err instanceof Error ? err.message : String(err))

const throwAll = (failures: readonly unknown[], message: string): void => {
  if (failures.length === 1) throw failures[0]
  if (failures.length > 1) throw new AggregateError(failures, message)
}

const rejectionsOf = (settled: readonly PromiseSettledResult<unknown>[]): unknown[] =>
  settled.flatMap(s => (s.status === 'rejected' ? [s.reason as unknown] : []))

/** What one teardown attempt has to report, whether or not it left something behind. */
const reapFailures = (outcome: ForkReapOutcome): readonly unknown[] => {
  switch (outcome.kind) {
    case 'gone':
      return outcome.faults
    case 'retained':
      return outcome.errors.length > 0
        ? outcome.errors
        : [new Error(`teardown left ${outcome.remaining.join(', ')}`)]
    default:
      return assertNever(outcome)
  }
}

/** How the checks before a delivery ended; anything but `delivered` leaves the lease with its owner. */
type HandOver<F extends PooledUniverse> =
  | { readonly kind: 'delivered'; readonly fork: PooledFork<F> }
  | { readonly kind: 'refused'; readonly refusal: ForkCheckoutRefusal }
  | Extract<ForkVitality, { kind: 'dead' }>

/** Run-scoped fork pools over one router's engine. */
export class LabForkPool<
  S extends StartedUniverse,
  K extends ForkTemplateKey,
  F extends PooledUniverse,
> {
  readonly #engine: ForkPoolEngine<S, K, F>
  readonly #phases = new Map<string, RunPoolPhase<S, K, F>>()
  /** Leases whose teardown left something behind, by run and fork id: they outlive the run's phase. */
  readonly #retained = new Map<string, Map<string, ForkLease<F>>>()
  /** What the retirements of a run could not tear down, until `disposeRun` reports it. */
  readonly #retireFaults = new Map<string, unknown[]>()

  constructor(engine: ForkPoolEngine<S, K, F>) {
    this.#engine = engine
  }

  /**
   * The run's frozen `S_0` forkability, attested on the first call (which starts the run's universe). An `unsettled`
   * reading proves nothing about the target and the next call asks again; only the caller's own abort rejects.
   */
  async forkability(runId: string, signal: AbortSignal): Promise<S0Reading> {
    signal.throwIfAborted()
    try {
      const frozen = this.#frozen(runId)
      if (frozen !== undefined) return frozen
      const phase = this.#enter(runId)
      if (phase.kind === 'retiring' || phase.kind === 'disposing')
        return unsettled(phase.refusal.reason, `run ${runId} is being disposed`)
      return await untilAborted(this.#reading(runId, phase), signal)
    } catch (error) {
      signal.throwIfAborted()
      return unsettled('not_started', errDetail(error))
    }
  }

  /**
   * Start the run's universe and keep its standbys warm while `standbySignal` is unaborted. `ready` once a standby armed
   * (or went to a live caller), `unavailable` when the run cannot fork now, `aborted` once the standbys are released;
   * rejects with a start or standby launch failure. A later call re-arms the standbys on its own signal.
   */
  async prewarm(runId: string, standbySignal: AbortSignal): Promise<PoolPrewarmOutcome> {
    if (standbySignal.aborted) return ABORTED
    const refusal = this.#refusal(runId)
    if (refusal !== null) return refusal
    const phase = this.#enter(runId)
    if (phase.kind === 'retiring' || phase.kind === 'disposing') return phase.refusal
    let usable: ReadyRun<S, K, F> | ForkUnavailable
    try {
      usable = await untilAborted(this.#usable(runId, phase), standbySignal)
    } catch (error) {
      if (standbySignal.aborted) return ABORTED
      throw error
    }
    if (usable.kind === 'unavailable') return usable
    const run = usable
    if (!this.#holds(runId, run.life)) return run.life.ended
    this.#arm(runId, run, standbySignal)
    // Each round awaits one real standby launch; one that armed nothing (stale template, a refusal) is re-evaluated.
    for (;;) {
      if (standbySignal.aborted) return ABORTED
      if (!this.#holds(runId, run.life)) return run.life.ended
      if (!standbyLive(run)) return ABORTED // a later prewarm's signal released the standbys
      this.#refill(runId, run)
      const warming: Promise<boolean>[] = []
      for (const [id, slot] of [...run.standbys, ...run.claims]) {
        if (slot.kind === 'ready') return READY
        const kept = (out: PoolLaunchOutcome<F>): boolean =>
          out.kind === 'launched' &&
          (run.standbys.has(id) || run.claims.has(id) || run.leases.has(out.lease.universe.forkId))
        warming.push(slot.ready.then(kept, () => false))
      }
      if (warming.length === 0) {
        if (run.refill.kind === 'disabled') return this.#disabledOutcome(runId, run.refill.cause)
        return TEMPLATE_RETARGETING // live, armed and enabled: only a template-less run launches nothing
      }
      if (await Promise.race(warming)) return READY
    }
  }

  async fork(runId: string, signal: AbortSignal): Promise<PoolForkOutcome<F>> {
    const refusal = this.#refusal(runId)
    if (refusal !== null) return refusal
    const phase = this.#enter(runId)
    if (phase.kind === 'retiring' || phase.kind === 'disposing') return phase.refusal
    const call = this.#forkIn(runId, phase, signal)
    hold(phase.life.callers, call)
    return call
  }

  /**
   * End the run and reap everything it still owns, a fork an earlier teardown left behind included; concurrent calls
   * share one teardown. Rejects with every failure; what is still left then is reaped by the next call.
   */
  async disposeRun(runId: string): Promise<void> {
    const phase = this.#phases.get(runId)
    switch (phase?.kind) {
      case undefined:
        if (!this.#retained.has(runId) && !this.#retireFaults.has(runId)) return
        return this.#end(runId, 'disposing', RUN_DISPOSED, async () =>
          throwAll(
            [...this.#takeRetireFaults(runId), ...(await this.#closeAll(runId, null, []))],
            this.#teardownMessage(runId),
          ),
        )
      case 'disposing':
        return phase.done
      case 'retiring':
        await phase.done
        return this.disposeRun(runId)
      case 'starting':
        return this.#end(runId, 'disposing', RUN_DISPOSED, () => this.#abandon(runId, phase))
      case 'ready':
        return this.#end(runId, 'disposing', RUN_DISPOSED, () =>
          this.#teardown(runId, phase, phase.life.callers),
        )
      default:
        return assertNever(phase)
    }
  }

  /** Whether the run is starting, started or ending (a fork an ended run left retained does not count). */
  isLive(runId: string): boolean {
    return this.#phases.has(runId)
  }

  async disposeAll(): Promise<void> {
    const runs = new Set([
      ...[...this.#phases.keys(), ...this.#retained.keys()],
      ...this.#retireFaults.keys(),
    ])
    const settled = await Promise.allSettled([...runs].map(id => this.disposeRun(id)))
    throwAll(rejectionsOf(settled), `${this.#engine.label} disposeAll failed`)
  }

  // ---- Target and forkability ----

  /** The canonical origin of the run's current target; throws for one that names none. */
  #originOf(runId: string): string | undefined {
    const origin = this.#engine.originOf(runId)
    return origin === undefined ? undefined : canonicalOrigin(origin)
  }

  /** Why no fork can be asked for now, whatever the run does. */
  #refusal(runId: string): ForkUnavailable | null {
    let frozen: S0Reading | undefined
    try {
      frozen = this.#frozen(runId)
    } catch {
      return { kind: 'unavailable', reason: 'not_started' } // the origin names no target: `forkability` says which
    }
    return frozen === undefined ? null : refusalOf(frozen)
  }

  /** The reading frozen for the run's current target, if any; one a patch swap superseded is released. */
  #frozen(runId: string): S0Reading | undefined {
    const origin = this.#originOf(runId)
    if (origin === undefined) return undefined
    const frozen = this.#engine.s0.get({ runId, origin })
    if (frozen === undefined || !this.#superseded(runId, frozen)) return frozen
    this.#engine.s0.release({ runId, origin })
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

  /** Survey the run's target once and freeze what is attested of the origin the run started for. */
  async #survey(
    runId: string,
    life: RunLife,
    survey: (exec: DbPlantExecutor) => Promise<S0Finding>,
  ): Promise<S0Reading> {
    const { signal } = life.lifetime
    const disposed = () => unsettled('run_disposed', `run ${runId} is being disposed`)
    const moved = () => unsettled('template_retargeting', `run ${runId} has another target now`)
    const { origin, meter } = life
    if (signal.aborted) return disposed()
    if (origin === undefined || this.#originOf(runId) !== origin) return moved()
    let reading: S0Reading
    try {
      reading = await attestS0Forkability({ exec: this.#engine.exec, meter, survey, signal })
    } catch (error) {
      if (!signal.aborted) throw error
      return disposed()
    }
    if (reading.kind === 'unsettled') return reading
    if (this.#originOf(runId) !== origin) return moved()
    if (this.#superseded(runId, reading))
      return unsettled('fork_primary_drifted', `the primary of run ${runId} was replaced`)
    return this.#engine.s0.freeze({ runId, origin }, reading)
  }

  /** The frozen reading, else the one attestation in flight over the run's started universe. */
  #attest(runId: string, run: ReadyRun<S, K, F>): Promise<S0Reading> {
    if (run.attesting !== null) return run.attesting
    const attesting = this.#attestOnce(runId, run).finally(() => void (run.attesting = null))
    run.attesting = attesting
    hold(run.life.callers, attesting)
    return attesting
  }

  async #attestOnce(runId: string, run: ReadyRun<S, K, F>): Promise<S0Reading> {
    const { life, origin, started } = run
    const frozen = this.#originOf(runId) === origin ? this.#frozen(runId) : undefined
    const reading =
      frozen ??
      (await this.#survey(runId, life, exec =>
        this.#engine.survey(runId, started, exec, life.lifetime.signal),
      ))
    if (reading.kind === 'attested') {
      const standing = reading.value
      if (standing.kind === 'permanently_unforkable')
        await this.#retire(runId, run, {
          kind: 'unavailable',
          reason: checkoutFaultOf(standing.standingReason),
        })
      return reading
    }
    const current = this.#originOf(runId)
    if (current !== origin) {
      // A forkable target that is only away (a patch swap) keeps its universe; one replaced by another does not.
      const away = current === undefined && this.#engine.s0.get({ runId, origin }) !== undefined
      if (!away) await this.#retire(runId, run, TEMPLATE_RETARGETING)
    } else if (reading.fault === 'fork_primary_drifted') {
      // The start read a primary that is gone: every later survey of it would answer the same.
      await this.#retire(runId, run, PRIMARY_DRIFTED)
    }
    return reading
  }

  async #reading(
    runId: string,
    phase: StartingRun<S, K, F> | ReadyRun<S, K, F>,
  ): Promise<S0Reading> {
    const opened: OpenedRun<S, K, F> =
      phase.kind === 'starting' ? await phase.opened : { kind: 'ready', run: phase }
    switch (opened.kind) {
      case 'ready':
        return this.#attest(runId, opened.run)
      case 'refused':
        return opened.reading
      case 'orphaned':
        return unsettled('run_disposed', `run ${runId} is being disposed`)
      default:
        return assertNever(opened)
    }
  }

  /** The run once its universe started and its target is attested forkable, else why this call cannot fork. */
  async #usable(
    runId: string,
    phase: StartingRun<S, K, F> | ReadyRun<S, K, F>,
  ): Promise<ReadyRun<S, K, F> | ForkUnavailable> {
    const refusal = refusalOf(await this.#reading(runId, phase))
    if (refusal !== null) return refusal
    const opened: OpenedRun<S, K, F> =
      phase.kind === 'starting' ? await phase.opened : { kind: 'ready', run: phase }
    return opened.kind === 'ready' ? opened.run : phase.life.ended
  }

  // ---- Run phases ----

  /** The run's phase, started now when it has none. */
  #enter(runId: string): RunPoolPhase<S, K, F> {
    const phase = this.#phases.get(runId)
    if (phase !== undefined) return phase
    const life: RunLife = {
      lifetime: new AbortController(),
      origin: this.#originOf(runId), // read before the start is
      meter: new ContainerSpawnMeter(),
      callers: new Set(),
      waiting: 0,
      ended: RUN_DISPOSED,
    }
    const starting = { kind: 'starting', life, opened: this.#open(runId, life) } as const
    this.#phases.set(runId, starting)
    starting.opened.catch(() => undefined) // each caller reads it; a disposal may be the only one left
    return starting
  }

  /** Whether the run is still in use under `life`: neither ending nor replaced. */
  #holds(runId: string, life: RunLife): boolean {
    const phase = this.#phases.get(runId)
    return (phase?.kind === 'starting' || phase?.kind === 'ready') && phase.life === life
  }

  async #open(runId: string, life: RunLife): Promise<OpenedRun<S, K, F>> {
    const engine = this.#engine
    const vacate = (): void => {
      if (this.#holds(runId, life)) this.#phases.delete(runId)
    }
    let started: S | RefusedFinding
    try {
      started = await engine.start(runId, life.lifetime.signal, life.meter)
    } catch (error) {
      const dropped = await Promise.allSettled([engine.dropStarted(runId, null)])
      vacate()
      const message = `${engine.label}: start of run ${runId} and its drop both failed`
      return Promise.reject(asThrown([error, ...rejectionsOf(dropped)], message))
    }
    if (started.kind === 'standing' || started.kind === 'unsettled') {
      const finding = started
      try {
        await engine.dropStarted(runId, null)
        const reading =
          finding.kind === 'unsettled'
            ? finding
            : await this.#survey(runId, life, () => Promise.resolve(finding))
        return { kind: 'refused', reading }
      } finally {
        vacate()
      }
    }
    const universe = started
    if (!this.#holds(runId, life)) return { kind: 'orphaned', started: universe }
    const { origin } = life
    if (origin === undefined) {
      life.ended = TEMPLATE_RETARGETING
      await this.#endRetired(runId, TEMPLATE_RETARGETING, () => engine.dropStarted(runId, universe))
      const reading = unsettled('template_retargeting', `run ${runId} started without a target`)
      return { kind: 'refused', reading }
    }
    const run: ReadyRun<S, K, F> = {
      ...{ kind: 'ready', life, origin, started: universe },
      ...{ standbys: new Map(), claims: new Map(), leases: new Map() },
      ...{ work: new Set(), failures: [], checkouts: 0, nextSlot: 0 },
      ...{ attesting: null, observedBootMs: null, arm: UNARMED, refill: ENABLED },
    }
    this.#phases.set(runId, run)
    return { kind: 'ready', run }
  }

  /** Replace the run's phase by its teardown, and vacate the run id once that settled. */
  #end(
    runId: string,
    kind: 'retiring' | 'disposing',
    refusal: ForkCheckoutRefusal,
    teardown: () => Promise<void>,
  ): Promise<void> {
    const done = Promise.resolve()
      .then(teardown)
      .finally(() => {
        if (this.#phases.get(runId) === ending) this.#phases.delete(runId)
      })
    const ending = kind === 'retiring' ? { kind, refusal, done } : { kind, refusal, done }
    this.#phases.set(runId, ending)
    return done
  }

  /**
   * End the universe of a run no caller uses, so that the next one starts afresh. Its standbys go in any case; while a
   * caller holds or waits for a fork the universe stays, and a later attestation retires it.
   */
  async #retire(
    runId: string,
    run: ReadyRun<S, K, F>,
    refusal: ForkCheckoutRefusal,
  ): Promise<void> {
    if (!this.#holds(runId, run.life)) return
    this.#releaseStandbys(runId, run)
    if (run.leases.size + run.checkouts > 0) return
    run.life.ended = refusal
    // The attestation that retires the run is one of its callers, so the teardown never waits for them.
    await this.#endRetired(runId, refusal, () => this.#teardown(runId, run, new Set()))
  }

  /** {@link #end} a run nobody asked to end: its caller is owed the refusal, `disposeRun` the failure. */
  #endRetired(
    runId: string,
    refusal: ForkCheckoutRefusal,
    teardown: () => Promise<void>,
  ): Promise<void> {
    return this.#end(runId, 'retiring', refusal, () =>
      teardown().catch((error: unknown) => {
        this.#retireFaults.set(runId, [...(this.#retireFaults.get(runId) ?? []), error])
      }),
    )
  }

  #takeRetireFaults(runId: string): readonly unknown[] {
    const faults = this.#retireFaults.get(runId) ?? []
    this.#retireFaults.delete(runId)
    return faults
  }

  #teardownMessage(runId: string): string {
    return `${this.#engine.label} teardown of run ${runId} failed`
  }

  /** End a run whose start is still in flight. */
  async #abandon(runId: string, { life, opened }: StartingRun<S, K, F>): Promise<void> {
    life.lifetime.abort(new Error(`${this.#engine.label} run ${runId} disposed`))
    const settled = await opened.catch(() => null) // its callers read the failure; the drop below covers what it left
    while (life.callers.size > 0) await Promise.all([...life.callers])
    const failures = await this.#closeAll(runId, null, [])
    await this.#drop(runId, settled?.kind === 'orphaned' ? settled.started : null, failures)
  }

  async #teardown(
    runId: string,
    run: ReadyRun<S, K, F>,
    callers: ReadonlySet<Promise<void>>,
  ): Promise<void> {
    run.life.lifetime.abort(new Error(`${this.#engine.label} run ${runId} disposed`))
    disarm(run)
    // A settling caller or launch may start another teardown: wait until nothing is in flight.
    while (callers.size + run.work.size > 0) await Promise.all([...callers, ...run.work])
    const owned = [...run.leases.values()]
    for (const slot of run.standbys.values()) if (slot.kind === 'ready') owned.push(slot.lease)
    run.standbys.clear()
    const failures = await this.#closeAll(runId, run, owned)
    await this.#drop(runId, run.started, [...run.failures, ...failures])
  }

  /** Drop what the run's start left, then throw its failure with the `earlier` ones. */
  async #drop(runId: string, started: S | null, earlier: readonly unknown[]): Promise<void> {
    const dropped = await Promise.allSettled([this.#engine.dropStarted(runId, started)])
    const failures = [...this.#takeRetireFaults(runId), ...earlier, ...rejectionsOf(dropped)]
    throwAll(failures, this.#teardownMessage(runId))
  }

  // ---- Leases ----

  /** One teardown attempt on `lease`, which the run keeps until it settled and the pool retains when it left something. */
  async #close(
    runId: string,
    run: ReadyRun<S, K, F> | null,
    lease: ForkLease<F>,
  ): Promise<ForkReapOutcome> {
    const { forkId } = lease.universe
    const outcome = await lease.lifetime.close()
    run?.leases.delete(forkId)
    const retained = this.#retained.get(runId) ?? new Map<string, ForkLease<F>>()
    if (outcome.kind === 'retained') retained.set(forkId, lease)
    else retained.delete(forkId)
    if (retained.size > 0) this.#retained.set(runId, retained)
    else this.#retained.delete(runId)
    return outcome
  }

  /** Close `owned` and everything retained for the run, once each; answers every failure. */
  async #closeAll(
    runId: string,
    run: ReadyRun<S, K, F> | null,
    owned: readonly ForkLease<F>[],
  ): Promise<unknown[]> {
    const leases = new Set([...owned, ...(this.#retained.get(runId)?.values() ?? [])])
    const outcomes = await Promise.all([...leases].map(lease => this.#close(runId, run, lease)))
    return outcomes.flatMap(reapFailures)
  }

  /** Close a fork nobody holds; what it leaves is retained, and its faults are `disposeRun`'s to report. */
  #discard(runId: string, run: ReadyRun<S, K, F>, lease: ForkLease<F>): Promise<void> {
    const closed = this.#close(runId, run, lease).then(outcome => {
      if (outcome.kind === 'gone') run.failures.push(...outcome.faults)
    })
    hold(run.work, closed)
    return closed
  }

  /** The checks every fork passes before its caller gets it; rejects when one of them cannot be read. */
  async #handOver(
    runId: string,
    run: ReadyRun<S, K, F>,
    lease: ForkLease<F>,
    signal: AbortSignal,
  ): Promise<HandOver<F>> {
    const { life } = run
    if (!this.#holds(runId, life)) return { kind: 'refused', refusal: life.ended }
    const bound = AbortSignal.any([signal, life.lifetime.signal])
    // Both settle before anyone may close the fork they read.
    const [admission, vitality] = await Promise.allSettled([
      lease.readmit(bound),
      lease.vitality(bound),
    ])
    if (admission.status === 'rejected') throw admission.reason
    if (vitality.status === 'rejected') throw vitality.reason
    if (!this.#holds(runId, life)) return { kind: 'refused', refusal: life.ended }
    if (admission.value.kind === 'unavailable') return { kind: 'refused', refusal: admission.value }
    if (vitality.value.kind === 'dead') return vitality.value
    const { universe, lifetime } = lease
    const { forkId } = universe
    run.leases.set(forkId, lease)
    handoverAlive.publish({ runId, forkId })
    const fork: PooledFork<F> = {
      ...universe,
      lifetime,
      isAlive: lease.vitality,
      dispose: async () =>
        throwAll(
          reapFailures(await this.#close(runId, run, lease)),
          `${this.#engine.label} ${forkId} teardown failed`,
        ),
    }
    return { kind: 'delivered', fork }
  }

  // ---- Checkout ----

  async #forkIn(
    runId: string,
    phase: StartingRun<S, K, F> | ReadyRun<S, K, F>,
    signal: AbortSignal,
  ): Promise<PoolForkOutcome<F>> {
    const { life } = phase
    let run: ReadyRun<S, K, F>
    let outcome: PoolForkOutcome<F>
    life.waiting += 1
    try {
      const usable = await untilAborted(this.#usable(runId, phase), signal)
      if (usable.kind === 'unavailable') return usable
      if (!this.#holds(runId, life)) return life.ended
      run = usable
      run.checkouts += 1
      try {
        outcome = await this.#checkout(runId, run, signal)
      } finally {
        run.checkouts -= 1
      }
    } finally {
      life.waiting -= 1
    }
    // The only refill of a checkout: a standby that was refused or died is not replaced before a healthy delivery.
    if (outcome.kind === 'forked') this.#refill(runId, run)
    return outcome
  }

  /** One fork off the started universe: a standby that passes its hand-over, else a cold launch. */
  async #checkout(
    runId: string,
    run: ReadyRun<S, K, F>,
    signal: AbortSignal,
  ): Promise<PoolForkOutcome<F>> {
    // Read after the (possibly long) universe start: a patch swap meanwhile retargets the template.
    const key = this.#engine.keyOf(runId)
    if (key === undefined) return TEMPLATE_RETARGETING
    for (const [id, slot] of [...run.standbys])
      if (slot.key.id !== key.id) this.#release(runId, run, id, slot, 'template changed')
    for (let id = slotFor(run, 'ready', key); id !== null; id = slotFor(run, 'ready', key)) {
      const served = await this.#claim(runId, run, id, signal)
      if (served !== null) return served
      if (!this.#holds(runId, run.life)) return run.life.ended
    }
    const failed: unknown[] = []
    const warming = slotFor(run, 'warming', key)
    if (warming !== null) {
      const served = await this.#claim(runId, run, warming, signal).catch((error: unknown) => {
        if (signal.aborted || run.life.lifetime.signal.aborted) throw error
        failed.push(error) // the cold launch below retries it once
        return null
      })
      if (served !== null) return served
      if (!this.#holds(runId, run.life)) return run.life.ended
    }
    return this.#launchCold(runId, run, key, failed, signal)
  }

  /**
   * Take one standby for this caller, a warming one once it booted. `null` when it is not fit to be handed over (it is
   * closed); rejects with its launch or check failure. The caller's abort gives a fork that is still wanted back.
   */
  async #claim(
    runId: string,
    run: ReadyRun<S, K, F>,
    id: number,
    signal: AbortSignal,
  ): Promise<PoolForkOutcome<F> | null> {
    let slot = run.standbys.get(id)
    if (slot === undefined) return null
    run.standbys.delete(id)
    run.claims.set(id, slot)
    try {
      if (slot.kind === 'warming') {
        const launched = await untilAborted(slot.ready, signal)
        if (launched.kind === 'unavailable') return null
        slot = { kind: 'ready', key: slot.key, lease: launched.lease }
      }
      const handed = await this.#handOver(runId, run, slot.lease, signal)
      if (handed.kind === 'delivered') {
        resumeRefill(run)
        return { kind: 'forked', fork: handed.fork }
      }
      void this.#discard(runId, run, slot.lease)
      return null
    } catch (error) {
      if (signal.aborted && this.#wants(runId, run, slot.key)) this.#park(runId, run, id, slot)
      else this.#endStandby(runId, run, slot, 'released')
      throw error
    } finally {
      run.claims.delete(id)
    }
  }

  /** `failed` holds the thrown standby launch this one retries, if any. */
  async #launchCold(
    runId: string,
    run: ReadyRun<S, K, F>,
    key: K,
    failed: readonly unknown[],
    signal: AbortSignal,
  ): Promise<PoolForkOutcome<F>> {
    const bound = AbortSignal.any([signal, run.life.lifetime.signal])
    let launched: PoolLaunchOutcome<F>
    try {
      launched = await this.#launch(runId, run, key, bound)
    } catch (error) {
      if (bound.aborted) throw error
      const message = `${this.#engine.label}: standby launch and its cold retry both failed`
      throw asThrown([...failed, error], message)
    }
    if (launched.kind === 'unavailable') {
      // The retry launched nothing (a pool still refilling): the standby's thrown failure stays the cause.
      if (failed.length > 0) throw failed[0]
      return launched
    }
    const { lease } = launched
    let handed: HandOver<F>
    try {
      handed = await this.#handOver(runId, run, lease, signal)
    } catch (error) {
      await this.#discard(runId, run, lease)
      throw error
    }
    switch (handed.kind) {
      case 'delivered':
        // A cold launch worked: an earlier standby failure no longer describes the engine (one refill per fork).
        run.refill = ENABLED
        return { kind: 'forked', fork: handed.fork }
      case 'refused':
        await this.#discard(runId, run, lease)
        return handed.refusal
      case 'dead': {
        await this.#discard(runId, run, lease)
        const { label } = this.#engine
        const { container, detail } = handed
        throw new Error(`${label}: ${container} died before its hand-over: ${detail}`)
      }
      default:
        return assertNever(handed)
    }
  }

  /** Launch one fork, timing its boot; a failed volume clone (already torn down) is a typed refusal. */
  async #launch(
    runId: string,
    run: ReadyRun<S, K, F>,
    key: K,
    signal: AbortSignal,
  ): Promise<PoolLaunchOutcome<F>> {
    try {
      const startedAt = this.#engine.now()
      const outcome = await this.#engine.launch(runId, run.started, key, signal)
      // Only a fork that booted measures a boot: a refusal answers early, whatever the app's own boot costs.
      if (outcome.kind === 'launched') run.observedBootMs = this.#engine.now() - startedAt
      return outcome
    } catch (error) {
      if (!(error instanceof LabVolumeCloneError)) throw error
      console.warn(`[lab] ${this.#engine.label} of run ${runId} refused: ${error.message}`)
      return CLONE_FAILED
    }
  }

  // ---- Standbys ----

  #arm(runId: string, run: ReadyRun<S, K, F>, signal: AbortSignal): void {
    disarm(run)
    const onAbort = (): void => this.#releaseStandbys(runId, run)
    signal.addEventListener('abort', onAbort, { once: true })
    run.arm = { kind: 'armed', signal, disarm: () => signal.removeEventListener('abort', onAbort) }
    resumeRefill(run)
  }

  /** Whether a standby on `key` is still worth keeping. */
  #wants(runId: string, run: ReadyRun<S, K, F>, key: K): boolean {
    const current = this.#holds(runId, run.life) && standbyLive(run)
    return current && this.#engine.keyOf(runId)?.id === key.id
  }

  /** Launch standbys up to the run's depth while the prewarm signal is live. */
  #refill(runId: string, run: ReadyRun<S, K, F>): void {
    if (!this.#holds(runId, run.life) || !standbyLive(run) || run.refill.kind !== 'enabled') return
    const key = this.#engine.keyOf(runId)
    if (key === undefined) return
    const idle = [...run.standbys.values(), ...run.claims.values()]
    const depth = this.#engine.standbyDepth(runId, run.started, key, {
      observedBootMs: run.observedBootMs,
      demand: run.leases.size + run.life.waiting,
      readyStandbys: idle.filter(slot => slot.kind === 'ready').length,
    })
    while (run.standbys.size + run.claims.size < depth) this.#launchStandby(runId, run, key)
  }

  #launchStandby(runId: string, run: ReadyRun<S, K, F>, key: K): void {
    const id = run.nextSlot++
    const cancel = new AbortController()
    const signal = AbortSignal.any([run.life.lifetime.signal, cancel.signal])
    const disable = (cause: StandbyDisabled): void => {
      // A released, stale or disposed launch says nothing about the engine.
      if (!signal.aborted) run.refill = { kind: 'disabled', cause }
    }
    const ready = this.#launch(runId, run, key, signal).then(
      outcome => {
        if (outcome.kind === 'launched') return outcome
        const { reason } = outcome
        const others = [...run.standbys.keys(), ...run.claims.keys()].some(slot => slot !== id)
        // The DB pool mints behind each checkout: while another standby lives, its next event refills again.
        if (reason !== 'pool_exhausted' || !others) disable({ kind: 'unavailable', reason })
        else if (run.refill.kind === 'enabled') run.refill = { kind: 'pool_drained' }
        return outcome
      },
      (error: unknown) => {
        disable({ kind: 'failed', error })
        throw error
      },
    )
    this.#park(runId, run, id, { kind: 'warming', key, cancel, ready })
  }

  /** Put a standby in the run's keeping; a warming one becomes ready (or goes) once its launch settled. */
  #park(runId: string, run: ReadyRun<S, K, F>, id: number, slot: StandbySlotState<K, F>): void {
    run.standbys.set(id, slot)
    if (slot.kind === 'ready') return
    const settle = (launched: PoolLaunchOutcome<F>): void => {
      if (run.standbys.get(id) !== slot) return // claimed or released meanwhile: its new owner reads the launch
      run.standbys.delete(id)
      if (launched.kind === 'unavailable') return
      const { lease } = launched
      if (!this.#wants(runId, run, slot.key)) return void this.#discard(runId, run, lease)
      run.standbys.set(id, { kind: 'ready', key: slot.key, lease })
      resumeRefill(run)
      this.#refill(runId, run) // this boot may just have measured slow: arm one more standby
    }
    // A failed launch tore itself down and is recorded in `refill`.
    const failed = (): void => settle(CLONE_FAILED)
    hold(run.work, slot.ready.then(settle, failed))
  }

  /** The prewarm signal aborted, or the run has another target: nothing unclaimed is kept. */
  #releaseStandbys(runId: string, run: ReadyRun<S, K, F>): void {
    disarm(run)
    for (const [id, slot] of [...run.standbys]) this.#release(runId, run, id, slot, 'released')
  }

  #release(
    runId: string,
    run: ReadyRun<S, K, F>,
    id: number,
    slot: StandbySlotState<K, F>,
    why: string,
  ): void {
    run.standbys.delete(id)
    this.#endStandby(runId, run, slot, why)
  }

  /** End one standby that is in nobody's keeping: cancel its launch, or close its fork. */
  #endStandby(
    runId: string,
    run: ReadyRun<S, K, F>,
    slot: StandbySlotState<K, F>,
    why: string,
  ): void {
    switch (slot.kind) {
      case 'warming': {
        slot.cancel.abort(new Error(`${this.#engine.label} standby ${why}`))
        const closed = slot.ready.then(
          out => (out.kind === 'launched' ? this.#discard(runId, run, out.lease) : undefined),
          () => undefined, // a cancelled launch tore itself down
        )
        return hold(run.work, closed)
      }
      case 'ready':
        return void this.#discard(runId, run, slot.lease)
      default:
        return assertNever(slot)
    }
  }

  #disabledOutcome(runId: string, cause: StandbyDisabled): PoolPrewarmOutcome {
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
}

/** One error as it is, several as an `AggregateError`. */
const asThrown = (errors: readonly unknown[], message: string): unknown =>
  errors.length === 1 ? errors[0] : new AggregateError(errors, message)

/** The refusal a reading answers every fork with, or null when the target can be forked. */
function refusalOf(reading: S0Reading): ForkUnavailable | null {
  if (reading.kind === 'unsettled') return { kind: 'unavailable', reason: reading.fault }
  return reading.value.kind === 'permanently_unforkable'
    ? { kind: 'unavailable', reason: reading.value.standingReason }
    : null
}

/** The oldest idle standby in `state` launched for `key`. */
function slotFor<K extends ForkTemplateKey, F extends PooledUniverse>(
  run: { readonly standbys: ReadonlyMap<number, StandbySlotState<K, F>> },
  state: StandbySlotState<K, F>['kind'],
  key: K,
): number | null {
  for (const [id, slot] of run.standbys)
    if (slot.kind === state && slot.key.id === key.id) return id
  return null
}

type StandbyControl = Pick<
  ReadyRun<StartedUniverse, ForkTemplateKey, PooledUniverse>,
  'arm' | 'refill'
>

const standbyLive = (run: StandbyControl): boolean =>
  run.arm.kind === 'armed' && !run.arm.signal.aborted

function disarm(run: StandbyControl): void {
  if (run.arm.kind === 'armed') run.arm.disarm()
  run.arm = UNARMED
}

/** The drained DB pool had time to mint: refill may launch again (a disabled refill stays disabled). */
function resumeRefill(run: StandbyControl): void {
  if (run.refill.kind === 'pool_drained') run.refill = ENABLED
}
