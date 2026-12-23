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
 *     for the start and every in-flight launch (so no engine snapshot races the drop), disposes the idle standby and
 *     every registered fork, then drops what the start left (`dropStarted`), and removes the entry so the same run id
 *     starts cleanly again (pause / resume).
 *   - Depth-1 standby: `prewarm(signal)` keeps ONE ready fork while `signal` is live. `fork` takes a matching ready
 *     standby out of its slot synchronously and re-admits it (the live stack may have changed since it launched: a
 *     refused one is disposed and the caller launches cold, through a fresh admission), then refills it; it claims a
 *     matching unclaimed warming one, re-admitted likewise before it is handed over (a second concurrent caller
 *     launches cold: no cap on checked-out forks), and discards a standby launched for a stale template key. When the
 *     prewarm signal aborts, an unclaimed warming launch is cancelled and an idle ready one disposed. A standby launch
 *     that is `unavailable` or fails disables refill (never a spin loop): `prewarm` resolves that `unavailable` reason,
 *     or rejects with the failure; its claimant launches cold once, and the next fork launched cold re-enables refill.
 *     `prewarm` resolves `ready` only once a standby fork armed.
 *   - A cold launch is re-admitted likewise once healthy, before its caller gets it: the stack may have changed while it
 *     booted. A refused one is disposed and the refusal answered.
 *   - A launch whose volume clone failed ({@link LabVolumeCloneError}, already torn down) is the typed `unavailable`
 *     `fork_volume_clone_failed`, its engine error logged.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type {
  LabForkOutcome,
  LabForkPrewarmOutcome,
  LabForkUnavailableReason,
  LabForkUniverse,
} from './lab-fork-router.ts'
import type { ForkReadmission } from './lab-fork-pg-route.ts'
import { untilAborted } from './lab-fork-universe-discovery.ts'
import { LabVolumeCloneError } from './lab-fork-volume-clone.ts'

export type LabForkUnavailable = Extract<LabForkOutcome, { readonly kind: 'unavailable' }>

/** A router's started universe (`ready`); a start that cannot fork answers {@link LabForkUnavailable}. */
export interface LabForkStarted {
  readonly kind: 'ready'
}

/** The template a standby fork was launched for: equal ids launch interchangeable forks. */
export interface LabForkStandbyKey {
  readonly id: string
}

/** A launched fork and its re-admission: whether the isolation it launched under still holds on the live stack. */
export interface LaunchedFork {
  readonly fork: LabForkUniverse
  readonly readmit: (signal: AbortSignal) => Promise<ForkReadmission>
}

export type LabForkLaunchOutcome = ({ readonly kind: 'forked' } & LaunchedFork) | LabForkUnavailable

/** How one router starts, launches and drops a run's universe (`S`: its started universe). */
export interface LabForkRunEngine<S extends LabForkStarted, K extends LabForkStandbyKey> {
  /** Teardown error prefix (`lab fork`, `lab attach fork`). */
  readonly label: string
  start(runId: string, signal: AbortSignal): Promise<S | LabForkUnavailable>
  /** The run's current launch template key, or `undefined` while it has no target. */
  keyOf(runId: string): K | undefined
  /** Launch one fork on `key`'s template; a thrown launch has already torn down what it started. */
  launch(runId: string, started: S, key: K, signal: AbortSignal): Promise<LabForkLaunchOutcome>
  /** Drop what the run's start left behind (`started` is `null` when the start never became ready). */
  dropStarted(runId: string, started: S | null): Promise<void>
}

export type StandbyClaimant = {
  readonly signal: AbortSignal
  readonly resolve: (outcome: LabForkOutcome) => void
  readonly reject: (err: unknown) => void
}

export type StandbySlot<K> =
  | { readonly state: 'empty' }
  | {
      readonly state: 'warming'
      readonly key: K
      readonly cancel: AbortController
      readonly promise: Promise<StandbySettled>
      claimant: StandbyClaimant | null
    }
  | ({ readonly state: 'ready'; readonly key: K } & LaunchedFork)

type WarmingSlot<K> = Extract<StandbySlot<K>, { state: 'warming' }>

/** How one standby launch settled: its fork armed the slot or went to a live claimant, else it was dropped. */
type StandbySettled = 'delivered' | 'dropped'

/** The prewarm signal the standby is maintained for, armed with its abort listener. */
type StandbyArm =
  | { readonly kind: 'unarmed' }
  | { readonly kind: 'armed'; readonly signal: AbortSignal; readonly disarm: () => void }

/**
 * Whether refill may launch: `enabled`, or `disabled` by a standby launch that answered `unavailable` (`prewarm`
 * resolves its reason) or failed (`prewarm` rethrows the engine error).
 */
type StandbyRefill =
  | { readonly kind: 'enabled' }
  | { readonly kind: 'disabled'; readonly cause: StandbyDisabled }

type StandbyDisabled =
  | { readonly kind: 'unavailable'; readonly reason: LabForkUnavailableReason }
  | { readonly kind: 'failed'; readonly error: unknown }

interface LiveRun<S extends LabForkStarted, K> {
  readonly kind: 'live'
  readonly lifetime: AbortController
  readonly started: Promise<S | LabForkUnavailable>
  readonly forks: Map<string, LabForkUniverse>
  /** Every launch, standby launch and background teardown still running: `disposeRun` awaits them all. */
  readonly inflight: Set<Promise<unknown>>
  /** Background teardown failures (stale / idle standby disposal), rethrown by `disposeRun`. */
  readonly failures: unknown[]
  standby: StandbySlot<K>
  arm: StandbyArm
  refill: StandbyRefill
}

type RunEntry<S extends LabForkStarted, K> =
  | LiveRun<S, K>
  | { readonly kind: 'disposing'; readonly promise: Promise<void> }

const EMPTY = { state: 'empty' } as const
const REFILL_ENABLED = { kind: 'enabled' } as const
const READY = { kind: 'ready' } as const
const ABORTED = { kind: 'aborted' } as const
const RUN_DISPOSED = { kind: 'unavailable', reason: 'run_disposed' } as const
const NO_LAB_TARGET = { kind: 'unavailable', reason: 'no_lab_target' } as const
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
   * Start the run's single-flight universe and keep ONE ready standby fork while `standbySignal` is unaborted.
   * Resolves `ready` once a standby fork armed (or went to a live claimant), `unavailable` when the start or a standby
   * launch cannot fork (or the run is disposed), `aborted` once the standby is released; rejects with a start or
   * standby launch failure. A later call re-arms the standby on its own signal.
   */
  async prewarm(runId: string, standbySignal: AbortSignal): Promise<LabForkPrewarmOutcome> {
    if (standbySignal.aborted) return ABORTED
    if (this.#runs.get(runId)?.kind === 'disposing') return RUN_DISPOSED
    const run = this.#ensureRun(runId)
    this.#arm(run, standbySignal)
    let started: S | LabForkUnavailable
    try {
      started = await untilAborted(run.started, standbySignal)
    } catch (error) {
      if (standbySignal.aborted) return ABORTED
      throw error
    }
    if (started.kind === 'unavailable') return { kind: 'unavailable', reason: started.reason }
    // Each round awaits one real standby launch: a dropped one (stale template, replaced slot) is re-evaluated.
    for (;;) {
      if (standbySignal.aborted) return ABORTED
      if (!this.#live(runId, run)) return RUN_DISPOSED
      if (!this.#standbyLive(run)) return ABORTED // disarmed: a later prewarm's signal released the standby
      if (run.refill.kind === 'disabled') return this.#disabledOutcome(runId, run.refill.cause)
      this.#refill(runId, run, started)
      const slot = run.standby
      switch (slot.state) {
        case 'empty':
          return NO_LAB_TARGET // live, armed and enabled: only a template-less run launches nothing
        case 'ready':
          return READY
        case 'warming':
          if ((await slot.promise) === 'delivered') return READY
          continue
        default:
          return assertNever(slot)
      }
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
    if (this.#runs.get(runId)?.kind === 'disposing') return RUN_DISPOSED
    const run = this.#ensureRun(runId)
    const pending = this.#forkIn(runId, run, signal)
    run.inflight.add(pending)
    try {
      return await pending
    } finally {
      run.inflight.delete(pending)
    }
  }

  /**
   * Aborts the run's lifetime (start, every launch, the standby), waits for all of them to settle, disposes the idle
   * standby and every registered fork, then drops what the start left; concurrent calls share one teardown.
   */
  disposeRun(runId: string): Promise<void> {
    const entry = this.#runs.get(runId)
    if (entry === undefined) return Promise.resolve()
    if (entry.kind === 'disposing') return entry.promise
    const promise = Promise.resolve()
      .then(() => this.#teardown(runId, entry))
      .finally(() => {
        if (this.#runs.get(runId) === disposing) this.#runs.delete(runId)
      })
    const disposing = { kind: 'disposing', promise } as const
    this.#runs.set(runId, disposing)
    return promise
  }

  async disposeAll(): Promise<void> {
    const settled = await Promise.allSettled([...this.#runs.keys()].map(id => this.disposeRun(id)))
    throwAll(rejectionsOf(settled), `${this.#engine.label} disposeAll failed`)
  }

  #ensureRun(runId: string): LiveRun<S, K> {
    const existing = this.#runs.get(runId)
    if (existing?.kind === 'live') return existing
    const lifetime = new AbortController()
    const run: LiveRun<S, K> = {
      kind: 'live',
      lifetime,
      started: this.#engine.start(runId, lifetime.signal),
      forks: new Map(),
      inflight: new Set(),
      failures: [],
      standby: EMPTY,
      arm: { kind: 'unarmed' },
      refill: REFILL_ENABLED,
    }
    this.#runs.set(runId, run)
    // A failed start launched nothing: the next caller retries it (each caller sees the rejection itself).
    run.started.catch(() => {
      if (this.#runs.get(runId) !== run || run.forks.size > 0 || run.standby.state !== 'empty')
        return
      this.#disarm(run)
      this.#runs.delete(runId)
    })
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
    const onAbort = (): void => this.#onStandbyAbort(run)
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

  /** The prewarm signal aborted: stop refilling, cancel an unclaimed warming launch, dispose an idle ready fork. */
  #onStandbyAbort(run: LiveRun<S, K>): void {
    this.#disarm(run)
    const slot = run.standby
    switch (slot.state) {
      case 'empty':
        return
      case 'warming':
        if (slot.claimant !== null) return // the claimed launch finishes for its caller
        run.standby = EMPTY
        slot.cancel.abort(new Error('lab fork standby released'))
        return
      case 'ready':
        run.standby = EMPTY
        this.#track(run, slot.fork.dispose())
        return
      default:
        return assertNever(slot)
    }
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
    const started = await untilAborted(run.started, signal)
    if (started.kind === 'unavailable') return started
    if (!this.#live(runId, run)) return RUN_DISPOSED
    // Read after the (possibly long) universe start: a patch swap meanwhile retargets the template.
    const key = this.#engine.keyOf(runId)
    if (key === undefined) return NO_LAB_TARGET
    const slot = run.standby
    let claimed: ClaimedLaunch = NO_CLAIM
    switch (slot.state) {
      case 'empty':
        break
      case 'ready':
        run.standby = EMPTY
        if (
          slot.key.id === key.id &&
          (await this.#readmit(run, slot, signal)).kind === 'admitted'
        ) {
          if (!this.#live(runId, run)) {
            await slot.fork.dispose()
            return RUN_DISPOSED
          }
          const fork = this.#register(run, slot.fork)
          this.#refill(runId, run, started)
          return { kind: 'forked', fork }
        }
        // Launched for a stale template, or no longer isolated: the cold launch below answers a fresh admission.
        this.#track(run, slot.fork.dispose())
        break
      case 'warming':
        if (slot.claimant !== null) break // another caller holds it: launch cold
        if (slot.key.id === key.id) {
          claimed = await this.#claimLaunch(run, slot, signal)
          if (claimed.kind === 'forked') return claimed.outcome
          if (!this.#live(runId, run)) return RUN_DISPOSED
          break
        }
        run.standby = EMPTY
        slot.cancel.abort(new Error('lab fork standby template changed'))
        break
      default:
        return assertNever(slot)
    }
    const launchSignal = AbortSignal.any([signal, run.lifetime.signal])
    const outcome = await this.#launch(runId, started, key, launchSignal).catch(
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

  /** Launch one fork; a failed volume clone (the launch already tore itself down) is a typed refusal, never a throw. */
  async #launch(
    runId: string,
    started: S,
    key: K,
    signal: AbortSignal,
  ): Promise<LabForkLaunchOutcome> {
    try {
      return await this.#engine.launch(runId, started, key, signal)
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
   * Re-admit a just-launched warming standby for its claimant while the slot still holds it, so the claimant's abort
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

  /** Hand the warming standby to this caller; its abort hands the launch back to the slot. */
  #claim(run: LiveRun<S, K>, slot: WarmingSlot<K>, signal: AbortSignal): Promise<LabForkOutcome> {
    return new Promise<LabForkOutcome>((resolve, reject) => {
      if (signal.aborted) return reject(signal.reason as unknown)
      const onAbort = (): void => {
        if (slot.claimant !== claimant) return
        slot.claimant = null
        // Unclaimed again with no live prewarm signal: nothing wants the launch any more.
        if (run.standby === slot && !this.#standbyLive(run)) {
          run.standby = EMPTY
          slot.cancel.abort(new Error('lab fork standby released'))
        }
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

  /** Launch one standby fork when the slot is empty and the prewarm signal is live. */
  #refill(runId: string, run: LiveRun<S, K>, started: S): void {
    if (!this.#live(runId, run) || !this.#standbyLive(run)) return
    if (run.refill.kind === 'disabled' || run.standby.state !== 'empty') return
    const key = this.#engine.keyOf(runId)
    if (key === undefined) return
    const cancel = new AbortController()
    const signal = AbortSignal.any([run.lifetime.signal, cancel.signal])
    const promise = this.#launch(runId, started, key, signal).then(
      outcome => this.#settleStandby(runId, run, started, slot, outcome),
      (error: unknown) => this.#failStandby(run, slot, error),
    )
    const slot: WarmingSlot<K> = { state: 'warming', key, cancel, promise, claimant: null }
    run.standby = slot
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
    const current = run.standby === slot
    if (current) run.standby = EMPTY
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
      run.standby = { state: 'ready', key: slot.key, fork, readmit: outcome.readmit }
      return 'delivered'
    }
    await this.#disposeOrphan(run, fork)
    return 'dropped'
  }

  #failStandby(run: LiveRun<S, K>, slot: WarmingSlot<K>, error: unknown): StandbySettled {
    if (run.standby === slot) run.standby = EMPTY
    const { claimant } = slot
    slot.claimant = null
    if (claimant !== null) claimant.reject(error)
    // A cancelled (released / stale / disposed) launch tore itself down: that abort is not an engine failure.
    if (slot.cancel.signal.aborted || run.lifetime.signal.aborted) return 'dropped'
    run.refill = { kind: 'disabled', cause: { kind: 'failed', error } }
    return 'dropped'
  }

  /** A standby fork nobody claimed and the slot no longer wants: tear it down, recording any failure. */
  async #disposeOrphan(run: LiveRun<S, K>, fork: LabForkUniverse): Promise<void> {
    await fork.dispose().catch((error: unknown) => void run.failures.push(error))
  }

  async #teardown(runId: string, run: LiveRun<S, K>): Promise<void> {
    const { label } = this.#engine
    run.lifetime.abort(new Error(`${label} run ${runId} disposed`))
    this.#disarm(run)
    await Promise.allSettled([run.started])
    // Settling launches may track more teardown: wait until nothing is in flight.
    while (run.inflight.size > 0) await Promise.allSettled([...run.inflight])
    const idle = run.standby.state === 'ready' ? [run.standby.fork] : []
    run.standby = EMPTY
    const settled = await Promise.allSettled(
      [...idle, ...run.forks.values()].map(fork => fork.dispose()),
    )
    run.forks.clear()
    const failures = [...run.failures, ...rejectionsOf(settled)]
    const started = await run.started.then(
      s => (s.kind === 'unavailable' ? null : s),
      () => null,
    )
    await this.#engine
      .dropStarted(runId, started)
      .catch((error: unknown) => void failures.push(error))
    throwAll(failures, `${label} teardown of run ${runId} failed`)
  }
}
