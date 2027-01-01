/**
 * The one launch queue of a lab fork pool (`layer: runtime`, sandbox-lab only): every fork boot of every run is the
 * queue's, never a caller's, and each finished boot goes to the oldest checkout waiting for its template.
 *
 *   - Pass ({@link LabForkLaunchQueue.pump}): hand booted forks to the waiting checkouts, end the stock nobody wants,
 *     boot for the checkouts still uncovered (oldest first), then boot stock up to each armed run's depth. A pass runs
 *     on every event that changes one of these: an arrival, a claim, a boot, a caller's abort, a reaped fork, a measured
 *     fork set.
 *   - Grade: a checkout is served, booted for and stocked at the entropy grade its need is served at now
 *     ({@link ForkPoolEngine.gradeOf}). Each grade has its own stock, arrivals and boot times: a VM clone never answers a
 *     checkout that needs an independent boot, nor does a clone's speed size the stock of full boots. A cold boot in place
 *     of one failed clone takes that clone's place, or its checkout would wait, and boot, until a clone comes up.
 *   - Pacing: boots in flight never exceed what the host's CPUs carry, and each one is charged against its available
 *     memory (`resolveLabForkStandbyDepth`). A checkout that does not fit waits for the boots and teardowns in flight.
 *     With none left to wait for it boots alone: its host may stay short for as long as the forks in use live, and their
 *     holders may be the ones waiting.
 *   - Stock failures: a fork or boot from before a checkout asked says nothing about its own; the checkout stays queued.
 *     One launched since answers the oldest checkout waiting for it.
 *   - Caller abort: ends the wait only; its boot stays in the stock of an armed run. A fork it was being handed is torn
 *     down: once a hand-over started, no other checkout gets that fork.
 */
import { channel } from 'node:diagnostics_channel'
import { assertNever } from '../../../shared/run-status.ts'
import type { ForkNeed } from '../../core/ports/fork-entropy.ts'
import type { ForkServedFrom } from '../../core/ports/target-forkability.ts'
import type { LabForkStandbySizing } from '../../run-safety-budgets.ts'
import { inRunContracts } from './lab-fork-contracts.ts'
import { errDetail, hold } from './lab-fork-lifetime.ts'
import type { ForkEntropyGrade } from './lab-fork-memory.ts'
import type {
  BootedFork,
  BootFault,
  ForkHandOver,
  ForkLease,
  ForkPoolEngine,
  ForkTemplateKey,
  ForkWaiter,
  PooledUniverse,
  PoolForkOutcome,
  PoolLaunchOutcome,
  ReadyRun,
  RunLife,
  StartedUniverse,
  SupplyFork,
} from './lab-fork-pool-types.ts'
import { LabVolumeCloneError } from './lab-fork-volume-clone.ts'

const OPEN = { kind: 'open' } as const
const UNARMED = { kind: 'unarmed' } as const
const CLONE_FAILED = { kind: 'unavailable', reason: 'fork_volume_clone_failed' } as const

/** One message per checkout served by a fork launched before it asked: `{ runId, forkId }`. */
const stockHit = channel('lab.fork.stock_hit')
/** One message per boot, with the boots now charged against the host's memory: `{ runId, launching }`. */
const inflightCharged = channel('lab.fork.inflight_charged')

/** What the queue asks of the pool that owns the runs and their leases. */
export interface LaunchQueueOwner<
  S extends StartedUniverse,
  K extends ForkTemplateKey,
  F extends PooledUniverse,
> {
  /** Whether the run is still in use under `life`. */
  holds(runId: string, life: RunLife): boolean
  /** The checks before a delivery; `delivered` made the fork its caller's. */
  handOver(
    runId: string,
    run: ReadyRun<S, K, F>,
    id: number,
    fork: BootedFork<K, F>,
    servedFrom: ForkServedFrom,
    signal: AbortSignal,
  ): Promise<ForkHandOver<F>>
  /** Close a fork nobody holds; never rejects. */
  discard(runId: string, run: ReadyRun<S, K, F>, lease: ForkLease<F>): Promise<void>
}

type BootOutcome<F extends PooledUniverse> =
  | PoolLaunchOutcome<F>
  | Extract<BootFault, { kind: 'failed' }>

/** One error as it is, several as an `AggregateError`. */
export const asThrown = (errors: readonly unknown[], message: string): unknown =>
  errors.length === 1 ? errors[0] : new AggregateError(errors, message)

type AnyRun = Pick<ReadyRun<StartedUniverse, ForkTemplateKey, PooledUniverse>, 'arm'>

/** Whether a prewarm keeps the run's stock now. */
export const standbyLive = (run: AnyRun): boolean =>
  run.arm.kind === 'armed' && !run.arm.signal.aborted

/** How many of the run's forks are in one of `kinds`. */
export function forksIn<K extends ForkTemplateKey, F extends PooledUniverse>(
  run: { readonly supply: ReadonlyMap<number, SupplyFork<K, F>> },
  ...kinds: readonly SupplyFork<K, F>['kind'][]
): number {
  return [...run.supply.values()].filter(fork => kinds.includes(fork.kind)).length
}

const FRESH_STATE = { kind: 'fresh_state' } as const
/** What an armed run keeps in stock. An independent boot is launched when a round asks for one. */
const STOCKED_NEEDS = [FRESH_STATE] as const satisfies readonly ForkNeed[]

type GradedBoot<K extends ForkTemplateKey> = Pick<
  Extract<SupplyFork<K, PooledUniverse>, { kind: 'launching' }>,
  'kind' | 'key' | 'grade'
>

/** One boot by its launch number, and when it started. */
type SettledBoot<K extends ForkTemplateKey> = Omit<GradedBoot<K>, 'kind'> & {
  readonly id: number
  readonly startedAt: number
}

/** {@link forksIn}, of one grade. */
function gradedIn<K extends ForkTemplateKey, F extends PooledUniverse>(
  run: { readonly supply: ReadonlyMap<number, SupplyFork<K, F>> },
  grade: ForkEntropyGrade,
  ...kinds: readonly SupplyFork<K, F>['kind'][]
): number {
  return [...run.supply.values()].filter(f => kinds.includes(f.kind) && f.grade === grade).length
}

/** The p90 (nearest rank) of the finished boots `bootMs`; absent while none finished. */
function slowBootMsOf(bootMs: readonly number[]): number | undefined {
  const sorted = bootMs.toSorted((a, b) => a - b)
  return sorted[Math.ceil(sorted.length * 0.9) - 1]
}

const stockOf = <K extends ForkTemplateKey, F extends PooledUniverse>(
  run: { readonly supply: ReadonlyMap<number, SupplyFork<K, F>> },
  grade: ForkEntropyGrade,
): number => gradedIn(run, grade, 'ready', 'launching')

function disarm(run: AnyRun): void {
  if (run.arm.kind === 'armed') run.arm.disarm()
  run.arm = UNARMED
}

export class LabForkLaunchQueue<
  S extends StartedUniverse,
  K extends ForkTemplateKey,
  F extends PooledUniverse,
> {
  readonly #engine: ForkPoolEngine<S, K, F>
  readonly #owner: LaunchQueueOwner<S, K, F>
  readonly #runs = new Map<string, ReadyRun<S, K, F>>()
  /** Numbers every launch and every checkout, in one order. */
  #sequence = 0
  #pass: 'idle' | 'running' | 'again' = 'idle'

  constructor(engine: ForkPoolEngine<S, K, F>, owner: LaunchQueueOwner<S, K, F>) {
    this.#engine = engine
    this.#owner = owner
  }

  // ---- Runs ----

  open(runId: string, run: ReadyRun<S, K, F>): void {
    this.#runs.set(runId, run)
  }

  /** Keep the run's stock while `signal` is unaborted; replaces an earlier arm. */
  arm(run: ReadyRun<S, K, F>, signal: AbortSignal): void {
    disarm(run)
    const onAbort = (): void => this.release(run)
    signal.addEventListener('abort', onAbort, { once: true })
    run.arm = { kind: 'armed', signal, disarm: () => signal.removeEventListener('abort', onAbort) }
    run.gate = OPEN
    this.pump()
  }

  /** Keep no stock any more; what a waiting checkout is owed still boots. */
  release(run: ReadyRun<S, K, F>): void {
    disarm(run)
    this.pump()
  }

  /** The run's lifetime ended: answer everyone who waits on it. Its boots end with the lifetime. */
  end(run: ReadyRun<S, K, F>): void {
    disarm(run)
    for (const waiter of run.waiters.splice(0)) waiter.reject(run.life.lifetime.signal.reason)
    run.changed.resolve()
  }

  /** Nothing of the run boots any more. */
  forget(runId: string): void {
    this.#runs.delete(runId)
    this.pump()
  }

  // ---- Callers ----

  /** One fork on `key`'s template, in arrival order; rejects with the caller's abort or the run's end. */
  async take(
    runId: string,
    run: ReadyRun<S, K, F>,
    key: K,
    need: ForkNeed,
    signal: AbortSignal,
  ): Promise<PoolForkOutcome<F>> {
    signal.throwIfAborted()
    const { promise, resolve, reject } = Promise.withResolvers<PoolForkOutcome<F>>()
    const askedAt = ++this.#sequence
    const bootedStock = new Set(
      [...run.supply].flatMap(([id, f]) =>
        f.kind === 'ready' || f.kind === 'checking' ? [id] : [],
      ),
    )
    const waiter: ForkWaiter<K, F> = {
      ...{ askedAt, bootedStock, key, need, signal, failed: [] },
      ...{ resolve, reject },
    }
    // A checkout in its hand-over is not queued: the checks it waits for end on the same signal.
    const onAbort = (): void => {
      const at = run.waiters.indexOf(waiter)
      if (at < 0) return
      run.waiters.splice(at, 1)
      reject(signal.reason)
      this.pump()
    }
    signal.addEventListener('abort', onAbort, { once: true })
    const grade = this.#engine.gradeOf(runId, run.started, key, need)
    run.arrivals.push({ at: this.#engine.now(), grade })
    run.waiters.push(waiter)
    run.gate = OPEN
    this.pump()
    try {
      return await promise
    } finally {
      signal.removeEventListener('abort', onAbort)
    }
  }

  // ---- The pass ----

  /** One pass over every run; one asked for during a pass runs right after it. */
  pump(): void {
    if (this.#pass !== 'idle') {
      this.#pass = 'again'
      return
    }
    try {
      do {
        this.#pass = 'running'
        this.#runPass()
      } while (this.#passAgain())
    } finally {
      this.#pass = 'idle'
    }
  }

  #passAgain(): boolean {
    return this.#pass === 'again'
  }

  #runPass(): void {
    const live = [...this.#runs].filter(([runId, run]) => this.#owner.holds(runId, run.life))
    for (const [runId, run] of live) {
      this.#serve(runId, run)
      this.#tidy(runId, run)
    }
    if (this.#bootDemand(live)) for (const [runId, run] of live) this.#bootStock(runId, run)
    for (const [, run] of live) {
      run.changed.resolve()
      run.changed = Promise.withResolvers()
    }
  }

  /** Start the hand-over of each booted fork to the oldest checkout waiting for its template. */
  #serve(runId: string, run: ReadyRun<S, K, F>): void {
    for (const waiter of [...run.waiters]) {
      for (const [id, fork] of run.supply) {
        if (fork.kind !== 'ready' || !this.#covers(runId, run, waiter, fork)) continue
        run.waiters.splice(run.waiters.indexOf(waiter), 1)
        const checking = { ...fork, kind: 'checking' } as const
        run.supply.set(id, checking)
        hold(run.work, this.#deliver(runId, run, waiter, id, checking))
        break
      }
    }
  }

  /** End each unclaimed fork and boot that neither a waiting checkout nor an armed stock is owed. */
  #tidy(runId: string, run: ReadyRun<S, K, F>): void {
    const current = this.#engine.keyOf(runId)
    const owed = [...run.waiters]
    for (const [id, fork] of [...run.supply]) {
      if (fork.kind !== 'ready' && fork.kind !== 'launching') continue
      const at = owed.findIndex(waiter => this.#covers(runId, run, waiter, fork))
      if (at >= 0) {
        owed.splice(at, 1)
        continue
      }
      // A target that is only away for a moment keeps its stock.
      const stale = current !== undefined && current.id !== fork.key.id
      if (standbyLive(run) && !stale) continue
      if (fork.kind !== 'launching') {
        void this.#owner.discard(runId, run, fork.lease)
        continue
      }
      run.supply.delete(id)
      const why = stale ? 'template changed' : 'released'
      fork.cancel.abort(new Error(`${this.#engine.label} standby ${why}`))
    }
  }

  /** Boot for every uncovered checkout, oldest first; `false` when the host holds one back. */
  #bootDemand(live: readonly (readonly [string, ReadyRun<S, K, F>])[]): boolean {
    for (;;) {
      const [next] = live
        .flatMap(([runId, run]) => {
          const waiter = this.#uncovered(runId, run)
          return waiter === undefined ? [] : [{ runId, run, waiter }]
        })
        .sort((a, b) => a.waiter.askedAt - b.waiter.askedAt)
      if (next === undefined) return true
      const { runId, run, waiter } = next
      const grade = this.#engine.gradeOf(runId, run.started, waiter.key, waiter.need)
      const sizing = this.#sizing(runId, run, waiter.key, grade)
      const launching = this.#hostForks('launching')
      if (launching >= sizing.maxConcurrentBoots) return false
      // Memory on its way back is waited for.
      if (!sizing.bootFits && this.#hostForks('reaping') + launching > 0) return false
      this.#boot(runId, run, waiter.key, grade)
    }
  }

  /** Boot stock up to the armed run's depth; its first fork boots on a short host too, once nothing else does. */
  #bootStock(runId: string, run: ReadyRun<S, K, F>): void {
    if (!standbyLive(run)) return
    const key = this.#engine.keyOf(runId)
    if (key === undefined) return
    const grades = new Set(
      STOCKED_NEEDS.map(need => this.#engine.gradeOf(runId, run.started, key, need)),
    )
    for (const grade of grades) this.#bootStockOf(runId, run, key, grade)
  }

  #bootStockOf(runId: string, run: ReadyRun<S, K, F>, key: K, grade: ForkEntropyGrade): void {
    while (run.gate.kind === 'open') {
      const sizing = this.#sizing(runId, run, key, grade)
      const stocked = stockOf(run, grade)
      const launching = this.#hostForks('launching')
      if (stocked >= sizing.depth || launching >= sizing.maxConcurrentBoots) return
      const alone = stocked + launching + this.#hostForks('reaping') === 0
      if (!sizing.bootFits && !alone) return
      this.#boot(runId, run, key, grade)
    }
  }

  #hostForks(kind: 'launching' | 'reaping'): number {
    let forks = 0
    for (const run of this.#runs.values()) forks += forksIn(run, kind)
    return forks
  }

  #sizing(
    runId: string,
    run: ReadyRun<S, K, F>,
    key: K,
    grade: ForkEntropyGrade,
  ): LabForkStandbySizing {
    const now = this.#engine.now()
    const { finishedBootMs } = run
    // Kept past the p90 window: a slow boot may widen it. A grade with no finished boot has no window to outlive yet.
    const maxBootMs = Math.max(0, ...[...finishedBootMs.values()].flat())
    run.arrivals = run.arrivals.filter(
      arrival => !finishedBootMs.has(arrival.grade) || arrival.at > now - maxBootMs,
    )
    const slowBootMs = slowBootMsOf(finishedBootMs.get(grade) ?? [])
    const arrived =
      slowBootMs === undefined
        ? 0
        : run.arrivals.filter(a => a.grade === grade && a.at > now - slowBootMs).length
    const waiting = run.waiters.filter(
      waiter => this.#engine.gradeOf(runId, run.started, waiter.key, waiter.need) === grade,
    )
    return this.#engine.sizing(runId, run.started, key, grade, {
      armed: standbyLive(run),
      waiting: waiting.length,
      arrivalsInSlowBootWindow: arrived,
      stocked: stockOf(run, grade),
      launching: this.#hostForks('launching'),
    })
  }

  /** Whether `fork` serves `waiter` once it has booted, at the grade the run serves its need at now. */
  #covers(
    runId: string,
    run: ReadyRun<S, K, F>,
    waiter: ForkWaiter<K, F>,
    fork: BootedFork<K, F> | GradedBoot<K>,
  ): boolean {
    if (fork.key.id !== waiter.key.id) return false
    const wanted = this.#engine.gradeOf(runId, run.started, waiter.key, waiter.need)
    if (fork.grade === wanted) return true
    // Clones asked for before the run lost its template still serve whoever needs fresh state alone.
    return fork.grade === 'template_clone' && waiter.need.kind === 'fresh_state'
  }

  /** The oldest waiting checkout that no boot in flight will serve. */
  #uncovered(runId: string, run: ReadyRun<S, K, F>): ForkWaiter<K, F> | undefined {
    const booting = [...run.supply.values()].filter(fork => fork.kind === 'launching')
    return run.waiters.find(waiter => {
      const at = booting.findIndex(fork => this.#covers(runId, run, waiter, fork))
      if (at >= 0) booting.splice(at, 1)
      return at < 0
    })
  }

  // ---- Boots ----

  #boot(runId: string, run: ReadyRun<S, K, F>, key: K, grade: ForkEntropyGrade): void {
    const id = ++this.#sequence
    const cancel = new AbortController()
    run.supply.set(id, { kind: 'launching', key, grade, cancel })
    inflightCharged.publish({ runId, launching: this.#hostForks('launching') })
    const signal = AbortSignal.any([run.life.lifetime.signal, cancel.signal])
    const startedAt = this.#engine.now()
    // Another run's caller may have woken this pass: the boot belongs to `run`.
    const settled = inRunContracts(run.life.contracts, () =>
      this.#launch(runId, run, key, grade, signal).then(outcome =>
        this.#settle(runId, run, { id, key, grade, startedAt }, outcome),
      ),
    )
    hold(run.work, settled)
  }

  /** Launch one fork; a failed volume clone (already torn down) is a typed refusal. */
  async #launch(
    runId: string,
    run: ReadyRun<S, K, F>,
    key: K,
    grade: ForkEntropyGrade,
    signal: AbortSignal,
  ): Promise<BootOutcome<F>> {
    try {
      return await this.#engine.launch(runId, run.started, key, grade, signal)
    } catch (error) {
      if (!(error instanceof LabVolumeCloneError)) return { kind: 'failed', error }
      console.warn(`[lab] ${this.#engine.label} of run ${runId} refused: ${error.message}`)
      return CLONE_FAILED
    }
  }

  #settle(
    runId: string,
    run: ReadyRun<S, K, F>,
    boot: SettledBoot<K>,
    outcome: BootOutcome<F>,
  ): void {
    const { id, key } = boot
    // A cancelled boot, or one of an ending run, says nothing about the engine; a failed one tore itself down.
    const wanted = run.supply.delete(id) && this.#owner.holds(runId, run.life)
    if (outcome.kind === 'launched') {
      const { lease } = outcome
      const booted = lease.universe.entropy.kind
      // The run may have stopped cloning during this boot: then what came is all it stocks.
      const cloning = this.#engine.gradeOf(runId, run.started, key, FRESH_STATE) === boot.grade
      run.supply.set(id, { kind: 'ready', key, grade: cloning ? boot.grade : booted, lease })
      if (wanted) {
        const bootMs = Math.max(0, this.#engine.now() - boot.startedAt)
        // A clone boot that fell back also paid for the failed clone: it is no measure of either grade.
        if (booted === boot.grade)
          run.finishedBootMs.set(booted, [...(run.finishedBootMs.get(booted) ?? []), bootMs])
        run.gate = OPEN
      } else void this.#owner.discard(runId, run, lease)
    } else if (wanted) this.#bootFailed(runId, run, boot, outcome)
    this.pump()
  }

  #bootFailed(
    runId: string,
    run: ReadyRun<S, K, F>,
    boot: SettledBoot<K>,
    fault: Exclude<BootOutcome<F>, { kind: 'launched' }>,
  ): void {
    run.gate = { kind: 'paused', cause: fault }
    const { id } = boot
    const failed = { kind: 'launching', ...boot } as const
    const at = run.waiters.findIndex(waiter => this.#covers(runId, run, waiter, failed))
    const waiter = run.waiters[at]
    if (waiter === undefined) return
    if (id < waiter.askedAt) {
      if (fault.kind === 'failed') waiter.failed.push(fault.error)
      return
    }
    run.waiters.splice(at, 1)
    switch (fault.kind) {
      case 'failed': {
        const errors = [...waiter.failed, fault.error]
        const message = `${this.#engine.label}: standby launch and its cold retry both failed`
        return waiter.reject(asThrown(errors, `${message}: ${errors.map(errDetail).join('; ')}`))
      }
      case 'unavailable':
        // Its own boot launched nothing: the failure thrown while it waited stays the cause.
        return waiter.failed.length > 0 ? waiter.reject(waiter.failed[0]) : waiter.resolve(fault)
      default:
        return assertNever(fault)
    }
  }

  // ---- Deliveries ----

  async #deliver(
    runId: string,
    run: ReadyRun<S, K, F>,
    waiter: ForkWaiter<K, F>,
    id: number,
    fork: BootedFork<K, F>,
  ): Promise<void> {
    const { signal } = waiter
    const { lease } = fork
    const fromStock = id < waiter.askedAt
    let handed: ForkHandOver<F>
    try {
      handed = await this.#owner.handOver(runId, run, id, fork, servedFromOf(waiter, id), signal)
    } catch (error) {
      await this.#owner.discard(runId, run, lease)
      return waiter.reject(error)
    }
    if (handed.kind === 'delivered') {
      run.delivered += 1
      if (fromStock) stockHit.publish({ runId, forkId: lease.universe.forkId })
      this.pump()
      return waiter.resolve({ kind: 'forked', fork: handed.fork })
    }
    const discarded = this.#owner.discard(runId, run, lease)
    if (fromStock && !signal.aborted && this.#owner.holds(runId, run.life)) {
      const after = run.waiters.findIndex(other => other.askedAt > waiter.askedAt)
      run.waiters.splice(after < 0 ? run.waiters.length : after, 0, waiter)
      return this.pump()
    }
    await discarded
    switch (handed.kind) {
      case 'refused':
        return waiter.resolve(handed.refusal)
      case 'dead': {
        const { container, detail } = handed
        const { label } = this.#engine
        return waiter.reject(
          new Error(`${label}: ${container} died before its hand-over: ${detail}`),
        )
      }
      default:
        return assertNever(handed)
    }
  }
}

/** What launch `id` is to the checkout it is handed to. */
function servedFromOf(
  {
    askedAt,
    bootedStock,
  }: Pick<ForkWaiter<ForkTemplateKey, PooledUniverse>, 'askedAt' | 'bootedStock'>,
  id: number,
): ForkServedFrom {
  if (bootedStock.has(id)) return 'ready_standby'
  return id < askedAt ? 'booting_standby' : 'cold_launch'
}
