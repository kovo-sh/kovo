/**
 * The one launch queue of a lab fork pool (`layer: runtime`, sandbox-lab only): every fork boot of every run is the
 * queue's, never a caller's, and each finished boot goes to the oldest checkout waiting for its template.
 *
 *   - Pass ({@link LabForkLaunchQueue.pump}): hand booted forks to the waiting checkouts, end the stock nobody wants,
 *     boot for the checkouts still uncovered (oldest first), then boot stock up to each armed run's depth. A pass runs
 *     on every event that changes one of these: an arrival, a claim, a boot, a caller's abort, a reaped fork, a measured
 *     fork set.
 *   - Pacing: boots in flight never exceed what the host's CPUs carry, and each one is charged against its available
 *     memory (`resolveLabForkStandbyDepth`). A checkout that does not fit first reclaims one idle explore fork, then
 *     waits for the boots and teardowns in flight. With none left to wait for it boots alone: its host may stay short
 *     for as long as the forks in use live, and their holders may be the ones waiting.
 *   - Stock failures: a fork or boot from before a checkout asked says nothing about its own; the checkout stays queued.
 *     One launched since answers the oldest checkout waiting for it.
 *   - Caller abort: ends the wait only. Its boot, or the fork it was being handed, stays in the stock of an armed run.
 */
import { channel } from 'node:diagnostics_channel'
import { assertNever } from '../../../shared/run-status.ts'
import type { ForkServedFrom } from '../../core/ports/target-forkability.ts'
import type { LabForkStandbySizing } from '../../run-safety-budgets.ts'
import { inRunContracts } from './lab-fork-contracts.ts'
import { hold } from './lab-fork-lifetime.ts'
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
/** One message per idle explore fork its caller let go of for a waiting checkout: `{ runId, forkId }`. */
const idleReclaimed = channel('lab.fork.idle_reclaimed')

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
      ...{ askedAt, bootedStock, key, signal, failed: [] },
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
    run.arrivals.push(this.#engine.now())
    run.waiters.push(waiter)
    run.gate = OPEN
    this.pump()
    try {
      return await promise
    } finally {
      signal.removeEventListener('abort', onAbort)
    }
  }

  /** {@link PooledFork.markReclaimable} of the run's fork `id`. */
  offer(run: ReadyRun<S, K, F>, id: number, evict: () => boolean): () => void {
    const fork = run.supply.get(id)
    if (fork?.kind !== 'active' && fork?.kind !== 'idle_explore') return () => {} // being torn down
    const { key, lease } = fork
    const offered = { kind: 'idle_explore', key, lease, evict } as const
    run.supply.set(id, offered)
    this.pump()
    return () => {
      if (run.supply.get(id) === offered) run.supply.set(id, { kind: 'active', key, lease })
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
        if (fork.kind !== 'ready' || fork.key.id !== waiter.key.id) continue
        run.waiters.splice(run.waiters.indexOf(waiter), 1)
        const checking = { kind: 'checking', key: fork.key, lease: fork.lease } as const
        run.supply.set(id, checking)
        hold(run.work, this.#deliver(runId, run, waiter, id, checking))
        break
      }
    }
  }

  /** End each unclaimed fork and boot that neither a waiting checkout nor an armed stock is owed. */
  #tidy(runId: string, run: ReadyRun<S, K, F>): void {
    const current = this.#engine.keyOf(runId)
    const owed = run.waiters.map(waiter => waiter.key.id)
    for (const [id, fork] of [...run.supply]) {
      if (fork.kind !== 'ready' && fork.kind !== 'launching') continue
      const at = owed.indexOf(fork.key.id)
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
          const waiter = uncovered(run)
          return waiter === undefined ? [] : [{ runId, run, waiter }]
        })
        .sort((a, b) => a.waiter.askedAt - b.waiter.askedAt)
      if (next === undefined) return true
      const { runId, run, waiter } = next
      const sizing = this.#sizing(runId, run, waiter.key)
      const launching = this.#hostForks('launching')
      if (launching >= sizing.maxConcurrentBoots) return false
      if (!sizing.bootFits) {
        // Memory on its way back is waited for; only then is the next idle fork taken.
        if (this.#hostForks('reaping') > 0 || this.#reclaimIdle()) return false
        if (launching > 0) return false
      }
      this.#boot(runId, run, waiter.key)
    }
  }

  /** Boot stock up to the armed run's depth; its first fork boots on a short host too, once nothing else does. */
  #bootStock(runId: string, run: ReadyRun<S, K, F>): void {
    if (!standbyLive(run)) return
    const key = this.#engine.keyOf(runId)
    if (key === undefined) return
    while (run.gate.kind === 'open') {
      const sizing = this.#sizing(runId, run, key)
      const stocked = forksIn(run, 'ready', 'launching')
      const launching = this.#hostForks('launching')
      if (stocked >= sizing.depth || launching >= sizing.maxConcurrentBoots) return
      const alone = stocked + launching + this.#hostForks('reaping') === 0
      if (!sizing.bootFits && !alone) return
      this.#boot(runId, run, key)
    }
  }

  #hostForks(kind: 'launching' | 'reaping'): number {
    let forks = 0
    for (const run of this.#runs.values()) forks += forksIn(run, kind)
    return forks
  }

  #sizing(runId: string, run: ReadyRun<S, K, F>, key: K): LabForkStandbySizing {
    if (run.boot.kind === 'measured') {
      const since = this.#engine.now() - run.boot.fastestMs
      run.arrivals = run.arrivals.filter(at => at > since)
    }
    return this.#engine.sizing(runId, run.started, key, {
      armed: standbyLive(run),
      waiting: run.waiters.length,
      activeNonIdle: forksIn(run, 'checking', 'active'),
      arrivalsInFastestBootWindow: run.boot.kind === 'measured' ? run.arrivals.length : 0,
      stocked: forksIn(run, 'ready', 'launching'),
      launching: this.#hostForks('launching'),
    })
  }

  /** Take back the oldest idle explore fork whose caller lets go of it; its memory is back once it is reaped. */
  #reclaimIdle(): boolean {
    for (const [runId, run] of this.#runs) {
      for (const [id, fork] of run.supply) {
        if (fork.kind !== 'idle_explore') continue
        const { key, lease } = fork
        run.supply.set(id, { kind: 'active', key, lease }) // the offer is spent, whatever its caller answers
        if (!fork.evict()) continue
        idleReclaimed.publish({ runId, forkId: lease.universe.forkId })
        void this.#owner.discard(runId, run, lease)
        return true
      }
    }
    return false
  }

  // ---- Boots ----

  #boot(runId: string, run: ReadyRun<S, K, F>, key: K): void {
    const id = ++this.#sequence
    const cancel = new AbortController()
    run.supply.set(id, { kind: 'launching', key, cancel })
    inflightCharged.publish({ runId, launching: this.#hostForks('launching') })
    const signal = AbortSignal.any([run.life.lifetime.signal, cancel.signal])
    const startedAt = this.#engine.now()
    // Another run's caller may have woken this pass: the boot belongs to `run`.
    const settled = inRunContracts(run.life.contracts, () =>
      this.#launch(runId, run, key, signal).then(outcome =>
        this.#settle(runId, run, { id, key, startedAt }, outcome),
      ),
    )
    hold(run.work, settled)
  }

  /** Launch one fork; a failed volume clone (already torn down) is a typed refusal. */
  async #launch(
    runId: string,
    run: ReadyRun<S, K, F>,
    key: K,
    signal: AbortSignal,
  ): Promise<BootOutcome<F>> {
    try {
      return await this.#engine.launch(runId, run.started, key, signal)
    } catch (error) {
      if (!(error instanceof LabVolumeCloneError)) return { kind: 'failed', error }
      console.warn(`[lab] ${this.#engine.label} of run ${runId} refused: ${error.message}`)
      return CLONE_FAILED
    }
  }

  #settle(
    runId: string,
    run: ReadyRun<S, K, F>,
    boot: { readonly id: number; readonly key: K; readonly startedAt: number },
    outcome: BootOutcome<F>,
  ): void {
    const { id, key } = boot
    // A cancelled boot, or one of an ending run, says nothing about the engine; a failed one tore itself down.
    const wanted = run.supply.delete(id) && this.#owner.holds(runId, run.life)
    if (outcome.kind === 'launched') {
      const { lease } = outcome
      run.supply.set(id, { kind: 'ready', key, lease })
      if (wanted) {
        const bootMs = this.#engine.now() - boot.startedAt
        const fastestMs =
          run.boot.kind === 'measured' ? Math.min(run.boot.fastestMs, bootMs) : bootMs
        run.boot = { kind: 'measured', fastestMs }
        run.gate = OPEN
      } else void this.#owner.discard(runId, run, lease)
    } else if (wanted) this.#bootFailed(run, id, key, outcome)
    this.pump()
  }

  #bootFailed(
    run: ReadyRun<S, K, F>,
    id: number,
    key: K,
    fault: Exclude<BootOutcome<F>, { kind: 'launched' }>,
  ): void {
    run.gate = { kind: 'paused', cause: fault }
    const at = run.waiters.findIndex(waiter => waiter.key.id === key.id)
    const waiter = run.waiters[at]
    if (waiter === undefined) return
    if (id < waiter.askedAt) {
      if (fault.kind === 'failed') waiter.failed.push(fault.error)
      return
    }
    run.waiters.splice(at, 1)
    switch (fault.kind) {
      case 'failed': {
        const message = `${this.#engine.label}: standby launch and its cold retry both failed`
        return waiter.reject(asThrown([...waiter.failed, fault.error], message))
      }
      case 'unavailable':
        // Its own boot launched nothing: the failure thrown while it waited stays the cause.
        return waiter.failed.length > 0
          ? waiter.reject(waiter.failed[0])
          : waiter.resolve({ kind: 'unavailable', reason: fault.reason })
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
      if (signal.aborted && this.#owner.holds(runId, run.life)) {
        run.supply.set(id, { kind: 'ready', key: fork.key, lease })
        this.pump()
      } else await this.#owner.discard(runId, run, lease)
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

/** The oldest waiting checkout that no boot in flight on its template will serve. */
function uncovered<K extends ForkTemplateKey, F extends PooledUniverse>(
  run: Pick<ReadyRun<StartedUniverse, K, F>, 'supply' | 'waiters'>,
): ForkWaiter<K, F> | undefined {
  const booting = [...run.supply.values()].flatMap(f => (f.kind === 'launching' ? [f.key.id] : []))
  return run.waiters.find(waiter => {
    const at = booting.indexOf(waiter.key.id)
    if (at >= 0) booting.splice(at, 1)
    return at < 0
  })
}
