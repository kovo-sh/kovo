/**
 * Microtask custody + the ONE deadline of a proof-script round (`layer: verify`).
 *
 * Every proof realm is created `microtaskMode: 'afterEvaluate'` (`PROVE_SANDBOX_CONTEXT_OPTIONS`): it owns its own
 * microtask queue, so a script continuation (`await kovo.http(..); while (re.exec(body)) {}`, `for (;;) await 0`) never
 * runs on the host queue. The host drives that queue only through {@link scheduleRealmDrain}: one coalesced macrotask
 * turn per host settlement, evaluated under the V8 watchdog with the round's remaining budget. A drain terminated at
 * the deadline (V8 empties the realm queue) expires the {@link ProveRoundClock}, so the round ends as
 * `sandbox_timeout` while the host event loop keeps turning.
 *
 * Time a round spends queued behind a foreign exclusive origin quiesce hold pauses its clock
 * ({@link ProveRoundClock.holdForQueueWait}); the credit per armed phase is bounded by the barrier's own registered
 * wait ceiling (`ORIGIN_QUIESCE_WAIT_MAX_MS`), so a round never times out on wait it did not spend running. A fork
 * universe checkout booting its container pauses it the same way ({@link ProveRoundClock.holdForForkWait}), credited
 * from its own bucket (`LAB_COLD_BOOT_DISCOVERY_MAX_MS`), and so does a hop on the wire to the target
 * ({@link ProveRoundClock.holdForHttpWait}, `ORIGIN_QUIESCE_HOLD_MAX_MS`): `timeoutMs` bounds the script, not the target.
 * The host's own DB-snapshot and target-log reads pause it too ({@link ProveRoundClock.holdForDbSnapshot}, same ceiling):
 * instrumentation the host adds around a script's write is never script time.
 *
 * The watchdog is only safe in a promise-hook-free process: a drain terminated mid promise job skips Node's
 * promise-after hook, and the next callback-scope pop hard-aborts the process ("async hook stack has become
 * corrupted"). The host refuses a round up front ({@link HOST_PROMISE_HOOKS_ACTIVE}) when {@link promiseHooksActive}.
 */
import { AsyncResource, executionAsyncId } from 'node:async_hooks'
import { type Context, createContext, Script } from 'node:vm'
import type { HostRuntime, HostTimer } from '../../core/fx/host-runtime.ts'
import {
  LAB_COLD_BOOT_DISCOVERY_MAX_MS,
  ORIGIN_QUIESCE_HOLD_MAX_MS,
  ORIGIN_QUIESCE_WAIT_MAX_MS,
} from '../../run-safety-budgets.ts'

/** Why an armed phase expired: its deadline passed, or a realm drain was terminated at that deadline. */
export type RoundClockExpiry = 'deadline' | 'realm_microtasks'

/** Where an expired phase's wall clock went: the time credited to each wait kind, and what the budget was charged. */
export interface RoundClockBreakdown {
  readonly forkWaitMs: number
  readonly queueWaitMs: number
  readonly httpWaitMs: number
  readonly dbSnapshotMs: number
  /** Charged time no hold covered: the script's own CPU, sleeps and unheld host work. */
  readonly scriptMs: number
  /** Held time past its bucket's ceiling (charged to the budget too). */
  readonly uncreditedWaitMs: number
}

type OnRoundClockExpired = (cause: RoundClockExpiry, breakdown: RoundClockBreakdown) => void

/** Wait credit of the last overlapping hold of one kind to end (`0` / `0` while other holds of that kind pend). */
export interface QueueWaitCredit {
  readonly creditedMs: number
  /** Held time no bucket could credit (its registered wait ceiling ran out; never added to the deadline). */
  readonly uncreditedMs: number
}

/**
 * Why a phase is paused: `queue` = queued behind a foreign exclusive origin quiesce hold (`ORIGIN_QUIESCE_WAIT_MAX_MS`),
 * `fork` = a fork universe checkout booting its container (`LAB_COLD_BOOT_DISCOVERY_MAX_MS`), `http_wait` = a hop in
 * flight to the target (`ORIGIN_QUIESCE_HOLD_MAX_MS`, summed over the phase), `db_snapshot` = a host DB-snapshot or
 * target-log read (`ORIGIN_QUIESCE_HOLD_MAX_MS`: a bracket's reads all sit inside one origin hold). Each kind has its own
 * credit bucket, so a cold fork boot never spends quiesce credit.
 */
type HoldKind = 'fork' | 'queue' | 'http_wait' | 'db_snapshot'

/** Bucket order is the spill order of an overlapping pause: the fork bucket is credited first. */
const HOLD_CEILING_MS: Readonly<Record<HoldKind, number>> = Object.freeze({
  fork: LAB_COLD_BOOT_DISCOVERY_MAX_MS,
  queue: ORIGIN_QUIESCE_WAIT_MAX_MS,
  http_wait: ORIGIN_QUIESCE_HOLD_MAX_MS,
  db_snapshot: ORIGIN_QUIESCE_HOLD_MAX_MS,
})
const HOLD_KINDS = Object.keys(HOLD_CEILING_MS) as readonly HoldKind[]

interface HoldBucket {
  /** Overlapping holds of this kind in progress. */
  holds: number
  /** Credit this bucket added to the phase deadline (bounded by its ceiling). */
  creditedMs: number
  /** Credit / uncredited time of the current window (since the bucket's holds went `0 -> 1`). */
  windowCreditedMs: number
  windowUncreditedMs: number
}

interface ArmedPhase {
  readonly kind: 'armed'
  /** The deadline with every settled pause segment credited. */
  deadlineAt: number
  /** Start of the open pause segment (meaningful while any bucket holds). */
  segmentAt: number
  readonly buckets: Record<HoldKind, HoldBucket>
  readonly armedAt: number
  /** Held time of the whole phase no bucket could credit. */
  uncreditedMs: number
  timer: HostTimer | undefined
  readonly onExpired: OnRoundClockExpired
}

/**
 * `unarmed`: no host phase ever bounded the realm (a realm built outside a round, e.g. the scope lint's); `armed`: a
 * live phase; `ended`: the last phase's deadline still bounds straggler drains (a past deadline => a 1ms drain).
 */
type ClockState =
  | { readonly kind: 'unarmed' }
  | ArmedPhase
  | { readonly kind: 'ended'; readonly deadlineAt: number }

const NO_CREDIT: QueueWaitCredit = Object.freeze({ creditedMs: 0, uncreditedMs: 0 })

const emptyBucket = (): HoldBucket => ({
  holds: 0,
  creditedMs: 0,
  windowCreditedMs: 0,
  windowUncreditedMs: 0,
})

/** Bounds a round on its run's monotonic clock, so a wall-clock jump never expires (or extends) a live proof. */
export class ProveRoundClock {
  /** The run's timer source: a wait beside the round clock (the drain grace) shares its timebase. */
  readonly runtime: HostRuntime
  #state: ClockState = { kind: 'unarmed' }

  constructor(runtime: HostRuntime) {
    this.runtime = runtime
  }

  /** Start a host phase bounded by `budgetMs`; `onExpired` fires at most once, never after {@link end}. */
  arm(budgetMs: number, onExpired: OnRoundClockExpired): void {
    this.end()
    const armedAt = this.runtime.monotonicNow()
    const phase: ArmedPhase = {
      kind: 'armed',
      deadlineAt: armedAt + budgetMs,
      segmentAt: 0,
      buckets: {
        fork: emptyBucket(),
        queue: emptyBucket(),
        http_wait: emptyBucket(),
        db_snapshot: emptyBucket(),
      },
      armedAt,
      uncreditedMs: 0,
      timer: undefined,
      onExpired,
    }
    this.#state = phase
    this.#reschedule(phase)
  }

  /** End the live phase (timer cleared); later drains stay bounded by its deadline. */
  end(): void {
    const s = this.#state
    if (s.kind !== 'armed') return
    s.timer?.dispose()
    this.#state = { kind: 'ended', deadlineAt: effectiveDeadline(s, this.runtime.monotonicNow()) }
  }

  /**
   * Pause the live phase while the round is queued behind a foreign exclusive hold; the returned release (call once,
   * when the wait ends) credits the paused time to the deadline. Outside a live phase the wait is not credited.
   */
  holdForQueueWait(): () => QueueWaitCredit {
    return this.#hold('queue')
  }

  /**
   * Pause the live phase while a fork universe checkout boots (a cold `S_0` freeze + container start can outlast the
   * whole round budget); same lifecycle as {@link holdForQueueWait}, credited from its own `LAB_COLD_BOOT_DISCOVERY_MAX_MS`
   * bucket. Once released, the round's normal deadline bounds the script again (a post-fork hang still times out).
   */
  holdForForkWait(): () => QueueWaitCredit {
    return this.#hold('fork')
  }

  /**
   * Pause the live phase while a hop is in flight to the target; same lifecycle as {@link holdForQueueWait}, credited
   * from its own `ORIGIN_QUIESCE_HOLD_MAX_MS` bucket. A stalled target spends that bucket, then the phase expires.
   */
  holdForHttpWait(): () => QueueWaitCredit {
    return this.#hold('http_wait')
  }

  /**
   * Pause the live phase while the host reads its own instrumentation (a DB-snapshot bracket read, a target-log read);
   * same lifecycle as {@link holdForQueueWait}, credited from its own `ORIGIN_QUIESCE_HOLD_MAX_MS` bucket.
   */
  holdForDbSnapshot(): () => QueueWaitCredit {
    return this.#hold('db_snapshot')
  }

  /** Watchdog budget of the next realm drain: `undefined` only for a never-armed (`unarmed`) realm. */
  drainTimeoutMs(): number | undefined {
    const s = this.#state
    if (s.kind === 'unarmed') return undefined
    const deadline =
      s.kind === 'armed' ? effectiveDeadline(s, this.runtime.monotonicNow()) : s.deadlineAt
    return Math.max(1, Math.ceil(deadline - this.runtime.monotonicNow()))
  }

  /** A realm drain was terminated at the deadline: the live phase (if any) expires now. */
  expireFromRealm(): void {
    if (this.#state.kind === 'armed') this.#expire(this.#state, 'realm_microtasks')
  }

  #hold(kind: HoldKind): () => QueueWaitCredit {
    const s = this.#state
    if (s.kind !== 'armed') return () => NO_CREDIT
    const now = this.runtime.monotonicNow()
    settleSegment(s, now)
    const bucket = s.buckets[kind]
    if (bucket.holds++ === 0) {
      bucket.windowCreditedMs = 0
      bucket.windowUncreditedMs = 0
    }
    this.#reschedule(s)
    let released = false
    return () => {
      if (released) return NO_CREDIT
      released = true
      if (this.#state !== s) {
        bucket.holds--
        return NO_CREDIT
      }
      settleSegment(s, this.runtime.monotonicNow())
      const last = --bucket.holds === 0
      this.#reschedule(s)
      if (!last) return NO_CREDIT
      // Whole milliseconds: the credit feeds counters (the deadline itself keeps the exact value).
      return {
        creditedMs: Math.round(bucket.windowCreditedMs),
        uncreditedMs: Math.round(bucket.windowUncreditedMs),
      }
    }
  }

  #reschedule(s: ArmedPhase): void {
    s.timer?.dispose()
    const now = this.runtime.monotonicNow()
    // A paused phase cannot expire before its holds' remaining credit runs out: re-check only then.
    const at = s.deadlineAt + headroomMs(s)
    s.timer = this.runtime.schedule(Math.max(0, at - now), () => this.#tick(s), 'ref')
  }

  #tick(s: ArmedPhase): void {
    if (this.#state !== s) return
    if (effectiveDeadline(s, this.runtime.monotonicNow()) > this.runtime.monotonicNow())
      this.#reschedule(s)
    else this.#expire(s, 'deadline')
  }

  #expire(s: ArmedPhase, cause: RoundClockExpiry): void {
    const now = this.runtime.monotonicNow()
    settleSegment(s, now)
    this.end()
    s.onExpired(cause, breakdownOf(s, now))
  }
}

/** Remaining credit of every bucket currently holding the phase (`0` = the phase runs). */
function headroomMs(s: ArmedPhase): number {
  let total = 0
  for (const kind of HOLD_KINDS) {
    const b = s.buckets[kind]
    if (b.holds > 0) total += HOLD_CEILING_MS[kind] - b.creditedMs
  }
  return total
}

/**
 * Close the open pause segment at `now`: its time is credited ONCE, spilled across the holding buckets in
 * {@link HOLD_KINDS} order up to each one's remaining ceiling; the rest is uncredited for every holding bucket.
 */
function settleSegment(s: ArmedPhase, now: number): void {
  let left = Math.max(0, now - s.segmentAt)
  s.segmentAt = now
  if (!HOLD_KINDS.some(k => s.buckets[k].holds > 0)) return
  for (const kind of HOLD_KINDS) {
    const b = s.buckets[kind]
    if (b.holds === 0) continue
    const credit = Math.min(left, HOLD_CEILING_MS[kind] - b.creditedMs)
    b.creditedMs += credit
    b.windowCreditedMs += credit
    s.deadlineAt += credit
    left -= credit
  }
  s.uncreditedMs += left
  for (const kind of HOLD_KINDS)
    if (s.buckets[kind].holds > 0) s.buckets[kind].windowUncreditedMs += left
}

/** The phase's time from its arming to `now` (its open segment already settled), in whole milliseconds. */
function breakdownOf(s: ArmedPhase, now: number): RoundClockBreakdown {
  const credited = HOLD_KINDS.reduce((sum, kind) => sum + s.buckets[kind].creditedMs, 0)
  return {
    forkWaitMs: Math.round(s.buckets.fork.creditedMs),
    queueWaitMs: Math.round(s.buckets.queue.creditedMs),
    httpWaitMs: Math.round(s.buckets.http_wait.creditedMs),
    dbSnapshotMs: Math.round(s.buckets.db_snapshot.creditedMs),
    scriptMs: Math.round(Math.max(0, now - s.armedAt - credited - s.uncreditedMs)),
    uncreditedWaitMs: Math.round(s.uncreditedMs),
  }
}

function effectiveDeadline(s: ArmedPhase, now: number): number {
  return s.deadlineAt + Math.min(Math.max(0, now - s.segmentAt), headroomMs(s))
}

const DRAIN = new Script('', { filename: 'kovo-realm-microtasks.js' })
/** Reads a realm's own `Promise` constructor (evaluate it before any script runs there). */
export const REALM_PROMISE = new Script('Promise', { filename: 'kovo-realm-promise.js' })

interface RealmPump {
  readonly clock: ProveRoundClock
  scheduled: boolean
  /** The realm's checkpoint is running: a job it enqueues runs in this same drain (or is dropped by its termination). */
  draining: boolean
}

const pumps = new WeakMap<Context, RealmPump>()

/** Strict proof realm options: no string / wasm code generation; an own microtask queue the host drains. */
export const PROVE_SANDBOX_CONTEXT_OPTIONS = Object.freeze({
  codeGeneration: Object.freeze({ strings: false, wasm: false }),
  microtaskMode: 'afterEvaluate' as const,
})

/** A fresh proof realm whose own microtask queue `clock` bounds; `drain` = {@link scheduleRealmDrain} of it. */
export function openProveRealm(clock: ProveRoundClock): {
  readonly realm: Context
  readonly drain: () => void
} {
  const realm = createContext(Object.create(null) as object, PROVE_SANDBOX_CONTEXT_OPTIONS)
  pumps.set(realm, { clock, scheduled: false, draining: false })
  return { realm, drain: () => scheduleRealmDrain(realm) }
}

/**
 * The host-side promise of a value a realm evaluation returned. A host subscription to a realm promise is itself a
 * job of the realm's queue, so it is drained right away (bounded by the realm's round clock).
 */
export function settleFromRealm<T>(realm: Context, value: T): Promise<Awaited<T>> {
  const settled = Promise.resolve(value)
  scheduleRealmDrain(realm)
  return settled
}

/**
 * Call a REALM function from host code as a job of its realm's queue (a bound realm function's reaction is queued in
 * its realm), so even its synchronous part runs inside a drain bounded by the round clock; the host gets a HOST
 * promise of its awaited result. A host function (a membrane wrapper around script code) would run on the HOST queue,
 * so the one sanctioned caller is the realm boundary `VmRejectionScope.call` (`vm-rejection-scope.ts`), which binds
 * only its realm-compiled trampoline; `tests/coding-prove-realm-watchdog-guard.test.ts` bans every other call site.
 */
export function callInRealm(
  realm: Context,
  fn: (...args: unknown[]) => unknown,
  args: readonly unknown[],
): Promise<unknown> {
  const ran = Promise.resolve().then(
    Function.prototype.bind.call(fn, undefined, ...args) as () => unknown,
  )
  scheduleRealmDrain(realm)
  return ran
}

/**
 * Drain `realm`'s own microtask queue on the next macrotask turn (coalesced, so no host<->realm promise ping-pong can
 * starve the host's timers). Call it whenever host code settles a realm promise or enters realm code. A realm not
 * opened by {@link openProveRealm} runs its microtasks on the host queue: there is nothing to drain. A call from inside
 * a running drain schedules nothing: that checkpoint runs until the queue is empty. Host code that subscribes to a realm
 * promise later (on the host queue, after the drain) must therefore schedule its own drain, as {@link settleFromRealm} does.
 */
export function scheduleRealmDrain(realm: Context): void {
  const pump = pumps.get(realm)
  if (pump === undefined || pump.scheduled || pump.draining) return
  // May be called from realm-entered host code (a script's synchronous part): the macrotask is armed from the host queue.
  runOnHostQueue(() => setImmediate(() => drainRealm(realm, pump)))
  pump.scheduled = true
}

const HOST_JOB_HOP = Promise.resolve()

/**
 * Run `job` (which never throws) on the host microtask queue. Host code entered from realm code runs under the V8
 * watchdog, and a termination cuts it at any function entry: inside Node's `setImmediate` (immediate ref taken,
 * never queued) the event loop would never exit. The hop is one V8 enqueue — the job is either queued or dropped.
 */
export function runOnHostQueue(job: () => void): void {
  void HOST_JOB_HOP.then(job)
}

function drainRealm(realm: Context, pump: RealmPump): void {
  pump.scheduled = false
  const timeout = pump.clock.drainTimeoutMs()
  try {
    pump.draining = true
    try {
      DRAIN.runInContext(realm, timeout === undefined ? {} : { timeout })
    } finally {
      // Reset before the expiry below: its host callbacks may schedule the next phase's drain.
      pump.draining = false
    }
  } catch (err) {
    // An empty script can only fail by watchdog termination; anything else is a host bug and is rethrown.
    if ((err as { code?: unknown } | null)?.code !== 'ERR_SCRIPT_EXECUTION_TIMEOUT') throw err
    pump.clock.expireFromRealm()
  }
}

/** Reason code of a round refused because promise hooks are active in the host process (no realm was opened). */
export const HOST_PROMISE_HOOKS_ACTIVE = 'host_promise_hooks_active'

export const HOST_PROMISE_HOOKS_ACTIVE_HINT =
  `${HOST_PROMISE_HOOKS_ACTIVE}: async_hooks promise hooks are enabled in this process (async_hooks.createHook, ` +
  'an APM/tracing agent, or AsyncLocalStorage under --no-async-context-frame); a watchdog-terminated proof-realm ' +
  'drain would abort the whole process, so no round ran and no request was sent. Run without promise hooks.'

/**
 * Whether V8 promise hooks are enabled in this process (any enabled `async_hooks.createHook`). With them, every promise
 * is an async resource: a continuation after `await` runs under a fresh async id above the probe resource's id. Hook
 * free, promise continuations carry no async id of their own.
 */
export async function promiseHooksActive(): Promise<boolean> {
  const ceiling = new AsyncResource('kovo-probe').asyncId()
  await null
  return executionAsyncId() > ceiling
}
