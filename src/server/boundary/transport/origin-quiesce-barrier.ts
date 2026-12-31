/**
 * C47-MWPI W0-S1: run-scoped FIFO quiesce barrier, one lane per origin. Hops carry an explicit `leaseToken` from
 * `openLease` (never `AsyncLocalStorage`, which Playwright `route` callbacks drop), so the exclusive holder re-enters
 * instead of self-deadlocking. `EXPLORE_MUTATION` is shared but waits out a foreign exclusive hold; `EXCLUSIVE_PROVE`
 * waits for foreign in-flight mutations to drain, then holds the origin until `releaseLease` or
 * `ORIGIN_QUIESCE_HOLD_MAX_MS` (revocation). The hold's {@link QuiesceHoldKind} (explicit on `acquireHoldLease`; an
 * `EXCLUSIVE_PROVE` hop opens a standard one) decides `PASSIVE_READ`: an `exclusive_prove` hold (a mutation-epoch
 * window) lets foreign reads straight through, an `exclusive_burst` hold (a burst window that settles on ANY foreign
 * exchange) parks them FIFO until release / revocation / abort; with no holder a read is granted at once. Every
 * mutating hop bumps `originMutationEpoch`, so `snapshotLease` counts foreign mutations in a window exactly. An
 * `exclusive_burst` head also drains foreign in-flight `PASSIVE_READ` hops (a read still on the wire would land inside
 * the burst window), and while it waits new foreign reads queue FIFO behind it instead of starving its drain. A drain
 * that times out or aborts with foreign hops in flight retires them: retired reads stop blocking burst drains, and
 * retired mutations stop blocking drains and taint every overlapping window `uncertainEpoch: true`, so proof
 * settlement fails closed.
 */
import { randomUUID } from 'node:crypto'
import type { HostRuntime, HostTimer } from '../../core/fx/host-runtime.ts'
import { brandAcrossModuleCopies } from '../../core/js/module-copy-brand.ts'
import {
  ORIGIN_QUIESCE_HOLD_MAX_MS,
  ORIGIN_QUIESCE_WAIT_MAX_MS,
  WORKER_TELEMETRY_MAX_BUCKETS,
} from '../../run-safety-budgets.ts'
import { assertNever } from '../../../shared/run-status.ts'

interface HopRequestBase {
  readonly origin: string
  readonly leaseToken: string
  readonly workerId: string
  readonly signal: AbortSignal | null
}
export type OriginQuiesceHopRequest = HopRequestBase &
  (
    | { readonly mode: 'PASSIVE_READ' | 'EXPLORE_MUTATION' }
    | { readonly mode: 'EXCLUSIVE_PROVE'; readonly mutating: boolean }
  )

/**
 * What an exclusive hold quiesces: `exclusive_prove` = foreign mutations only (a mutation-epoch window; foreign
 * `PASSIVE_READ` still passes), `exclusive_burst` = ALL foreign traffic (a burst window whose settlement rejects any
 * foreign exchange inside it; foreign `PASSIVE_READ` parks until the hold ends).
 */
export type QuiesceHoldKind = 'exclusive_prove' | 'exclusive_burst'

export interface OriginQuiesceHop {
  readonly epoch: number
  readonly mutating: boolean
  /** Idempotent; a mutating hop (blocking every exclusive drain) or `PASSIVE_READ` hop (blocking an `exclusive_burst`
   * drain) counts as in flight until released. */
  release(): void
  /** The hop goes on when its lease ends, so that end never retires it: the next exclusive drain waits for it. */
  outliveLease(): void
}

export interface OriginQuiesceCounters {
  exclusive_grants: number
  shared_grants: number
  reentrant_hits: number
  uncertain_retirements: number
}

export interface OriginQuiesceLeaseSnapshot {
  readonly state: 'open' | 'released' | 'revoked'
  readonly holdsExclusive: boolean
  readonly epochStart: number
  readonly epochEnd: number
  readonly ownMutatingExchanges: number
  /** Foreign mutating hops entered inside the window plus foreign hops already in flight when the lease opened. */
  readonly foreignMutationsInWindow: number
  readonly uncertainEpoch: boolean
  readonly lockWaitMs: number
  readonly counters: Readonly<OriginQuiesceCounters>
}

/**
 * C93 M1: when a lease's exclusive hold is revoked (`ORIGIN_QUIESCE_HOLD_MAX_MS` after its grant), read without
 * touching the lane. `deadlineMs` is on the runtime's `monotonicNow()` timebase; a lease that holds no exclusive
 * hold (never granted one, or revoked) is `not_holding` with its window state.
 */
export type OriginQuiesceHoldDeadline =
  | { readonly kind: 'holding'; readonly deadlineMs: number }
  | { readonly kind: 'not_holding'; readonly state: 'open' | 'released' | 'revoked' }

export type OriginQuiesceErrorCode =
  | 'wait_timeout'
  | 'aborted'
  | 'unknown_lease'
  | 'lease_revoked'
  | 'lease_released'
  | 'lease_origin_mismatch'
  | 'lease_worker_mismatch'
  | 'invalid_origin'
  | 'barrier_disposed'

const quiesceError = (code: OriginQuiesceErrorCode, detail: string) =>
  new OriginQuiesceError(code, detail)

export class OriginQuiesceError extends Error {
  static {
    brandAcrossModuleCopies(this, 'OriginQuiesceError')
  }

  readonly code: OriginQuiesceErrorCode
  constructor(code: OriginQuiesceErrorCode, detail: string) {
    super(`origin quiesce barrier: ${code}: ${detail}`)
    this.name = 'OriginQuiesceError'
    this.code = code
  }
}

/** Test/operator overrides; each one is clamped to its registered physical ceiling in `run-safety-budgets.ts`. */
export interface OriginQuiesceBarrierOptions {
  readonly waitMaxMs?: number
  readonly holdMaxMs?: number
  readonly telemetryMaxBuckets?: number
}

interface LeaseState {
  readonly token: string
  readonly workerId: string
  readonly lane: Lane
  readonly epochStart: number
  readonly foreignInFlightAtOpen: number
  readonly counters: OriginQuiesceCounters
  state: 'open' | 'released' | 'revoked'
  /** The kind of the exclusive hold this lease was granted (`null` until then); read only while it holds the lane. */
  hold: QuiesceHoldKind | null
  epochEnd: number | null
  own: number
  uncertain: boolean
  lockWaitMs: number
  holdTimer: HostTimer | null
  /** When the live exclusive hold is revoked (`monotonicNow()` timebase); `null` while it holds none. */
  holdDeadlineAt: number | null
}

interface Waiter {
  readonly lease: LeaseState
  /** The exclusive hold this waiter asks for (`null` = a shared hop). */
  readonly exclusive: QuiesceHoldKind | null
  readonly mutating: boolean
  readonly enqueuedAt: number
  readonly settle: (outcome: OriginQuiesceHop | OriginQuiesceError) => void
  detach: () => void
}

interface Lane {
  readonly origin: string
  epoch: number
  holder: LeaseState | null
  readonly queue: Waiter[]
  readonly liveMutations: Set<{
    readonly token: string
    uncertain: boolean
    outlivesLease: boolean
  }>
  /** In-flight `PASSIVE_READ` hops (one record per hop, deleted on its release); `retired` = a stalled drain gave up. */
  readonly liveReads: Set<{ readonly token: string; retired: boolean }>
  readonly leases: Set<LeaseState>
  uncertainLive: number
}

const zeroCounters = (): OriginQuiesceCounters => ({
  exclusive_grants: 0,
  shared_grants: 0,
  reentrant_hits: 0,
  uncertain_retirements: 0,
})

const clampToCeiling = (value: number | undefined, ceiling: number): number =>
  value === undefined || !Number.isFinite(value)
    ? ceiling
    : Math.max(1, Math.min(ceiling, Math.floor(value)))

function normalizeOrigin(raw: string): string {
  let origin: string
  try {
    origin = new URL(raw).origin
  } catch (error) {
    throw quiesceError('invalid_origin', `${JSON.stringify(raw)}: ${(error as Error).message}`)
  }
  if (origin === 'null') throw quiesceError('invalid_origin', `${JSON.stringify(raw)} is opaque`)
  return origin
}

/** One run's barrier: a FIFO lane per origin plus its leases. Built only via the run registry below. */
export type { OriginQuiesceBarrier }
class OriginQuiesceBarrier {
  readonly #runtime: HostRuntime
  readonly #waitMaxMs: number
  readonly #holdMaxMs: number
  readonly #maxBuckets: number
  readonly #lanes = new Map<string, Lane>()
  readonly #leases = new Map<string, LeaseState>()
  readonly #workerBuckets = new Map<string, OriginQuiesceCounters>()
  #overflow: OriginQuiesceCounters | null = null
  #foldedEvents = 0
  #disposed = false

  constructor(runtime: HostRuntime, options: OriginQuiesceBarrierOptions) {
    this.#runtime = runtime
    this.#waitMaxMs = clampToCeiling(options.waitMaxMs, ORIGIN_QUIESCE_WAIT_MAX_MS)
    this.#holdMaxMs = clampToCeiling(options.holdMaxMs, ORIGIN_QUIESCE_HOLD_MAX_MS)
    this.#maxBuckets = clampToCeiling(options.telemetryMaxBuckets, WORKER_TELEMETRY_MAX_BUCKETS)
  }

  /** Opens a lease window on `origin`; every hop of that worker's probe passes the returned token explicitly. */
  openLease(input: { readonly origin: string; readonly workerId: string }): string {
    this.#assertLive()
    const origin = normalizeOrigin(input.origin)
    const lane = this.#lane(origin)
    const lease: LeaseState = {
      token: `oqb_${randomUUID()}`,
      workerId: input.workerId,
      lane,
      epochStart: lane.epoch,
      foreignInFlightAtOpen: lane.liveMutations.size,
      counters: zeroCounters(),
      state: 'open',
      hold: null,
      epochEnd: null,
      own: 0,
      uncertain: lane.uncertainLive > 0,
      lockWaitMs: 0,
      holdTimer: null,
      holdDeadlineAt: null,
    }
    lane.leases.add(lease)
    this.#leases.set(lease.token, lease)
    return lease.token
  }

  enterHop(request: OriginQuiesceHopRequest): Promise<OriginQuiesceHop> {
    return this.#enter(request, request.mode === 'EXCLUSIVE_PROVE' ? 'exclusive_prove' : null)
  }

  /** One hop; `exclusive` = the hold an exclusive hop opens when its lease does not hold the lane yet. */
  async #enter(
    request: OriginQuiesceHopRequest,
    exclusive: QuiesceHoldKind | null,
  ): Promise<OriginQuiesceHop> {
    const lease = this.#requireLease(request.leaseToken)
    const lane = lease.lane
    if (lease.state === 'revoked')
      throw quiesceError('lease_revoked', `${lease.token} held > ${this.#holdMaxMs}ms`)
    const origin = normalizeOrigin(request.origin)
    if (origin !== lane.origin)
      throw quiesceError('lease_origin_mismatch', `${origin} != ${lane.origin}`)
    const { workerId, signal, mode } = request
    if (workerId !== lease.workerId)
      throw quiesceError('lease_worker_mismatch', `${workerId} != ${lease.workerId}`)
    if (signal?.aborted) throw quiesceError('aborted', `signal aborted before ${mode} hop`)
    const mutating =
      request.mode === 'EXCLUSIVE_PROVE' ? request.mutating : mode === 'EXPLORE_MUTATION'
    const passive = mode === 'PASSIVE_READ'
    const readPasses = passive && admitsForeignRead(lane.holder) && !burstQueued(lane, lease)
    if (lane.holder === lease || readPasses) {
      this.#count(lease, lane.holder === lease ? 'reentrant_hits' : 'shared_grants')
      return this.#admit(lease, mutating, passive)
    }
    return new Promise<OriginQuiesceHop>((resolve, reject) => {
      const waiter: Waiter = {
        lease,
        exclusive,
        mutating,
        enqueuedAt: this.#runtime.monotonicNow(),
        settle: outcome =>
          outcome instanceof OriginQuiesceError ? reject(outcome) : resolve(outcome),
        detach: () => {},
      }
      const expire = () => this.#failWaiter(waiter, 'wait_timeout')
      const timer = this.#runtime.schedule(this.#waitMaxMs, expire, 'unref')
      const onAbort = () => this.#failWaiter(waiter, 'aborted')
      signal?.addEventListener('abort', onAbort, { once: true })
      waiter.detach = () => (timer.dispose(), signal?.removeEventListener('abort', onAbort))
      lane.queue.push(waiter)
      this.#pump(lane)
    })
  }

  /** {@link acquireHoldLease} of a standard `exclusive_prove` hold (foreign reads still pass). */
  acquireExclusiveLease(input: {
    readonly origin: string
    readonly workerId: string
    readonly signal: AbortSignal | null
  }): Promise<string> {
    return this.acquireHoldLease({ ...input, hold: 'exclusive_prove' })
  }

  /**
   * Open a lease and wait (bounded by the wait ceiling and `signal`) for its exclusive `hold` on `origin`; returns the
   * token its hops re-enter with. A refused drain releases the half-open lease and rethrows.
   */
  async acquireHoldLease(input: {
    readonly origin: string
    readonly workerId: string
    readonly signal: AbortSignal | null
    readonly hold: QuiesceHoldKind
  }): Promise<string> {
    const leaseToken = this.openLease({ origin: input.origin, workerId: input.workerId })
    try {
      const hold = await this.#enter(
        {
          ...{ origin: input.origin, leaseToken, workerId: input.workerId, signal: input.signal },
          ...{ mode: 'EXCLUSIVE_PROVE', mutating: false },
        },
        input.hold,
      )
      hold.release()
      return leaseToken
    } catch (err) {
      releaseHopLease(this, leaseToken)
      throw err
    }
  }

  /**
   * C47-MWPI W1-S3a: a round that timed out / aborted with its OWN mutating hops still in flight (past its drain
   * grace) retires them as uncertain before closing its window: they stop blocking the next exclusive drain and every
   * overlapping window reports `uncertainEpoch: true` (settlement fails closed). Returns the hops retired (0 = clean).
   */
  retireUncertainEpoch(leaseToken: string): number {
    const lease = this.#requireLease(leaseToken)
    const lane = lease.lane
    let retired = 0
    for (const record of lane.liveMutations) {
      if (record.token !== lease.token || record.uncertain || record.outlivesLease) continue
      record.uncertain = true
      lane.uncertainLive += 1
      retired += 1
    }
    if (retired === 0) return 0
    for (const open of lane.leases) open.uncertain = true
    this.#count(lease, 'uncertain_retirements')
    this.#pump(lane)
    return retired
  }

  /** Read-only: the revocation deadline of the lease's live exclusive hold (never mutates the lane or the lease). */
  holdDeadlineMs(leaseToken: string): OriginQuiesceHoldDeadline {
    const lease = this.#requireLease(leaseToken)
    if (lease.lane.holder !== lease || lease.holdDeadlineAt === null)
      return { kind: 'not_holding', state: lease.state }
    return { kind: 'holding', deadlineMs: lease.holdDeadlineAt }
  }

  /**
   * Restart the revocation clock of the lease's live exclusive hold and return its new deadline. It never grants: a
   * lease that holds nothing (revoked included) stays `not_holding`. For a lane no other worker can queue on (a round's
   * private fork); on a shared lane a renewed hold would outlast its waiters' own ceiling.
   */
  renewHold(leaseToken: string): OriginQuiesceHoldDeadline {
    const lease = this.#requireLease(leaseToken)
    if (lease.lane.holder === lease && lease.holdDeadlineAt !== null) this.#armHoldClock(lease)
    return this.holdDeadlineMs(leaseToken)
  }

  /** Read-only: whether a hop may still enter with `leaseToken` (neither released nor revoked). */
  hasLiveLease(leaseToken: string): boolean {
    return this.#leases.get(leaseToken)?.state === 'open'
  }

  snapshotLease(leaseToken: string): OriginQuiesceLeaseSnapshot {
    return this.#snapshot(this.#requireLease(leaseToken))
  }

  /** Closes the lease window (dropping exclusivity) and returns its final snapshot; the lease state is deleted. */
  releaseLease(leaseToken: string): OriginQuiesceLeaseSnapshot {
    const lease = this.#requireLease(leaseToken)
    const lane = lease.lane
    this.#rejectLeaseWaiters(lease, 'lease_released')
    this.#endWindow(lease, lease.state === 'revoked' ? 'revoked' : 'released')
    const snapshot = this.#snapshot(lease)
    lane.leases.delete(lease)
    this.#leases.delete(leaseToken)
    this.#pump(lane)
    return snapshot
  }

  /** Per-worker counters; workers past the bucket ceiling fold into `overflow` (`foldedEvents` = truncation). */
  telemetry() {
    const workers = Object.fromEntries(
      [...this.#workerBuckets].map(([id, counters]) => [id, { ...counters }]),
    )
    const overflow = this.#overflow ? { ...this.#overflow } : null
    return { workers, overflow, foldedEvents: this.#foldedEvents, maxBuckets: this.#maxBuckets }
  }

  /** Run teardown: rejects every waiter, clears hold timers, and drops all per-run state. */
  dispose(): void {
    if (this.#disposed) return
    this.#disposed = true
    for (const lane of this.#lanes.values())
      for (const waiter of lane.queue.splice(0))
        this.#settleWaiter(waiter, quiesceError('barrier_disposed', lane.origin))
    for (const lease of this.#leases.values()) lease.holdTimer?.dispose()
    this.#lanes.clear()
    this.#leases.clear()
    this.#workerBuckets.clear()
  }

  #assertLive(): void {
    if (this.#disposed) throw quiesceError('barrier_disposed', 'run barrier already disposed')
  }

  #requireLease(leaseToken: string): LeaseState {
    this.#assertLive()
    const lease = this.#leases.get(leaseToken)
    if (!lease) throw quiesceError('unknown_lease', leaseToken)
    return lease
  }

  #lane(origin: string): Lane {
    const existing = this.#lanes.get(origin)
    if (existing) return existing
    const lane: Lane = {
      origin,
      epoch: 0,
      holder: null,
      queue: [],
      liveMutations: new Set(),
      liveReads: new Set(),
      leases: new Set(),
      uncertainLive: 0,
    }
    this.#lanes.set(origin, lane)
    return lane
  }

  #admit(lease: LeaseState, mutating: boolean, passive: boolean): OriginQuiesceHop {
    const lane = lease.lane
    if (passive) {
      const read = { token: lease.token, retired: false }
      lane.liveReads.add(read)
      const release = () => {
        if (lane.liveReads.delete(read) && !this.#disposed) this.#pump(lane)
      }
      return { epoch: lane.epoch, mutating, release, outliveLease: () => undefined }
    }
    if (!mutating)
      return {
        ...{ epoch: lane.epoch, mutating },
        ...{ release: () => undefined, outliveLease: () => undefined },
      }
    lane.epoch += 1
    lease.own += 1
    const record = { token: lease.token, uncertain: false, outlivesLease: false }
    lane.liveMutations.add(record)
    return {
      epoch: lane.epoch,
      mutating,
      release: () => {
        if (!lane.liveMutations.delete(record)) return
        if (record.uncertain) lane.uncertainLive -= 1
        if (!this.#disposed) this.#pump(lane)
      },
      outliveLease: () => {
        record.outlivesLease = true
      },
    }
  }

  /**
   * An exclusive head must wait: nobody holds the origin, but foreign un-retired mutations (any hold) or, for an
   * `exclusive_burst` hold, foreign un-retired `PASSIVE_READ` hops are still in flight.
   */
  #drainBlocked(lane: Lane, waiter: Waiter): boolean {
    if (waiter.exclusive === null || lane.holder !== null) return false
    const token = waiter.lease.token
    for (const record of lane.liveMutations)
      if (record.token !== token && !record.uncertain) return true
    if (waiter.exclusive !== 'exclusive_burst') return false
    for (const read of lane.liveReads) if (read.token !== token && !read.retired) return true
    return false
  }

  /** Strict FIFO: grant from the head until the first request that is incompatible with the current holder/drain. */
  #pump(lane: Lane): void {
    while (lane.queue.length > 0) {
      const head = lane.queue[0]!
      const foreignHeld = lane.holder !== null && lane.holder !== head.lease
      // A parked read is granted once the hold it waited on ended, even if a standard hold took the lane since.
      if (foreignHeld && !(isPassive(head) && admitsForeignRead(lane.holder))) return
      if (this.#drainBlocked(lane, head)) return
      lane.queue.shift()
      this.#grant(lane, head)
    }
  }

  #grant(lane: Lane, waiter: Waiter): void {
    const lease = waiter.lease
    lease.lockWaitMs += this.#runtime.monotonicNow() - waiter.enqueuedAt
    if (lane.holder === lease) {
      this.#count(lease, 'reentrant_hits')
    } else if (waiter.exclusive !== null) {
      lane.holder = lease
      lease.hold = waiter.exclusive
      this.#count(lease, 'exclusive_grants')
      this.#armHoldClock(lease)
    } else {
      this.#count(lease, 'shared_grants')
    }
    this.#settleWaiter(waiter, this.#admit(lease, waiter.mutating, isPassive(waiter)))
  }

  #armHoldClock(lease: LeaseState): void {
    lease.holdTimer?.dispose()
    lease.holdDeadlineAt = this.#runtime.monotonicNow() + this.#holdMaxMs
    lease.holdTimer = this.#runtime.schedule(this.#holdMaxMs, () => this.#revoke(lease), 'unref')
  }

  #failWaiter(waiter: Waiter, code: 'wait_timeout' | 'aborted'): void {
    const lane = waiter.lease.lane
    const index = lane.queue.indexOf(waiter)
    if (index < 0) return
    const lease = waiter.lease
    const drainStalled = index === 0 && this.#drainBlocked(lane, waiter)
    lane.queue.splice(index, 1)
    lease.lockWaitMs += this.#runtime.monotonicNow() - waiter.enqueuedAt
    if (drainStalled) this.#retireUncertain(lane, lease)
    const detail = `${lane.origin} exclusive=${waiter.exclusive} max=${this.#waitMaxMs}ms drain_stalled=${drainStalled}`
    this.#settleWaiter(waiter, quiesceError(code, detail))
    this.#pump(lane)
  }

  /**
   * Drain failed with foreign hops in flight: retire foreign reads (they stop blocking burst drains; a burst window a
   * late read lands in is still refused by its settlement) and foreign mutations, which also taint every overlapping
   * window as uncertain.
   */
  #retireUncertain(lane: Lane, lease: LeaseState): void {
    for (const read of lane.liveReads) if (read.token !== lease.token) read.retired = true
    let retired = 0
    for (const record of lane.liveMutations) {
      if (record.token === lease.token || record.uncertain) continue
      record.uncertain = true
      lane.uncertainLive += 1
      retired += 1
    }
    if (retired === 0) return
    for (const open of lane.leases) open.uncertain = true
    this.#count(lease, 'uncertain_retirements')
  }

  /** `ORIGIN_QUIESCE_HOLD_MAX_MS` elapsed: drop exclusivity, freeze the window as uncertain, reject queued hops. */
  #revoke(lease: LeaseState): void {
    if (lease.lane.holder !== lease || lease.state !== 'open') return
    lease.uncertain = true
    this.#rejectLeaseWaiters(lease, 'lease_revoked')
    this.#endWindow(lease, 'revoked')
    this.#pump(lease.lane)
  }

  #endWindow(lease: LeaseState, state: 'released' | 'revoked'): void {
    lease.holdTimer?.dispose()
    lease.holdTimer = null
    lease.holdDeadlineAt = null
    if (lease.lane.holder === lease) lease.lane.holder = null
    lease.hold = null
    if (lease.epochEnd === null) lease.epochEnd = lease.lane.epoch
    lease.state = state
  }

  #rejectLeaseWaiters(lease: LeaseState, code: 'lease_revoked' | 'lease_released'): void {
    const lane = lease.lane
    for (let index = lane.queue.length - 1; index >= 0; index -= 1) {
      const waiter = lane.queue[index]!
      if (waiter.lease !== lease) continue
      lane.queue.splice(index, 1)
      this.#settleWaiter(waiter, quiesceError(code, lease.token))
    }
  }

  #settleWaiter(waiter: Waiter, outcome: OriginQuiesceHop | OriginQuiesceError): void {
    waiter.detach()
    waiter.settle(outcome)
  }

  #snapshot(lease: LeaseState): OriginQuiesceLeaseSnapshot {
    const epochEnd = lease.epochEnd ?? lease.lane.epoch
    return {
      state: lease.state,
      holdsExclusive: lease.lane.holder === lease,
      epochStart: lease.epochStart,
      epochEnd,
      ownMutatingExchanges: lease.own,
      foreignMutationsInWindow:
        epochEnd - lease.epochStart - lease.own + lease.foreignInFlightAtOpen,
      uncertainEpoch: lease.uncertain,
      lockWaitMs: lease.lockWaitMs,
      counters: { ...lease.counters },
    }
  }

  #count(lease: LeaseState, key: keyof OriginQuiesceCounters): void {
    lease.counters[key] += 1
    const [buckets, id] = [this.#workerBuckets, lease.workerId]
    if (!buckets.has(id) && buckets.size < this.#maxBuckets) buckets.set(id, zeroCounters())
    const bucket = buckets.get(id) ?? (this.#overflow ??= zeroCounters())
    if (bucket === this.#overflow) this.#foldedEvents += 1
    bucket[key] += 1
  }
}

/** A shared, non-mutating waiter (a parked `PASSIVE_READ`). */
const isPassive = (waiter: Waiter): boolean => waiter.exclusive === null && !waiter.mutating

/** A foreign `exclusive_burst` acquisition is queued: a new read joins the FIFO behind it instead of starving its drain. */
const burstQueued = (lane: Lane, lease: LeaseState): boolean =>
  lane.queue.some(w => w.exclusive === 'exclusive_burst' && w.lease !== lease)

/** Whether a foreign `PASSIVE_READ` passes the lane's current holder (none, or a standard mutation-epoch hold). */
function admitsForeignRead(holder: LeaseState | null): boolean {
  if (holder === null) return true
  switch (holder.hold) {
    case 'exclusive_prove':
      return true
    case 'exclusive_burst':
    case null:
      return false
    default:
      return assertNever(holder.hold, 'QuiesceHoldKind')
  }
}

/**
 * Release a per-hop lease the caller opened; a run teardown that already disposed the barrier (run torn down mid-hop)
 * dropped the lease with it, so `barrier_disposed` is the only refusal tolerated — every other error propagates.
 */
export function releaseHopLease(barrier: OriginQuiesceBarrier, leaseToken: string): void {
  try {
    barrier.releaseLease(leaseToken)
  } catch (err) {
    if (!(err instanceof OriginQuiesceError && err.code === 'barrier_disposed')) throw err
  }
}

/** Run-level registry: every transport seam of one run shares ONE barrier (and so one FIFO lane per origin). */
export class OriginQuiesceBarrierRegistry {
  readonly #runtime: HostRuntime
  readonly #options: OriginQuiesceBarrierOptions
  readonly #barriers = new Map<string, OriginQuiesceBarrier>()

  constructor(runtime: HostRuntime, options: OriginQuiesceBarrierOptions = {}) {
    this.#runtime = runtime
    this.#options = options
  }

  forRun(runId: string): OriginQuiesceBarrier {
    const existing = this.#barriers.get(runId)
    if (existing) return existing
    const barrier = new OriginQuiesceBarrier(this.#runtime, this.#options)
    this.#barriers.set(runId, barrier)
    return barrier
  }

  /** Run teardown (R7): disposes and forgets the run's barrier; a no-op for unknown runs. */
  disposeRun(runId: string): void {
    this.#barriers.get(runId)?.dispose()
    this.#barriers.delete(runId)
  }
}
