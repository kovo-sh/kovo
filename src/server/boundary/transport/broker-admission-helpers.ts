/**
 * Request-broker circuit layer: aggregate (apex / IP) rate buckets, the run's origin quiesce barrier, and
 * origin/route circuit breakers with exponential half-open backoff.
 *
 * Split out of `broker-admission.ts` (behavior-preserving, verbatim moves; `private` -> `protected`
 * where the admission layer calls the member). `RequestBroker` in `./broker.ts` is the only
 * concrete subclass.
 */
import { requireCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { SecondOrderStore } from './canary-broker.ts'
import {
  type AggregateBucketKind,
  classifyTargetClass,
  classifyTargetLoadStatus,
  normalizeIpBucketKey,
  TARGET_LOAD_POLICY_DEFAULTS,
  type TargetClass,
} from '../../target-load-policy.ts'
import { type OriginBudgetEvent, recordOriginWireFailure } from './origin-budget-breaker.ts'
import { BrokerJarBase } from './broker-jar.ts'
import { type OriginQuiesceHop, releaseHopLease } from './origin-quiesce-barrier.ts'
import { BrokerOriginQuiesce } from './broker-origin-quiesce.ts'
import {
  type AggregateRateBucket,
  BrokerCircuitOpen,
  normalizeRunKey,
  type OriginHealth,
  routeCircuitKey,
  type RouteHealth,
  type RouteScope,
  routeScopeLabel,
  routeScopeTemplate,
} from './broker-types.ts'
import type { Grant } from './broker.ts'
import { socketLossOf } from '../../core/coverage/prove-outcome-classifier.ts'
import { originRecoveryGates, type OriginRecoveryGate } from './run-keyed-feed.ts'

export function resolveGrantMaxRps(grant: Grant, fallback: number): number {
  const live = grant.getMaxRpsPerOrigin ? grant.getMaxRpsPerOrigin() : grant.maxRpsPerOrigin
  return typeof live === 'number' && Number.isFinite(live) && live > 0 ? live : fallback
}

export function refillTokenBucket(
  bucket: { tokens: number; lastRefill: number },
  rps: number,
  now: number,
): void {
  const elapsedSec = Math.max(0, (now - bucket.lastRefill) / 1000)
  bucket.tokens = Math.min(rps, bucket.tokens + elapsedSec * rps)
  bucket.lastRefill = now
}

export function computeTokenWaitMs(tokens: number, rps: number): number {
  return tokens < 1 ? Math.min(250, Math.max(20, Math.ceil(((1 - tokens) / rps) * 1000))) : 0
}

/** One origin lane a broker hop/burst entered at the run's origin quiesce barrier. */
export interface QuiesceEntry {
  readonly origin: string
  readonly leaseToken: string
  readonly ownLease: boolean
  readonly hop: OriginQuiesceHop
  readonly lockWaitMs: number
}

/** Live hops of one run's exclusive-lease holder on one origin, its burst debt admissions, and parked slot waiters. */
interface HolderHopGroup {
  hops: number
  debtAdmissions: number
  readonly wakers: Set<() => void>
}

const holderGroupKey = (runKey: string, origin: string): string => `${runKey}\n${origin}`

/** Aggregate-bucket, origin quiesce, and circuit-breaker layer of `RequestBroker`. */
export abstract class BrokerCircuitBase extends BrokerJarBase {
  /**
   * The run's ONE origin quiesce seam shared by every broker wire lane (H1/H2 hops, race, batch, WS); `RequestBroker`
   * disposes it in `disposeRun`.
   */
  protected readonly originQuiesce = new BrokerOriginQuiesce(this.runtime)
  /** Live `EXCLUSIVE_PROVE` burst holds per origin; each entry is deleted when its last hold releases. */
  private readonly exclusiveOriginHolds = new Map<string, number>()
  /** Live exclusive-lease holder hops per run + origin (`trackExclusiveHolderHop`); deleted when the last releases. */
  private readonly holderHopGroups = new Map<string, HolderHopGroup>()
  /** The ONE in-flight half-open probe per expired origin breaker (cleared when that probe's slot settles). */
  private readonly halfOpenProbes = new WeakMap<OriginHealth, symbol>()
  /** Per-run subscription to the run's origin recovery gate (closes the breaker on `recovered`; dropped on dispose). */
  private readonly recoveryGateSubscriptions = new Map<
    string,
    { readonly gate: OriginRecoveryGate; readonly unsubscribe: () => void }
  >()

  private isAggregateKeyReferenced(kind: AggregateBucketKind, key: string): boolean {
    for (const runKinds of this.activeAggregateKeysByRun.values()) {
      if (runKinds.get(kind)?.has(key)) return true
    }
    return false
  }

  private evictAggregateBucketsIfNeeded(kind: AggregateBucketKind, now: number): void {
    const map = this.aggregateBuckets[kind]
    if (map.size < TARGET_LOAD_POLICY_DEFAULTS.maxAggregateBuckets) return
    for (const [key, bucket] of map) {
      if (
        bucket.inFlight <= 0 &&
        now - bucket.lastUsed >= TARGET_LOAD_POLICY_DEFAULTS.aggregateBucketIdleTtlMs &&
        !this.isAggregateKeyReferenced(kind, key)
      ) {
        map.delete(key)
      }
    }
    while (map.size >= TARGET_LOAD_POLICY_DEFAULTS.maxAggregateBuckets) {
      let evicted = false
      for (const [key, bucket] of map) {
        if (bucket.inFlight <= 0) {
          map.delete(key)
          evicted = true
          break
        }
      }
      if (!evicted) break
    }
  }

  protected acquireAggregateBucket(
    kind: AggregateBucketKind,
    key: string,
    rps: number,
    now: number,
    runKey?: string,
  ): AggregateRateBucket {
    const map = this.aggregateBuckets[kind]
    let bucket = map.get(key)
    if (!bucket) {
      this.evictAggregateBucketsIfNeeded(kind, now)
      bucket = { tokens: rps, lastRefill: now, lastUsed: now, inFlight: 0 }
      map.set(key, bucket)
    } else {
      map.delete(key)
      bucket.lastUsed = now
      map.set(key, bucket)
      refillTokenBucket(bucket, rps, now)
    }
    if (runKey) {
      let runKinds = this.activeAggregateKeysByRun.get(runKey)
      if (!runKinds) {
        runKinds = new Map()
        this.activeAggregateKeysByRun.set(runKey, runKinds)
      }
      let keys = runKinds.get(kind)
      if (!keys) {
        keys = new Set()
        runKinds.set(kind, keys)
      }
      keys.add(key)
    }
    return bucket
  }

  protected disposeAggregateBuckets(runKey: string, now: number): void {
    const runKinds = this.activeAggregateKeysByRun.get(runKey)
    this.activeAggregateKeysByRun.delete(runKey)
    for (const kind of ['apex', 'ip'] as const) {
      const map = this.aggregateBuckets[kind]
      const keys = runKinds?.get(kind)
      if (keys) {
        for (const key of keys) {
          if (!this.isAggregateKeyReferenced(kind, key)) {
            const bucket = map.get(key)
            if (!bucket || bucket.inFlight <= 0) {
              map.delete(key)
              this.lastAggregateWaitEventAt.delete(`${kind}:${key}`)
            }
          }
        }
      }
      for (const [key, bucket] of map) {
        if (
          bucket.inFlight <= 0 &&
          now - bucket.lastUsed >= TARGET_LOAD_POLICY_DEFAULTS.aggregateBucketIdleTtlMs &&
          !this.isAggregateKeyReferenced(kind, key)
        ) {
          map.delete(key)
          this.lastAggregateWaitEventAt.delete(`${kind}:${key}`)
        }
      }
    }
  }

  /** Read-only count of active external registrable-apex rate buckets (diagnostics/tests). */
  getApexBucketCount(): number {
    return this.aggregateBuckets.apex.size
  }

  /** Read-only count of active external per-IP aggregate rate/concurrency buckets (diagnostics/tests). */
  getIpBucketCount(): number {
    return this.aggregateBuckets.ip.size
  }

  /** Read-only aggregate in-flight count for an external IP bucket (diagnostics/tests). */
  getIpInFlight(ipAddress: string): number {
    const key = normalizeIpBucketKey(ipAddress)
    return key ? (this.aggregateBuckets.ip.get(key)?.inFlight ?? 0) : 0
  }

  /** Read-only per-origin in-flight slot count (diagnostics/tests). */
  getOriginInFlight(origin: string): number {
    return this.origins.get(origin)?.inFlight ?? 0
  }

  /**
   * True while this broker holds an `EXCLUSIVE_PROVE` origin quiesce window for a race / batch burst on `origin`
   * (route throttling treats a 429 inside it as self-induced; diagnostics/tests read it too).
   */
  isOriginExclusivelyHeld(origin: string): boolean {
    return (this.exclusiveOriginHolds.get(origin) ?? 0) > 0
  }

  /**
   * C47-MWPI: enter the run's ONE origin quiesce barrier for every origin of a hop/burst (sorted, so overlapping bursts
   * never deadlock). An explicit caller `leaseToken` is re-entered (its exclusive hold yields a reentrant grant);
   * otherwise the broker opens and releases its own lease. `EXCLUSIVE_PROVE` holds also mark the origin exclusively
   * held until `release()`. Refusals (`wait_timeout` / `aborted` / `barrier_disposed` / lease mismatch) fail closed
   * before any byte leaves and unwind every lane already entered.
   */
  protected async enterOriginQuiesce(input: {
    readonly runKey: string
    readonly origins: readonly string[]
    readonly mode: 'EXCLUSIVE_PROVE' | 'EXPLORE_MUTATION'
    readonly mutating: boolean
    /** Caller lease re-entered on every origin (`BrokerHttpRequest.leaseToken`); `null` = broker-owned leases. */
    readonly leaseToken: string | null
    readonly workerId: string
    readonly signal: AbortSignal
    /** Load event emitted once per entered origin (`waitMs` = barrier wait; reason names the lease owner). */
    readonly event: {
      readonly kind: 'broker.quiesce.race_exclusive_grants' | 'broker.quiesce.ws_gated'
      readonly targetClass: (origin: string) => TargetClass
      readonly reason: string
      readonly storage: SecondOrderStore | undefined
    }
  }): Promise<{ readonly entered: readonly QuiesceEntry[]; release(): void }> {
    const barrier = this.originQuiesce.forRun(input.runKey)
    const entered: QuiesceEntry[] = []
    const release = (): void => {
      for (const entry of entered.splice(0).reverse()) {
        entry.hop.release()
        if (input.mode === 'EXCLUSIVE_PROVE') this.dropExclusiveHold(entry.origin)
        if (entry.ownLease) releaseHopLease(barrier, entry.leaseToken)
      }
    }
    try {
      for (const origin of [...new Set(input.origins)].sort()) {
        const { workerId } = input
        const leaseToken = input.leaseToken ?? barrier.openLease({ origin, workerId })
        const ownLease = input.leaseToken === null
        const base = { origin, leaseToken, workerId, signal: input.signal }
        let hop: OriginQuiesceHop
        try {
          hop = await barrier.enterHop(
            input.mode === 'EXCLUSIVE_PROVE'
              ? { ...base, mode: 'EXCLUSIVE_PROVE', mutating: input.mutating }
              : { ...base, mode: 'EXPLORE_MUTATION' },
          )
        } catch (err) {
          if (ownLease) releaseHopLease(barrier, leaseToken)
          throw err
        }
        const { lockWaitMs } = barrier.snapshotLease(leaseToken)
        entered.push({ origin, leaseToken, ownLease, hop, lockWaitMs })
        const { kind, targetClass, reason, storage } = input.event
        const runId = input.runKey === 'default' ? null : input.runKey
        const owner = ownLease ? 'broker lease' : 'caller lease'
        const event = {
          kind,
          runId,
          origin,
          targetClass: targetClass(origin),
          waitMs: Math.round(lockWaitMs),
        }
        this.emitLoadEvent({ ...event, reason: `${reason} (${owner})` }, storage)
        if (input.mode === 'EXCLUSIVE_PROVE') {
          this.exclusiveOriginHolds.set(origin, (this.exclusiveOriginHolds.get(origin) ?? 0) + 1)
        }
      }
    } catch (err) {
      release()
      throw err
    }
    return { entered: [...entered], release }
  }

  private dropExclusiveHold(origin: string): void {
    const remaining = (this.exclusiveOriginHolds.get(origin) ?? 0) - 1
    if (remaining > 0) this.exclusiveOriginHolds.set(origin, remaining)
    else this.exclusiveOriginHolds.delete(origin)
  }

  /**
   * Count one live hop that re-entered its caller's `EXCLUSIVE_PROVE` hold (quiesce stamp `exclusive`) on `origin` until
   * the returned idempotent release (its quiesce release). Two or more live holder hops are one host-synchronized burst
   * (`kovo.sync` arms, released in one turn): every slot waiter parked on that origin is woken to re-check admission.
   */
  protected trackExclusiveHolderHop(runKey: string, origin: string): () => void {
    const key = holderGroupKey(runKey, origin)
    let group = this.holderHopGroups.get(key)
    if (!group)
      this.holderHopGroups.set(key, (group = { hops: 0, debtAdmissions: 0, wakers: new Set() }))
    const live = group
    live.hops += 1
    if (live.hops >= 2) for (const wake of [...live.wakers]) wake()
    let released = false
    return () => {
      if (released) return
      released = true
      live.hops -= 1
      if (live.hops <= 0 && this.holderHopGroups.get(key) === live) this.holderHopGroups.delete(key)
    }
  }

  /**
   * Burst admission on token debt: while >= 2 exclusive holder hops are live on `origin`, a slot is admitted without a
   * whole pacing token (the bucket is still debited, so the debt is repaid before later traffic is paced through). One
   * group never takes more debt admissions than it has live hops, and the bucket never sinks below `-inFlightCap` (the
   * registered per-origin in-flight ceiling), so a sequential holder script is paced exactly as before.
   */
  protected claimHolderBurstDebt(
    runKey: string,
    origin: string,
    tokens: number,
    inFlightCap: number,
  ): boolean {
    const group = this.holderHopGroups.get(holderGroupKey(runKey, origin))
    if (!group || group.hops < 2 || group.debtAdmissions >= group.hops) return false
    if (tokens - 1 < -inFlightCap) return false
    group.debtAdmissions += 1
    return true
  }

  /** Park a slot waiter until a holder burst forms on `origin` (no-op without a live holder hop); returns unpark. */
  protected parkForHolderBurst(runKey: string, origin: string, wake: () => void): () => void {
    const group = this.holderHopGroups.get(holderGroupKey(runKey, origin))
    if (!group) return () => {}
    group.wakers.add(wake)
    return () => void group.wakers.delete(wake)
  }

  /**
   * Origin-wide circuit (connection resets/timeouts/global 502–504 & 520–526/429 exhaustion). An expired breaker is
   * half-open: admissible for exactly ONE probe, open again while that probe is in flight (a pure read: the probe's
   * own outcome closes or re-opens it).
   */
  isCircuitOpen(origin: string): boolean {
    const state = this.origins.get(origin)
    if (!state?.openReason) return false
    if (state.openUntil !== undefined && this.now() >= state.openUntil)
      return this.halfOpenProbes.has(state)
    return true
  }

  /** `origin` answered this broker before: an outage may be a restart, not a host that was never up. */
  hasOriginAnswered(origin: string): boolean {
    return this.origins.get(origin)?.answered === true
  }

  /**
   * Origin breaker admission (pre-wire, zero bytes left: `wire: 'unsent'`): refused while it cools down, and while its
   * single half-open probe is in flight, so siblings re-admit after the probe instead of stampeding the origin.
   */
  protected assertOriginAdmissible(origin: string, state: OriginHealth): void {
    if (state.openReason === undefined) return
    if (state.openUntil === undefined || this.now() < state.openUntil)
      throw new BrokerCircuitOpen(origin, state.openReason, 'unsent')
    if (this.halfOpenProbes.has(state))
      throw new BrokerCircuitOpen(
        origin,
        `${state.openReason} (half-open probe in flight)`,
        'unsent',
      )
  }

  /**
   * Claim the expired breaker's single half-open probe for the slot being granted (call right after
   * `assertOriginAdmissible`, no await in between); returns the slot-settle release (a no-op on a closed breaker).
   */
  protected claimHalfOpenProbe(state: OriginHealth): () => void {
    if (state.openReason === undefined) return () => {}
    const token = Symbol('half-open-probe')
    this.halfOpenProbes.set(state, token)
    return () => {
      if (this.halfOpenProbes.get(state) === token) this.halfOpenProbes.delete(state)
    }
  }

  /** The run's origin-liveness monitor saw `origin` answer again: close its breaker now (no leftover cooldown). */
  private closeRecoveredOriginCircuit(origin: string): void {
    const state = this.origins.get(origin)
    if (state === undefined) return
    this.halfOpenProbes.delete(state)
    state.openReason = undefined
    state.openUntil = undefined
    this.markOriginAnswered(state, this.now())
  }

  /** Follow the run's origin recovery gate (once per run and gate) so a `recovered` origin closes its breaker. */
  private followOriginRecovery(runId: string | null | undefined): void {
    if (runId === null || runId === undefined) return
    const key = normalizeRunKey(runId)
    const gate = originRecoveryGates.get(key)
    const held = this.recoveryGateSubscriptions.get(key)
    if (gate === undefined || held?.gate === gate) return
    held?.unsubscribe()
    const unsubscribe = gate.onRecovered(origin => this.closeRecoveredOriginCircuit(origin))
    this.recoveryGateSubscriptions.set(key, { gate, unsubscribe })
  }

  override disposeRun(runId: string): void {
    super.disposeRun(runId)
    const key = normalizeRunKey(runId)
    this.recoveryGateSubscriptions.get(key)?.unsubscribe()
    this.recoveryGateSubscriptions.delete(key)
    for (const groupKey of [...this.holderHopGroups.keys()]) {
      if (groupKey.startsWith(holderGroupKey(key, ''))) this.holderHopGroups.delete(groupKey)
    }
  }

  /** Read-only breaker snapshot (tests/diagnostics); never contains request content. */
  getCircuitState(origin: string): {
    open: boolean
    reason: string | null
    openUntil: number | null
    backoffMs: number
    consecutiveOpens: number
    failures5xx: number
    errors429: number
    probeInduced5xx: number
    adaptiveRps: number | null
    retryAfterUntil: number | null
  } {
    const state = this.origins.get(origin)
    const now = this.now()
    const windowMs = this.options.circuitWindowMs ?? 30_000
    const inWindow = (ts: number) => now - ts < windowMs
    return {
      open: this.isCircuitOpen(origin),
      reason: state?.openReason ?? null,
      openUntil: state?.openUntil ?? null,
      backoffMs: state?.backoffMs ?? 0,
      consecutiveOpens: state?.consecutiveOpens ?? 0,
      failures5xx: state?.errors5xx.filter(inWindow).length ?? 0,
      errors429: state?.errors429.filter(inWindow).length ?? 0,
      probeInduced5xx: state?.probeInduced5xx.filter(inWindow).length ?? 0,
      adaptiveRps: state?.adaptiveRps ?? null,
      retryAfterUntil: state?.retryAfterUntil ?? null,
    }
  }

  /** Route-scoped breaker snapshot (tests/diagnostics); a bare template means `GET`. */
  getRouteCircuitState(
    origin: string,
    route: RouteScope,
  ): {
    open: boolean
    openUntil: number | null
    cooldownMs: number
    consecutiveOpens: number
    failures: number
  } {
    const h = this.routeCircuits.get(routeCircuitKey(requireCanonicalOrigin(origin), route))
    return {
      open: this.isRouteCircuitOpen(origin, route),
      openUntil: h?.openUntil ?? null,
      cooldownMs: h?.cooldownMs ?? 0,
      consecutiveOpens: h?.consecutiveOpens ?? 0,
      failures: h?.failures.length ?? 0,
    }
  }

  /** Route-scoped circuit for ordinary 5xx responses, keyed by method (+ Server Action selector). */
  isRouteCircuitOpen(origin: string, scope: RouteScope): boolean {
    const route = this.routeCircuits.get(routeCircuitKey(requireCanonicalOrigin(origin), scope))
    if (!route?.openUntil) return false
    if (this.now() >= route.openUntil) {
      route.halfOpen = true
      route.openUntil = undefined
      return false
    }
    return true
  }

  resetCircuit(origin?: string) {
    if (origin) {
      const h = this.origins.get(origin)
      if (h) {
        h.errors5xx = []
        h.errors429 = []
        h.openReason = undefined
        h.openUntil = undefined
        h.retryAfterUntil = undefined
        h.adaptiveRps = undefined
        h.consecutiveOpens = 0
        h.backoffMs = 0
        h.probeInduced5xx = []
      }
      for (const key of [...this.routeCircuits.keys()]) {
        if (key.startsWith(`${origin}\0`)) this.routeCircuits.delete(key)
      }
    } else {
      this.origins.clear()
      this.aggregateBuckets.apex.clear()
      this.aggregateBuckets.ip.clear()
      this.activeAggregateKeysByRun.clear()
      this.lastAggregateWaitEventAt.clear()
      this.routeCircuits.clear()
    }
  }

  /**
   * Per-origin exponential backoff. A first trip waits `base`; each consecutive re-trip doubles
   * the wait up to `max`, after which the circuit half-opens automatically (see `isCircuitOpen`).
   * A successful recovery response resets the sequence to zero.
   */
  protected cooldownMs(consecutiveOpens: number): number {
    const base = Math.max(
      1,
      this.options.circuitCooldownMs ??
        this.options.circuitBackoffBaseMs ??
        TARGET_LOAD_POLICY_DEFAULTS.circuitBackoffBaseMs,
    )
    const max = Math.max(
      base,
      this.options.circuitBackoffMaxMs ?? TARGET_LOAD_POLICY_DEFAULTS.circuitBackoffMaxMs,
    )
    const exponent = Math.min(16, Math.max(0, consecutiveOpens - 1))
    return Math.min(max, Math.round(base * 2 ** exponent))
  }

  /** `lane` holds the route's breaker state; `origin` is what the refusal names. */
  protected assertRouteCircuit(origin: string, route: RouteScope, lane: string): void {
    if (!this.isRouteCircuitOpen(lane, route)) return
    throw new BrokerCircuitOpen(
      origin,
      `Route ${routeScopeLabel(route)} tripped its 5xx circuit; half-open retry pending.`,
      'unsent',
      'route',
      routeScopeTemplate(route),
    )
  }

  /** Open one route circuit (exponential half-open cooldown) and throw a route-scoped `BrokerCircuitOpen`. */
  protected openRouteCircuit(
    origin: string,
    scope: RouteScope,
    route: RouteHealth,
    status: number,
    audit: Grant['audit'],
    meta: {
      runId?: string | null
      targetClass?: TargetClass
      storage?: SecondOrderStore | undefined
    },
    why: (cooldownSec: number) => string,
  ): never {
    route.consecutiveOpens += 1
    route.cooldownMs = this.cooldownMs(route.consecutiveOpens)
    route.openUntil = this.now() + route.cooldownMs
    route.halfOpen = false
    route.failures = []
    const routeTemplate = routeScopeTemplate(scope),
      reason = `Route ${routeScopeLabel(scope)} ${why(Math.round(route.cooldownMs / 1000))}`
    audit('circuit_open', origin, status)
    this.emitLoadEvent(
      {
        kind: 'broker.route_breaker_open',
        runId: meta.runId ?? null,
        origin,
        targetClass: meta.targetClass ?? classifyTargetClass(origin),
        status,
        statusClass: classifyTargetLoadStatus(status),
        routeTemplate,
        consecutiveOpens: route.consecutiveOpens,
        backoffMs: route.cooldownMs,
        reason,
      },
      meta.storage,
    )
    throw new BrokerCircuitOpen(origin, reason, 'sent', 'route', routeTemplate)
  }

  /**
   * An application response (2xx–4xx except 429, or a plain 500/501) proves the origin is alive: the wire/5xx failure
   * run resets (scattered failures separated by answers never accumulate into a trip), the breaker's backoff sequence
   * restarts, and an expired (half-open) breaker closes. Liveness is lost only when the origin stays down across a full
   * backoff with no application answer in between.
   */
  protected markOriginAnswered(state: OriginHealth, now: number): void {
    state.answered = true
    state.errors5xx = []
    state.consecutiveOpens = 0
    state.backoffMs = 0
    if (state.openUntil === undefined || now >= state.openUntil) {
      state.openReason = undefined
      state.openUntil = undefined
    }
  }

  /** Open the origin-wide circuit (exponential backoff, half-open on expiry) and throw an origin-scoped `BrokerCircuitOpen`. */
  protected openOriginCircuit(
    origin: string,
    state: OriginHealth,
    reason: string,
    audit: Grant['audit'],
    meta: {
      runId?: string | null
      targetClass?: TargetClass
      storage?: SecondOrderStore | undefined
      status?: number
      retryAfterSec?: number
      /** The tripping transport failure (absent for a status trip). */
      err?: unknown
    },
  ): never {
    const now = this.now()
    this.followOriginRecovery(meta.runId)
    // In-flight echoes of the burst that tripped the breaker land while it is still open: they answer with the open
    // circuit but never count as a re-open (no `consecutiveOpens` jump, no second event, no extended backoff) — only a
    // failure after the half-open expiry may re-open, so one dead burst never reads as a lost origin.
    const openReason = state.openReason
    if (openReason !== undefined && state.openUntil !== undefined && now < state.openUntil)
      throw circuitOpenWithWireTruth(origin, openReason, meta.err)
    state.openReason = reason
    state.consecutiveOpens += 1
    state.backoffMs = this.cooldownMs(state.consecutiveOpens)
    state.openUntil = now + state.backoffMs
    audit('circuit_open', origin, meta.status)
    this.emitLoadEvent(
      {
        kind: 'broker.origin_breaker_open',
        runId: meta.runId ?? null,
        origin,
        targetClass: meta.targetClass ?? classifyTargetClass(origin),
        ...(meta.status !== undefined
          ? { status: meta.status, statusClass: classifyTargetLoadStatus(meta.status) }
          : { statusClass: 'origin_down' as const }),
        ...(meta.retryAfterSec !== undefined ? { retryAfterSec: meta.retryAfterSec } : {}),
        consecutiveOpens: state.consecutiveOpens,
        backoffMs: state.backoffMs,
        reason,
      },
      meta.storage,
    )
    throw circuitOpenWithWireTruth(origin, reason, meta.err)
  }

  protected recordRouteStatus(
    origin: string,
    scope: RouteScope,
    status: number,
    audit: Grant['audit'],
    meta: {
      runId?: string | null
      targetClass?: TargetClass
      storage?: SecondOrderStore | undefined
      lane: string
    },
  ) {
    const key = routeCircuitKey(requireCanonicalOrigin(meta.lane), scope)
    const now = this.now()
    const windowMs = this.options.circuitWindowMs ?? TARGET_LOAD_POLICY_DEFAULTS.circuitWindowMs
    const threshold =
      this.options.circuit5xxThreshold ?? TARGET_LOAD_POLICY_DEFAULTS.circuit5xxThreshold
    let route = this.routeCircuits.get(key)
    if (!route) {
      route = { failures: [], cooldownMs: this.cooldownMs(1), halfOpen: false, consecutiveOpens: 0 }
      this.routeCircuits.set(key, route)
    }
    if (status >= 500 && status <= 599) {
      route.failures = route.failures.filter(ts => now - ts < windowMs)
      route.failures.push(now)
      if (route.halfOpen || route.failures.length >= threshold) {
        this.openRouteCircuit(
          origin,
          scope,
          route,
          status,
          audit,
          meta,
          sec => `observed ${threshold}+ HTTP 5xx responses; cooling down ${sec}s (half-open).`,
        )
      }
    } else if (status < 500) {
      // Healthy response: close a half-open route and decay the failure window.
      route.failures = []
      route.halfOpen = false
      route.consecutiveOpens = 0
    }
  }

  /** Wire failures (resets/timeouts) count toward the origin circuit; any healthy response in between resets the run. */
  protected recordTransportFailure(
    origin: string,
    audit: Grant['audit'],
    meta: {
      runId?: string | null
      targetClass?: TargetClass
      storage?: SecondOrderStore | undefined
      err?: unknown
      /** The admission lane that failed (`ForkAdmissionLanes`): a fork hop's own, else the origin itself. */
      lane?: string
    } = {},
  ) {
    recordOriginWireFailure(
      meta.runId,
      requireCanonicalOrigin(origin),
      meta.err,
      this.originBudgetEmitter(origin, meta.runId ?? null, meta.storage, meta.targetClass),
    )
    const state = this.health(meta.lane ?? origin)
    const now = this.now()
    const windowMs = this.options.circuitWindowMs ?? TARGET_LOAD_POLICY_DEFAULTS.circuitWindowMs
    const threshold =
      this.options.circuit5xxThreshold ?? TARGET_LOAD_POLICY_DEFAULTS.circuit5xxThreshold
    state.errors5xx = state.errors5xx.filter(ts => now - ts < windowMs)
    state.errors5xx.push(now)
    // A set `openReason` is an open (echo) or half-open breaker: one failure re-opens it after the backoff expiry.
    if (state.errors5xx.length >= threshold || state.openReason !== undefined) {
      this.openOriginCircuit(
        origin,
        state,
        `Observed ${state.errors5xx.length} connection resets/timeouts within ${Math.round(windowMs / 1000)}s.`,
        audit,
        meta,
      )
    }
  }

  protected originBudgetEmitter(
    origin: string,
    runId: string | null,
    storage?: SecondOrderStore,
    targetClass?: TargetClass,
  ): (e: OriginBudgetEvent) => void {
    return e =>
      this.emitLoadEvent(
        {
          ...e,
          runId,
          targetClass:
            targetClass ??
            classifyTargetClass(origin, {
              ...(this.options.targetClassOverride !== undefined
                ? { targetClassOverride: this.options.targetClassOverride }
                : {}),
            }),
        },
        storage,
      )
  }
}

/**
 * The origin open a failed exchange surfaces, keeping its wire truth: a connect refusal (`unconnected`: zero bytes of
 * this hop left) is `unsent` and carries the refusal as its `cause` (the seam re-admits a single-hop request on it even
 * after the pipeline stamps a dispatched exchange `sent`); a 5xx status or a post-write reset / broken pipe / timeout
 * stays `sent` (the target may have acted: never auto-resent).
 */
function circuitOpenWithWireTruth(origin: string, reason: string, err: unknown): BrokerCircuitOpen {
  if (socketLossOf(err) !== 'unconnected') return new BrokerCircuitOpen(origin, reason, 'sent')
  const open = new BrokerCircuitOpen(origin, reason, 'unsent')
  open.cause = err
  return open
}
