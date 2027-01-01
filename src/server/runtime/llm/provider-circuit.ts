/**
 * V9-A5: Sticky-session adaptive provider circuit-breaker router.
 *
 * Pure routing primitive layered over `orderProfiles` candidate ordering in `providerPool` (`runtime/llm/provider.ts`):
 *   - Sticky session affinity: a persistent investigator/session (`investigatorId ?? sessionId`) stays
 *     pinned to the provider that last served it successfully for as long as that provider is routable, even
 *     after a strictly higher-priority candidate recovers. Failing back mid-session would re-send the whole
 *     conversation to a cold KV cache; recovery happens at session boundaries instead (a new session has no pin
 *     and routes by candidate order). The session leaves its pin only when the pin itself is shed (`OPEN` /
 *     probe-busy), or when the pin fails and the turn's next hop succeeds (`recordSuccess` re-pins).
 *   - Fallback failback (opt-in `fallbackPin`, `PROVIDER_FALLBACK_PIN_BOUNDS`): a pin on a lower-priority fallback is
 *     released at the next turn boundary (`orderCandidates`, never mid-turn) once the higher-priority lead is routable
 *     (or its `HALF_OPEN` probe slot is free) AND the fallback's recent median served latency is `slowFallbackLatencyRatio`
 *     x the lead's; one session at a time measures a lead without samples. Behind such a fallback the lead's demotion is
 *     capped at `slowFallbackProbeCooldownMs`. Pin age alone never releases a KV-warm fallback.
 *   - Flapping pin shift (`failback` policy): `stickyConsecutiveStalls` independent stream drops / stalls inside `windowMs`,
 *     whatever was served between them, keep pinned sessions off that provider for `stickyCooldownMs` while a sibling of
 *     the SAME model is `CLOSED`, undemoted and not measured slow: one cold prefill there costs less than a stall per
 *     pinned session. The sibling's success re-pins the session. With no such sibling the pin keeps leading.
 *   - Governor spillover (`provider-circuit-spillover.ts`): a session without a leading pin skips a lead whose permits are all
 *     taken for a healthy same-model sibling with one free. A warm primary pin moves once per session, when its last
 *     permit wait outlasted a cold prefill (`saturatedPinShift`). No pin is released onto a saturated lead.
 *   - Per-provider sliding-window circuit breaker (`CLOSED` -> `OPEN` -> `HALF_OPEN` -> `CLOSED`):
 *     trips ONLY on `>= consecutiveFailureThreshold` consecutive provider errors (429 / quota / auth /
 *     5xx / stall / stream drop / other) inside `windowMs`, on a windowed error rate, or on an explicit
 *     stall timeout. A single quota/auth failure never trips by itself (`providerPool` keeps per-turn
 *     failover parity). `OPEN` cooldowns back off exponentially across consecutive opens (capped,
 *     `Retry-After` honored up to `maxCooldownMs`), and `HALF_OPEN` admits exactly one in-flight probe.
 *   - Fail-available: routing never returns an empty list for a non-empty candidate set; when every
 *     candidate is shed, candidates are ordered by earliest `cooldownUntilMs`.
 *   - Failback demotion (run-shared policy `failback`, the ONE failover/backoff state machine of a run): every fresh
 *     transient fault episode demotes the profile behind its non-demoted siblings without shedding it
 *     (`provider-circuit-failback.ts`). The circuit notes a demotion fault only for a failure it counted as an
 *     independent strike, so one episode never stacks an `OPEN` trip on top of a double-escalated sticky demotion.
 *   - Episode dedup: a failure whose request reached the provider (`startedAtMs`) before the profile's last counted
 *     failure was observed overlaps that failure, so it is not independent evidence: N parallel siblings dropped or
 *     stalled by one blip count as ONE strike, never re-trip a `HALF_OPEN` circuit, and never escalate the cooldown or
 *     the failback demotion (mirrors the stale-success rule of `recordSuccess`). Sequential failures (a dead endpoint) still trip.
 *   - Per-kind cooldown policy (opt-in; defaults reproduce the legacy curve exactly): stall trips use
 *     `stallCooldownMs` scaled by a stall strike count that survives intermittent successes until
 *     `stallStrikeDecayMs` of quiet (`maxStallCooldownMs` cap); a stall trips only at `stallTripThreshold`
 *     independent stalls in the window, or on ONE stall that reached `stallTimeoutMs` AND outlasted the profile's
 *     rolling served-latency p99 (`rollingLatencyP99Ms`; a shorter transient blip only demotes); `rate_limited` / `server`
 *     streaks trip at their own thresholds (`rateLimitTripThreshold` / `serverErrorTripThreshold`), a 429 burst inside `rateLimitStrikeSpacingMs`
 *     is one strike, and rate-limit trips use `rateLimitCooldownMs`. `RUN_SHARED_COOLDOWN_POLICY` (registered
 *     in `core/budgets/run-safety-budgets-llm.ts`) is the run-wide profile shared by every parallel hunter /
 *     planner / asset turn of one run (`engine/run-provider-circuit.ts`).
 *
 * Siblings: `provider-circuit-config.ts` (options), `provider-circuit-failure.ts` (failure kinds and severity),
 * `provider-circuit-record.ts` (per-provider state), `provider-circuit-failback.ts` (failback demotion),
 * `provider-circuit-session-pins.ts` (session pins).
 *
 * Everything is typed records driven by an injectable monotonic clock (`now`) — no timers, no text parsing.
 */
import { sameModelFamily } from '../../../domain.ts'
import { RUN_SHARED_COOLDOWN_POLICY } from '../../core/budgets/run-safety-budgets-llm.ts'
import { liveHostRuntime } from '../../core/fx/host-runtime.ts'
import {
  type ProviderCircuitBreakerOptions,
  type ProviderCircuitConfig,
  type ProviderCircuitDefaults,
  resolveConfig,
} from './provider-circuit-config.ts'
import {
  effectiveFailbackDemotedUntilMs,
  failbackDemotedUntilMs,
  failbackFaultKind,
  noteFailbackFaultEpisode,
  noteFailbackSuccess,
  type ProviderFailbackDemotedLead,
  type ProviderFailbackEvent,
  type ProviderFailbackFaultKind,
  type ProviderFailbackRelease,
  rankFailbackCandidates,
} from './provider-circuit-failback.ts'
import {
  classifyFailure,
  type ProviderCircuitFailureInput,
  type ProviderCircuitFailureKind,
} from './provider-circuit-failure.ts'
import {
  emptyRecord,
  isFirstSampleInFlight,
  isFlapping,
  kindStreakTrips,
  noteStreamFault,
  type ProviderCircuitOutcome,
  type ProviderCircuitProviderSnapshot,
  type ProviderCircuitRecord,
  type ProviderCircuitRouterSnapshot,
  type ProviderCircuitState,
  type ProviderCircuitTotals,
  shouldTrip,
  tripBackoffMs,
} from './provider-circuit-record.ts'
import {
  resolveSessionKey,
  type SessionKeyInput,
  type SessionPin,
  SessionPins,
} from './provider-circuit-session-pins.ts'
import {
  neverSaturated,
  type PinCongestion,
  type ProviderSaturationCheck,
  type ProviderSaturationShift,
  saturatedPinShift,
  spillSaturatedLead,
} from './provider-circuit-spillover.ts'
import { checkStreamDropEpisode } from './provider-contracts.ts'
import {
  compareFallbackLatency,
  type FallbackLatencyReason,
  latencyP99,
} from './provider-latency.ts'

export type {
  ProviderCircuitBreakerOptions,
  ProviderFallbackPinPolicy,
} from './provider-circuit-config.ts'
export type {
  ProviderFailbackDemotedLead,
  ProviderFailbackEvent,
  ProviderFailbackFaultKind,
  ProviderFailbackPolicy,
  ProviderFailbackRelease,
} from './provider-circuit-failback.ts'
export type {
  ProviderCircuitFailureInput,
  ProviderCircuitFailureKind,
} from './provider-circuit-failure.ts'
export type { ProviderSaturationShift } from './provider-circuit-spillover.ts'
export type { SessionKeyInput } from './provider-circuit-session-pins.ts'
export type {
  ProviderCircuitOutcome,
  ProviderCircuitProviderSnapshot,
  ProviderCircuitRouterSnapshot,
  ProviderCircuitState,
  ProviderCircuitTotals,
} from './provider-circuit-record.ts'

export interface ProviderCircuitOrderResult<T> {
  ordered: T[]
  allOpenFallback: boolean
  probeProviderId: string | null
  /** Canonical session key used for affinity (pass back to `recordSuccess` / `recordFailure`). */
  sessionKey: string | null
  /** Set when the leading candidate was demoted behind a non-demoted sibling (failback suppressed). */
  failbackDemoted: ProviderFailbackDemotedLead | null
  /** Set when this turn boundary released the session's fallback pin (the lead routes first again). */
  failbackReleased: ProviderFailbackRelease | null
  /** Set when this turn boundary moved the session off its saturated primary. */
  saturationShift: ProviderSaturationShift | null
}

/** Candidate shape the router orders (callers pass candidates in priority order; the router never re-ranks them). */
export interface ProviderCircuitCandidate {
  readonly id: string
  /** The model the provider serves; a flapping pin only ever shifts to a candidate of the same one. */
  readonly model?: string
}

type CandidateAvailability = 'routable' | 'probe' | 'open' | 'busy'

export class ProviderCircuitBreakerRouter {
  static readonly DEFAULTS: ProviderCircuitDefaults = Object.freeze({
    windowMs: 60_000,
    cooldownMs: 30_000,
    maxCooldownMs: 120_000,
    consecutiveFailureThreshold: 3,
    errorRateThreshold: 0.4,
    minCallsForErrorRate: 6,
    stallTimeoutMs: 30_000,
    maxStickySessions: 4096,
    probeLeaseMs: 120_000,
    maxTrackedProviders: 1024,
    maxWindowSamples: 512,
  })

  /**
   * Run-wide load-aware cooldown profile shared by every parallel hunter / planner / asset turn of a run (registered
   * budget: `RUN_SHARED_COOLDOWN_POLICY` in `core/budgets/run-safety-budgets-llm.ts`). Fail-available ordering still
   * routes to the earliest-expiring provider when all are cooling.
   */
  static readonly RUN_SHARED_COOLDOWN_POLICY: Readonly<Omit<ProviderCircuitBreakerOptions, 'now'>> =
    RUN_SHARED_COOLDOWN_POLICY

  private readonly now: () => number
  private readonly config: ProviderCircuitConfig
  private readonly providers = new Map<string, ProviderCircuitRecord>()
  private readonly sessionPins: SessionPins
  private readonly faultListeners = new Set<
    (fault: ProviderFailbackFaultKind, providerId: string) => void
  >()
  private readonly totals: Omit<ProviderCircuitTotals, 'activeStickySessions'> = {
    trips: 0,
    stickyHits: 0,
    stickyFailovers: 0,
    avoidedRetries: 0,
    allOpenFallbacks: 0,
  }

  constructor(options: ProviderCircuitBreakerOptions = {}) {
    this.now = options.now ?? liveHostRuntime.monotonicNow
    this.config = resolveConfig(options, ProviderCircuitBreakerRouter.DEFAULTS)
    this.sessionPins = new SessionPins(this.config.maxStickySessions)
  }

  /** Told of every independent transient fault episode (overlapping evidence counts once); returns the unsubscribe. */
  onFaultEpisode(
    listener: (fault: ProviderFailbackFaultKind, providerId: string) => void,
  ): () => void {
    this.faultListeners.add(listener)
    return () => void this.faultListeners.delete(listener)
  }

  /**
   * Whether another provider absorbs `providerId`'s faults right now: `CLOSED`, undemoted, and its latest outcome inside
   * the window is a served turn. An untried sibling is no evidence, and one that itself faulted is demoted.
   */
  siblingServesCleanly(providerId: string): boolean {
    const now = this.now()
    for (const [id, rec] of this.providers) {
      if (id === providerId || !this.isHealthy(id, now)) continue
      this.pruneWindow(rec, now)
      if (rec.outcomes.at(-1)?.ok === true) return true
    }
    return false
  }

  /** `CLOSED` and outside any failback demotion. */
  private isHealthy(providerId: string, now: number): boolean {
    return (
      this.availability(providerId, now) === 'routable' &&
      now >= failbackDemotedUntilMs(this.providers.get(providerId)?.failback)
    )
  }

  /** Canonical affinity key: a string is used as-is; objects resolve `investigatorId ?? sessionId`. */
  resolveSessionKey(session: SessionKeyInput): string | null {
    return resolveSessionKey(session)
  }

  /** Current state, evaluated at `now()` (an expired `OPEN` reports `HALF_OPEN`). */
  getProviderState(providerId: string): ProviderCircuitState {
    const rec = this.providers.get(providerId)
    return rec ? this.refresh(rec, this.now()).state : 'CLOSED'
  }

  /** Pinned provider for a session, if any. */
  getStickyProvider(session: SessionKeyInput): string | null {
    const key = this.resolveSessionKey(session)
    return key ? (this.sessionPins.get(key)?.providerId ?? null) : null
  }

  /** A conversation forked from `parent` starts on the provider that holds the parent's warm cache; its own pin wins. */
  inheritStickyProvider(session: string, parent: string): void {
    const warm = this.getStickyProvider(parent)
    if (warm !== null && this.getStickyProvider(session) === null)
      this.sessionPins.pin(session, warm, this.now())
  }

  /**
   * Order `orderProfiles` candidates: sticky pin first when routable, `OPEN` / probe-busy `HALF_OPEN`
   * candidates shed (counted as avoided retries), and a fail-available earliest-cooldown fallback
   * when nothing is routable. Claims the `HALF_OPEN` probe slot if the first candidate needs one. `isProviderSaturated`
   * tells which profiles would queue the call locally; `congestion` is what the session's last turn observed there.
   */
  orderCandidates<T extends ProviderCircuitCandidate>(
    candidates: readonly T[],
    session?: SessionKeyInput,
    isProviderSaturated: ProviderSaturationCheck = neverSaturated,
    congestion: PinCongestion | null = null,
  ): ProviderCircuitOrderResult<T> {
    const sessionKey = this.resolveSessionKey(session)
    if (!candidates.length) {
      return {
        ordered: [],
        allOpenFallback: false,
        probeProviderId: null,
        sessionKey,
        failbackDemoted: null,
        failbackReleased: null,
        saturationShift: null,
      }
    }
    const now = this.now()
    const failbackOf = (id: string) => this.providers.get(id)?.failback
    const { ranked, failbackDemoted } = rankFailbackCandidates(
      this.config.failback,
      candidates,
      failbackOf,
      now,
      id => this.rankDemotedUntilMs(candidates, id, now),
    )
    let routable: T[] = []
    const shed: T[] = []
    let openSkipped = 0
    for (const candidate of ranked) {
      const availability = this.availability(candidate.id, now)
      if (availability === 'routable' || availability === 'probe') routable.push(candidate)
      else {
        shed.push(candidate)
        if (availability === 'open') openSkipped++
      }
    }
    if (!routable.length) return { ...this.allOpenFallback(shed, sessionKey), failbackDemoted }
    this.totals.avoidedRetries += openSkipped
    const pinned = sessionKey ? this.sessionPins.get(sessionKey) : undefined
    let failbackReleased: ProviderFailbackRelease | null = null
    let saturationShift: ProviderSaturationShift | null = null
    let ledByPin = false
    if (sessionKey !== null && pinned !== undefined) {
      // KV-warm stickiness: a routable pin leads even when a higher-priority candidate has recovered (no mid-session
      // failback). A shed pin falls through to candidate order; the turn's next successful hop re-pins the session.
      // A slow FALLBACK pin is released here, at the turn boundary, once the lead may be tried again.
      // Only a pin configured BELOW the lead is a fallback pin; a pin on a higher-priority provider that a transient
      // demotion merely ranked behind the lead keeps leading (never bounce a KV-warm primary pin to a sibling).
      const pinnedIdx = routable.findIndex(c => c.id === pinned.providerId)
      const configuredIdx = (id: string) => candidates.findIndex(c => c.id === id)
      const isFallbackPin =
        pinnedIdx > 0 && configuredIdx(pinned.providerId) > configuredIdx(routable[0].id)
      const shiftIdx = pinnedIdx < 0 ? -1 : this.flappingPinShift(routable, pinnedIdx, now)
      if (pinnedIdx < 0) this.totals.stickyFailovers++
      else if (shiftIdx >= 0) {
        // The pin itself moves only when the sibling serves (`recordSuccess`).
        this.totals.stickyFailovers++
        routable.unshift(...routable.splice(shiftIdx, 1))
        ledByPin = true
      } else if (
        congestion !== null &&
        !isFallbackPin &&
        !pinned.shiftedForSaturation &&
        (saturationShift = saturatedPinShift(
          routable,
          routable[pinnedIdx],
          congestion,
          isProviderSaturated,
          id => this.absorbsPin(id, pinned.providerId, now),
        )) !== null
      ) {
        const { toProfileId } = saturationShift
        this.sessionPins.spendSaturationShift(sessionKey)
        this.totals.stickyFailovers++
        const targetIdx = routable.findIndex(c => c.id === toProfileId)
        routable.unshift(...routable.splice(targetIdx, 1))
        ledByPin = true
      } else if (
        isFallbackPin &&
        !isProviderSaturated(routable[0].id) &&
        (failbackReleased = this.releaseFallbackPin(sessionKey, pinned, routable[0].id, now)) !==
          null
      ) {
        this.sessionPins.release(sessionKey)
      } else {
        this.totals.stickyHits++
        if (pinnedIdx > 0) routable.unshift(...routable.splice(pinnedIdx, 1))
        ledByPin = true
      }
    }
    if (!ledByPin)
      routable = spillSaturatedLead(routable, isProviderSaturated, id => this.isHealthy(id, now))
    const first = routable[0]
    this.claimFirstSample(first.id, now)
    const probeProviderId =
      this.availability(first.id, now) === 'probe' ? this.claimProbe(first.id, now) : null
    return {
      ordered: routable,
      allOpenFallback: false,
      probeProviderId,
      sessionKey,
      failbackDemoted,
      failbackReleased,
      saturationShift,
    }
  }

  /** Index of the healthy same-model sibling, not measured slow, that takes over from a flapping pin; `-1` keeps the pin. */
  private flappingPinShift(
    routable: readonly ProviderCircuitCandidate[],
    pinnedIdx: number,
    now: number,
  ): number {
    const pinned = routable[pinnedIdx]
    if (!isFlapping(this.providers.get(pinned.id), now)) return -1
    return routable.findIndex(
      c =>
        c.id !== pinned.id &&
        (c.model === pinned.model || sameModelFamily(c.model, pinned.model)) &&
        this.absorbsPin(c.id, pinned.id, now),
    )
  }

  /** Whether a warm conversation may move to `id`: healthy, and not measured slow next to its pin. */
  private absorbsPin(id: string, pinnedId: string, now: number): boolean {
    return (
      this.isHealthy(id, now) && this.fallbackVerdict(id, pinnedId, now)?.reason !== 'slow_fallback'
    )
  }

  /** Why turns should leave `fallbackId` for `leadId`; `null` keeps them (a sibling is already measuring the lead). */
  private fallbackVerdict(
    fallbackId: string,
    leadId: string,
    now: number,
  ): FallbackLatencyReason | null {
    const { fallbackPin, probeLeaseMs } = this.config
    if (fallbackPin === null) return null
    const lead = this.providers.get(leadId)
    const verdict = compareFallbackLatency(
      this.providers.get(fallbackId)?.latencySamples ?? [],
      lead?.latencySamples ?? [],
      fallbackPin.slowFallbackLatencyRatio,
    )
    const measuring =
      verdict?.reason === 'unmeasured_lead' && isFirstSampleInFlight(lead, probeLeaseMs, now)
    return measuring ? null : verdict
  }

  /** The cap on a demotion that leaves only a slow fallback to serve. */
  private slowFallbackHoldMs(): number | undefined {
    return this.config.fallbackPin?.slowFallbackProbeCooldownMs ?? this.config.failback?.floorMs
  }

  /** When `id`'s demotion stops ranking it last: capped when the lower-priority candidate it yields to is slow. */
  private rankDemotedUntilMs(
    candidates: readonly ProviderCircuitCandidate[],
    id: string,
    now: number,
  ): number {
    const state = this.providers.get(id)?.failback
    const untilMs = failbackDemotedUntilMs(state)
    if (now >= untilMs) return untilMs
    const fallbacks = candidates.slice(candidates.findIndex(c => c.id === id) + 1).filter(c => {
      const availability = this.availability(c.id, now)
      return availability === 'routable' || availability === 'probe'
    })
    const standIn = fallbacks.find(c => this.isHealthy(c.id, now)) ?? fallbacks[0]
    if (!standIn || this.fallbackVerdict(standIn.id, id, now) === null) return untilMs
    return effectiveFailbackDemotedUntilMs(state, this.slowFallbackHoldMs())
  }

  /**
   * Turn-boundary fallback failback: release a pin that sits behind a higher-priority `lead` (routable, or `HALF_OPEN` with
   * its probe slot free) once the capped demotion ended and the fallback is slow relative to it, or the lead is unmeasured.
   * `null` keeps the pin: a healthy KV-warm pin never expires by age.
   */
  private releaseFallbackPin(
    sessionKey: string,
    pinned: SessionPin,
    leadId: string,
    now: number,
  ): ProviderFailbackRelease | null {
    const verdict = this.fallbackVerdict(pinned.providerId, leadId, now)
    const lead = this.providers.get(leadId)?.failback
    if (verdict === null || now < effectiveFailbackDemotedUntilMs(lead, this.slowFallbackHoldMs()))
      return null
    return {
      ...verdict,
      sessionKey,
      fromProfileId: pinned.providerId,
      toProfileId: leadId,
      pinAgeMs: Math.floor(now - pinned.pinnedAtMs),
    }
  }

  /**
   * Record a successful turn: closes the circuit (probe or late success) and pins the session. When the
   * caller passes `startedAtMs` and the attempt began BEFORE the provider's latest trip, the success is
   * stale evidence (a sibling observed the provider failing after this call was already in flight): the
   * session is pinned but the `OPEN` / `HALF_OPEN` state and its probe slot are left untouched. `latencyMs` (the
   * observed turn latency) always folds into the rolling latency samples, stale or not: it is a real observation.
   */
  recordSuccess(
    providerId: string,
    session?: SessionKeyInput,
    opts: { readonly startedAtMs?: number; readonly latencyMs?: number } = {},
  ): readonly ProviderFailbackEvent[] {
    const now = this.now()
    const rec = this.refresh(this.ensure(providerId), now)
    rec.firstSampleClaimedAtMs = null
    const events = noteFailbackSuccess(
      this.config.failback,
      providerId,
      rec.failback,
      opts.startedAtMs ?? now,
      now,
    )
    if (
      typeof opts.latencyMs === 'number' &&
      Number.isFinite(opts.latencyMs) &&
      opts.latencyMs >= 0
    ) {
      rec.latencySamples.push(opts.latencyMs)
      if (rec.latencySamples.length > this.config.maxWindowSamples) rec.latencySamples.shift()
    }
    if (
      rec.state !== 'CLOSED' &&
      typeof opts.startedAtMs === 'number' &&
      rec.lastTripAtMs !== null &&
      opts.startedAtMs < rec.lastTripAtMs
    ) {
      this.pin(session, providerId, now)
      return events
    }
    if (rec.state !== 'CLOSED') {
      rec.state = 'CLOSED'
      rec.consecutiveOpens = 0
      rec.cooldownUntilMs = null
      rec.outcomes = []
    }
    rec.halfOpenProbeInFlight = false
    rec.probeClaimedAtMs = null
    rec.kindStreak = null
    if (this.config.stallStrikeDecayMs === 0) rec.stallStrikes = 0
    this.pushOutcome(rec, { atMs: now, ok: true, retryableError: false }, now)
    this.pin(session, providerId, now)
    return events
  }

  /** Remaining `OPEN` cooldown in whole ms, rounded up so a wait on it never wakes early (0 when routable or half-open). */
  cooldownRemainingMs(providerId: string): number {
    const rec = this.providers.get(providerId)
    if (!rec) return 0
    const now = this.now()
    this.refresh(rec, now)
    return rec.state === 'OPEN' && rec.cooldownUntilMs !== null
      ? Math.max(0, Math.ceil(rec.cooldownUntilMs - now))
      : 0
  }

  /**
   * Rolling nearest-rank p99 of a provider's observed successful-turn latency (`null` before any served turn). A served
   * turn's latency upper-bounds its time-to-first-token, so it floors the failover switch window and the one-stall trip.
   */
  rollingLatencyP99Ms(providerId: string): number | null {
    const rec = this.providers.get(providerId)
    return rec ? latencyP99(rec.latencySamples) : null
  }

  /**
   * Record a typed failure: updates the sliding window / streak, trips `OPEN` when warranted, and escalates the failback
   * demotion once per independent fault episode (overlapping or same-burst evidence escalates neither). Returns the
   * failback transitions for the caller's telemetry.
   */
  recordFailure(
    providerId: string,
    failure: ProviderCircuitFailureInput,
    _session?: SessionKeyInput,
  ): readonly ProviderFailbackEvent[] {
    const now = this.now()
    const rec = this.refresh(this.ensure(providerId), now)
    const severity = classifyFailure(failure, this.config.stallTimeoutMs)
    if (severity === 'neutral') {
      // Non-provider errors never penalize health; just release a probe slot without a verdict.
      rec.halfOpenProbeInFlight = false
      rec.probeClaimedAtMs = null
      rec.firstSampleClaimedAtMs = null
      return []
    }
    // Overlapping evidence: in flight when the last counted failure (and any trip it caused) was observed, so the same
    // episode. It never strikes, re-trips a `HALF_OPEN` circuit (the probe slot is not its own), or escalates.
    if (
      typeof failure.startedAtMs === 'number' &&
      rec.lastCountedFailureAtMs !== null &&
      failure.startedAtMs < rec.lastCountedFailureAtMs
    )
      return []
    rec.firstSampleClaimedAtMs = null
    // Every stall-shaped failure (`stall_timeout`, or a `stall` past `stallTimeoutMs`) extends ONE stall streak.
    const streakKind: ProviderCircuitFailureKind =
      severity === 'stall' ? 'stall_timeout' : failure.kind
    const prior =
      rec.kindStreak &&
      rec.kindStreak.kind === streakKind &&
      now - rec.kindStreak.lastAtMs <= this.config.windowMs
        ? rec.kindStreak
        : null
    // The AIMD governor absorbs a 429 burst first: a 429 inside its decrease cooldown of the last counted strike is the
    // same burst (one strike, one outcome), so concurrent 429s never trip the shared circuit on their own.
    if (
      rec.state === 'CLOSED' &&
      streakKind === 'rate_limited' &&
      prior !== null &&
      now - prior.lastAtMs < this.config.rateLimitStrikeSpacingMs
    )
      return []
    this.pushOutcome(rec, { atMs: now, ok: false, retryableError: severity === 'retryable' }, now)
    rec.lastCountedFailureAtMs = now
    const fault = failbackFaultKind(failure.kind)
    if (fault !== null) for (const listener of this.faultListeners) listener(fault, providerId)
    const { failback, windowMs } = this.config
    if (failback !== null && (fault === 'stream_drop' || fault === 'stall_timeout'))
      noteStreamFault(
        rec.flapping,
        {
          windowMs,
          threshold: failback.stickyConsecutiveStalls,
          cooldownMs: failback.stickyCooldownMs,
        },
        now,
      )
    const events = noteFailbackFaultEpisode(
      this.config.failback,
      providerId,
      rec.failback,
      failure.kind,
      now,
      this.slowFallbackHoldMs(),
    )
    const streak = prior ? prior.count + 1 : 1
    if (streakKind === 'stream_drop')
      checkStreamDropEpisode({
        strikes: streak - (prior?.count ?? 0),
        demotions: events.filter(e => e.kind === 'demoted').length,
        failbackPolicy: this.config.failback !== null,
      })
    rec.kindStreak = { kind: streakKind, count: streak, lastAtMs: now }
    if (rec.state === 'OPEN') return events
    // The one-stall p99 bypass needs a stall that reached `stallTimeoutMs`: a shorter transient blip only demotes.
    const stallTrips =
      severity === 'stall' &&
      (streak >= this.config.stallTripThreshold ||
        this.outlastsRollingP99(rec, failure.stallDurationMs))
    if (
      rec.state === 'HALF_OPEN' ||
      stallTrips ||
      shouldTrip(rec, this.config) ||
      kindStreakTrips(failure.kind, streak, this.config)
    ) {
      this.trip(rec, now, failure.retryAfterMs, severity === 'stall' ? 'stall' : failure.kind)
    }
    return events
  }

  /** A stall that waited longer than the provider's rolling served-latency p99 is anomalous on its own (one strike). */
  private outlastsRollingP99(
    rec: ProviderCircuitRecord,
    stallDurationMs: number | null | undefined,
  ): boolean {
    if (typeof stallDurationMs !== 'number' || !Number.isFinite(stallDurationMs)) return false
    if (stallDurationMs < this.config.stallTimeoutMs) return false
    const p99 = latencyP99(rec.latencySamples)
    return p99 !== null && stallDurationMs > p99
  }

  getSnapshot(): ProviderCircuitRouterSnapshot {
    const now = this.now()
    const providers = new Map<string, ProviderCircuitProviderSnapshot>()
    for (const [id, stored] of this.providers) {
      const rec = this.refresh(stored, now)
      this.pruneWindow(rec, now)
      const windowCalls = rec.outcomes.length
      const windowErrors = rec.outcomes.reduce((n, o) => n + (o.ok ? 0 : 1), 0)
      providers.set(id, {
        state: rec.state,
        trips: rec.trips,
        consecutiveFailures: rec.consecutiveFailures,
        consecutiveOpens: rec.consecutiveOpens,
        windowCalls,
        windowErrors,
        errorRate: windowCalls ? windowErrors / windowCalls : 0,
        cooldownUntilMs: rec.cooldownUntilMs,
        halfOpenProbeInFlight: rec.halfOpenProbeInFlight,
      })
    }
    return {
      providers: Object.fromEntries(providers),
      totals: { ...this.totals, activeStickySessions: this.sessionPins.activeCount() },
    }
  }

  private allOpenFallback<T extends ProviderCircuitCandidate>(
    shed: T[],
    sessionKey: string | null,
  ): ProviderCircuitOrderResult<T> {
    this.totals.allOpenFallbacks++
    const cooldownOf = (id: string): number =>
      this.providers.get(id)?.cooldownUntilMs ?? Number.NEGATIVE_INFINITY
    const ordered = shed
      .map((candidate, idx) => ({ candidate, idx, until: cooldownOf(candidate.id) }))
      .sort((a, b) => a.until - b.until || a.idx - b.idx)
      .map(entry => entry.candidate)
    return {
      ordered,
      allOpenFallback: true,
      probeProviderId: null,
      sessionKey,
      failbackDemoted: null,
      failbackReleased: null,
      saturationShift: null,
    }
  }

  private availability(providerId: string, now: number): CandidateAvailability {
    const rec = this.providers.get(providerId)
    if (!rec) return 'routable'
    this.refresh(rec, now)
    if (rec.state === 'CLOSED') return 'routable'
    if (rec.state === 'OPEN') return 'open'
    return rec.halfOpenProbeInFlight ? 'busy' : 'probe'
  }

  private claimProbe(providerId: string, now: number): string {
    const rec = this.ensure(providerId)
    rec.halfOpenProbeInFlight = true
    rec.probeClaimedAtMs = now
    return providerId
  }

  /** A turn routed to a profile without latency samples measures it; siblings on a measured fallback wait for the result. */
  private claimFirstSample(providerId: string, now: number): void {
    const { fallbackPin, probeLeaseMs } = this.config
    if (fallbackPin === null) return
    const rec = this.ensure(providerId)
    if (rec.latencySamples.length === 0 && !isFirstSampleInFlight(rec, probeLeaseMs, now))
      rec.firstSampleClaimedAtMs = now
  }

  /** Lazy time-driven transitions: expired `OPEN` -> `HALF_OPEN`; stale probe leases reclaimed. */
  private refresh(rec: ProviderCircuitRecord, now: number): ProviderCircuitRecord {
    if (rec.state === 'OPEN' && rec.cooldownUntilMs !== null && now >= rec.cooldownUntilMs) {
      rec.state = 'HALF_OPEN'
      rec.halfOpenProbeInFlight = false
      rec.probeClaimedAtMs = null
    }
    if (
      rec.state === 'HALF_OPEN' &&
      rec.halfOpenProbeInFlight &&
      rec.probeClaimedAtMs !== null &&
      now - rec.probeClaimedAtMs >= this.config.probeLeaseMs
    ) {
      rec.halfOpenProbeInFlight = false
      rec.probeClaimedAtMs = null
    }
    return rec
  }

  private trip(
    rec: ProviderCircuitRecord,
    now: number,
    retryAfterMs: number | null | undefined,
    cause: ProviderCircuitFailureKind | 'stall',
  ): void {
    rec.consecutiveOpens++
    rec.trips++
    rec.lastTripAtMs = now
    this.totals.trips++
    const backoff = tripBackoffMs(rec, now, cause, this.config)
    const hinted =
      typeof retryAfterMs === 'number' && Number.isFinite(retryAfterMs) && retryAfterMs > 0
        ? Math.min(retryAfterMs, this.config.maxCooldownMs)
        : 0
    rec.state = 'OPEN'
    rec.cooldownUntilMs = now + Math.max(backoff, hinted)
    rec.halfOpenProbeInFlight = false
    rec.probeClaimedAtMs = null
  }

  private pushOutcome(
    rec: ProviderCircuitRecord,
    outcome: ProviderCircuitOutcome,
    now: number,
  ): void {
    rec.outcomes.push(outcome)
    this.pruneWindow(rec, now)
  }

  private pruneWindow(rec: ProviderCircuitRecord, now: number): void {
    const floor = now - this.config.windowMs
    let drop = 0
    while (drop < rec.outcomes.length && rec.outcomes[drop].atMs < floor) drop++
    const overflow = rec.outcomes.length - drop - this.config.maxWindowSamples
    if (overflow > 0) drop += overflow
    if (drop > 0) rec.outcomes.splice(0, drop)
    // Consecutive failures are the trailing error streak inside the window (errors older than
    // `windowMs` never count; neutral errors are not recorded and never break or extend a streak).
    let streak = 0
    for (let i = rec.outcomes.length - 1; i >= 0 && !rec.outcomes[i].ok; i--) streak++
    rec.consecutiveFailures = streak
  }

  private ensure(providerId: string): ProviderCircuitRecord {
    const existing = this.providers.get(providerId)
    if (existing) return existing
    if (this.providers.size >= this.config.maxTrackedProviders) {
      const oldest = this.providers.keys().next()
      if (!oldest.done) this.providers.delete(oldest.value)
    }
    const rec = emptyRecord()
    this.providers.set(providerId, rec)
    return rec
  }

  private pin(session: SessionKeyInput, providerId: string, now: number): void {
    const key = this.resolveSessionKey(session)
    if (key) this.sessionPins.pin(key, providerId, now)
  }
}
