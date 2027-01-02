/**
 * The run's ONE per-origin circuit breaker (C47-MWPI W1-S6: the engine's former `HostTimeoutBreaker` is folded in).
 * One state machine per origin serves two seams:
 *
 *   - Broker wire seam (Council 14 S2): every wire dial the `RequestBroker` makes (each redirect hop, batch member,
 *     race-burst stream, WebSocket upgrade) passes through `acquireOriginWirePermit` pre-dial. An operator may set a
 *     per-origin token bucket (`wireBurstRequests` capacity, `wireRefillRps` refill; 0 = fixed budget) and a run-wide
 *     ceiling, which fail closed pre-dial (`OriginBudgetDenialReason`); with neither, dials are not capped.
 *   - Engine/orchestration send seam: `sendThroughHostBreaker` bounds each live probe with `requestTimeoutMs`, fails
 *     fast (zero network, a {@link HostNotAsked}) on a quarantined origin, and keeps per-origin coverage stats.
 *
 * Tarpit: `k` consecutive timeouts quarantine THAT origin for a bounded cooldown that doubles per re-trip (15 min cap).
 * After it ONE half-open probe is admitted and owns a probe token: a completion closes the quarantine, the owner's
 * timeout re-trips it, and a stale (non-owner) verdict never releases or escalates it. A dial that completes (however
 * slowly) is proof of life: latency feeds the EWMA telemetry, never a quarantine; completions slower than the tarpit
 * threshold (the long intentional delay / `timing_dose` class) are tallied as tarpit-exempt. Rate-limit deferrals
 * (`BrokerThrottled`: route-scoped 429 Retry-After / admission waits) are never timeouts and never quarantine.
 *
 * A hop that dials a lab fork keeps its own state per fork lane (`ForkBreakerScope`): a hung fork quarantines itself, never
 * a sibling fork or the live origin. Coverage tallies and the run-wide ceiling still add up every lane of an origin.
 *
 * Denials surface once per origin as structured `OriginBudgetEvent` telemetry (no URLs beyond the origin, no request
 * material). Broker breakers are run-scoped (one per run id, drained by `registerRunDisposer`).
 */
import { createHash } from 'node:crypto'
import { runtimeConfigEnv, type ConfigEnv } from '../../core/config/index.ts'
import { type HostRuntime, liveHostRuntime } from '../../core/fx/host-runtime.ts'
import { err as failed, ok, type Result } from '../../core/fx/result.ts'
import { isPrincipalCredentialHeader } from '../../core/http/credential-headers.ts'
import { toCanonicalOrigin, type CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { RuntimeForkDial } from '../../core/ports/kovo-scan-runtime-http.ts'
import { registerRunDisposer } from '../../run-disposers.ts'
import { cookieValueStrength } from '../identity/cookie-ablation.ts'
import { wireFailureOf, type WireFailureKind } from '../egress/wire-stream.ts'
import { ForkAdmissionLanes, forkLaneDetail, type LoadSource } from './broker-fork-admission.ts'
import { type OriginBudgetDenialReason, wireBurstCapacity } from './origin-wire-budget.ts'

export type OriginWirePermit =
  | { readonly ok: true; readonly remaining: number }
  | { readonly ok: false; readonly reason: OriginBudgetDenialReason; readonly firstDenial: boolean }
export type OriginBudgetEventKind = 'broker.wire_budget_exhausted' | 'broker.origin_quarantined'
export interface OriginBudgetEvent {
  readonly kind: OriginBudgetEventKind; readonly origin: string; readonly reason: string
  readonly from: LoadSource
}
/** One lab fork's own breaker state: `lane` is the loopback forwarder its bytes reach, `origin` the target it copies. */
export interface ForkBreakerScope { readonly origin: CanonicalOrigin; readonly lane: string }
/** Whose breaker state a send uses: the live origin's, or one fork's. */
export type BreakerScope = CanonicalOrigin | ForkBreakerScope

/** The scope of a hop admitted on `lane` (`ForkAdmissionLanes.laneOf`): the origin's own lane is the live origin. */
export const breakerScopeOf = (origin: CanonicalOrigin, lane: string): BreakerScope =>
  toCanonicalOrigin(lane) === origin ? origin : { origin, lane }
const scopeOriginOf = (scope: string | ForkBreakerScope): string => typeof scope === 'string' ? scope : scope.origin
const scopeLabelOf = (scope: BreakerScope): string =>
  typeof scope === 'string' ? scope : `fork lane ${scope.lane} of ${scope.origin}`
const sourceOf = (scope: BreakerScope): LoadSource =>
  typeof scope === 'string' ? 'live_target' : { forkLane: scope.lane }
/**
 * One timeout/completion verdict. `newlyQuarantined` is true for every (re-)trip; `halfOpenRetrip` marks the re-trip of a
 * failed half-open probe (the engine emits `host.quarantined` once per closed->open trip, not per re-trip).
 */
export interface TarpitTransition {
  readonly newlyQuarantined: boolean; readonly halfOpenRetrip: boolean; readonly consecutiveTimeouts: number; readonly reason?: string
}

export interface OriginBudgetBreakerConfig {
  /** Operator budget: per-origin token-bucket capacity in wire dials (unset = no per-origin cap). */
  readonly wireBurstRequests?: number
  /** Per-origin refill rate; `0` or unset makes the bucket a fixed per-run budget. */
  readonly wireRefillRps?: number
  /** Optional run-wide ceiling across every origin (unset = no run-wide cap). */
  readonly runWireRequests?: number
  /** Consecutive timeouts on one origin that quarantine it. */
  readonly tarpitConsecutiveTimeouts?: number
  /** First half-open cooldown; doubles per re-trip up to 15 min. */
  readonly tarpitCooldownMs?: number
  /** Per-request deadline engine/orchestration sends pass to the broker (`[1s, 60s]`, the broker's own clamp). */
  readonly requestTimeoutMs?: number
  /** Latency EWMA (ms) above which the snapshot flags an origin as `slow` (telemetry only; never a quarantine). */
  readonly tarpitThresholdMs?: number
  /** EWMA smoothing factor in (0, 1]. */
  readonly latencyEwmaAlpha?: number
  /** Monotonic ms clock (default: the live `HostRuntime`); the composition root passes the run broker's. */
  readonly now?: () => number
}

export interface OriginBudgetSnapshot {
  readonly origin: string; readonly forkLane?: string; readonly remaining: number; readonly granted: number; readonly denied: number
  readonly consecutiveTimeouts: number; readonly latencyEwmaMs: number | null; readonly slow: boolean
  readonly quarantined: boolean; readonly quarantinedUntil: number | null; readonly quarantineTrips: number
  readonly tarpitExempt: number
}

/** Pure admission lookup result (`halfOpenProbe`: the cooldown expired and the next caller may probe). */
export interface HostCheckResult { readonly quarantined: boolean; readonly reason?: string; readonly halfOpenProbe?: boolean }
/** Why Kovo did not ask an address. The request was refused here, so nothing of it was ever sent. */
export type HostNotAsked =
  /** It stopped answering. `hasAnswered`: it did answer earlier in this run (it may be restarting), or never (a dead host). */
  | { readonly kind: 'quarantined'; readonly origin: string; readonly reason: string; readonly hasAnswered: boolean }
  /** The run tracks as many addresses as it can, and this is a new one. */
  | { readonly kind: 'untracked'; readonly origin: string; readonly reason: string }
  /** It is no http(s) / ws(s) address. */
  | { readonly kind: 'unreadable'; readonly origin: string; readonly reason: string }
/** Admission with explicit half-open probe ownership: `probeToken` is non-null ONLY for the caller that claimed the slot. */
export type HostAdmission = Result<{ readonly probeToken: number | null }, HostNotAsked>
/**
 * Probe ownership passed to verdict methods: the admission's token (`null` = this request owns no probe). Omitted only by
 * trusted direct callers (wire seam, quarantine inheritance, single-threaded tests), which act on the current probe.
 */
export type HostProbeOwner = number | null | undefined
/** Per-origin engine coverage stats (only origins that were actually probed). */
export interface HostBreakerOriginStats {
  readonly origin: string; readonly responses: number; readonly timeouts: number
  readonly consecutiveTimeouts: number; readonly quarantined: boolean; readonly reason?: string
  readonly throttled: number; readonly recoveries: number; readonly tarpitExempt: number
}
/** SE-11 run counters (`broker.*` names) the session close projects onto the run's seam trace. */
export interface OriginBreakerCounters {
  readonly 'broker.timing_dose_tarpit_exempt': number
  readonly 'broker.route_429_throttled': number
  readonly 'broker.origin_recoveries': number
}

export const DEFAULT_TARPIT_THRESHOLD_MS = 15_000
// kovo-cap: physical:TARPIT_TIMEOUT_STREAK — k wire timeouts in a row (each already bounded by the request deadline).
const TARPIT_CONSECUTIVE_TIMEOUTS = 3
// kovo-cap: physical:HOST_TIMEOUT_STREAK — engine sends trip after 4 consecutive deadline timeouts (`KOVO_V9_MAX_CONSECUTIVE_TIMEOUTS`).
const HOST_CONSECUTIVE_TIMEOUTS = 4
// kovo-cap: physical:HOST_TIMEOUT_STREAK_CEILING — operator-configured streak clamp.
const HOST_CONSECUTIVE_TIMEOUTS_CEILING = 50
/** Engine per-request deadline (`KOVO_V9_HTTP_TIMEOUT_MS`), clamped like the broker's own `[1s, 60s]` request timeout. */
const HOST_REQUEST_TIMEOUT_MS = 12_000
const MIN_REQUEST_TIMEOUT_MS = 1_000
const MAX_REQUEST_TIMEOUT_MS = 60_000
const LATENCY_EWMA_ALPHA = 0.3
/** First tarpit cooldown before the half-open probe; doubles per consecutive re-trip. */
const TARPIT_COOLDOWN_BASE_MS = 30_000
const TARPIT_COOLDOWN_MAX_MS = 15 * 60_000
// kovo-cap: physical:ORIGIN_BUDGET_OOM_GUARD — distinct origins tracked per run (beyond it, new origins fail closed).
const ORIGIN_STATES_PER_RUN = 4_096
const UNTRACKED_ORIGIN_REASON = 'per-run origin tracking ceiling reached'
const UNPARSABLE_ORIGIN_REASON = 'origin is not a canonical http(s)/ws(s) origin'

/** An address that has no canonical origin. */
const unreadableAddress = (origin: string): HostNotAsked => ({ kind: 'unreadable', origin, reason: UNPARSABLE_ORIGIN_REASON })

interface OriginState {
  readonly origin: CanonicalOrigin
  tokens: number; lastRefill: number; granted: number; denied: number
  consecutiveTimeouts: number; lastTimeoutAt: number; ewmaMs: number | null
  quarantineReason: string | null; quarantinedUntil: number; quarantineTrips: number
  /** Active half-open probe token (`0` = none in flight). */
  probeToken: number
  exhaustionReported: boolean
  /** This very process answered an HTTP response (a fork's answer says nothing about the live origin). */
  answered: boolean
  tarpitExempt: number
  readonly tally: OriginTally
}

/** Coverage counts of one logical origin, summed over the live target and its forks. */
interface OriginTally { responses: number; timeouts: number; throttled: number; recoveries: number; tarpitExempt: number }

function positiveOr(raw: number | undefined, fallback: number, allowZero = false): number {
  return typeof raw === 'number' && Number.isFinite(raw) && (raw > 0 || (allowZero && raw === 0)) ? raw : fallback
}

function clampInt(raw: unknown, fallback: number, min: number, max: number): number {
  const n = typeof raw === 'string' && raw.trim() !== '' ? Number(raw) : typeof raw === 'number' ? raw : Number.NaN
  return Number.isFinite(n) ? Math.min(max, Math.max(min, Math.trunc(n))) : fallback
}

/** Engine/orchestration send-seam overrides (composition root input). */
export interface HostTimeoutOptions {
  readonly maxConsecutiveTimeouts?: number
  readonly requestTimeoutMs?: number
  /** First half-open cooldown (`KOVO_V9_HOST_QUARANTINE_COOLDOWN_MS`). */
  readonly quarantineCooldownMs?: number
  /** Monotonic ms clock (default: the live `HostRuntime`); the composition root passes the run broker's. */
  readonly now?: () => number
}

/**
 * Resolve the engine send-seam breaker config: explicit option > `KOVO_V9_HTTP_TIMEOUT_MS` /
 * `KOVO_V9_MAX_CONSECUTIVE_TIMEOUTS` / `KOVO_V9_HOST_QUARANTINE_COOLDOWN_MS` > defaults (all clamped).
 */
export function resolveHostTimeoutConfig(opts: HostTimeoutOptions = {}, env: ConfigEnv = runtimeConfigEnv()): OriginBudgetBreakerConfig {
  return {
    requestTimeoutMs: clampInt(opts.requestTimeoutMs ?? env.KOVO_V9_HTTP_TIMEOUT_MS, HOST_REQUEST_TIMEOUT_MS,
      MIN_REQUEST_TIMEOUT_MS, MAX_REQUEST_TIMEOUT_MS),
    tarpitConsecutiveTimeouts: clampInt(opts.maxConsecutiveTimeouts ?? env.KOVO_V9_MAX_CONSECUTIVE_TIMEOUTS, HOST_CONSECUTIVE_TIMEOUTS,
      1, HOST_CONSECUTIVE_TIMEOUTS_CEILING),
    tarpitCooldownMs: clampInt(opts.quarantineCooldownMs ?? env.KOVO_V9_HOST_QUARANTINE_COOLDOWN_MS, TARPIT_COOLDOWN_BASE_MS,
      MIN_REQUEST_TIMEOUT_MS, TARPIT_COOLDOWN_MAX_MS),
    ...(opts.now ? { now: opts.now } : {}),
  }
}

export class OriginBudgetBreaker {
  /** Per-request deadline engine/orchestration sends pass to the broker. */
  readonly requestTimeoutMs: number
  /** Consecutive timeouts that quarantine an origin. */
  readonly maxConsecutiveTimeouts: number
  /** First half-open cooldown (doubles per re-trip). */
  readonly quarantineCooldownMs: number
  private readonly burst: number
  private readonly refillRps: number
  private readonly runCap: number
  private readonly tarpitMs: number
  private readonly alpha: number
  private readonly clock: () => number
  private readonly origins = new Map<CanonicalOrigin, OriginState>()
  /** Fork lane -> its state (bounded by loopback ports: a port a new fork took over drops its last owner's state). */
  private readonly forks = new Map<string, OriginState>()
  private readonly tallies = new Map<CanonicalOrigin, OriginTally>()
  private readonly lanes = new ForkAdmissionLanes(lane => this.forgetForkLane(lane))
  private runGranted = 0
  private nextProbeToken = 1
  private untrackedOriginReported = false

  constructor(config: OriginBudgetBreakerConfig = {}) {
    this.burst = wireBurstCapacity(config.wireBurstRequests)
    this.refillRps = positiveOr(config.wireRefillRps, 0, true)
    this.runCap = Math.floor(positiveOr(config.runWireRequests, Number.POSITIVE_INFINITY))
    this.maxConsecutiveTimeouts = Math.max(1, Math.floor(positiveOr(config.tarpitConsecutiveTimeouts, TARPIT_CONSECUTIVE_TIMEOUTS)))
    this.quarantineCooldownMs = Math.min(TARPIT_COOLDOWN_MAX_MS, positiveOr(config.tarpitCooldownMs, TARPIT_COOLDOWN_BASE_MS))
    this.requestTimeoutMs = clampInt(config.requestTimeoutMs, HOST_REQUEST_TIMEOUT_MS, MIN_REQUEST_TIMEOUT_MS, MAX_REQUEST_TIMEOUT_MS)
    this.tarpitMs = positiveOr(config.tarpitThresholdMs, DEFAULT_TARPIT_THRESHOLD_MS)
    this.alpha = Math.min(1, positiveOr(config.latencyEwmaAlpha, LATENCY_EWMA_ALPHA))
    this.clock = config.now ?? liveHostRuntime.monotonicNow
  }

  /** The breaker's clock (send seams time completions with it so injected test clocks stay authoritative). */
  now(): number {
    return this.clock()
  }

  /** The scope of one send: its fork's own lane when it dials one, else the live origin (`rawOrigin` as the hop spells it). */
  dialScope(rawOrigin: string, forkDial: RuntimeForkDial | null): Result<BreakerScope, HostNotAsked> {
    const origin = toCanonicalOrigin(rawOrigin)
    if (origin === null) return failed(unreadableAddress(rawOrigin))
    const lane = this.lanes.laneOf('', { origin: rawOrigin, forkDial })
    return ok(breakerScopeOf(origin, lane))
  }

  /** Drop a fork lane's state: its forwarder port now serves another fork. */
  forgetForkLane(lane: string): void {
    this.forks.delete(lane)
  }

  /** Tracked state for `scope`; `null` (fail closed) for an unparsable origin or past the per-run tracking ceiling. */
  private state(scope: string | ForkBreakerScope): OriginState | null {
    const key = toCanonicalOrigin(scopeOriginOf(scope))
    if (key === null) return null
    const existing = this.tracked(scope)
    if (existing) return existing
    let tally = this.tallies.get(key)
    if (!tally) {
      if (this.tallies.size >= ORIGIN_STATES_PER_RUN) return null
      tally = { responses: 0, timeouts: 0, throttled: 0, recoveries: 0, tarpitExempt: 0 }
      this.tallies.set(key, tally)
    }
    const created: OriginState = {
      origin: key, tokens: this.burst, lastRefill: this.clock(), granted: 0, denied: 0, consecutiveTimeouts: 0, lastTimeoutAt: -Infinity,
      ewmaMs: null, quarantineReason: null, quarantinedUntil: 0, quarantineTrips: 0, probeToken: 0, exhaustionReported: false,
      answered: false, tarpitExempt: 0, tally,
    }
    if (typeof scope === 'string') this.origins.set(key, created)
    else this.forks.set(scope.lane, created)
    return created
  }

  /** Read-only lookup: never creates state (an unparsable origin has none). */
  private tracked(scope: string | ForkBreakerScope): OriginState | undefined {
    if (typeof scope !== 'string') return this.forks.get(scope.lane)
    const key = toCanonicalOrigin(scope)
    return key === null ? undefined : this.origins.get(key)
  }

  private refill(s: OriginState): void {
    const now = this.clock()
    if (this.refillRps > 0 && now > s.lastRefill) s.tokens = Math.min(this.burst, s.tokens + ((now - s.lastRefill) / 1000) * this.refillRps)
    s.lastRefill = now
  }

  /**
   * Claim the single half-open probe: re-arm the window so concurrent callers keep failing fast (and a probe that never
   * settles cannot wedge the origin shut — the next window admits another probe). Returns the owner token.
   */
  private claimProbe(s: OriginState): number {
    s.probeToken = this.nextProbeToken++
    s.quarantinedUntil = this.clock() + this.cooldownMs(s.quarantineTrips)
    return s.probeToken
  }

  /** True when `owner` holds the active half-open probe (an omitted owner is a trusted direct caller). */
  private ownsProbe(s: OriginState, owner: HostProbeOwner): boolean {
    return s.probeToken !== 0 && (owner === undefined || owner === s.probeToken)
  }

  /** Atomic pre-dial permit: either `cost` tokens are debited (origin + run) or nothing is. */
  tryAcquireWirePermit(origin: string | ForkBreakerScope, cost = 1): OriginWirePermit {
    const units = Number.isFinite(cost) && cost > 0 ? Math.ceil(cost) : 1
    const s = this.state(origin)
    if (!s) {
      const firstDenial = !this.untrackedOriginReported
      this.untrackedOriginReported = true
      return { ok: false, reason: 'budget_exhausted', firstDenial }
    }
    if (s.quarantineReason !== null && this.clock() < s.quarantinedUntil) {
      s.denied += 1
      return { ok: false, reason: 'origin_quarantined', firstDenial: false }
    }
    this.refill(s)
    const runSpent = this.runGranted + units > this.runCap
    if (s.tokens < units || runSpent) {
      s.denied += 1
      const firstDenial = !s.exhaustionReported
      s.exhaustionReported = true
      const originReason = this.refillRps > 0 && units <= this.burst ? 'budget_refilling' : 'budget_exhausted'
      return { ok: false, reason: runSpent ? 'run_cap' : originReason, firstDenial }
    }
    s.tokens -= units
    s.granted += units
    this.runGranted += units
    if (s.quarantineReason !== null) this.claimProbe(s)
    return { ok: true, remaining: this.remainingFor(s) }
  }

  private remainingFor(s: OriginState): number {
    if (s.quarantineReason !== null && this.clock() < s.quarantinedUntil) return 0
    return Math.max(0, Math.min(Math.floor(s.tokens), this.runCap - this.runGranted))
  }

  remaining(origin: string | ForkBreakerScope): number {
    const s = this.tracked(origin)
    if (!s) return Math.min(this.burst, Math.max(0, this.runCap - this.runGranted))
    this.refill(s)
    return this.remainingFor(s)
  }

  /** True while the origin's tarpit cooldown is running (an expired cooldown awaiting its half-open probe is not). */
  isQuarantined(origin: string | ForkBreakerScope): boolean {
    return this.check(origin).quarantined
  }

  /** Pure in-memory lookup (never touches the network). Read-only: never claims the half-open probe slot. */
  check(origin: string | ForkBreakerScope): HostCheckResult {
    const s = this.tracked(origin)
    if (!s || s.quarantineReason === null) return { quarantined: false }
    if (this.clock() >= s.quarantinedUntil) return { quarantined: false, halfOpenProbe: true }
    return { quarantined: true, reason: s.quarantineReason }
  }

  /** Admission: like `check`, but an expired cooldown claims the single half-open probe slot (concurrent callers fail fast). */
  admit(origin: string | ForkBreakerScope): HostCheckResult {
    const res = this.admitOwned(origin)
    if (!res.ok) return { quarantined: true, reason: res.error.reason }
    return res.value.probeToken === null ? { quarantined: false } : { quarantined: false, halfOpenProbe: true }
  }

  /** `admit` + the half-open probe token: only that token may later release the slot or escalate the cooldown. */
  admitOwned(scope: string | ForkBreakerScope): HostAdmission {
    const origin = scopeOriginOf(scope)
    if (toCanonicalOrigin(origin) === null) return failed(unreadableAddress(origin))
    const s = this.state(scope)
    if (!s) return failed({ kind: 'untracked', origin, reason: UNTRACKED_ORIGIN_REASON })
    if (s.quarantineReason === null) return ok({ probeToken: null })
    if (this.clock() >= s.quarantinedUntil) return ok({ probeToken: this.claimProbe(s) })
    return failed({ kind: 'quarantined', origin, reason: s.quarantineReason, hasAnswered: this.hasAnswered(scope) })
  }

  private cooldownMs(trips: number): number {
    return Math.min(TARPIT_COOLDOWN_MAX_MS, this.quarantineCooldownMs * 2 ** Math.min(16, Math.max(0, trips - 1)))
  }

  /** (Re-)trip: each consecutive trip doubles the cooldown; tokens are kept so recovery never refills the budget. */
  private quarantine(s: OriginState, detail: string | undefined, halfOpenRetrip: boolean): TarpitTransition {
    s.quarantineTrips += 1
    const cooldown = this.cooldownMs(s.quarantineTrips)
    s.quarantinedUntil = this.clock() + cooldown
    s.probeToken = 0
    const suffix = detail ? `: ${detail.replace(/[\r\n\0]+/g, ' ').slice(0, 160)}` : ''
    s.quarantineReason =
      `${s.consecutiveTimeouts} consecutive timeouts (>${this.requestTimeoutMs}ms); half-open retry in ${Math.round(cooldown / 1000)}s${suffix}`
    return { newlyQuarantined: true, halfOpenRetrip, consecutiveTimeouts: s.consecutiveTimeouts, reason: s.quarantineReason }
  }

  /** Proof of life: reset the streak and close any quarantine (any outstanding probe claim is moot). */
  private markAlive(s: OriginState): void {
    s.consecutiveTimeouts = 0
    if (s.quarantineReason !== null) {
      s.quarantineReason = null
      s.quarantinedUntil = 0
      s.quarantineTrips = 0
      s.tally.recoveries += 1
    }
    s.probeToken = 0
  }

  /** Latency EWMA (telemetry only); a completion slower than the tarpit threshold is tallied as tarpit-exempt. */
  private observeLatency(s: OriginState, ms: number): void {
    s.ewmaMs = s.ewmaMs === null ? ms : this.alpha * ms + (1 - this.alpha) * s.ewmaMs
    if (ms > this.tarpitMs) {
      s.tarpitExempt += 1
      s.tally.tarpitExempt += 1
    }
  }

  /**
   * A timeout on `origin` (never a throttle/policy denial). The probe owner's timeout re-trips at once (doubling the
   * cooldown); a stale (non-owner) timeout during a half-open probe counts but never clears the claim or escalates.
   */
  recordTimeout(origin: string | ForkBreakerScope, detail?: string, owner?: HostProbeOwner): TarpitTransition {
    const s = this.state(origin)
    if (!s) return { newlyQuarantined: false, halfOpenRetrip: false, consecutiveTimeouts: 0 }
    s.tally.timeouts += 1
    s.consecutiveTimeouts += 1
    s.lastTimeoutAt = this.clock()
    const halfOpenFailure = this.ownsProbe(s, owner)
    if (s.quarantineReason !== null && !halfOpenFailure) {
      return { newlyQuarantined: false, halfOpenRetrip: false, consecutiveTimeouts: s.consecutiveTimeouts, reason: s.quarantineReason }
    }
    if (!halfOpenFailure && s.consecutiveTimeouts < this.maxConsecutiveTimeouts) {
      return { newlyQuarantined: false, halfOpenRetrip: false, consecutiveTimeouts: s.consecutiveTimeouts }
    }
    return this.quarantine(s, detail, halfOpenFailure)
  }

  /**
   * A wire dial to `origin` finished after `ms` (success or failure). Feeds the latency EWMA (telemetry only). When no
   * timeout was recorded for this origin during this dial's flight, the completion is proof of life: it resets the
   * timeout streak and closes the quarantine. A dial's own timeout (recorded just before its lease is released)
   * therefore never cancels itself.
   */
  recordLatency(origin: string | ForkBreakerScope, ms: number): TarpitTransition {
    const s = this.state(origin)
    if (!s || !Number.isFinite(ms) || ms < 0) {
      return { newlyQuarantined: false, halfOpenRetrip: false, consecutiveTimeouts: s?.consecutiveTimeouts ?? 0 }
    }
    this.observeLatency(s, ms)
    if (s.lastTimeoutAt < this.clock() - ms) this.markAlive(s)
    return { newlyQuarantined: false, halfOpenRetrip: false, consecutiveTimeouts: s.consecutiveTimeouts }
  }

  /** Any HTTP response (any status) proves the origin is live: count it, feed its latency, and close any quarantine. */
  recordSuccess(origin: string | ForkBreakerScope, latencyMs?: number): void {
    const s = this.state(origin)
    if (!s) return
    s.answered = true
    s.tally.responses += 1
    if (latencyMs !== undefined && Number.isFinite(latencyMs) && latencyMs >= 0) this.observeLatency(s, latencyMs)
    this.markAlive(s)
  }

  /** A rate-limit deferral (route-scoped 429 / Retry-After) is neither a hang nor proof of life: it only releases the probe. */
  recordThrottled(origin: string | ForkBreakerScope, owner?: HostProbeOwner): void {
    const s = this.state(origin)
    if (!s) return
    s.tally.throttled += 1
    this.releaseProbe(origin, owner)
  }

  /** Non-timeout, non-response failure (denied, aborted…): release an owned half-open probe without a verdict. */
  releaseProbe(origin: string | ForkBreakerScope, owner?: HostProbeOwner): void {
    const s = this.tracked(origin)
    if (!s || !this.ownsProbe(s, owner)) return
    s.probeToken = 0
    s.quarantinedUntil = Math.min(s.quarantinedUntil, this.clock())
  }

  /** True once the process behind `origin` answered any HTTP response this run (its quarantine may be a restart, not a dead host). */
  hasAnswered(origin: string | ForkBreakerScope): boolean {
    return this.tracked(origin)?.answered ?? false
  }

  quarantinedOrigins(): string[] {
    return [...this.origins].filter(([, s]) => s.quarantineReason !== null).map(([origin]) => origin)
  }

  /**
   * Per-origin engine coverage stats for report facts (only origins that were actually probed). Counts include fork
   * traffic; the streak and quarantine are the live origin's alone.
   */
  originStats(): HostBreakerOriginStats[] {
    return [...this.tallies].map(([origin, tally]) => {
      const live = this.origins.get(origin), reason = live?.quarantineReason ?? null
      return {
        origin, ...tally, consecutiveTimeouts: live?.consecutiveTimeouts ?? 0, quarantined: reason !== null,
        ...(reason !== null ? { reason } : {}),
      }
    })
  }

  /** SE-11 run counters: tarpit-exempt slow completions, route-scoped throttle deferrals, half-open recoveries. */
  counters(): OriginBreakerCounters {
    let exempt = 0, throttled = 0, recoveries = 0
    for (const s of this.tallies.values()) {
      exempt += s.tarpitExempt
      throttled += s.throttled
      recoveries += s.recoveries
    }
    return { 'broker.timing_dose_tarpit_exempt': exempt, 'broker.route_429_throttled': throttled, 'broker.origin_recoveries': recoveries }
  }

  snapshot(): OriginBudgetSnapshot[] {
    const row = (origin: string, s: OriginState): OriginBudgetSnapshot => ({
      origin, remaining: this.remainingFor(s), granted: s.granted, denied: s.denied, consecutiveTimeouts: s.consecutiveTimeouts,
      latencyEwmaMs: s.ewmaMs, slow: s.ewmaMs !== null && s.ewmaMs > this.tarpitMs, quarantined: s.quarantineReason !== null,
      quarantinedUntil: s.quarantineReason !== null ? s.quarantinedUntil : null, quarantineTrips: s.quarantineTrips,
      tarpitExempt: s.tarpitExempt,
    })
    return [
      ...[...this.origins].map(([origin, s]) => row(origin, s)),
      ...[...this.forks].map(([forkLane, s]) => ({ ...row(s.origin, s), forkLane })),
    ]
  }

  dispose(): void {
    this.origins.clear()
    this.forks.clear()
    this.tallies.clear()
    this.lanes.disposeRun('')
  }
}

const runBreakers = new Map<string, OriginBudgetBreaker>()

/**
 * Run-scoped breaker lookup. With `config`, the run's breaker is created on first use (first config wins for the
 * run); without it, only an already-registered breaker is returned. Runless traffic (`null` / `'default'`) never
 * gets a breaker, so one run's budget can never leak into another run or into ad-hoc broker calls.
 */
export function resolveRunOriginBudgetBreaker(runId: string | null | undefined, config?: OriginBudgetBreakerConfig): OriginBudgetBreaker | undefined {
  const key = typeof runId === 'string' ? runId.trim() : ''
  if (!key || key === 'default') return undefined
  const existing = runBreakers.get(key)
  if (existing || !config) return existing
  const created = new OriginBudgetBreaker(config)
  runBreakers.set(key, created)
  return created
}

registerRunDisposer('boundary:origin-budget-breaker', runId => {
  runBreakers.get(runId)?.dispose()
  runBreakers.delete(runId)
})

export type OriginWireLease = { readonly ok: true; readonly settle: () => void } | { readonly ok: false; readonly reason: OriginBudgetDenialReason }

/**
 * Broker seam: pre-dial permit for one wire dial. Grants return `settle()` (call when the dial's lease is released;
 * feeds tarpit latency). A breaker created here runs on `runtime`'s monotonic clock. Denials emit one structured event per origin and must fail the dial closed.
 */
export function acquireOriginWirePermit(
  runId: string | null | undefined,
  scope: BreakerScope,
  config: OriginBudgetBreakerConfig | undefined,
  emit: (event: OriginBudgetEvent) => void,
  runtime: HostRuntime,
): OriginWireLease {
  const breaker = resolveRunOriginBudgetBreaker(runId, config && { now: runtime.monotonicNow, ...config })
  if (!breaker) return { ok: true, settle: () => undefined }
  const permit = breaker.tryAcquireWirePermit(scope)
  if (!permit.ok) {
    if (permit.firstDenial)
      emit({
        kind: 'broker.wire_budget_exhausted', origin: scopeOriginOf(scope), from: sourceOf(scope),
        reason: `Pre-dial wire budget exhausted for ${scopeLabelOf(scope)}.`,
      })
    return { ok: false, reason: permit.reason }
  }
  const startedAt = breaker.now()
  let settled = false
  return {
    ok: true,
    settle: () => {
      if (settled) return
      settled = true
      emitQuarantine(breaker.recordLatency(scope, breaker.now() - startedAt), scope, emit)
    },
  }
}

function emitQuarantine(t: TarpitTransition, scope: BreakerScope, emit: (event: OriginBudgetEvent) => void): void {
  if (!t.newlyQuarantined) return
  emit({
    kind: 'broker.origin_quarantined', origin: scopeOriginOf(scope), from: sourceOf(scope),
    reason: `Tarpit quarantine for ${scopeLabelOf(scope)}: ${t.reason ?? 'wire timeouts'}.`,
  })
}

/** `wire` = a real wire hang (tarpit evidence); `abort` = a deadline/caller abort, counted only under `includeAbort`. */
type TimeoutClass = 'wire' | 'abort'
/**
 * The ONE closed timeout table: typed transport `wireFailure` stamps plus Node/undici `error.name` / `error.code`
 * identities. Never message prose — a synthetic `new Error('... timeout')` is not a timeout.
 */
const TIMEOUT_TABLE: {
  readonly wireFailure: Readonly<Record<WireFailureKind, TimeoutClass | null>>
  readonly name: ReadonlyMap<string, TimeoutClass>
  readonly code: ReadonlyMap<string, TimeoutClass>
} = {
  wireFailure: {
    connect_timeout: 'wire', headers_timeout: 'wire', body_timeout: 'wire', deadline_abort: 'abort', h2_unavailable: null,
    h2_stream_closed_before_headers: null,
  },
  name: new Map([
    ['TimeoutError', 'wire'], ['ConnectTimeoutError', 'wire'], ['HeadersTimeoutError', 'wire'], ['BodyTimeoutError', 'wire'],
    ['AbortError', 'abort'],
  ]),
  code: new Map([
    ['ETIMEDOUT', 'wire'], ['ESOCKETTIMEDOUT', 'wire'], ['UND_ERR_CONNECT_TIMEOUT', 'wire'], ['UND_ERR_HEADERS_TIMEOUT', 'wire'],
    ['UND_ERR_BODY_TIMEOUT', 'wire'], ['ECONNABORTED', 'abort'], ['ABORT_ERR', 'abort'],
  ]),
}

/**
 * Walk up to 4 `cause` levels: a policy/budget error vetoes; otherwise any `wire` row matches, and `abort` rows match
 * only under `includeAbort` (the engine send seam, whose per-probe deadline surfaces as an abort).
 */
function matchesTimeoutTable(err: unknown, includeAbort: boolean): boolean {
  let cur: unknown = err
  for (let depth = 0; depth < 4 && cur !== null && cur !== undefined; depth += 1) {
    const name = errorField(cur, 'name')
    if (Object.hasOwn(NON_TRANSPORT_ERROR_NAMES, name)) return false
    const kind = wireFailureOf(cur)
    for (const cls of [kind ? TIMEOUT_TABLE.wireFailure[kind] : null, TIMEOUT_TABLE.name.get(name),
      TIMEOUT_TABLE.code.get(errorField(cur, 'code'))]) {
      if (cls === 'wire' || (includeAbort && cls === 'abort')) return true
    }
    cur = (cur as { cause?: unknown }).cause
  }
  return false
}

/** True for a wire-level timeout (walks `cause`); aborts, throttles, and policy denials are never tarpit evidence. */
export function isWireTimeout(err: unknown): boolean {
  return matchesTimeoutTable(err, false)
}

/** Broker seam: record a failed wire dial; only timeouts advance the scope's tarpit streak. */
export function recordOriginWireFailure(
  runId: string | null | undefined, scope: BreakerScope, err: unknown, emit: (event: OriginBudgetEvent) => void,
): void {
  if (!isWireTimeout(err)) return
  const breaker = resolveRunOriginBudgetBreaker(runId)
  if (breaker) emitQuarantine(breaker.recordTimeout(scope), scope, emit)
}

/** Policy/budget errors are never transport hangs, even when their message mentions a timeout. */
const NON_TRANSPORT_ERROR_NAMES: Readonly<Record<string, true>> = {
  BrokerDenied: true, BrokerCircuitOpen: true, BrokerThrottled: true, BudgetExceededError: true,
}

/**
 * Display / set-membership spelling of a breaker key: the {@link CanonicalOrigin}; unparsable input (which the breaker
 * itself fails closed on) is trimmed + lowercased so callers can still name it in telemetry.
 */
export function normalizeBreakerOrigin(urlOrOrigin: string): string {
  return toCanonicalOrigin(urlOrOrigin) ?? urlOrOrigin.trim().toLowerCase()
}

function errorField(err: unknown, key: 'name' | 'code' | 'message'): string {
  const v = (err as Record<string, unknown> | null | undefined)?.[key]
  return typeof v === 'string' ? v : ''
}

/** True for broker rate-limit deferrals (Retry-After / admission queue over budget), walking `cause` like `isTimeoutError`. */
export function isThrottleError(err: unknown): boolean {
  let cur: unknown = err
  for (let depth = 0; depth < 4 && cur !== null && cur !== undefined; depth += 1) {
    // Rate-limit deferrals: the host answered (politely) — never a hang, never quarantine evidence.
    if (errorField(cur, 'code') === 'BROKER_THROTTLED' || errorField(cur, 'name') === 'BrokerThrottled') return true
    cur = (cur as { cause?: unknown }).cause
  }
  return false
}

/**
 * Engine send-seam classifier: transport hang / timeout errors including deadline aborts (the `includeAbort`
 * projection of {@link isWireTimeout}; walks up to 4 `cause` levels, e.g. undici `fetch failed`).
 */
export function isTimeoutError(err: unknown): boolean {
  return matchesTimeoutTable(err, true)
}

/** Engine send-seam hooks: run-level abort probe + the once-per-trip `host.quarantined` emitter. */
export interface HostBreakerHooks {
  readonly aborted: () => boolean
  readonly emitQuarantined: (message: string, detail: Record<string, string | number>) => void
}

/**
 * Breaker-guarded send: fail fast (zero network, {@link HostNotAsked}) on a quarantined origin, count any response as
 * success (feeding its latency, so a slow completion is tarpit-exempt proof of life), count throttles as deferrals, and
 * count only transport hangs (never run-level aborts) as timeouts; `emitQuarantined` fires ONCE per closed->open trip.
 */
export async function sendThroughHostBreaker<T>(breaker: OriginBudgetBreaker, scope: BreakerScope, hooks: HostBreakerHooks,
  send: () => Promise<T>): Promise<Result<T, HostNotAsked>> {
  const origin = scopeOriginOf(scope), admission = breaker.admitOwned(scope)
  if (!admission.ok) return admission
  const owner = admission.value.probeToken, startedAt = breaker.now()
  let out: T
  try { out = await send() } catch (err) {
    const throttled = isThrottleError(err)
    if (throttled) breaker.recordThrottled(scope, owner)
    const detail = err instanceof Error ? err.message : String(err)
    const rec = !throttled && !hooks.aborted() && isTimeoutError(err) ? breaker.recordTimeout(scope, detail, owner) : null
    if (!rec && !throttled) breaker.releaseProbe(scope, owner)
    if (rec?.newlyQuarantined && !rec.halfOpenRetrip) {
      const streak = `${rec.consecutiveTimeouts} consecutive request timeouts`
      hooks.emitQuarantined(`Quarantined ${scopeLabelOf(scope)} after ${streak}; further probes fail fast.`, {
        origin, ...forkLaneDetail(sourceOf(scope)),
        consecutiveTimeouts: rec.consecutiveTimeouts, reason: rec.reason ?? 'consecutive request timeouts',
        requestTimeoutMs: breaker.requestTimeoutMs,
      })
    }
    throw err
  }
  breaker.recordSuccess(scope, Math.max(0, breaker.now() - startedAt))
  return ok(out)
}

/** Honest report outcome for one probed/quarantined origin. */
export const hostCoverageOutcome = (st: HostBreakerOriginStats): string => [st.quarantined
  ? `Quarantined (timed out): ${st.timeouts} request timeout(s), ${st.responses} response(s) before quarantine.`
  : `Probed (${st.responses} request${st.responses === 1 ? '' : 's'}) by the Option 7 v9 sweep.`,
st.throttled > 0 ? `Rate-limited (deferred by Retry-After) ${st.throttled} time(s).` : '',
st.recoveries > 0 ? `Recovered from quarantine ${st.recoveries} time(s) via half-open probe.` : ''].filter(Boolean).join(' ')

function firstValue(v: string | readonly string[] | undefined): string {
  return (Array.isArray(v) ? v.join(', ') : typeof v === 'string' ? v : '').trim()
}

function decodedCookieValue(raw: string): string {
  try {
    return decodeURIComponent(raw)
  } catch (err) {
    if (err instanceof URIError) return raw // malformed %-escape: compare the raw octets
    throw err
  }
}

/**
 * Deterministic 16-byte (32 hex) SHA-256 fingerprint of the principal's auth material: the identity projection of
 * `core/http/credential-headers.ts` (`authorization` scheme case-folded, forwarding credentials, and the broker/vault
 * `attestedHeaderNames`) plus identity-strength cookies. A cookie whose value is echoed verbatim by a non-identity
 * request header is double-submit anti-forgery material and drops out structurally (no name list). Persona labels
 * and unattested headers (locale, tracing) are NOT inputs, so two aliases sharing one session / API key hash
 * identically. Returns `'anon'` when no auth material is present. Raw values are only hashed, never stored.
 */
export function computeCredentialFingerprint(
  headers: Readonly<Record<string, string | readonly string[] | undefined>>,
  attestedHeaderNames: readonly string[],
  cookieHeader?: string | null,
): string {
  const attested = new Set(attestedHeaderNames.map(h => h.toLowerCase()))
  const material: Array<[string, string]> = []
  const echoedValues = new Set<string>()
  let cookies = typeof cookieHeader === 'string' ? cookieHeader : ''
  for (const [rawName, rawValue] of Object.entries(headers)) {
    const name = rawName.trim().toLowerCase()
    const value = firstValue(rawValue)
    if (!value) continue
    if (!isPrincipalCredentialHeader(name, attested)) echoedValues.add(decodedCookieValue(value))
    else if (name === 'cookie') cookies = cookies ? `${cookies}; ${value}` : value
    else if (name === 'authorization' || name === 'proxy-authorization') {
      const [scheme = '', ...rest] = value.split(/\s+/)
      material.push([`h:${name}`, rest.length > 0 ? `${scheme.toLowerCase()} ${rest.join(' ')}` : scheme])
    } else material.push([`h:${name}`, value])
  }
  for (const pair of cookies.split(';')) {
    const eq = pair.indexOf('=')
    const name = eq > 0 ? pair.slice(0, eq).trim() : ''
    const value = eq > 0 ? pair.slice(eq + 1).trim() : ''
    if (!name || !value || cookieValueStrength(value) === 0 || echoedValues.has(decodedCookieValue(value))) continue
    material.push([`c:${name}`, value])
  }
  if (material.length === 0) return 'anon'
  const canonical = [...new Map(material).entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  return createHash('sha256').update(`kovo.credential-fingerprint.v1\0${JSON.stringify(canonical)}`).digest().subarray(0, 16).toString('hex')
}
