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
 *     released at the next turn boundary (`orderCandidates`, never mid-turn) once the higher-priority lead is `CLOSED`
 *     and undemoted AND the fallback's rolling median served latency is `slowFallbackLatencyRatio` x the lead's, so one
 *     primary blip never KV-pins a long session to a slow fallback. Pin age alone never releases a KV-warm fallback.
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
 *     (the failback demotion stage below). The circuit notes a demotion fault only for a failure it counted as an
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
 * Everything is typed records driven by an injectable monotonic clock (`now`) — no timers, no text parsing.
 */
import {
  type PROVIDER_FAILBACK_BACKOFF_BOUNDS,
  RUN_SHARED_COOLDOWN_POLICY,
} from '../../core/budgets/run-safety-budgets-llm.ts'
import { liveHostRuntime } from '../../core/fx/host-runtime.ts'
import { checkStreamDropEpisode } from './provider-contracts.ts'
import { latencyMedian, latencyP99 } from './provider-latency.ts'

export type ProviderCircuitState = 'CLOSED' | 'OPEN' | 'HALF_OPEN'

/** Typed provider failure kinds (superset of the runtime `ProviderFailureKind`). */
export type ProviderCircuitFailureKind =
  | 'rate_limited'
  | 'quota'
  | 'auth'
  | 'server'
  | 'stall'
  | 'stall_timeout'
  | 'stream_drop'
  | 'context_overflow'
  | 'request_rejected'
  | 'request_size_limit'
  | 'other'

export interface ProviderCircuitFailureInput {
  kind: ProviderCircuitFailureKind
  status?: number | null
  retryAfterMs?: number | null
  /** Observed no-token stall duration; trips immediately once `>= stallTimeoutMs`. */
  stallDurationMs?: number | null
  isStallTimeout?: boolean
  /** Hard (non-transient) failure flag from the typed classifier (telemetry only; never trips alone). */
  hard?: boolean
  /**
   * When the failed request reached the provider (its permit grant). A request sent before the profile's last counted
   * failure (or latest failback fault) was observed overlaps that episode: it never strikes, trips, or escalates.
   */
  startedAtMs?: number
}

/** Session affinity input: a canonical key string, or `{ investigatorId ?? sessionId }`. */
export type SessionKeyInput =
  | string
  | { sessionId?: string | null; investigatorId?: string | null }
  | null
  | undefined

export interface ProviderCircuitBreakerOptions {
  now?: () => number
  windowMs?: number
  cooldownMs?: number
  maxCooldownMs?: number
  consecutiveFailureThreshold?: number
  errorRateThreshold?: number
  minCallsForErrorRate?: number
  stallTimeoutMs?: number
  maxStickySessions?: number
  /** Lease after which an unreported `HALF_OPEN` probe slot is reclaimed (self-healing). */
  probeLeaseMs?: number
  /** Bound on tracked provider records (oldest inserted evicted on overflow). */
  maxTrackedProviders?: number
  /** Bound on sliding-window samples retained per provider. */
  maxWindowSamples?: number
  /** Base `OPEN` cooldown for a stall-timeout trip (default: `cooldownMs`). */
  stallCooldownMs?: number
  /**
   * Independent stall attempts inside `windowMs` (reset by a success or another failure kind) that trip the circuit
   * (default `1`: legacy single-stall trip). A single stall past the rolling served-latency p99 always trips.
   */
  stallTripThreshold?: number
  /** Cap on the escalated stall cooldown (default: `maxCooldownMs`). */
  maxStallCooldownMs?: number
  /** Quiet period after which stall strikes reset; `0` (default) resets strikes on any success. */
  stallStrikeDecayMs?: number
  /** Consecutive `rate_limited` failures that trip the circuit (default: `consecutiveFailureThreshold`). */
  rateLimitTripThreshold?: number
  /** Base `OPEN` cooldown for a rate-limit trip (default: `cooldownMs`; `Retry-After` still honored). */
  rateLimitCooldownMs?: number
  /** A `rate_limited` failure this soon after the last counted 429 strike is the same burst (default `0`: every 429). */
  rateLimitStrikeSpacingMs?: number
  /** Consecutive `server` (5xx) failures that trip the circuit (default: `consecutiveFailureThreshold`). */
  serverErrorTripThreshold?: number
  /** Failback demotion bounds; `null` (default) keeps pure candidate order (per-call `providerPool` routers). */
  failback?: ProviderFailbackPolicy | null
  /** Turn-boundary fallback pin release bounds; `null` (default) keeps every routable pin (no failback release). */
  fallbackPin?: ProviderFallbackPinPolicy | null
}

/** Fallback sticky-pin release bounds (`PROVIDER_FALLBACK_PIN_BOUNDS`). */
export interface ProviderFallbackPinPolicy {
  readonly slowFallbackLatencyRatio: number
}

/** A session's fallback pin released at a turn boundary in favor of the recovered higher-priority lead. */
export type ProviderFailbackRelease = {
  readonly sessionKey: string
  readonly fromProfileId: string
  readonly toProfileId: string
  readonly pinAgeMs: number
  readonly reason: 'slow_fallback'
  readonly pinnedMedianMs: number
  readonly leadMedianMs: number
}

export interface ProviderCircuitOutcome {
  atMs: number
  ok: boolean
  retryableError: boolean
}

export interface ProviderCircuitProviderSnapshot {
  state: ProviderCircuitState
  trips: number
  consecutiveFailures: number
  consecutiveOpens: number
  windowCalls: number
  windowErrors: number
  errorRate: number
  cooldownUntilMs: number | null
  halfOpenProbeInFlight: boolean
}

export interface ProviderCircuitTotals {
  trips: number
  stickyHits: number
  stickyFailovers: number
  avoidedRetries: number
  allOpenFallbacks: number
  activeStickySessions: number
}

export interface ProviderCircuitRouterSnapshot {
  providers: Record<string, ProviderCircuitProviderSnapshot>
  totals: ProviderCircuitTotals
}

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
}

interface ProviderCircuitConfig {
  windowMs: number
  cooldownMs: number
  maxCooldownMs: number
  consecutiveFailureThreshold: number
  errorRateThreshold: number
  minCallsForErrorRate: number
  stallTimeoutMs: number
  maxStickySessions: number
  probeLeaseMs: number
  maxTrackedProviders: number
  maxWindowSamples: number
  stallCooldownMs: number
  maxStallCooldownMs: number
  stallStrikeDecayMs: number
  stallTripThreshold: number
  rateLimitTripThreshold: number
  rateLimitCooldownMs: number
  rateLimitStrikeSpacingMs: number
  serverErrorTripThreshold: number
  failback: ProviderFailbackPolicy | null
  fallbackPin: ProviderFallbackPinPolicy | null
}

/** A session pin: the provider that last served it and when the session first pinned to that provider. */
interface SessionPin {
  readonly providerId: string
  readonly pinnedAtMs: number
}

interface ProviderCircuitRecord {
  state: ProviderCircuitState
  outcomes: ProviderCircuitOutcome[]
  consecutiveFailures: number
  consecutiveOpens: number
  trips: number
  cooldownUntilMs: number | null
  halfOpenProbeInFlight: boolean
  probeClaimedAtMs: number | null
  /** Stall trips not yet decayed (escalates the stall cooldown across intermittent successes). */
  stallStrikes: number
  lastStallAtMs: number | null
  lastTripAtMs: number | null
  /** When the latest failure that counted as a strike was observed (episode boundary for overlapping attempts). */
  lastCountedFailureAtMs: number | null
  /** Trailing streak of same-kind failures (reset on success, a different kind, or window expiry). */
  kindStreak: { kind: ProviderCircuitFailureKind; count: number; lastAtMs: number } | null
  /** Rolling successful-turn latency samples (newest last, bounded by `maxWindowSamples`) behind `rollingLatencyP99Ms`. */
  latencySamples: number[]
  /** Failback demotion state (`failback` policy only). */
  failback: FailbackDemotionState
}

/** Candidate shape the router orders (callers pass candidates in priority order; the router never re-ranks them). */
export interface ProviderCircuitCandidate {
  readonly id: string
}

type FailureSeverity = 'neutral' | 'retryable' | 'stall'

type CandidateAvailability = 'routable' | 'probe' | 'open' | 'busy'

function finiteAtLeast(value: number | undefined, fallback: number, min: number): number {
  return typeof value === 'number' && Number.isFinite(value) ? Math.max(min, value) : fallback
}

function resolveConfig(options: ProviderCircuitBreakerOptions): ProviderCircuitConfig {
  const d = ProviderCircuitBreakerRouter.DEFAULTS
  const cooldownMs = finiteAtLeast(options.cooldownMs, d.cooldownMs, 0)
  const rate = finiteAtLeast(options.errorRateThreshold, d.errorRateThreshold, 0)
  const maxCooldownMs = Math.max(
    cooldownMs,
    finiteAtLeast(options.maxCooldownMs, d.maxCooldownMs, 0),
  )
  const consecutiveFailureThreshold = Math.floor(
    finiteAtLeast(options.consecutiveFailureThreshold, d.consecutiveFailureThreshold, 1),
  )
  const stallCooldownMs = finiteAtLeast(options.stallCooldownMs, cooldownMs, 0)
  return {
    windowMs: finiteAtLeast(options.windowMs, d.windowMs, 1),
    cooldownMs,
    maxCooldownMs,
    consecutiveFailureThreshold,
    errorRateThreshold: Math.min(1, rate),
    minCallsForErrorRate: Math.floor(
      finiteAtLeast(options.minCallsForErrorRate, d.minCallsForErrorRate, 1),
    ),
    stallTimeoutMs: finiteAtLeast(options.stallTimeoutMs, d.stallTimeoutMs, 0),
    maxStickySessions: Math.floor(finiteAtLeast(options.maxStickySessions, d.maxStickySessions, 1)),
    probeLeaseMs: finiteAtLeast(options.probeLeaseMs, d.probeLeaseMs, 0),
    maxTrackedProviders: Math.floor(
      finiteAtLeast(options.maxTrackedProviders, d.maxTrackedProviders, 1),
    ),
    maxWindowSamples: Math.floor(finiteAtLeast(options.maxWindowSamples, d.maxWindowSamples, 1)),
    stallCooldownMs,
    maxStallCooldownMs: Math.max(
      stallCooldownMs,
      finiteAtLeast(options.maxStallCooldownMs, maxCooldownMs, 0),
    ),
    stallStrikeDecayMs: finiteAtLeast(options.stallStrikeDecayMs, 0, 0),
    stallTripThreshold: Math.floor(finiteAtLeast(options.stallTripThreshold, 1, 1)),
    rateLimitTripThreshold: Math.floor(
      finiteAtLeast(options.rateLimitTripThreshold, consecutiveFailureThreshold, 1),
    ),
    rateLimitCooldownMs: finiteAtLeast(options.rateLimitCooldownMs, cooldownMs, 0),
    rateLimitStrikeSpacingMs: finiteAtLeast(options.rateLimitStrikeSpacingMs, 0, 0),
    serverErrorTripThreshold: Math.floor(
      finiteAtLeast(options.serverErrorTripThreshold, consecutiveFailureThreshold, 1),
    ),
    failback: options.failback ?? null,
    fallbackPin: options.fallbackPin ?? null,
  }
}

function classifyFailure(
  failure: ProviderCircuitFailureInput,
  stallTimeoutMs: number,
): FailureSeverity {
  // The request's own fault, never the profile's health.
  if (
    failure.kind === 'context_overflow' ||
    failure.kind === 'request_rejected' ||
    failure.kind === 'request_size_limit'
  )
    return 'neutral'
  if (failure.kind === 'stall_timeout' || failure.isStallTimeout === true) return 'stall'
  if (
    failure.kind === 'stall' &&
    typeof failure.stallDurationMs === 'number' &&
    failure.stallDurationMs >= stallTimeoutMs
  )
    return 'stall'
  return 'retryable'
}

function emptyRecord(): ProviderCircuitRecord {
  return {
    state: 'CLOSED',
    outcomes: [],
    consecutiveFailures: 0,
    consecutiveOpens: 0,
    trips: 0,
    cooldownUntilMs: null,
    halfOpenProbeInFlight: false,
    probeClaimedAtMs: null,
    stallStrikes: 0,
    lastStallAtMs: null,
    lastTripAtMs: null,
    lastCountedFailureAtMs: null,
    kindStreak: null,
    latencySamples: [],
    failback: createFailbackDemotionState(),
  }
}

// ---------------------------------------------------------------------------------------------
// Failback demotion stage (policy `failback`)
//
// Every fresh transient fault episode (stall timeout / 429 / 5xx / stream drop) demotes the profile behind its
// non-demoted siblings for `floorMs * 2^(n-1)` (capped at `ceilingMs`), and `stickyConsecutiveStalls` consecutive
// episodes pin the bounded `stickyCooldownMs` window. A demotion only reorders: it never sheds a profile, never moves a
// sticky pin (KV prefix), and never opens the circuit. A success on an attempt sent after the demotion expired starts a
// recovery that resets the episode count once it holds fault-free for one full cooldown. Episode dedup is owned by the
// router: it notes a fault here only for a failure it counted as an independent strike.
// ---------------------------------------------------------------------------------------------

/** Transient, circuit-tripping provider-health faults that open a failback demotion episode. */
export type ProviderFailbackFaultKind = 'stall_timeout' | 'rate_limited' | 'server' | 'stream_drop'

/** Failback demotion bounds (`PROVIDER_FAILBACK_BACKOFF_BOUNDS`). */
export type ProviderFailbackPolicy = {
  readonly [K in keyof typeof PROVIDER_FAILBACK_BACKOFF_BOUNDS]: number
}

/** A failback state transition, returned to the caller for typed telemetry (the router itself never does I/O). */
export type ProviderFailbackEvent =
  | {
      readonly kind: 'demoted'
      readonly profileId: string
      readonly fault: ProviderFailbackFaultKind
      readonly consecutiveFaults: number
      readonly cooldownMs: number
      readonly sticky: boolean
      readonly stickyConsecutiveFaults: number
    }
  | {
      readonly kind: 'recovered'
      readonly profileId: string
      readonly priorConsecutiveFaults: number
    }

/** The leading candidate was demoted behind a healthy sibling (failback suppressed). */
export interface ProviderFailbackDemotedLead {
  readonly profileId: string
  readonly toProfileId: string
}

/** One failback demotion episode (`sticky`: the bounded window of a flapping profile; `cooling`: exponential). */
interface FailbackDemotion {
  readonly kind: 'cooling' | 'sticky'
  readonly consecutiveFaults: number
  readonly lastFaultAtMs: number
  readonly cooldownMs: number
  readonly recoveredAtMs: number | null
}

/** Per-profile failback state; `demotion` is `null` while the profile is a healthy failback target. */
interface FailbackDemotionState {
  demotion: FailbackDemotion | null
}

function createFailbackDemotionState(): FailbackDemotionState {
  return { demotion: null }
}

/**
 * The failback episode kind of a recorded provider failure, or `null` when it is no failback evidence: quota / auth are
 * hard-failure custody (`HardFailedProfiles`), a prompt overflow is request-shaped, and `other` is untyped.
 */
function failbackFaultKind(kind: ProviderCircuitFailureKind): ProviderFailbackFaultKind | null {
  switch (kind) {
    case 'stall':
    case 'stall_timeout':
      return 'stall_timeout'
    case 'rate_limited':
    case 'server':
    case 'stream_drop':
      return kind
    case 'quota':
    case 'auth':
    case 'context_overflow':
    case 'request_rejected':
    case 'request_size_limit':
    case 'other':
      return null
    default: {
      const unhandled: never = kind
      throw new Error(`unhandled provider failure kind: ${String(unhandled)}`)
    }
  }
}

/** Drop (and report) a demotion whose post-expiry recovery held fault-free for one full escalated cooldown. */
function settle(
  providerId: string,
  state: FailbackDemotionState,
  now: number,
  events: ProviderFailbackEvent[],
): FailbackDemotion | null {
  const d = state.demotion
  if (d === null || d.recoveredAtMs === null || now - d.recoveredAtMs < d.cooldownMs) return d
  state.demotion = null
  events.push({
    kind: 'recovered',
    profileId: providerId,
    priorConsecutiveFaults: d.consecutiveFaults,
  })
  return null
}

/**
 * Escalate the demotion for ONE independent fault episode (the circuit already deduplicated overlapping evidence).
 * Returns the transitions for telemetry; a non-failback kind or a `null` policy is a no-op.
 */
function noteFailbackFaultEpisode(
  policy: ProviderFailbackPolicy | null,
  providerId: string,
  state: FailbackDemotionState,
  kind: ProviderCircuitFailureKind,
  now: number,
): ProviderFailbackEvent[] {
  const fault = failbackFaultKind(kind)
  if (policy === null || fault === null) return []
  const events: ProviderFailbackEvent[] = []
  const prior = settle(providerId, state, now, events)
  const consecutiveFaults = (prior?.consecutiveFaults ?? 0) + 1
  const sticky = consecutiveFaults >= policy.stickyConsecutiveStalls
  const cooldownMs = sticky
    ? policy.stickyCooldownMs
    : Math.min(policy.ceilingMs, policy.floorMs * 2 ** (consecutiveFaults - 1))
  state.demotion = {
    kind: sticky ? 'sticky' : 'cooling',
    consecutiveFaults,
    lastFaultAtMs: now,
    cooldownMs,
    recoveredAtMs: null,
  }
  events.push({
    kind: 'demoted',
    profileId: providerId,
    fault,
    consecutiveFaults,
    cooldownMs,
    sticky,
    stickyConsecutiveFaults: policy.stickyConsecutiveStalls,
  })
  return events
}

/** Note a served turn: only an attempt sent after the demotion expired is a recovery probe (the reset waits for it). */
function noteFailbackSuccess(
  policy: ProviderFailbackPolicy | null,
  providerId: string,
  state: FailbackDemotionState,
  startedAtMs: number,
  now: number,
): ProviderFailbackEvent[] {
  if (policy === null) return []
  const events: ProviderFailbackEvent[] = []
  const d = settle(providerId, state, now, events)
  if (d !== null && d.recoveredAtMs === null && startedAtMs >= d.lastFaultAtMs + d.cooldownMs)
    state.demotion = { ...d, recoveredAtMs: now }
  return events
}

/** When a profile's current failback demotion expires (`-Infinity` when it was never demoted). */
function failbackDemotedUntilMs(state: FailbackDemotionState | undefined): number {
  const d = state?.demotion
  return d ? d.lastFaultAtMs + d.cooldownMs : Number.NEGATIVE_INFINITY
}

/**
 * Stable failback partition: non-demoted candidates first, demoted ones after them (never dropped), the earliest-
 * expiring demotion leading the tail (and the whole list when every candidate is demoted: fail-available).
 */
function rankFailbackCandidates<T extends { readonly id: string }>(
  policy: ProviderFailbackPolicy | null,
  candidates: readonly T[],
  stateOf: (id: string) => FailbackDemotionState | undefined,
  now: number,
): { readonly ranked: readonly T[]; readonly failbackDemoted: ProviderFailbackDemotedLead | null } {
  if (policy === null || candidates.length < 2) return { ranked: candidates, failbackDemoted: null }
  const lead: T[] = []
  const demoted: { readonly c: T; readonly until: number }[] = []
  for (const c of candidates) {
    const until = failbackDemotedUntilMs(stateOf(c.id))
    if (now < until) demoted.push({ c, until })
    else lead.push(c)
  }
  if (demoted.length === 0) return { ranked: candidates, failbackDemoted: null }
  const tail = demoted.sort((a, b) => a.until - b.until).map(d => d.c)
  const first = candidates[0]!
  const failbackDemoted =
    lead.length > 0 && lead[0] !== first ? { profileId: first.id, toProfileId: lead[0]!.id } : null
  return { ranked: [...lead, ...tail], failbackDemoted }
}

export class ProviderCircuitBreakerRouter {
  static readonly DEFAULTS: Readonly<
    Required<
      Omit<
        ProviderCircuitBreakerOptions,
        | 'now'
        | 'stallCooldownMs'
        | 'maxStallCooldownMs'
        | 'stallStrikeDecayMs'
        | 'stallTripThreshold'
        | 'rateLimitTripThreshold'
        | 'rateLimitCooldownMs'
        | 'rateLimitStrikeSpacingMs'
        | 'serverErrorTripThreshold'
        | 'failback'
        | 'fallbackPin'
      >
    >
  > = Object.freeze({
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
  private readonly sessionAffinity = new Map<string, SessionPin>()
  private readonly faultListeners = new Set<(fault: ProviderFailbackFaultKind) => void>()
  private readonly totals: Omit<ProviderCircuitTotals, 'activeStickySessions'> = {
    trips: 0,
    stickyHits: 0,
    stickyFailovers: 0,
    avoidedRetries: 0,
    allOpenFallbacks: 0,
  }

  constructor(options: ProviderCircuitBreakerOptions = {}) {
    this.now = options.now ?? liveHostRuntime.monotonicNow
    this.config = resolveConfig(options)
  }

  /** Told of every independent transient fault episode (overlapping evidence counts once); returns the unsubscribe. */
  onFaultEpisode(listener: (fault: ProviderFailbackFaultKind) => void): () => void {
    this.faultListeners.add(listener)
    return () => void this.faultListeners.delete(listener)
  }

  /** Canonical affinity key: a string is used as-is; objects resolve `investigatorId ?? sessionId`. */
  resolveSessionKey(session: SessionKeyInput): string | null {
    if (session === null || session === undefined) return null
    const raw =
      typeof session === 'string' ? session : session.investigatorId?.trim() || session.sessionId
    const key = raw?.trim()
    return key ? key : null
  }

  /** Current state, evaluated at `now()` (an expired `OPEN` reports `HALF_OPEN`). */
  getProviderState(providerId: string): ProviderCircuitState {
    const rec = this.providers.get(providerId)
    return rec ? this.refresh(rec, this.now()).state : 'CLOSED'
  }

  /** Pinned provider for a session, if any. */
  getStickyProvider(session: SessionKeyInput): string | null {
    const key = this.resolveSessionKey(session)
    return key ? (this.sessionAffinity.get(key)?.providerId ?? null) : null
  }

  /**
   * Order `orderProfiles` candidates: sticky pin first when routable, `OPEN` / probe-busy `HALF_OPEN`
   * candidates shed (counted as avoided retries), and a fail-available earliest-cooldown fallback
   * when nothing is routable. Claims the `HALF_OPEN` probe slot if the first candidate needs one.
   */
  orderCandidates<T extends ProviderCircuitCandidate>(
    candidates: readonly T[],
    session?: SessionKeyInput,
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
      }
    }
    const now = this.now()
    const failbackOf = (id: string) => this.providers.get(id)?.failback
    const { ranked, failbackDemoted } = rankFailbackCandidates(
      this.config.failback,
      candidates,
      failbackOf,
      now,
    )
    const routable: T[] = []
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
    const pinned = sessionKey ? this.sessionAffinity.get(sessionKey) : undefined
    let failbackReleased: ProviderFailbackRelease | null = null
    if (sessionKey !== null && pinned !== undefined) {
      // KV-warm stickiness: a routable pin leads even when a higher-priority candidate has recovered (no mid-session
      // failback). A shed pin falls through to candidate order; the turn's next successful hop re-pins the session.
      // A slow FALLBACK pin is released here, at the turn boundary, once the lead is healthy again.
      // Only a pin configured BELOW the lead is a fallback pin; a pin on a higher-priority provider that a transient
      // demotion merely ranked behind the lead keeps leading (never bounce a KV-warm primary pin to a sibling).
      const pinnedIdx = routable.findIndex(c => c.id === pinned.providerId)
      const configuredIdx = (id: string) => candidates.findIndex(c => c.id === id)
      const isFallbackPin =
        pinnedIdx > 0 && configuredIdx(pinned.providerId) > configuredIdx(routable[0].id)
      if (pinnedIdx < 0) this.totals.stickyFailovers++
      else if (
        isFallbackPin &&
        (failbackReleased = this.releaseFallbackPin(sessionKey, pinned, routable[0].id, now)) !==
          null
      ) {
        this.sessionAffinity.delete(sessionKey)
      } else {
        this.totals.stickyHits++
        if (pinnedIdx > 0) routable.unshift(...routable.splice(pinnedIdx, 1))
      }
    }
    const first = routable[0]
    const probeProviderId =
      this.availability(first.id, now) === 'probe' ? this.claimProbe(first.id, now) : null
    return {
      ordered: routable,
      allOpenFallback: false,
      probeProviderId,
      sessionKey,
      failbackDemoted,
      failbackReleased,
    }
  }

  /**
   * Turn-boundary fallback failback: the pin sits behind a higher-priority `lead` that is `CLOSED` (not `OPEN`, not a
   * `HALF_OPEN` probe) and undemoted; release it only when the pinned fallback is slow relative to the lead (rolling
   * median). `null` keeps the pin (policy off, lead unhealthy, fallback not slow): a healthy KV-warm pin never expires by age.
   */
  private releaseFallbackPin(
    sessionKey: string,
    pinned: SessionPin,
    leadId: string,
    now: number,
  ): ProviderFailbackRelease | null {
    const policy = this.config.fallbackPin
    if (policy === null) return null
    const lead = this.providers.get(leadId)
    if (
      this.availability(leadId, now) !== 'routable' ||
      now < failbackDemotedUntilMs(lead?.failback)
    )
      return null
    const pinnedMedianMs = latencyMedian(
      this.providers.get(pinned.providerId)?.latencySamples ?? [],
    )
    const leadMedianMs = latencyMedian(lead?.latencySamples ?? [])
    if (
      pinnedMedianMs === null ||
      leadMedianMs === null ||
      pinnedMedianMs < policy.slowFallbackLatencyRatio * leadMedianMs
    )
      return null
    return {
      sessionKey,
      fromProfileId: pinned.providerId,
      toProfileId: leadId,
      pinAgeMs: Math.floor(now - pinned.pinnedAtMs),
      reason: 'slow_fallback',
      pinnedMedianMs,
      leadMedianMs,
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
    if (fault !== null) for (const listener of this.faultListeners) listener(fault)
    const events = noteFailbackFaultEpisode(
      this.config.failback,
      providerId,
      rec.failback,
      failure.kind,
      now,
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
      this.shouldTrip(rec) ||
      this.kindStreakTrips(failure.kind, streak)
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
      totals: { ...this.totals, activeStickySessions: this.sessionAffinity.size },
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

  private shouldTrip(rec: ProviderCircuitRecord): boolean {
    if (rec.consecutiveFailures >= this.config.consecutiveFailureThreshold) return true
    const windowCalls = rec.outcomes.length
    if (windowCalls < this.config.minCallsForErrorRate) return false
    const windowErrors = rec.outcomes.reduce((n, o) => n + (o.ok ? 0 : 1), 0)
    return windowErrors / windowCalls >= this.config.errorRateThreshold
  }

  private kindStreakTrips(kind: ProviderCircuitFailureKind, streak: number): boolean {
    if (kind === 'rate_limited') return streak >= this.config.rateLimitTripThreshold
    if (kind === 'server') return streak >= this.config.serverErrorTripThreshold
    return false
  }

  private tripBackoffMs(
    rec: ProviderCircuitRecord,
    now: number,
    cause: ProviderCircuitFailureKind | 'stall',
  ): number {
    const c = this.config
    if (cause === 'stall' || cause === 'stall_timeout') {
      if (
        c.stallStrikeDecayMs > 0 &&
        rec.lastStallAtMs !== null &&
        now - rec.lastStallAtMs > c.stallStrikeDecayMs
      )
        rec.stallStrikes = 0
      rec.stallStrikes++
      rec.lastStallAtMs = now
      // Legacy parity: with default options strikes <= consecutiveOpens, so the curve is unchanged.
      const exponent = Math.max(rec.consecutiveOpens, rec.stallStrikes) - 1
      return Math.min(c.maxStallCooldownMs, c.stallCooldownMs * 2 ** exponent)
    }
    const base = cause === 'rate_limited' ? c.rateLimitCooldownMs : c.cooldownMs
    return Math.min(c.maxCooldownMs, base * 2 ** (rec.consecutiveOpens - 1))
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
    const backoff = this.tripBackoffMs(rec, now, cause)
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

  /** Pin (LRU-refresh) a session; the pin age restarts only when the session moves to a different provider. */
  private pin(session: SessionKeyInput, providerId: string, now: number): void {
    const key = this.resolveSessionKey(session)
    if (!key) return
    const prior = this.sessionAffinity.get(key)
    const pinnedAtMs = prior?.providerId === providerId ? prior.pinnedAtMs : now
    this.sessionAffinity.delete(key)
    while (this.sessionAffinity.size >= this.config.maxStickySessions) {
      const oldest = this.sessionAffinity.keys().next()
      if (oldest.done) break
      this.sessionAffinity.delete(oldest.value)
    }
    this.sessionAffinity.set(key, { providerId, pinnedAtMs })
  }
}
