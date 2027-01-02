/**
 * Single Host-Owned Target Load Policy & Unified HTTP Status Taxonomy (R2-16).
 *
 * Centralizes every target-load ceiling, lane concurrency default, and the ONE authoritative HTTP target-load status taxonomy
 * (`origin_down` / `throttled` / `transient` / `client_error` / `healthy`) so broker,
 * recon, dispatch, and UI snapshots share one read-only contract without drifting.
 *
 * A run's targets are all local labs, so every origin shares one load policy. An origin a run only passes through (a
 * sign-in provider, a page's CDN) is paced by the same caps, the grant's own RPS and the 429 pacing below.
 */
import { defaultMaxRpsPerOrigin, maxWorkerConcurrency } from '../domain.ts'
import { buildKovoConfig, readRuntimeConfig, TARGET_LOAD_ENV_KEYS } from './core/config/index.ts'
import type { ConfigEnv, TargetLoadKnob, TargetLoadOverrides } from './core/config/index.ts'

export type TargetLoadStatusClass =
  | 'origin_down'
  | 'throttled'
  | 'transient'
  | 'client_error'
  | 'healthy'

/**
 * Authoritative default target-load policy values (Stage 1: strictly value-preserving).
 */
export const TARGET_LOAD_POLICY_DEFAULTS = {
  /** Per-origin concurrent in-flight HTTP cap. */
  loopbackOriginMaxInFlight: 24,
  /** Per-origin RPS ceiling. */
  loopbackOriginMaxRps: 200,
  /** Default per-origin RPS when a grant does not specify one. */
  defaultMaxRpsPerOrigin,
  /** Conservative default per-origin RPS for Tier-3 grants when unspecified. */
  tier3DefaultMaxRps: 3,
  /** Default broker circuit breaker thresholds & backoff bounds. */
  circuit5xxThreshold: 5,
  circuit429Threshold: 8,
  /**
   * Distinct route templates that must each 429 inside one circuit window — with no admitted (non-429) answer from
   * another route since — before throttling escalates origin-wide.
   */
  routeThrottleEscalationTemplates: 2,
  circuitWindowMs: 30_000,
  circuitBackoffBaseMs: 1_000,
  circuitBackoffMaxMs: 30_000,
  maxRetryAfterSeconds: 300,
  /** AIMD additive-increase cadence (`+1 req/s` per window) when the target declares no windowed quota policy. */
  throttleRecoveryWindowMs: 1_000,
  probeInduced5xxThresholdMultiplier: 3,
  minProbeInduced5xxThreshold: 6,
  /** Lane concurrency defaults; live lanes read `resolveTargetLoadPolicy().lanes` (R2-16 Stage 2 / DD-05). */
  phase0OriginConcurrency: 6,
  phase0BrowserConcurrency: 3,
  baselineCaptureConcurrency: 6,
  phaseBAimdMinFloor: 2,
  phaseBAimdWarmStart: 6,
  phaseBAimdMaxCeiling: 12,
} as const

/** Hard finite ceilings that env or caller overrides may never exceed. */
export const TARGET_LOAD_POLICY_HARD_CEILINGS = {
  loopbackOriginMaxInFlight: 32,
  loopbackOriginMaxRps: 200,
  phase0OriginConcurrency: 12,
  phase0BrowserConcurrency: 4,
  baselineCaptureConcurrency: 12,
  phaseBConcurrency: maxWorkerConcurrency,
} as const

/** Env knob names; single source of truth is the typed `KovoConfig` key registry. */
export const TARGET_LOAD_POLICY_ENV_KEYS = TARGET_LOAD_ENV_KEYS

/**
 * ONE authoritative HTTP target-load status taxonomy:
 *   - `origin_down`: gateway / availability / Cloudflare edge origin-down (502–504, 520–526)
 *   - `throttled`: explicit target rate-limiting (429) — strictly separate from LLM 429
 *   - `transient`: ordinary server 5xx (500, 501, 505–511, 527+, etc.)
 *   - `client_error`: non-429 4xx responses
 *   - `healthy`: <400 responses
 */
export const ORIGIN_DOWN_HTTP_STATUSES: ReadonlySet<number> = new Set([
  502, 503, 504, 520, 521, 522, 523, 524, 525, 526,
])

export const THROTTLED_HTTP_STATUSES: ReadonlySet<number> = new Set([429])

/** Plain 500/501 responses eligible for bounded probe-induced evidence (NEVER origin-down statuses). */
export const PROBE_INDUCED_EXEMPT_HTTP_STATUSES: ReadonlySet<number> = new Set([500, 501])

export function classifyTargetLoadStatus(status: number): TargetLoadStatusClass {
  if (ORIGIN_DOWN_HTTP_STATUSES.has(status)) return 'origin_down'
  if (THROTTLED_HTTP_STATUSES.has(status)) return 'throttled'
  if (status >= 500 && status <= 599) return 'transient'
  if (status >= 400 && status <= 499) return 'client_error'
  return 'healthy'
}

/**
 * Blast radius of one target `429`:
 *   - `self_induced`: our own burst (requests one holder of the site sent together) provoked it — honor
 *     `Retry-After` on that route only; never halve the shared origin `adaptiveRps` nor feed the origin breaker.
 *   - `route`: a single route template is throttled — cool down ONLY that route.
 *   - `origin`: the route is unknown, or >= `routeThrottleEscalationTemplates` distinct templates 429'd in the window
 *     with no admitted answer from another route since — origin-wide Retry-After, adaptive RPS halving, and the 429
 *     origin breaker apply. Per-endpoint limiters (e.g. one guarding a group of sibling endpoints) keep admitting
 *     unrelated traffic, so their 429s stay route-scoped instead of pausing the whole origin.
 */
export type ThrottleScope = 'self_induced' | 'route' | 'origin'

export interface ThrottleScopeInput {
  /** The 429 answers a request of our own burst (`AnsweredDial.ownBurst`). */
  readonly exclusiveHolder: boolean
  /** The response's route template is known (WebSocket upgrades carry none). */
  readonly routeKnown: boolean
  /**
   * Distinct route templates with an ambient (non-self-induced) 429 inside the circuit window, this one included, whose
   * 429 is not followed by an admitted (2xx–4xx, non-429) answer from another route of the origin.
   */
  readonly distinctThrottledTemplates: number
}

export function resolveThrottleScope(input: ThrottleScopeInput): ThrottleScope {
  if (input.exclusiveHolder) return 'self_induced'
  if (!input.routeKnown) return 'origin'
  return input.distinctThrottledTemplates >=
    TARGET_LOAD_POLICY_DEFAULTS.routeThrottleEscalationTemplates
    ? 'origin'
    : 'route'
}

/**
 * AIMD 429 pacing (one congestion event = one step). A `429` is a `pace` step — one multiplicative origin RPS decrease
 * and one origin 429-breaker charge — unless it answers a request already in flight when the previous step paced the
 * origin (`echo`): those were dispatched before pacing could take effect, so one concurrent explore burst paces the
 * origin once instead of tripping the hard circuit outright; throttling that persists AFTER pacing still trips it.
 */
export type ThrottlePacing = 'pace' | 'echo'

export interface ThrottlePacingInput {
  /** Unattributed in-flight requests left from the last pace step (`0` once spent or expired). */
  readonly echoCredit: number
  /** OTHER origin requests still in flight as this 429 is recorded (the hop's own slot is already released). */
  readonly othersInFlight: number
}

export function stepThrottlePacing(input: ThrottlePacingInput): {
  readonly pacing: ThrottlePacing
  readonly echoCredit: number
} {
  if (input.echoCredit > 0) return { pacing: 'echo', echoCredit: input.echoCredit - 1 }
  return { pacing: 'pace', echoCredit: Math.max(0, input.othersInFlight) }
}

/**
 * The wait at an address that threw Kovo back without naming one, after `consecutive` times in a row: `base`, doubled each
 * time up to `max`.
 */
export function throttleBackoffMs(
  consecutive: number,
  base: number = TARGET_LOAD_POLICY_DEFAULTS.circuitBackoffBaseMs,
  max: number = TARGET_LOAD_POLICY_DEFAULTS.circuitBackoffMaxMs,
): number {
  const exponent = Math.min(16, Math.max(0, consecutive - 1))
  return Math.min(max, Math.round(base * 2 ** exponent))
}

/**
 * Origin pacing cooldown armed when origin-scope 429s exhaust the circuit window. 429 is the target signalling "slow
 * down", never an outage, so it paces admissions (`retryAfterUntil`) instead of opening the hard breaker. A positive
 * server-declared reset (Retry-After / RateLimit reset) is authoritative — exactly that long, never the doubling
 * backoff on top (no overshoot); without one, the doubling backoff for this consecutive exhaustion applies.
 */
export function resolveThrottleCooldownMs(input: {
  /** Doubling circuit backoff for this consecutive exhaustion (reset by a healthy response). */
  readonly backoffMs: number
  /** The tripping response's declared reset in seconds (`parseRateLimitHeaders`), when it sent one. */
  readonly declaredResetSec: number | null
}): number {
  if (input.declaredResetSec !== null && input.declaredResetSec > 0)
    return input.declaredResetSec * 1000
  return Math.max(0, input.backoffMs)
}

/**
 * AIMD additive increase: at most one `+1 req/s` step per recovery window — the target's declared quota window
 * (bounded by `maxRetryAfterSeconds`), else `throttleRecoveryWindowMs` — never one per response, so a burst of
 * healthy replies cannot snap the rate straight back into the limit. Recovery never climbs above a declared
 * `quota / window` rate; `adaptiveRps: undefined` means fully recovered to the configured cap.
 */
export function stepThrottleRecovery(input: {
  readonly adaptiveRps: number
  readonly configuredRps: number
  /** Last decrease or recovery step; recovery waits one full window after it. */
  readonly lastStepAt: number
  readonly now: number
  readonly declaredPolicy: { readonly quota: number; readonly windowSec: number } | null
}): { readonly adaptiveRps: number | undefined; readonly stepAt: number } {
  const policy = input.declaredPolicy
  const windowMs =
    policy === null
      ? TARGET_LOAD_POLICY_DEFAULTS.throttleRecoveryWindowMs
      : Math.min(policy.windowSec, TARGET_LOAD_POLICY_DEFAULTS.maxRetryAfterSeconds) * 1000
  const ceiling =
    policy === null
      ? input.configuredRps
      : Math.max(1, Math.min(input.configuredRps, Math.floor(policy.quota / policy.windowSec)))
  if (input.now - input.lastStepAt < windowMs || input.adaptiveRps >= ceiling)
    return { adaptiveRps: input.adaptiveRps, stepAt: input.lastStepAt }
  const next = Math.min(ceiling, input.adaptiveRps + 1)
  return { adaptiveRps: next >= input.configuredRps ? undefined : next, stepAt: input.now }
}

export const LOOPBACK_ORIGIN_MAX_IN_FLIGHT = TARGET_LOAD_POLICY_DEFAULTS.loopbackOriginMaxInFlight
export const LOOPBACK_ORIGIN_MAX_RPS_CAP = TARGET_LOAD_POLICY_DEFAULTS.loopbackOriginMaxRps

/** Parsed target-load knobs: the ONLY source is `KovoConfig.operational.targetLoad` (no env parsing here). */
function targetLoadKnobs(env: ConfigEnv | undefined): TargetLoadOverrides {
  return (env === undefined ? readRuntimeConfig() : buildKovoConfig(env)).operational.targetLoad
}

/** Unset / invalid / below-`min` keeps `fallback`; otherwise floored and clamped to `[min, max]`. */
function clampedKnob(
  knob: TargetLoadKnob,
  fallback: number,
  min: number,
  max: number,
  env: ConfigEnv | undefined,
): number {
  const value = targetLoadKnobs(env)[knob]
  if (value === undefined || value === null || value < min) return fallback
  return Math.max(min, Math.min(max, Math.floor(value)))
}

/** Per-origin concurrent in-flight request ceiling: 24 by default, configurable up to 32. */
export function resolveBrokerPerOriginConcurrencyCap(env?: ConfigEnv): number {
  return clampedKnob(
    'loopbackOriginMaxInFlight',
    LOOPBACK_ORIGIN_MAX_IN_FLIGHT,
    2,
    TARGET_LOAD_POLICY_HARD_CEILINGS.loopbackOriginMaxInFlight,
    env,
  )
}

/** Per-origin RPS: the requested rate, at most 200. */
export function resolveBrokerPerOriginRpsCap(requestedRps: number): number {
  const safeRequested = Number.isFinite(requestedRps)
    ? requestedRps
    : TARGET_LOAD_POLICY_DEFAULTS.defaultMaxRpsPerOrigin
  return Math.max(1, Math.min(LOOPBACK_ORIGIN_MAX_RPS_CAP, safeRequested))
}

export interface EffectiveTargetLoadPolicy {
  readonly lanes: {
    readonly phase0OriginConcurrency: number
    readonly phase0BrowserConcurrency: number
    readonly baselineCaptureConcurrency: number
    readonly phaseBConcurrencyOverride: number | null
    readonly phaseBAimdMinFloor: number
    readonly phaseBAimdWarmStart: number
    readonly phaseBAimdMaxCeiling: number
  }
}

export interface ResolveTargetLoadPolicyOptions {
  env?: ConfigEnv
}

/**
 * Phase-0 lane clamp (DD-05 authoritative; byte-identical to the retired local
 * `phase0-concurrency.ts` parser): the knob arrives leading-integer parsed from core/config;
 * non-positive or unparseable values keep the default, otherwise clamped to `[1, ceiling]`.
 */
function phase0Lane(value: number | null | undefined, fallback: number, ceiling: number): number {
  if (typeof value === 'number' && value > 0) return Math.max(1, Math.min(value, ceiling))
  return fallback
}

/**
 * Baseline-capture lane clamp (DD-05 authoritative; byte-identical to the retired local
 * `exec-recon-planner.ts` parser): unset, blank, or non-finite keeps the default; any finite value is
 * floored and clamped to `[1, ceiling]` (so `0` / negatives resolve to `1`, not the default).
 */
function baselineCaptureLane(
  value: number | null | undefined,
  fallback: number,
  ceiling: number,
): number {
  if (typeof value !== 'number') return fallback
  return Math.max(1, Math.min(ceiling, Math.floor(value)))
}

/** A SET `KOVO_PHASE_B_CONCURRENCY` (even blank / invalid → `null`) blocks the `KOVO_WORKER_CONCURRENCY` fallback. */
function optionalPhaseBOverride(knobs: TargetLoadOverrides): number | null {
  const value =
    knobs.phaseBConcurrency !== undefined ? knobs.phaseBConcurrency : knobs.workerConcurrency
  if (typeof value !== 'number' || value <= 0) return null
  return Math.max(
    1,
    Math.min(TARGET_LOAD_POLICY_HARD_CEILINGS.phaseBConcurrency, Math.floor(value)),
  )
}

/** Resolve the read-only lane-concurrency snapshot for a run. */
export function resolveTargetLoadPolicy(
  options: ResolveTargetLoadPolicyOptions = {},
): EffectiveTargetLoadPolicy {
  const knobs = targetLoadKnobs(options.env)
  return {
    lanes: {
      phase0OriginConcurrency: phase0Lane(
        knobs.phase0OriginConcurrency,
        TARGET_LOAD_POLICY_DEFAULTS.phase0OriginConcurrency,
        TARGET_LOAD_POLICY_HARD_CEILINGS.phase0OriginConcurrency,
      ),
      phase0BrowserConcurrency: phase0Lane(
        knobs.phase0BrowserConcurrency,
        TARGET_LOAD_POLICY_DEFAULTS.phase0BrowserConcurrency,
        TARGET_LOAD_POLICY_HARD_CEILINGS.phase0BrowserConcurrency,
      ),
      baselineCaptureConcurrency: baselineCaptureLane(
        knobs.baselineCaptureConcurrency,
        TARGET_LOAD_POLICY_DEFAULTS.baselineCaptureConcurrency,
        TARGET_LOAD_POLICY_HARD_CEILINGS.baselineCaptureConcurrency,
      ),
      phaseBConcurrencyOverride: optionalPhaseBOverride(knobs),
      phaseBAimdMinFloor: TARGET_LOAD_POLICY_DEFAULTS.phaseBAimdMinFloor,
      phaseBAimdWarmStart: TARGET_LOAD_POLICY_DEFAULTS.phaseBAimdWarmStart,
      phaseBAimdMaxCeiling: TARGET_LOAD_POLICY_DEFAULTS.phaseBAimdMaxCeiling,
    },
  }
}
