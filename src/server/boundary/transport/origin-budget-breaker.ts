/**
 * Broker-owned pre-dial `OriginWireBudget` + per-origin tarpit quarantine (Council 14 S2), and the
 * alias-invariant, secret-free principal credential fingerprint (Council 10 S1 prep).
 *
 * `OriginBudgetBreaker` is run-scoped (one per run id, drained by `registerRunDisposer`). Every wire dial the
 * `RequestBroker` makes (each redirect hop, batch member, race-burst stream, WebSocket upgrade) passes through
 * `RequestBroker.acquireSlot`, which calls `acquireOriginWirePermit` immediately before it commits the lease:
 *
 *   - Budget: a per-origin token bucket (`wireBurstRequests` capacity, `wireRefillRps` refill; 0 = fixed budget)
 *     plus an optional run-wide ceiling. An exhausted bucket fails closed pre-dial (`budget_exhausted`), so a
 *     runaway SPA XHR burst never dials past its cap.
 *   - Tarpit: `k` consecutive wire timeouts quarantine THAT origin (`remaining = 0`, `origin_quarantined`) for a
 *     bounded cooldown that doubles per re-trip (half-open like `HostTimeoutBreaker`): after it, ONE probe dial is
 *     admitted — a completion closes the quarantine, a timeout re-trips it. Other origins are unaffected. A dial
 *     that completes (however slowly) is proof of life: latency feeds the EWMA telemetry, never a quarantine.
 *
 * Both denials surface once per origin as structured `OriginBudgetEvent` telemetry (no URLs beyond the origin,
 * no request material). The breaker is opt-in: it only exists for a run when the broker/run configures it.
 */
import { createHash } from 'node:crypto'
import { normalizeOrigin } from '../../core/dedup/finding-fingerprint.ts'
import { registerRunDisposer } from '../../run-disposers.ts'
import { cookieValueStrength } from '../identity/cookie-ablation.ts'

export type OriginBudgetDenialReason = 'budget_exhausted' | 'origin_quarantined'
export type OriginWirePermit =
  | { readonly ok: true; readonly remaining: number }
  | { readonly ok: false; readonly reason: OriginBudgetDenialReason; readonly firstDenial: boolean }
export type OriginBudgetEventKind = 'broker.wire_budget_exhausted' | 'broker.origin_quarantined'
export interface OriginBudgetEvent { readonly kind: OriginBudgetEventKind; readonly origin: string; readonly reason: string }
export interface TarpitTransition { readonly newlyQuarantined: boolean; readonly consecutiveTimeouts: number; readonly reason?: string }

export interface OriginBudgetBreakerConfig {
  /** Per-origin token-bucket capacity (wire dials). */
  readonly wireBurstRequests?: number
  /** Per-origin refill rate; `0` makes the bucket a fixed per-run budget. */
  readonly wireRefillRps?: number
  /** Optional run-wide ceiling across every origin (unset = per-origin buckets only). */
  readonly runWireRequests?: number
  /** Consecutive wire timeouts on one origin that quarantine it. */
  readonly tarpitConsecutiveTimeouts?: number
  /** Latency EWMA (ms) above which the snapshot flags an origin as `slow` (telemetry only; never a quarantine). */
  readonly tarpitThresholdMs?: number
  /** EWMA smoothing factor in (0, 1]. */
  readonly latencyEwmaAlpha?: number
  /** Injectable clock (tests). */
  readonly now?: () => number
}

export interface OriginBudgetSnapshot {
  readonly origin: string; readonly remaining: number; readonly granted: number; readonly denied: number
  readonly consecutiveTimeouts: number; readonly latencyEwmaMs: number | null; readonly slow: boolean
  readonly quarantined: boolean; readonly quarantinedUntil: number | null; readonly quarantineTrips: number
}

export const DEFAULT_ORIGIN_WIRE_BURST_REQUESTS = 5_000
export const DEFAULT_ORIGIN_WIRE_REFILL_RPS = 0
export const DEFAULT_TARPIT_THRESHOLD_MS = 15_000
// kovo-cap: physical:TARPIT_TIMEOUT_STREAK — k wire timeouts in a row (each already bounded by the request deadline).
const TARPIT_CONSECUTIVE_TIMEOUTS = 3
const LATENCY_EWMA_ALPHA = 0.3
/** First tarpit cooldown before the half-open probe; doubles per consecutive re-trip (mirrors `HostTimeoutBreaker`). */
const TARPIT_COOLDOWN_BASE_MS = 30_000
const TARPIT_COOLDOWN_MAX_MS = 15 * 60_000
// kovo-cap: physical:ORIGIN_BUDGET_OOM_GUARD — distinct origins tracked per run (beyond it, new origins fail closed).
const ORIGIN_STATES_PER_RUN = 4_096

interface OriginState {
  tokens: number; lastRefill: number; granted: number; denied: number
  consecutiveTimeouts: number; lastTimeoutAt: number; ewmaMs: number | null
  quarantineReason: string | null; quarantinedUntil: number; quarantineTrips: number; halfOpenProbe: boolean
  exhaustionReported: boolean
}

function positiveOr(raw: number | undefined, fallback: number, allowZero = false): number {
  return typeof raw === 'number' && Number.isFinite(raw) && (raw > 0 || (allowZero && raw === 0)) ? raw : fallback
}

export class OriginBudgetBreaker {
  private readonly burst: number
  private readonly refillRps: number
  private readonly runCap: number
  private readonly streakLimit: number
  private readonly tarpitMs: number
  private readonly alpha: number
  private readonly clock: () => number
  private readonly origins = new Map<string, OriginState>()
  private runGranted = 0
  private untrackedOriginReported = false

  constructor(config: OriginBudgetBreakerConfig = {}) {
    this.burst = Math.floor(positiveOr(config.wireBurstRequests, DEFAULT_ORIGIN_WIRE_BURST_REQUESTS))
    this.refillRps = positiveOr(config.wireRefillRps, DEFAULT_ORIGIN_WIRE_REFILL_RPS, true)
    this.runCap = Math.floor(positiveOr(config.runWireRequests, Number.POSITIVE_INFINITY))
    this.streakLimit = Math.max(1, Math.floor(positiveOr(config.tarpitConsecutiveTimeouts, TARPIT_CONSECUTIVE_TIMEOUTS)))
    this.tarpitMs = positiveOr(config.tarpitThresholdMs, DEFAULT_TARPIT_THRESHOLD_MS)
    this.alpha = Math.min(1, positiveOr(config.latencyEwmaAlpha, LATENCY_EWMA_ALPHA))
    this.clock = config.now ?? Date.now
  }

  private state(origin: string): OriginState | null {
    const key = normalizeOrigin(origin)
    const existing = this.origins.get(key)
    if (existing) return existing
    if (this.origins.size >= ORIGIN_STATES_PER_RUN) return null
    const created: OriginState = {
      tokens: this.burst, lastRefill: this.clock(), granted: 0, denied: 0, consecutiveTimeouts: 0, lastTimeoutAt: -Infinity,
      ewmaMs: null, quarantineReason: null, quarantinedUntil: 0, quarantineTrips: 0, halfOpenProbe: false, exhaustionReported: false,
    }
    this.origins.set(key, created)
    return created
  }

  private refill(s: OriginState): void {
    const now = this.clock()
    if (this.refillRps > 0 && now > s.lastRefill) s.tokens = Math.min(this.burst, s.tokens + ((now - s.lastRefill) / 1000) * this.refillRps)
    s.lastRefill = now
  }

  /** Atomic pre-dial permit: either `cost` tokens are debited (origin + run) or nothing is. */
  tryAcquireWirePermit(origin: string, cost = 1): OriginWirePermit {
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
    if (s.tokens < units || this.runGranted + units > this.runCap) {
      s.denied += 1
      const firstDenial = !s.exhaustionReported
      s.exhaustionReported = true
      return { ok: false, reason: 'budget_exhausted', firstDenial }
    }
    s.tokens -= units
    s.granted += units
    this.runGranted += units
    // Cooldown expired: this dial is the single half-open probe. Re-arm the window so concurrent dials keep failing
    // fast (and a probe that never settles cannot wedge the origin shut — the next window admits another probe).
    if (s.quarantineReason !== null) {
      s.halfOpenProbe = true
      s.quarantinedUntil = this.clock() + this.cooldownMs(s.quarantineTrips)
    }
    return { ok: true, remaining: this.remainingFor(s) }
  }

  private remainingFor(s: OriginState): number {
    if (s.quarantineReason !== null && this.clock() < s.quarantinedUntil) return 0
    return Math.max(0, Math.min(Math.floor(s.tokens), this.runCap - this.runGranted))
  }

  remaining(origin: string): number {
    const s = this.origins.get(normalizeOrigin(origin))
    if (!s) return Math.min(this.burst, Math.max(0, this.runCap - this.runGranted))
    this.refill(s)
    return this.remainingFor(s)
  }

  /** True while the origin's tarpit cooldown is running (an expired cooldown awaiting its half-open probe is not). */
  isQuarantined(origin: string): boolean {
    const s = this.origins.get(normalizeOrigin(origin))
    return s !== undefined && s.quarantineReason !== null && this.clock() < s.quarantinedUntil
  }

  private cooldownMs(trips: number): number {
    return Math.min(TARPIT_COOLDOWN_MAX_MS, TARPIT_COOLDOWN_BASE_MS * 2 ** Math.min(16, Math.max(0, trips - 1)))
  }

  /** (Re-)trip: each consecutive trip doubles the cooldown; tokens are kept so recovery never refills the budget. */
  private quarantine(s: OriginState, reason: string): TarpitTransition {
    const newlyQuarantined = s.quarantineReason === null || s.halfOpenProbe
    s.quarantineReason = reason
    s.quarantineTrips += 1
    s.quarantinedUntil = this.clock() + this.cooldownMs(s.quarantineTrips)
    s.halfOpenProbe = false
    return { newlyQuarantined, consecutiveTimeouts: s.consecutiveTimeouts, reason }
  }

  /** A wire dial to `origin` timed out (never a throttle/policy denial). A half-open probe timeout re-trips at once. */
  recordTimeout(origin: string): TarpitTransition {
    const s = this.state(origin)
    if (!s) return { newlyQuarantined: false, consecutiveTimeouts: 0 }
    s.consecutiveTimeouts += 1
    s.lastTimeoutAt = this.clock()
    if (s.halfOpenProbe || (s.quarantineReason === null && s.consecutiveTimeouts >= this.streakLimit)) {
      return this.quarantine(s, `${s.consecutiveTimeouts} consecutive wire timeouts`)
    }
    return { newlyQuarantined: false, consecutiveTimeouts: s.consecutiveTimeouts }
  }

  /**
   * A wire dial to `origin` finished after `ms` (success or failure). Feeds the latency EWMA (telemetry only). When no
   * timeout was recorded for this origin during this dial's flight, the completion is proof of life: it resets the
   * timeout streak and closes a half-open quarantine. A dial's own timeout (recorded just before its lease is
   * released) therefore never cancels itself.
   */
  recordLatency(origin: string, ms: number): TarpitTransition {
    const s = this.state(origin)
    if (!s || !Number.isFinite(ms) || ms < 0) return { newlyQuarantined: false, consecutiveTimeouts: s?.consecutiveTimeouts ?? 0 }
    s.ewmaMs = s.ewmaMs === null ? ms : this.alpha * ms + (1 - this.alpha) * s.ewmaMs
    if (s.lastTimeoutAt < this.clock() - ms) {
      s.consecutiveTimeouts = 0
      if (s.halfOpenProbe) {
        s.quarantineReason = null
        s.quarantinedUntil = 0
        s.quarantineTrips = 0
        s.halfOpenProbe = false
      }
    }
    return { newlyQuarantined: false, consecutiveTimeouts: s.consecutiveTimeouts }
  }

  snapshot(): OriginBudgetSnapshot[] {
    return [...this.origins.entries()].map(([origin, s]) => ({
      origin, remaining: this.remainingFor(s), granted: s.granted, denied: s.denied, consecutiveTimeouts: s.consecutiveTimeouts,
      latencyEwmaMs: s.ewmaMs, slow: s.ewmaMs !== null && s.ewmaMs > this.tarpitMs, quarantined: s.quarantineReason !== null,
      quarantinedUntil: s.quarantineReason !== null ? s.quarantinedUntil : null, quarantineTrips: s.quarantineTrips,
    }))
  }

  dispose(): void {
    this.origins.clear()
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
 * feeds tarpit latency). Denials emit one structured event per origin and must fail the dial closed.
 */
export function acquireOriginWirePermit(
  runId: string | null | undefined,
  origin: string,
  config: OriginBudgetBreakerConfig | undefined,
  emit: (event: OriginBudgetEvent) => void,
): OriginWireLease {
  const breaker = resolveRunOriginBudgetBreaker(runId, config)
  if (!breaker) return { ok: true, settle: () => undefined }
  const permit = breaker.tryAcquireWirePermit(origin)
  if (!permit.ok) {
    if (permit.firstDenial) emit({ kind: 'broker.wire_budget_exhausted', origin, reason: `Pre-dial wire budget exhausted for ${origin}.` })
    return { ok: false, reason: permit.reason }
  }
  const startedAt = Date.now()
  let settled = false
  return {
    ok: true,
    settle: () => {
      if (settled) return
      settled = true
      emitQuarantine(breaker.recordLatency(origin, Date.now() - startedAt), origin, emit)
    },
  }
}

function emitQuarantine(t: TarpitTransition, origin: string, emit: (event: OriginBudgetEvent) => void): void {
  if (t.newlyQuarantined) emit({ kind: 'broker.origin_quarantined', origin, reason: `Tarpit quarantine for ${origin}: ${t.reason ?? 'wire timeouts'}.` })
}

const WIRE_TIMEOUT_NAMES = new Set(['TimeoutError', 'ConnectTimeoutError', 'HeadersTimeoutError', 'BodyTimeoutError'])
const WIRE_TIMEOUT_CODES = new Set(['ETIMEDOUT', 'ESOCKETTIMEDOUT', 'UND_ERR_CONNECT_TIMEOUT', 'UND_ERR_HEADERS_TIMEOUT', 'UND_ERR_BODY_TIMEOUT'])

/** True for a wire-level timeout (walks `cause`); aborts, throttles, and policy denials are never tarpit evidence. */
export function isWireTimeout(err: unknown): boolean {
  let cur = err as { name?: unknown; code?: unknown; cause?: unknown } | null | undefined
  for (let depth = 0; depth < 4 && cur && typeof cur === 'object'; depth += 1) {
    if (WIRE_TIMEOUT_NAMES.has(String(cur.name)) || WIRE_TIMEOUT_CODES.has(String(cur.code))) return true
    cur = cur.cause as typeof cur
  }
  return false
}

/** Broker seam: record a failed wire dial; only timeouts advance the origin's tarpit streak. */
export function recordOriginWireFailure(runId: string | null | undefined, origin: string, err: unknown, emit: (event: OriginBudgetEvent) => void): void {
  if (!isWireTimeout(err)) return
  const breaker = resolveRunOriginBudgetBreaker(runId)
  if (breaker) emitQuarantine(breaker.recordTimeout(origin), origin, emit)
}

// Engine host-breaker classifiers (absorbed from `engine/host-timeout-breaker.ts`): broader than `isWireTimeout` —
// they also count aborts / timeout-worded messages, because the engine's per-probe deadline surfaces as an abort.
const HOST_TIMEOUT_ERROR_NAMES: ReadonlySet<string> = new Set([
  'AbortError', 'TimeoutError', 'ConnectTimeoutError', 'HeadersTimeoutError', 'BodyTimeoutError',
])
const HOST_TIMEOUT_ERROR_CODES: ReadonlySet<string> = new Set([
  'ETIMEDOUT', 'ECONNABORTED', 'ESOCKETTIMEDOUT', 'UND_ERR_CONNECT_TIMEOUT', 'UND_ERR_HEADERS_TIMEOUT', 'UND_ERR_BODY_TIMEOUT', 'ABORT_ERR',
])
/** Policy/budget errors are never transport hangs, even when their message mentions a timeout. */
const NON_TRANSPORT_ERROR_NAMES: ReadonlySet<string> = new Set([
  'BrokerDenied', 'BrokerCircuitOpen', 'BrokerThrottled', 'BudgetExceededError', 'HostQuarantinedError',
])
/** Rate-limit deferrals: the host answered (politely) — never a hang, never quarantine evidence. */
const THROTTLE_ERROR_CODES: ReadonlySet<string> = new Set(['BROKER_THROTTLED'])
const TIMEOUT_MESSAGE_RE = /\btimed?\s*out\b|\btimeout\b/i

/** Canonical breaker key: `new URL(url).origin.toLowerCase()`; unparsable input is trimmed + lowercased. */
export function normalizeBreakerOrigin(urlOrOrigin: string): string {
  try { return new URL(urlOrOrigin).origin.toLowerCase() } catch { return urlOrOrigin.trim().toLowerCase() }
}

function errorField(err: unknown, key: 'name' | 'code' | 'message'): string {
  const v = (err as Record<string, unknown> | null | undefined)?.[key]
  return typeof v === 'string' ? v : ''
}

/** True for broker rate-limit deferrals (Retry-After / admission queue over budget), walking `cause` like `isTimeoutError`. */
export function isThrottleError(err: unknown): boolean {
  let cur: unknown = err
  for (let depth = 0; depth < 4 && cur !== null && cur !== undefined; depth += 1) {
    if (THROTTLE_ERROR_CODES.has(errorField(cur, 'code')) || errorField(cur, 'name') === 'BrokerThrottled') return true
    cur = (cur as { cause?: unknown }).cause
  }
  return false
}

/** True for transport hang / timeout errors (walks up to 4 `cause` levels, e.g. undici `fetch failed`). */
export function isTimeoutError(err: unknown): boolean {
  let cur: unknown = err
  for (let depth = 0; depth < 4 && cur !== null && cur !== undefined; depth += 1) {
    const name = errorField(cur, 'name')
    if (NON_TRANSPORT_ERROR_NAMES.has(name)) return false
    if (HOST_TIMEOUT_ERROR_NAMES.has(name) || HOST_TIMEOUT_ERROR_CODES.has(errorField(cur, 'code'))) return true
    if (TIMEOUT_MESSAGE_RE.test(errorField(cur, 'message'))) return true
    cur = (cur as { cause?: unknown }).cause
  }
  return false
}

const AUTH_HEADER_NAMES = new Set(['authorization', 'proxy-authorization', 'x-api-key', 'x-auth-token', 'x-access-token', 'x-session-token', 'x-session-id'])
const CUSTOM_AUTH_HEADER_RE = /^x-[a-z0-9-]*(?:auth|token|api-?key|session|secret|credential)[a-z0-9-]*$/
/** Per-request anti-CSRF material rotates within one session; it never identifies the principal. */
const NON_PRINCIPAL_RE = /csrf|xsrf|^x-kovo-/

function firstValue(v: string | readonly string[] | undefined): string {
  return (Array.isArray(v) ? v.join(', ') : typeof v === 'string' ? v : '').trim()
}

/**
 * Deterministic 16-byte (32 hex) SHA-256 fingerprint of the principal's auth material: `authorization` (scheme
 * case-folded), `x-api-key` / `x-auth-token` / custom `x-*-{auth,token,session,...}` headers, and identity-shaped
 * cookies (CSRF names and trivial values dropped), sorted. Persona labels are NOT inputs, so two aliases sharing
 * one session / API key hash identically. Returns `'anon'` when no auth material is present. Raw values are only
 * hashed, never stored or returned.
 */
export function computeCredentialFingerprint(
  headers: Readonly<Record<string, string | readonly string[] | undefined>>,
  cookieHeader?: string | null,
): string {
  const material: Array<[string, string]> = []
  let cookies = typeof cookieHeader === 'string' ? cookieHeader : ''
  for (const [rawName, rawValue] of Object.entries(headers)) {
    const name = rawName.trim().toLowerCase()
    const value = firstValue(rawValue)
    if (!value || NON_PRINCIPAL_RE.test(name)) continue
    if (name === 'cookie') cookies = cookies ? `${cookies}; ${value}` : value
    else if (name === 'authorization' || name === 'proxy-authorization') {
      const [scheme = '', ...rest] = value.split(/\s+/)
      material.push([`h:${name}`, rest.length > 0 ? `${scheme.toLowerCase()} ${rest.join(' ')}` : scheme])
    } else if (AUTH_HEADER_NAMES.has(name) || CUSTOM_AUTH_HEADER_RE.test(name)) material.push([`h:${name}`, value])
  }
  for (const pair of cookies.split(';')) {
    const eq = pair.indexOf('=')
    const name = eq > 0 ? pair.slice(0, eq).trim() : ''
    const value = eq > 0 ? pair.slice(eq + 1).trim() : ''
    if (name && value && !NON_PRINCIPAL_RE.test(name.toLowerCase()) && cookieValueStrength(value) > 0) material.push([`c:${name}`, value])
  }
  if (material.length === 0) return 'anon'
  const canonical = [...new Map(material).entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  return createHash('sha256').update(`kovo.credential-fingerprint.v1\0${JSON.stringify(canonical)}`).digest().subarray(0, 16).toString('hex')
}
