/**
 * W1-C: `ModelPool` — the single authoritative candidate-selection / failover decision core for
 * `providerPool` (E2-A sticky session affinity, anti-bounce, per-candidate cooldown filtering, and
 * warm short-`Retry-After` same-provider retry).
 *
 * Deterministic by construction: the clock (`runtime`) and the `FAILURE_POLICY` table are injectable,
 * and the only module-level state is the per-`HostRuntime` round-robin cursor that balances
 * equal-tier candidates ACROSS sessions (a pool instance pins one tick for its whole lifetime).
 * I/O side effects (handoff caches, persistence callbacks, telemetry) stay in `provider.ts`.
 */
import type { RoleAffinity } from '../../../domain.ts'
import { type HostRuntime, liveHostRuntime } from '../../core/fx/host-runtime.ts'
import { defaultRuntimeEnv } from '../../core/fx/runtime-env.ts'
import { FAILURE_POLICY, failureKindPolicy, poolFailureCooldownUntilMs, type FailurePolicy } from './failure-policy.ts'
import type { ResolvedModelProfile } from './model-settings.ts'
import type { ProviderFailureCode } from './retry-backoff.ts'
import { computeProviderRetryBackoffMs, shouldRetryProviderTransport } from './retry-backoff.ts'

/** E2-A: per-session (per `providerPool` instance) sticky affinity: one round-robin tick + last-successful (warm) profile. */
export type PoolAffinityState = { readonly tick: number; pinnedId: string | null }

type PoolHealthOverride = { healthState: 'closed' | 'open' | 'half_open'; cooldownUntil: number | null }

/** Minimal typed-failure view the pool decides on (structurally satisfied by `ProviderFailureError`). */
export interface ModelPoolFailure {
  readonly kind: ProviderFailureCode
  readonly hard: boolean
  readonly retryable: boolean
  readonly retryAfterMs?: number
}

export interface ModelPoolRetryContext {
  readonly candidateId: string
  readonly isLastCandidate: boolean
  /** Same-candidate attempt index (0 = first try on this candidate). */
  readonly attempt: number
  /** Transient retries already spent across this logical call. */
  readonly transientAttempts: number
  readonly maxTransportRetries: number
  readonly baseMs: number
}

export interface ModelPoolOptions {
  readonly roleAffinity?: RoleAffinity
  /** Clock source (default: `liveHostRuntime`); cooldowns are persisted, so they use its wall clock. */
  readonly runtime?: HostRuntime
  /** Injectable failure policy (defaults to `FAILURE_POLICY`). */
  readonly policy?: FailurePolicy
  /** Draws the pool's round-robin tick, once at construction (`roundRobinTickForRuntime` in production). */
  readonly tick: () => number
}

const rrCursors = new WeakMap<HostRuntime, { next: number }>()

/** The round-robin cursor of `runtime`: process-wide on the live one; a run on its own clock counts from zero, so its
 *  equal-tier order never depends on pools the process built before it. */
export function roundRobinTickForRuntime(runtime: HostRuntime): () => number {
  return () => {
    let cursor = rrCursors.get(runtime)
    if (!cursor) rrCursors.set(runtime, (cursor = { next: 0 }))
    return cursor.next++
  }
}

const liveRoundRobinTick = roundRobinTickForRuntime(liveHostRuntime)

function roleRank(profile: ResolvedModelProfile, preferredRole?: RoleAffinity): number {
  if (!preferredRole || preferredRole === 'any') return 0
  const aff = profile.roleAffinity ?? 'any'
  if (aff === preferredRole) return 0
  if (aff === 'any') return 1
  return 2
}

function compareProfiles(a: ResolvedModelProfile, b: ResolvedModelProfile, preferredRole?: RoleAffinity): number {
  return roleRank(a, preferredRole) - roleRank(b, preferredRole) || b.priority - a.priority
}

/** True while a profile's circuit is open and its cooldown has not elapsed. */
function isCoolingDown(p: Pick<ResolvedModelProfile, 'healthState' | 'cooldownUntil'>, now: number): boolean {
  return p.healthState === 'open' && p.cooldownUntil !== null && p.cooldownUntil > now
}

/** Healthy profiles in (roleRank, priority) order. Equal tiers rotate by `affinity.tick` (else a process-wide
 *  counter); a pool's warm pinned profile is moved first so a session never bounces back to a recovered higher tier. */
export function orderProfiles(
  profiles: readonly ResolvedModelProfile[],
  preferredRole?: RoleAffinity,
  affinity?: PoolAffinityState,
  now = liveHostRuntime.wallNow(),
): ResolvedModelProfile[] {
  const sorted = [...profiles].sort((a, b) => compareProfiles(a, b, preferredRole))
  const healthy = sorted.filter(p => !isCoolingDown(p, now))
  const base = healthy.length
    ? healthy
    : [...sorted].sort((a, b) => (a.cooldownUntil ?? 0) - (b.cooldownUntil ?? 0)).slice(0, 1)

  // Round-robin within equal (roleRank, priority) groups; pools pass a per-session tick (balance across sessions, not turns).
  const tick = affinity?.tick ?? liveRoundRobinTick()
  const out: ResolvedModelProfile[] = []
  for (let i = 0; i < base.length;) {
    let j = i + 1
    while (j < base.length && compareProfiles(base[j], base[i], preferredRole) === 0) j++
    const group = base.slice(i, j)
    for (let k = 0; k < group.length; k++) out.push(group[(k + tick) % group.length])
    i = j
  }
  // E2-A: the session's warm (last-successful) profile stays first while healthy, even above a recovered tier.
  const pinned = affinity?.pinnedId ? out.findIndex(p => p.id === affinity.pinnedId) : -1
  return pinned > 0 ? [out[pinned], ...out.filter((_, k) => k !== pinned)] : out
}

export class ModelPool {
  /** Candidates in static (roleRank, priority) order. */
  readonly sorted: readonly ResolvedModelProfile[]
  readonly affinity: PoolAffinityState
  private readonly overrides = new Map<string, PoolHealthOverride>()
  private readonly roleAffinity: RoleAffinity | undefined
  private readonly now: () => number
  private readonly policy: FailurePolicy

  constructor(profiles: readonly ResolvedModelProfile[], options: ModelPoolOptions) {
    if (!profiles.length) throw new Error('No enabled workspace model profiles are configured.')
    this.roleAffinity = options.roleAffinity
    this.now = (options.runtime ?? liveHostRuntime).wallNow
    this.policy = options.policy ?? FAILURE_POLICY
    this.sorted = [...profiles].sort((a, b) => compareProfiles(a, b, this.roleAffinity))
    this.affinity = { tick: options.tick(), pinnedId: null }
  }

  /** The first not-cooling-down candidate (else the top-ranked one) — used to build the pool's nominal model. */
  primary(): ResolvedModelProfile {
    const now = this.now()
    return this.sorted.find(p => !isCoolingDown(p, now)) ?? this.sorted[0]
  }

  /** Per-turn ordered candidates: pool-local cooldown overrides applied, sticky pin first, cooling candidates skipped. */
  candidates(): ResolvedModelProfile[] {
    const effective = this.overrides.size
      ? this.sorted.map(p => { const ov = this.overrides.get(p.id); return ov ? { ...p, ...ov } : p })
      : this.sorted
    return orderProfiles(effective, this.roleAffinity, this.affinity, this.now())
  }

  /**
   * Whether `candidate`'s typed failure may fail over to one of the round's `later` profiles: a context overflow only
   * to a strictly larger declared window (no other profile can hold the prompt the provider just refused).
   */
  canFailover(
    failure: Pick<ModelPoolFailure, 'kind'>,
    candidate: ResolvedModelProfile,
    later: readonly ResolvedModelProfile[],
  ): boolean {
    if (failure.kind === 'context_overflow') return later.some(p => p.contextWindow > candidate.contextWindow)
    return failureKindPolicy(failure.kind, this.policy).failover
  }

  /**
   * Same-provider retry plan for a failed attempt: the last candidate keeps the bounded legacy
   * transport retry; E2-A adds ONE short-wait retry of a transient 429 on the session's warm
   * (pinned) candidate when `Retry-After <= maxWarmRetryAfterMs`, instead of a cold failover that
   * would bust its KV-cache prefix. Returns the backoff in ms, or `null` to fail over / give up.
   */
  planRetry(failure: ModelPoolFailure, ctx: ModelPoolRetryContext): number | null {
    const transport = {
      retryable: failure.retryable,
      hard: failure.hard,
      transientAttempts: ctx.transientAttempts,
      maxTransportRetries: ctx.maxTransportRetries,
    }
    const warmRetry = ctx.attempt === 0 && ctx.candidateId === this.affinity.pinnedId && failure.kind === 'rate_limited'
      && (failure.retryAfterMs ?? 0) <= this.policy.transport.maxWarmRetryAfterMs
      && shouldRetryProviderTransport({ ...transport, isLastCandidate: true })
    if (!warmRetry && !shouldRetryProviderTransport({ ...transport, isLastCandidate: ctx.isLastCandidate })) return null
    return computeProviderRetryBackoffMs({
      retryAfterMs: failure.retryAfterMs,
      attempt: ctx.attempt + 1,
      baseMs: ctx.baseMs,
      maxBackoffMs: this.policy.transport.maxBackoffMs,
      maxRetryAfterMs: this.policy.transport.maxRetryAfterSleepMs,
      random: defaultRuntimeEnv().random,
    })
  }

  /**
   * Record a typed in-flight failure. Rate-limited candidates cool down pool-locally (anti-bounce);
   * the returned `cooldownUntilMs` (hard circuit / clamped `Retry-After`) is handed off for persistence.
   */
  noteFailure(candidateId: string, failure: ModelPoolFailure): number | null {
    const cooldownUntilMs = poolFailureCooldownUntilMs(failure, this.now(), this.policy)
    if (failure.kind === 'rate_limited' && cooldownUntilMs !== null) {
      this.overrides.set(candidateId, { healthState: 'open', cooldownUntil: cooldownUntilMs })
    }
    return cooldownUntilMs
  }

  /**
   * Record a successful (non-error) turn and pin the now-warm candidate for this session. A proactive
   * burst-exhaustion signal (`burstCooldownUntilMs`) cools it pool-locally instead of closing it.
   */
  noteSuccess(candidateId: string, burstCooldownUntilMs?: number): void {
    this.overrides.set(candidateId, burstCooldownUntilMs !== undefined
      ? { healthState: 'open', cooldownUntil: burstCooldownUntilMs }
      : { healthState: 'closed', cooldownUntil: null })
    this.affinity.pinnedId = candidateId
  }
}
