/**
 * Pure candidate ordering, failover and same-profile retry decisions of `providerPool`. The pool owns the session
 * affinity and cooldowns these read; circuit state lives in `ProviderCircuitBreakerRouter`. The only state here is the
 * per-`HostRuntime` round-robin cursor that balances equal-tier candidates ACROSS sessions (one tick per pool).
 */
import type { RoleAffinity } from '../../../domain.ts'
import { type HostRuntime, liveHostRuntime } from '../../core/fx/host-runtime.ts'
import type { RuntimeEnv } from '../../core/fx/runtime-env.ts'
import { FAILURE_POLICY, failureKindPolicy } from './failure-policy.ts'
import type { ResolvedModelProfile } from './model-settings.ts'
import type { ProviderFailureCode } from './retry-backoff.ts'
import { computeProviderRetryBackoffMs, shouldRetryProviderTransport } from './retry-backoff.ts'

/** E2-A: per-session (per `providerPool` instance) sticky affinity: one round-robin tick + last-successful (warm) profile. */
export type PoolAffinityState = { readonly tick: number; readonly pinnedId: string | null }

/** Minimal typed-failure view the pool decides on (structurally satisfied by `ProviderFailureError`). */
interface PoolFailure {
  readonly kind: ProviderFailureCode
  readonly hard: boolean
  readonly retryable: boolean
  readonly retryAfterMs?: number
}

interface PoolRetryContext {
  /** The candidate is the session's warm (last-served) profile. */
  readonly isPinned: boolean
  readonly isLastCandidate: boolean
  /** Same-candidate attempt index (0 = first try on this candidate). */
  readonly attempt: number
  /** Transient retries already spent across this logical call. */
  readonly transientAttempts: number
  readonly maxTransportRetries: number
  readonly baseMs: number
  readonly random: RuntimeEnv['random']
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

/** Healthy profiles in (roleRank, priority) order. Equal tiers rotate by `affinity.tick`; a pool's warm pinned profile
 *  is moved first so a session never bounces back to a recovered higher tier. */
export function orderProfiles(
  profiles: readonly ResolvedModelProfile[],
  preferredRole?: RoleAffinity,
  affinity: PoolAffinityState = { tick: 0, pinnedId: null },
  now = liveHostRuntime.wallNow(),
): ResolvedModelProfile[] {
  const sorted = [...profiles].sort((a, b) => compareProfiles(a, b, preferredRole))
  const healthy = sorted.filter(p => !isCoolingDown(p, now))
  const base = healthy.length
    ? healthy
    : [...sorted].sort((a, b) => (a.cooldownUntil ?? 0) - (b.cooldownUntil ?? 0)).slice(0, 1)

  // Round-robin within equal (roleRank, priority) groups; pools pass a per-session tick (balance across sessions, not turns).
  const out: ResolvedModelProfile[] = []
  for (let i = 0; i < base.length;) {
    let j = i + 1
    while (j < base.length && compareProfiles(base[j], base[i], preferredRole) === 0) j++
    const group = base.slice(i, j)
    for (let k = 0; k < group.length; k++) out.push(group[(k + affinity.tick) % group.length])
    i = j
  }
  // E2-A: the session's warm (last-successful) profile stays first while healthy, even above a recovered tier.
  const pinned = affinity.pinnedId ? out.findIndex(p => p.id === affinity.pinnedId) : -1
  return pinned > 0 ? [out[pinned], ...out.filter((_, k) => k !== pinned)] : out
}

/** Whether a profile may still hold a prompt that already overflowed a window of `overflowedWindow` tokens (`0`: none). */
export const outsizesOverflow = (
  p: Pick<ResolvedModelProfile, 'contextWindow'>,
  overflowedWindow: number,
): boolean => p.contextWindow > overflowedWindow

/**
 * Whether `candidate`'s typed failure may fail over to one of the round's `later` profiles: a context overflow only
 * to a strictly larger declared window (no other profile can hold the prompt the provider just refused).
 */
export function canFailover(
  failure: Pick<PoolFailure, 'kind'>,
  candidate: Pick<ResolvedModelProfile, 'contextWindow'>,
  later: readonly Pick<ResolvedModelProfile, 'contextWindow'>[],
): boolean {
  if (failure.kind === 'context_overflow')
    return later.some(p => outsizesOverflow(p, candidate.contextWindow))
  return failureKindPolicy(failure.kind).failover
}

/**
 * Same-profile retry backoff in ms, or `null` to fail over / give up: the last candidate keeps the bounded transport
 * retry; the session's warm (pinned) candidate gets ONE short wait on a transient 429 with
 * `Retry-After <= maxWarmRetryAfterMs`, instead of a cold failover that would bust its KV-cache prefix.
 */
export function planSameProfileRetry(failure: PoolFailure, ctx: PoolRetryContext): number | null {
  const { maxWarmRetryAfterMs, maxBackoffMs, maxRetryAfterSleepMs } = FAILURE_POLICY.transport
  const warmRetry =
    ctx.isPinned &&
    ctx.attempt === 0 &&
    failure.kind === 'rate_limited' &&
    (failure.retryAfterMs ?? 0) <= maxWarmRetryAfterMs
  const retries = shouldRetryProviderTransport({
    retryable: failure.retryable,
    hard: failure.hard,
    isLastCandidate: ctx.isLastCandidate || warmRetry,
    transientAttempts: ctx.transientAttempts,
    maxTransportRetries: ctx.maxTransportRetries,
  })
  if (!retries) return null
  return computeProviderRetryBackoffMs({
    retryAfterMs: failure.retryAfterMs,
    attempt: ctx.attempt + 1,
    baseMs: ctx.baseMs,
    maxBackoffMs,
    maxRetryAfterMs: maxRetryAfterSleepMs,
    random: ctx.random,
  })
}
