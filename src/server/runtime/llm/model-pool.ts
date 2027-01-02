/**
 * Pure candidate ordering, failover and same-profile retry decisions of `providerPool`. The pool owns the session
 * affinity and cooldowns these read; circuit state lives in `ProviderCircuitBreakerRouter`. The only state here is the
 * per-`HostRuntime` round-robin cursor that balances equal-tier candidates ACROSS sessions (one tick per pool).
 */
import type { RoleAffinity } from '../../../domain.ts'
import { type HostRuntime, liveHostRuntime } from '../../core/fx/host-runtime.ts'
import type { RuntimeEnv } from '../../core/fx/runtime-env.ts'
import { FAILURE_POLICY, failureKindPolicy, isPeakLoadRejection, isRetryableErrorFrame } from './failure-policy.ts'
import type { ResolvedModelProfile } from './model-settings.ts'
import type { ErrorFrame } from './provider-core-errors.ts'
import type { ProviderFailureCode } from './retry-backoff.ts'
import {
  computePeakLoadRetryMs,
  computeProviderRetryBackoffMs,
  shouldRetryProviderTransport,
} from './retry-backoff.ts'

/** E2-A: per-session (per `providerPool` instance) sticky affinity: one round-robin tick + last-successful (warm) profile. */
export type PoolAffinityState = { readonly tick: number; readonly pinnedId: string | null }

/** Minimal typed-failure view the pool decides on (structurally satisfied by `ProviderFailureError`). */
interface PoolFailure {
  readonly kind: ProviderFailureCode
  readonly hard: boolean
  readonly retryable: boolean
  readonly status?: number
  readonly retryAfterMs?: number
  /** The streamed error frame that reported it (`ProviderFailureError.errorFrame`). */
  readonly errorFrame?: Pick<ErrorFrame, 'status'>
}

interface PoolRetryContext {
  /** The provider answered with a stream before the attempt failed. */
  readonly streamAccepted: boolean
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
  const groups: ResolvedModelProfile[][] = []
  for (const profile of base) {
    const group = groups.at(-1)
    const first = group?.[0]
    if (group && first && compareProfiles(profile, first, preferredRole) === 0) group.push(profile)
    else groups.push([profile])
  }
  const out = groups.flatMap(group => {
    const start = affinity.tick % group.length
    return [...group.slice(start), ...group.slice(0, start)]
  })
  // E2-A: the session's warm (last-successful) profile stays first while healthy, even above a recovered tier.
  const pinned = affinity.pinnedId ? out.find(p => p.id === affinity.pinnedId) : undefined
  return pinned ? [pinned, ...out.filter(p => p !== pinned)] : out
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
 * The one same-profile retry of a peak-load rejection (429 / 529) or a retryable streamed error frame in ms, or `null`
 * when it is neither, came from an accepted stream that broke without an error frame, asks for a longer wait than
 * `maxWarmRetryAfterMs`, or the retry is spent. Such a rejection usually clears within seconds, while a failover
 * re-prefills the prompt on a cold sibling and holds the profile demoted. Shared by `providerPool` and the v9 turn driver;
 * callers ask only while the attempt has produced no output, and record no health failure when a wait is returned.
 */
export function planPeakLoadRetry(
  failure: PoolFailure,
  ctx: Pick<PoolRetryContext, 'streamAccepted' | 'attempt' | 'transientAttempts' | 'maxTransportRetries' | 'random'>,
): number | null {
  const { retryable, hard, retryAfterMs } = failure
  const { transientAttempts, maxTransportRetries, random } = ctx
  const warm = isRetryableErrorFrame(failure) || (!ctx.streamAccepted && isPeakLoadRejection(failure))
  if (ctx.attempt !== 0 || !warm) return null
  if ((retryAfterMs ?? 0) > FAILURE_POLICY.transport.maxWarmRetryAfterMs) return null
  const retries = shouldRetryProviderTransport({
    ...{ retryable, hard, transientAttempts, maxTransportRetries },
    isLastCandidate: true,
  })
  return retries ? computePeakLoadRetryMs({ ...(retryAfterMs !== undefined ? { retryAfterMs } : {}), random }) : null
}

export type SameProfileRetry =
  /** The first peak-load rejection or retryable error frame: no evidence against the profile yet, so none is recorded. */
  | { readonly kind: 'peak_load'; readonly waitMs: number }
  /** The last candidate's bounded transport retry; its failure is recorded. */
  | { readonly kind: 'transport'; readonly waitMs: number }

/** The same-profile retry of a failed attempt, or `null` to fail over / give up. */
export function planSameProfileRetry(
  failure: PoolFailure,
  ctx: PoolRetryContext,
): SameProfileRetry | null {
  const peakLoadMs = planPeakLoadRetry(failure, ctx)
  if (peakLoadMs !== null) return { kind: 'peak_load', waitMs: peakLoadMs }
  // An accepted stream is re-sent only for that one retry: after it, only a sibling may take over.
  if (ctx.streamAccepted) return null
  const { maxBackoffMs, maxRetryAfterSleepMs } = FAILURE_POLICY.transport
  const retries = shouldRetryProviderTransport({
    retryable: failure.retryable,
    hard: failure.hard,
    isLastCandidate: ctx.isLastCandidate,
    transientAttempts: ctx.transientAttempts,
    maxTransportRetries: ctx.maxTransportRetries,
  })
  if (!retries) return null
  const waitMs = computeProviderRetryBackoffMs({
    ...(failure.retryAfterMs !== undefined ? { retryAfterMs: failure.retryAfterMs } : {}),
    attempt: ctx.attempt + 1,
    baseMs: ctx.baseMs,
    maxBackoffMs,
    maxRetryAfterMs: maxRetryAfterSleepMs,
    random: ctx.random,
  })
  return { kind: 'transport', waitMs }
}
