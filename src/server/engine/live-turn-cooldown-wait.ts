/**
 * Multi-profile v9 turn: wait for a cooling sibling instead of failing after the 1-2 hops that were routable.
 *
 * `serveTurn` routes a turn through the run's shared circuit, which sheds `OPEN` (cooling) profiles. When every routed
 * hop of a multi-profile pool fails while untried siblings sit in a transient cooldown, the turn sleeps (abortable,
 * bounded by the operator's run horizon) until the soonest sibling recovers and re-routes to it. A sibling recovering
 * past the horizon, a hard-failed (auth / quota) sibling, or a pool with no untried sibling fails the turn fast.
 * Mirrors the runtime `providerPool` sibling-cooldown wait (one behavior, both multi-profile loops), including its
 * jittered wake spread (`spreadSiblingWakeMs`): parallel turns parked on one cooldown never re-hit it in one burst.
 */
import timers from 'node:timers/promises' // read at call time (fake test timers reach it)
import { defaultRuntimeEnv } from '../core/fx/runtime-env.ts'
import type { HardFailedProfiles } from '../runtime/llm/pool-hard-failures.ts'
import { spreadSiblingWakeMs } from '../runtime/llm/retry-backoff.ts'
import type { Run, Store } from '../store.ts'
import type { Option7TurnRequest } from './engine-contracts.ts'
import type { ProviderCircuitBreakerRouter } from './provider-circuit-breaker.ts'
import type { StallCreditedRunTimeHorizon } from './coding-swarm/seam-contracts.ts'

export interface CoolingSiblingWaitInput<T extends { readonly id: string }> {
  readonly storage: Store
  readonly run: Run
  readonly signal: AbortSignal
  readonly horizon: StallCreditedRunTimeHorizon
  readonly req: Option7TurnRequest
  readonly circuit: ProviderCircuitBreakerRouter
  readonly hardFailed: HardFailedProfiles
  /** The turn's full profile pool (tactical or reasoning). */
  readonly pool: readonly T[]
  /** Profile ids already attempted by this turn (never re-waited on: each wait admits at least one new profile). */
  readonly tried: ReadonlySet<string>
}

export interface CoolingSiblingWait<T> {
  readonly waitedMs: number
  /** Untried siblings in circuit order after the wait (empty when the wait was aborted). */
  readonly next: readonly T[]
}

/**
 * Sleep until the soonest untried, non-hard-failed cooling sibling recovers and return it (re-routed through the
 * circuit). `null` = no sibling can recover inside the run horizon: the caller fails the turn with its typed failure.
 */
export async function awaitCoolingSibling<T extends { readonly id: string }>(
  input: CoolingSiblingWaitInput<T>,
): Promise<CoolingSiblingWait<T> | null> {
  const { circuit, hardFailed, tried, req } = input
  const untried = input.pool.filter(p => !tried.has(p.id) && !hardFailed.excludes(p.id))
  if (untried.length === 0) return null
  let soonestMs = Number.POSITIVE_INFINITY
  let soonestId: string | null = null
  for (const p of untried) {
    const remaining = circuit.cooldownRemainingMs(p.id)
    if (remaining < soonestMs) {
      soonestMs = remaining
      soonestId = p.id
    }
  }
  const horizonMs = input.horizon.remainingMs()
  if (soonestId === null || soonestMs > horizonMs) return null
  const waitMs = spreadSiblingWakeMs({
    waitMs: soonestMs,
    budgetLeftMs: horizonMs,
    random: defaultRuntimeEnv().random,
  })
  try {
    input.storage.event(
      input.run.id,
      'v9.option7.provider_cooldown_wait',
      `Option 7 v9 waiting ${waitMs}ms for cooling profile ${soonestId} on ${req.asset.assetId} turn ${req.turn}.`,
      {
        assetId: req.asset.assetId,
        turn: req.turn,
        profileId: soonestId,
        waitMs,
        cooldownRemainingMs: soonestMs,
        triedProfileIds: [...tried],
        coolingProfileIds: untried.map(p => p.id),
        horizonRemainingMs: horizonMs,
      },
    )
  } catch {
    /* telemetry is additive */
  }
  if (waitMs > 0) {
    const signal = AbortSignal.any(req.signal ? [input.signal, req.signal] : [input.signal])
    try {
      await timers.setTimeout(waitMs, undefined, { signal })
    } catch (err) {
      if (!(err instanceof Error && err.name === 'AbortError')) throw err
      return { waitedMs: waitMs, next: [] }
    }
  }
  // An all-cooling re-route keeps its earliest-expiry order: the driver's next hop re-routes and keeps one of them.
  return { waitedMs: waitMs, next: circuit.orderCandidates(untried).ordered }
}
