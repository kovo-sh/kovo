/**
 * Multi-profile v9 turn: wait for a cooling sibling instead of failing after the 1-2 hops that were routable.
 *
 * `serveTurn` routes a turn through the run's shared circuit, which sheds `OPEN` (cooling) profiles. When every routed
 * hop of a multi-profile pool fails while untried siblings sit in a transient cooldown, the turn sleeps (abortable,
 * bounded by the run horizon and `LLM_POOL_COOLDOWN_WAIT_BOUNDS.maxTotalWaitMs`, like the runtime `providerPool`) until
 * the soonest sibling recovers and re-routes to it. A sibling recovering past that bound, a hard-failed (auth / quota)
 * sibling, or a pool with no untried sibling fails the turn fast.
 * The wait itself is the plan the runtime `providerPool` also sleeps on (`planSiblingCooldownWait`), whose jittered wake
 * spread keeps parallel turns parked on one cooldown from re-hitting it in one burst.
 */
import { LLM_POOL_COOLDOWN_WAIT_BOUNDS } from '../core/budgets/run-safety-budgets-llm.ts'
import type { HostRuntime } from '../core/fx/host-runtime.ts'
import { defaultRuntimeEnv } from '../core/fx/runtime-env.ts'
import type { HardFailedProfiles } from '../runtime/llm/pool-hard-failures.ts'
import type { ProviderCircuitBreakerRouter } from '../runtime/llm/provider-circuit.ts'
import { planSiblingCooldownWait } from '../runtime/llm/retry-backoff.ts'
import { hiddenText, hideSecrets, type RunEventWriter } from '../core/redact/hidden-text.ts'
import type { Run } from '../store.ts'
import type { Option7TurnRequest } from './engine-contracts.ts'
import type { StallCreditedRunTimeHorizon } from './coding-swarm/seam-contracts.ts'

export interface CoolingSiblingWaitInput<T extends { readonly id: string }> {
  readonly storage: RunEventWriter
  readonly runtime: HostRuntime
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
 * circuit). `null` = no sibling can recover inside the run horizon or the registered pool wait: the caller fails the
 * turn with its typed failure.
 */
export async function awaitCoolingSibling<T extends { readonly id: string }>(
  input: CoolingSiblingWaitInput<T>,
): Promise<CoolingSiblingWait<T> | null> {
  const { circuit, hardFailed, tried, req } = input
  const untried = input.pool.filter(p => !tried.has(p.id) && !hardFailed.excludes(p.id))
  const horizonMs = input.horizon.remainingMs()
  const plan = planSiblingCooldownWait({
    siblings: untried.map(p => ({
      profileId: p.id,
      recoversInMs: circuit.cooldownRemainingMs(p.id),
    })),
    budgetLeftMs: Math.min(horizonMs, LLM_POOL_COOLDOWN_WAIT_BOUNDS.maxTotalWaitMs),
    random: defaultRuntimeEnv().random,
  })
  if (plan === null) return null
  const { profileId, recoversInMs, waitMs } = plan
  const cooling = hideSecrets(profileId, [])
  const asset = hideSecrets(req.asset.assetId, [])
  try {
    input.storage.event(
      input.run.id,
      'v9.option7.provider_cooldown_wait',
      hiddenText`Option 7 v9 waiting ${waitMs}ms for cooling profile ${cooling} on ${asset} turn ${req.turn}.`,
      {
        assetId: req.asset.assetId,
        turn: req.turn,
        profileId,
        waitMs,
        cooldownRemainingMs: recoversInMs,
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
      await input.runtime.sleep(waitMs, signal)
    } catch (err) {
      if (!signal.aborted) throw err
      return { waitedMs: waitMs, next: [] }
    }
  }
  // An all-cooling re-route keeps its earliest-expiry order: the driver's next hop re-routes and keeps one of them.
  return { waitedMs: waitMs, next: circuit.orderCandidates(untried).ordered }
}
