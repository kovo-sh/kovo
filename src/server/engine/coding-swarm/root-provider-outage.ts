/**
 * Root coordinator transient provider-outage absorption. Sub-workers already retire alone on an isolatable outage
 * (`isolatableOutageStatus`, edge `C43-E7`), but a Root throw stops the whole run (`root_failed`). So a Root turn whose
 * provider call failed with a SOFT outage the priority pool could not route around (e.g. `stream_drop` / `stall` / a
 * 5xx while sibling profiles were briefly cooling) sleeps until the pool's earliest profile recovery the exhausted turn
 * read off the run-shared circuit (`PoolExhaustedProviderError.recovery`), else through the shared circuit cooldown
 * schedule (`decideProfileCooldown`), and re-sends the SAME request. Nothing is appended to the session, so the
 * KV-cached prefix stays byte-identical and no turn is counted.
 *
 * An exhausted USD budget stops the Root honestly (`SwarmTurnRefusedError`: the worker stops `budget`). Fail closed
 * (the original error is rethrown, so the run still stops `root_failed`) on:
 *   - any non-provider throw, a hard failure (`auth` / `quota` / 404) or a non-failover status (e.g. 400);
 *   - an unbounded horizon (no run deadline to bound the retries), an aborted run / request;
 *   - a recovery that would end at / past the live (stall-credited) run deadline (the outage outlasts the run).
 * The run horizon bounds the retries; there is no turn or retry cap.
 */
import timers from 'node:timers/promises' // read at call time (fake test timers reach it)
import { SwarmTurnRefusedError } from '../../core/budgets/turn-gate.ts'
import { decideProfileCooldown } from '../../runtime/llm/failure-policy.ts'
import { ProviderFailureError } from '../../runtime/llm/provider-core-errors.ts'
import type { SwarmLlmPort, SwarmLlmRequest, SwarmLlmResponse } from './swarm-llm-types.ts'
import { isolatableOutageStatus, poolRecoveryOf } from '../live-turn-exhaustion.ts'

/** Counter prefix (under `coding_swarm.`) of the Root's absorbed / fail-closed provider outages. */
export const ROOT_PROVIDER_OUTAGE_COUNTER_PREFIX = 'root.provider_outage'

/** The live run horizon the Root's outage absorption is bounded by. */
export interface RootOutageHorizon {
  readonly signal: AbortSignal
  /** Live (stall-credited) run deadline (read at call time); `null` = unbounded horizon -> never absorbed. */
  readonly deadlineMs: () => number | null
  /** The run's USD budget remains (a pure read; never trips the stop gate). */
  readonly withinBudget: () => boolean
  readonly now: () => number
  readonly counter: (name: string, delta?: number) => void
}

/**
 * Wait (ms) before re-sending a Root turn that failed with `err` as the `streak`-th consecutive outage, else `null`
 * (not a soft isolatable outage: fail closed): the pool's earliest circuit recovery when the exhausted turn carries
 * one, else the shared cooldown schedule. Typed fields only, never error messages.
 */
function softOutageWait(
  err: ProviderFailureError,
  streak: number,
  now: number,
): { readonly waitMs: number; readonly source: 'circuit_recovery' | 'cooldown_policy' } | null {
  if (err.hard || isolatableOutageStatus(err) === null) return null
  const recovery = poolRecoveryOf(err)
  if (recovery.kind === 'profile_recovers')
    return { waitMs: recovery.inMs, source: 'circuit_recovery' }
  const { cooldownUntil } = decideProfileCooldown({
    now,
    hard: false,
    kind: err.kind,
    burstExhausted: false,
    streak,
    retryAfterMs: err.retryAfterMs ?? null,
    cooldownUntilMs: null,
  })
  return { waitMs: Math.max(0, cooldownUntil - now), source: 'cooldown_policy' }
}

/** The Root's LLM port: soft provider outages are slept through and re-sent within the run horizon. */
export function absorbRootProviderOutages(llm: SwarmLlmPort, h: RootOutageHorizon): SwarmLlmPort {
  let streak = 0 // consecutive absorbed outages since the last served Root turn
  /** `true` once the cooldown was slept through and the run still admits a re-send. */
  const absorb = async (
    err: ProviderFailureError,
    wait: NonNullable<ReturnType<typeof softOutageWait>>,
    reqSignal: AbortSignal | undefined,
  ): Promise<boolean> => {
    // The run's horizon and the request's own stop signal (forwarded verbatim to `llm.complete`) both end the wait.
    const signal = reqSignal ? AbortSignal.any([h.signal, reqSignal]) : h.signal
    const { waitMs } = wait
    const deadline = h.deadlineMs()
    if (signal.aborted) return false
    if (!h.withinBudget()) {
      // The budget, not the outage, ends the Root: an honest `budget` stop, never `root_failed`.
      h.counter(`${ROOT_PROVIDER_OUTAGE_COUNTER_PREFIX}.budget_stop`)
      throw new SwarmTurnRefusedError('the run USD budget is spent during a provider outage', {
        cause: err,
      })
    }
    if (deadline === null || h.now() + waitMs >= deadline) {
      h.counter(`${ROOT_PROVIDER_OUTAGE_COUNTER_PREFIX}.fail_closed`)
      return false
    }
    h.counter(`${ROOT_PROVIDER_OUTAGE_COUNTER_PREFIX}.absorbed`)
    h.counter(`${ROOT_PROVIDER_OUTAGE_COUNTER_PREFIX}.absorbed.${err.kind}`)
    h.counter(`${ROOT_PROVIDER_OUTAGE_COUNTER_PREFIX}.wait_ms`, waitMs)
    h.counter(`${ROOT_PROVIDER_OUTAGE_COUNTER_PREFIX}.wait_source.${wait.source}`)
    await timers.setTimeout(waitMs, undefined, { signal }).catch((e: unknown) => {
      if (!signal.aborted) throw e // only an abort ends the wait early
    })
    return !signal.aborted
  }
  const complete = async (req: SwarmLlmRequest): Promise<SwarmLlmResponse> => {
    for (;;) {
      try {
        const res = await llm.complete(req)
        streak = 0
        return res
      } catch (err) {
        if (!(err instanceof ProviderFailureError)) throw err
        const wait = softOutageWait(err, streak + 1, h.now())
        if (wait === null || !(await absorb(err, wait, req.signal))) throw err
        streak += 1
      }
    }
  }
  return {
    model: llm.model,
    ...(llm.contextWindow !== undefined ? { contextWindow: llm.contextWindow } : {}),
    complete,
    calls: () => llm.calls(),
    spendUsd: () => llm.spendUsd(),
  }
}
