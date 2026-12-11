/**
 * Root coordinator transient provider-outage absorption. Sub-workers already retire alone on an isolatable outage
 * (`isolatableOutageStatus`, edge `C43-E7`), but a Root throw stops the whole run (`root_failed`). So a Root turn whose
 * provider call failed with a SOFT outage the priority pool could not route around (e.g. `stream_drop` / `stall` / a
 * 5xx while sibling profiles were briefly cooling) sleeps through the shared circuit cooldown (`decideProfileCooldown`:
 * the same schedule after which the failed profile turns routable again) and re-sends the SAME request. Nothing is
 * appended to the session, so the KV-cached prefix stays byte-identical and no turn is counted.
 *
 * Fail closed (the original error is rethrown, so the run still stops `root_failed`) on:
 *   - any non-provider throw, a hard failure (`auth` / `quota` / 404) or a non-failover status (e.g. 400);
 *   - an unbounded horizon (no run deadline to bound the retries), an exhausted USD budget, an aborted run;
 *   - a cooldown that would end at / past the live (stall-credited) run deadline (the outage outlasts the run).
 * The run horizon bounds the retries; there is no turn or retry cap.
 */
import timers from 'node:timers/promises' // read at call time (fake test timers reach it)
import { decideProfileCooldown } from '../../runtime/llm/failure-policy.ts'
import { ProviderFailureError } from '../../runtime/llm/provider-core-errors.ts'
import type { SwarmLlmPort, SwarmLlmRequest, SwarmLlmResponse } from './swarm-llm-types.ts'
import { isolatableOutageStatus } from './swarm-worker-loop.ts'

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
 * Cooldown (ms) to sleep through before re-sending a Root turn that failed with `err` as the `streak`-th consecutive
 * outage, else `null` (not a soft isolatable outage: fail closed). Typed fields only, never error messages.
 */
function softOutageCooldownMs(
  err: ProviderFailureError,
  streak: number,
  now: number,
): number | null {
  if (err.hard || isolatableOutageStatus(err) === null) return null
  const { cooldownUntil } = decideProfileCooldown({
    now,
    hard: false,
    kind: err.kind,
    burstExhausted: false,
    streak,
    retryAfterMs: err.retryAfterMs ?? null,
    cooldownUntilMs: null,
  })
  return Math.max(0, cooldownUntil - now)
}

/** The Root's LLM port: soft provider outages are slept through and re-sent within the run horizon. */
export function absorbRootProviderOutages(llm: SwarmLlmPort, h: RootOutageHorizon): SwarmLlmPort {
  let streak = 0 // consecutive absorbed outages since the last served Root turn
  /** `true` once the cooldown was slept through and the run still admits a re-send. */
  const absorb = async (err: ProviderFailureError, waitMs: number): Promise<boolean> => {
    const deadline = h.deadlineMs()
    if (h.signal.aborted) return false
    if (deadline === null || !h.withinBudget() || h.now() + waitMs >= deadline) {
      h.counter(`${ROOT_PROVIDER_OUTAGE_COUNTER_PREFIX}.fail_closed`)
      return false
    }
    h.counter(`${ROOT_PROVIDER_OUTAGE_COUNTER_PREFIX}.absorbed`)
    h.counter(`${ROOT_PROVIDER_OUTAGE_COUNTER_PREFIX}.absorbed.${err.kind}`)
    h.counter(`${ROOT_PROVIDER_OUTAGE_COUNTER_PREFIX}.wait_ms`, waitMs)
    await timers.setTimeout(waitMs, undefined, { signal: h.signal }).catch((e: unknown) => {
      if (!h.signal.aborted) throw e // only the run's own abort ends the wait early
    })
    return !h.signal.aborted
  }
  const complete = async (req: SwarmLlmRequest): Promise<SwarmLlmResponse> => {
    for (;;) {
      try {
        const res = await llm.complete(req)
        streak = 0
        return res
      } catch (err) {
        if (!(err instanceof ProviderFailureError)) throw err
        const waitMs = softOutageCooldownMs(err, streak + 1, h.now())
        if (waitMs === null || !(await absorb(err, waitMs))) throw err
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
