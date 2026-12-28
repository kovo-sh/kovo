/**
 * Transient provider-outage absorption, shared by the Root and every sub-worker. A turn whose provider call failed with
 * a SOFT outage the priority pool could not route around (e.g. `stream_drop` / `stall` / a 5xx while sibling profiles
 * were briefly cooling) sleeps until the pool's earliest profile recovery the exhausted turn read off the run-shared
 * circuit (`PoolExhaustedProviderError.recovery`), else through the shared circuit cooldown schedule
 * (`decideProfileCooldown`), and re-sends the SAME request. Nothing is appended to the session, so the KV-cached prefix
 * stays byte-identical and no turn is counted. The wait costs `$0` and is credited to the burn meter (`beginStall`).
 *
 * An exhausted USD budget stops the session honestly (`SwarmTurnRefusedError`: it stops `budget`). Fail closed (the
 * original error is rethrown: the Root stops the run `root_failed`, a sub-worker retires alone, edge `C43-E7`) on:
 *   - any non-provider throw, a hard failure (`auth` / `quota` / 404) or a non-failover status (e.g. 400);
 *   - an unbounded horizon (no run deadline to bound the retries), an aborted session / request (`stop_worker` or the
 *     run's stop wakes the wait at once);
 *   - a recovery that would end at / past the live (stall-credited) run deadline (the outage outlasts the run).
 * The run horizon bounds the retries; there is no turn or retry cap.
 */
import type { HostRuntime } from '../../core/fx/host-runtime.ts'
import { SwarmTurnRefusedError } from '../../core/budgets/turn-gate.ts'
import { decideProfileCooldown } from '../../runtime/llm/failure-policy.ts'
import { ProviderFailureError } from '../../runtime/llm/provider-core-errors.ts'
import { assertNever } from './seam-contracts.ts'
import type { SwarmLlmPort, SwarmLlmRequest, SwarmLlmResponse } from './swarm-llm-types.ts'
import { isolatableOutageStatus, poolRecoveryOf } from '../live-turn-exhaustion.ts'

/** Whose turns a port serves: names its counters (`coding_swarm.<owner>.provider_outage.*`). */
export type OutageOwner = 'root' | 'worker'

/** The run's side of an outage wait: one object for the Root and every sub-worker. */
export interface RunOutageAccount {
  /** The run's USD budget remains (a pure read; never trips the stop gate). */
  readonly withinBudget: () => boolean
  /** One agent starts a `$0` outage wait; the returned call ends it (`AgentBurnMeter.beginStall`). */
  readonly beginStall: () => () => void
}

/** The live horizon one session's outage absorption is bounded by. */
export interface OutageHorizon extends RunOutageAccount {
  readonly owner: OutageOwner
  /** The session's own stop signal: its abort ends a wait immediately. */
  readonly signal: AbortSignal
  /** Live (stall-credited) run deadline (read at call time); `null` = unbounded horizon -> never absorbed. */
  readonly deadlineMs: () => number | null
  readonly runtime: HostRuntime
  readonly counter: (name: string, delta?: number) => void
}

/** What one failed provider call means for the session's turn. */
export type OutageAbsorptionOutcome =
  /** A soft outage that recovers inside the run: wait `waitMs`, then re-send the same request. */
  | {
      readonly kind: 'absorbed'
      readonly waitMs: number
      readonly source: 'circuit_recovery' | 'cooldown_policy'
    }
  /** A soft outage that outlasts the run deadline (or a run without one). */
  | { readonly kind: 'exceeds_horizon' }
  /** Not a soft isolatable outage: no wait would help. */
  | { readonly kind: 'fatal_or_hard' }

/**
 * Classify `err` as the `streak`-th consecutive outage at `now`: the wait is the pool's earliest circuit recovery when
 * the exhausted turn carries one, else the shared cooldown schedule. Typed fields only, never error messages.
 */
function outageOutcome(
  err: ProviderFailureError,
  streak: number,
  now: number,
  deadlineMs: number | null,
): OutageAbsorptionOutcome {
  if (err.hard || isolatableOutageStatus(err) === null) return { kind: 'fatal_or_hard' }
  const within = (
    waitMs: number,
    source: 'circuit_recovery' | 'cooldown_policy',
  ): OutageAbsorptionOutcome =>
    deadlineMs === null || now + waitMs >= deadlineMs
      ? { kind: 'exceeds_horizon' }
      : { kind: 'absorbed', waitMs, source }
  const recovery = poolRecoveryOf(err)
  if (recovery.kind === 'profile_recovers') return within(recovery.inMs, 'circuit_recovery')
  const { cooldownUntil } = decideProfileCooldown({
    now,
    hard: false,
    kind: err.kind,
    burstExhausted: false,
    streak,
    retryAfterMs: err.retryAfterMs ?? null,
    cooldownUntilMs: null,
  })
  return within(Math.max(0, cooldownUntil - now), 'cooldown_policy')
}

/** A session's LLM port: soft provider outages are slept through and re-sent within the run horizon. */
export function absorbProviderOutages(llm: SwarmLlmPort, h: OutageHorizon): SwarmLlmPort {
  let streak = 0 // consecutive absorbed outages since the last served turn
  const count = (name: string, delta?: number): void =>
    h.counter(`${h.owner}.provider_outage.${name}`, delta)
  /** `true` once the cooldown was slept through and the session still admits a re-send. */
  const absorb = async (
    err: ProviderFailureError,
    reqSignal: AbortSignal | undefined,
  ): Promise<boolean> => {
    // The session's horizon and the request's own stop signal (forwarded verbatim to `llm.complete`) both end the wait.
    const signal = reqSignal ? AbortSignal.any([h.signal, reqSignal]) : h.signal
    if (signal.aborted) return false
    const outcome = outageOutcome(err, streak + 1, h.runtime.wallNow(), h.deadlineMs())
    if (outcome.kind !== 'fatal_or_hard' && !h.withinBudget()) {
      // The budget, not the outage, ends the session: an honest `budget` stop, never a failure.
      count('budget_stop')
      throw new SwarmTurnRefusedError('the run USD budget is spent during a provider outage', {
        cause: err,
      })
    }
    switch (outcome.kind) {
      case 'fatal_or_hard':
        return false
      case 'exceeds_horizon':
        count('fail_closed')
        return false
      case 'absorbed': {
        const { waitMs, source } = outcome
        count('absorbed')
        count(`absorbed.${err.kind}`)
        count('wait_ms', waitMs)
        count(`wait_source.${source}`)
        const endStall = h.beginStall()
        try {
          await h.runtime.sleep(waitMs, signal)
        } catch (e) {
          if (!signal.aborted) throw e // only an abort ends the wait early
        } finally {
          endStall()
        }
        return !signal.aborted
      }
      default:
        return assertNever(outcome, 'OutageAbsorptionOutcome')
    }
  }
  const complete = async (req: SwarmLlmRequest): Promise<SwarmLlmResponse> => {
    for (;;) {
      try {
        const res = await llm.complete(req)
        streak = 0
        return res
      } catch (err) {
        if (!(err instanceof ProviderFailureError)) throw err
        if (!(await absorb(err, req.signal))) throw err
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
