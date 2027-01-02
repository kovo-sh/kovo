/**
 * HA-W0-3: tier-aware provider failover windows and jittered retry / sibling-cooldown wake-ups.
 *
 *   - a queued backup no longer clamps a reasoning-tier turn to the fast 10-18s switch window; each tier's window comes
 *     from `PROVIDER_FAILOVER_WINDOW_BOUNDS` and stays at or under that tier's last-candidate watchdog;
 *   - `computeProviderRetryBackoffMs` draws floored full jitter in `[baseMs, cap]` from the injected `random`;
 *   - `planSiblingCooldownWait` wakes parked pool calls staggered past `recoversAtMs`, within the remaining wait budget.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  LLM_POOL_COOLDOWN_WAIT_BOUNDS,
  PROVIDER_FAILOVER_WINDOW_BOUNDS,
} from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import { resolveV9TurnTimeouts } from '../src/server/engine/live-turn-timeouts.ts'
import {
  resolveProviderRuntimePolicy,
  resolveTurnTimeouts,
  type ProviderTimeoutTier,
} from '../src/server/provider-runtime-policy.ts'
import { FAILURE_POLICY } from '../src/server/runtime/llm/failure-policy.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import {
  computeProviderRetryBackoffMs,
  planSiblingCooldownWait,
} from '../src/server/runtime/llm/retry-backoff.ts'

const { tiers } = PROVIDER_FAILOVER_WINDOW_BOUNDS

/** Deterministic `RuntimeEnv.random` stand-in cycling through fixed draws. */
function seq(...draws: number[]): () => number {
  let i = 0
  return () => draws[i++ % draws.length] ?? 0
}

function profile(thinkingLevel: ResolvedModelProfile['thinkingLevel']): ResolvedModelProfile {
  const id = `ha-w0-${thinkingLevel}`
  return {
    id,
    name: id,
    endpoint: 'http://127.0.0.1:9/v1',
    model: `${id}-model`,
    protocol: 'responses',
    key: `sk-${id}`,
    enabled: true,
    priority: 0,
    contextWindow: 128_000,
    maxTokens: 2048,
    thinkingLevel,
    roleAffinity: 'any',
    inputCostPerMtok: 0,
    cachedInputCostPerMtok: 0,
    outputCostPerMtok: 0,
    retention: 'none',
    region: 'any',
    healthState: 'closed',
    cooldownUntil: null,
    lastError: null,
  }
}

describe('tier-aware failover windows', () => {
  const policies: Record<ProviderTimeoutTier, ReturnType<typeof resolveProviderRuntimePolicy>> = {
    fast: resolveProviderRuntimePolicy(
      { model: 'm', thinkingLevel: 'off', roleAffinity: 'fast' },
      { env: {} },
    ),
    medium: resolveProviderRuntimePolicy(
      { model: 'm', thinkingLevel: 'medium', roleAffinity: 'fast' },
      { env: {} },
    ),
    reasoning: resolveProviderRuntimePolicy({ model: 'm', thinkingLevel: 'high' }, { env: {} }),
  }

  test('each tier switches at its registered window, widening monotonically and staying under the watchdog', () => {
    for (const tier of ['fast', 'medium', 'reasoning'] as const) {
      const policy = policies[tier]
      assert.equal(policy.timeoutTier, tier)
      assert.ok(tiers[tier].firstEventSwitchMs <= policy.noTokenWatchdogMs, tier)
      // A cold backup gets the full uncached-prefill allowance (100K tokens at 2.5K tok/s = 40s), never a tier cap.
      const cold = resolveTurnTimeouts(policy, { hasBackup: true, uncachedPromptTokens: 100_000 })
      assert.equal(cold.firstEventTimeoutMs, tiers[tier].firstEventSwitchMs + 40_000, tier)
      assert.equal(
        cold.idleTimeoutMs,
        Math.min(policy.idleTimeoutMs, tiers[tier].idleSwitchMs),
        tier,
      )
    }
    assert.ok(tiers.fast.firstEventSwitchMs < tiers.medium.firstEventSwitchMs)
    assert.ok(tiers.medium.firstEventSwitchMs < tiers.reasoning.firstEventSwitchMs)
    assert.ok(
      tiers.fast.idleSwitchMs < tiers.medium.idleSwitchMs &&
        tiers.medium.idleSwitchMs < tiers.reasoning.idleSwitchMs,
    )
  })

  test('a reasoning v9 worker turn with a backup is not clamped to the fast 10-18s window', () => {
    const reasoning = profile('high')
    const backup = resolveV9TurnTimeouts(reasoning, 600_000, undefined, {
      hasBackup: true,
    })
    assert.equal(backup.firstEventTimeoutMs, tiers.reasoning.firstEventSwitchMs)
    assert.ok(backup.firstEventTimeoutMs > tiers.fast.firstEventSwitchMs)
    assert.equal(backup.idleTimeoutMs, tiers.reasoning.idleSwitchMs)
    const last = resolveV9TurnTimeouts(reasoning, 600_000)
    assert.ok(
      backup.firstEventTimeoutMs < last.firstEventTimeoutMs,
      'a queued backup still switches sooner',
    )

    const fast = resolveV9TurnTimeouts(profile('off'), 600_000, undefined, {
      hasBackup: true,
      uncachedPromptTokens: 150_000,
    })
    assert.equal(
      fast.firstEventTimeoutMs,
      tiers.fast.firstEventSwitchMs + 60_000,
      'fast tier switches at 10s plus the actual 150K-token prefill allowance',
    )
  })

  test('a one-shot planner with a backup keeps the planner first-byte switch', () => {
    const planner = resolveV9TurnTimeouts(profile('high'), 600_000, undefined, {
      isOneShotPlanner: true,
      hasBackup: true,
    })
    assert.equal(
      planner.firstEventTimeoutMs,
      PROVIDER_FAILOVER_WINDOW_BOUNDS.plannerFirstEventSwitchMs,
    )
  })
})

describe('jittered transport retry backoff', () => {
  test('draws stay in [baseMs, cap] and span the window', () => {
    for (let attempt = 1; attempt <= 8; attempt++) {
      const cap = Math.min(FAILURE_POLICY.transport.maxBackoffMs, 350 * 2 ** (attempt - 1))
      const lo = computeProviderRetryBackoffMs({ attempt, baseMs: 350, random: () => 0 })
      const hi = computeProviderRetryBackoffMs({ attempt, baseMs: 350, random: () => 1 })
      assert.equal(lo, Math.min(350, cap))
      assert.equal(hi, cap)
      for (const r of [0.1, 0.37, 0.5, 0.99]) {
        const ms = computeProviderRetryBackoffMs({ attempt, baseMs: 350, random: () => r })
        assert.ok(ms >= lo && ms <= hi, `attempt ${attempt} r=${r}: ${ms}`)
      }
    }
  })

  test('concurrent retries at one attempt spread instead of colliding; Retry-After stays exact', () => {
    const random = seq(0.05, 0.3, 0.55, 0.8, 0.95)
    const waits = Array.from({ length: 5 }, () =>
      computeProviderRetryBackoffMs({ attempt: 4, baseMs: 350, random }),
    )
    assert.equal(new Set(waits).size, 5, `distinct waits: ${waits.join(',')}`)
    assert.equal(
      computeProviderRetryBackoffMs({ retryAfterMs: 4_000, attempt: 4, baseMs: 350, random }),
      4_000,
    )
  })

  test('a misbehaving random source cannot widen the bound', () => {
    assert.equal(computeProviderRetryBackoffMs({ attempt: 3, baseMs: 100, random: () => 7 }), 400)
    assert.equal(
      computeProviderRetryBackoffMs({ attempt: 3, baseMs: 100, random: () => Number.NaN }),
      100,
    )
    assert.equal(computeProviderRetryBackoffMs({ attempt: 3, baseMs: 0, random: () => 0.5 }), 0)
  })
})

describe('spread sibling cooldown wake-ups', () => {
  const { maxTotalWaitMs, wakeSpreadMaxMs, wakeSpreadFraction } = LLM_POOL_COOLDOWN_WAIT_BOUNDS

  const wakeMs = (recoversInMs: number, budgetLeftMs: number, random: () => number) =>
    planSiblingCooldownWait({ siblings: [{ profileId: 'p', recoversInMs }], budgetLeftMs, random })
      ?.waitMs ?? null

  test('waits for the soonest sibling, and only when it recovers in budget', () => {
    const siblings = [
      { profileId: 'slow', recoversInMs: 9_000 },
      { profileId: 'soon', recoversInMs: 4_000 },
      { profileId: 'tied', recoversInMs: 4_000 },
    ]
    const plan = (budgetLeftMs: number) =>
      planSiblingCooldownWait({ siblings, budgetLeftMs, random: () => 0 })
    assert.deepEqual(plan(4_000), { profileId: 'soon', recoversInMs: 4_000, waitMs: 4_000 })
    assert.equal(plan(3_999), null)
    assert.equal(
      planSiblingCooldownWait({ siblings: [], budgetLeftMs: 60_000, random: () => 0 }),
      null,
    )
  })

  test('parked calls wake staggered past recoversAtMs, never before it', () => {
    const waitMs = 8_000
    const random = seq(0, 0.25, 0.5, 0.75, 0.999)
    const wakes = Array.from({ length: 5 }, () => wakeMs(waitMs, maxTotalWaitMs, random) ?? -1)
    assert.equal(new Set(wakes).size, 5, `distinct wakes: ${wakes.join(',')}`)
    for (const w of wakes) assert.ok(w >= waitMs && w < waitMs + wakeSpreadMaxMs, String(w))
  })

  test('the spread scales with short waits and never exceeds the remaining wait budget', () => {
    assert.ok((wakeMs(40, maxTotalWaitMs, () => 1) ?? Infinity) <= 40 + 40 * wakeSpreadFraction)
    assert.equal(
      wakeMs(5_000, 5_200, () => 1),
      5_200,
    )
    assert.equal(
      wakeMs(5_000, 5_000, () => 1),
      5_000,
    )
    assert.equal(
      wakeMs(0, maxTotalWaitMs, () => 1),
      0,
    )
  })
})
