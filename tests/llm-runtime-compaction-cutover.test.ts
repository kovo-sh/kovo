/**
 * LLM runtime compaction cutover: the swarm context budget is sized from the pool's
 * `ProviderRuntimePolicy.contextBudget`, session keys stay bounded, and turn timeouts come from the candidate policy.
 * Hermetic, < 2s, $0 LLM.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { resolveProviderRuntimePolicy } from '../src/server/provider-runtime-policy.ts'
import { resolveV9TurnTimeouts, v9SessionKey } from '../src/server/engine/live-turn-driver.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import {
  resolveSwarmContextBudget,
  type SwarmContextBudget,
} from '../src/server/engine/swarm-worker.ts'

function budgetFor(contextWindow: number): SwarmContextBudget {
  const policy = resolveProviderRuntimePolicy({ model: `synth-${contextWindow}`, contextWindow })
  return resolveSwarmContextBudget(policy.contextBudget)
}

test('context budget scales with the pool window', () => {
  const small = budgetFor(32_768)
  const large = budgetFor(1_000_000)
  assert.ok(small.compactTriggerTokens < small.effectiveContextWindow - small.maxOutputTokens)
  assert.ok(small.compactTargetTokens < small.compactTriggerTokens)
  assert.ok(large.compactTriggerTokens > small.compactTriggerTokens)
  assert.ok(large.toolResultBytes >= small.toolResultBytes)
  assert.ok(large.promptPrefixChars >= small.promptPrefixChars)
})

test('session keys stay <= 48 chars, collision-free, and short sim keys pass verbatim', () => {
  const runId = randomUUID()
  const keys = [
    'hunter-1',
    'hunter-10',
    'hunter-11',
    'sibling_sweep-123',
    'x'.repeat(80),
    'x'.repeat(81),
  ].map(w => v9SessionKey(runId, 'asset_swarm', w))
  for (const k of keys) assert.ok(k.length <= 48, `${k.length}: ${k}`)
  assert.equal(new Set(keys).size, keys.length)
  assert.ok(keys[0]!.endsWith(':asset_swarm:hunter-1'), 'short ids stay readable')
  assert.equal(v9SessionKey(runId, 'a'.repeat(60), 'hunter-1').length <= 48, true)
  assert.equal(
    v9SessionKey('run_x', 'asset_synth_0', 'hunter-1'),
    'kovo:run_x:v9:asset_synth_0:hunter-1',
  )
})

test('turn timeouts come from the candidate ProviderRuntimePolicy and extend with the uncached prefill', () => {
  const candidate = {
    id: 'p1',
    name: 'p1',
    endpoint: 'http://127.0.0.1:9/v1',
    model: 'synth-128k',
    protocol: 'responses',
    key: 'sk-test',
    enabled: true,
    priority: 1,
    contextWindow: 128_000,
    maxTokens: 2048,
    thinkingLevel: 'off',
    roleAffinity: 'any',
    inputCostPerMtok: 0,
    cachedInputCostPerMtok: 0,
    outputCostPerMtok: 0,
    healthState: 'closed',
    cooldownUntil: null,
    lastError: null,
  } as unknown as ResolvedModelProfile
  const policy = resolveProviderRuntimePolicy(candidate, { role: 'tactical', purpose: 'worker' })
  const warm = resolveV9TurnTimeouts(candidate, 900_000)
  const cold = resolveV9TurnTimeouts(candidate, 900_000, undefined, {
    uncachedPromptTokens: 150_000,
  })
  assert.equal(warm.firstEventTimeoutMs, policy.noTokenWatchdogMs)
  assert.equal(
    cold.firstEventTimeoutMs,
    policy.noTokenWatchdogMs + 60_000,
    '150K uncached tokens at 2.5K tok/s',
  )
  assert.ok(cold.totalTimeoutMs >= cold.firstEventTimeoutMs + cold.idleTimeoutMs)
  assert.ok(warm.idleTimeoutMs <= policy.noTokenWatchdogMs)
})

test('no pipeline feature flags were added (seam-reachability baseline stays empty)', () => {
  const baseline = JSON.parse(readFileSync('scripts/pipeline-flags-baseline.json', 'utf8')) as {
    pipelineFlags: unknown[]
  }
  assert.deepEqual(baseline.pipelineFlags, [])
})
