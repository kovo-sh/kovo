/**
 * Swarm context budget startup floor + turn-usage accounting: `resolveSwarmContextBudget` fails fast (RangeError) when
 * the registered prompt prefix + opening brief + reserved output reach the session checkpoint threshold, and the
 * driver -> worker usage channel never drops a zero-input report (its output / cost still count).
 * Hermetic, < 1s, $0 LLM.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  assertSwarmSessionStartupFloor,
  resolvePromptPrefixChars,
  resolveSwarmSessionBriefMaxBytes,
  SWARM_SESSION_BUDGET_BOUNDS,
} from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import { resolveProviderRuntimePolicy } from '../src/server/provider-runtime-policy.ts'
import {
  attachTurnUsage,
  readTurnUsage,
  resolveSwarmContextBudget,
} from '../src/server/engine/swarm-worker.ts'

test('the startup floor holds exactly while prefix + brief + maxOutput stay below checkpointRatio * W', () => {
  const window = 32_000
  const fixed =
    Math.ceil(resolvePromptPrefixChars(window, {}) / 4) +
    Math.ceil(resolveSwarmSessionBriefMaxBytes(window) / 4)
  const checkpoint = Math.floor(window * SWARM_SESSION_BUDGET_BOUNDS.checkpointRatio)
  assert.doesNotThrow(() => assertSwarmSessionStartupFloor(window, checkpoint - fixed - 1, {}))
  assert.throws(() => assertSwarmSessionStartupFloor(window, checkpoint - fixed, {}), RangeError)
})

test('resolveSwarmContextBudget surfaces the floor at run start and scales with the pool window', () => {
  assert.throws(
    () => resolveSwarmContextBudget({ effectiveContextWindow: 16_000, maxOutputTokens: 8_192 }),
    /assertSwarmSessionStartupFloor/,
  )
  const budgetFor = (contextWindow: number) =>
    resolveSwarmContextBudget(
      resolveProviderRuntimePolicy({ model: `synth-${contextWindow}`, contextWindow })
        .contextBudget,
    )
  const small = budgetFor(8_192)
  const large = budgetFor(1_000_000)
  assert.ok(large.toolResultBytes >= small.toolResultBytes)
  assert.ok(large.promptPrefixChars >= small.promptPrefixChars)
  assert.equal(Object.hasOwn(large, 'compactTriggerTokens'), false, 'no dead compactor thresholds')
})

test('a zero-input usage report still reaches the worker (output and cost are accounted)', () => {
  const actions = attachTurnUsage([{ tool: 'noop' }], {
    actualInputTokens: 0,
    actualOutputTokens: 12,
    costUsd: 0.25,
  })
  assert.deepEqual(readTurnUsage(actions), {
    actualInputTokens: 0,
    actualOutputTokens: 12,
    costUsd: 0.25,
  })
  assert.equal(readTurnUsage([{ tool: 'noop' }]), undefined, 'no report attached => no usage')
})
