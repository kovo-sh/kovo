/**
 * Seam contract: `ExecutionOptions.turnTimeouts` reaches the `composeRun` composition-root deps, which feed
 * `createV9TurnDriver` via the live adapters; omitting it composes no override. Production factories (`execution()`,
 * the CLI) always supply it from `productionTurnTimeouts()` (`KOVO_LLM_TURN_TIMEOUT_MS` bounded by run-safety budgets).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { readEngineRunConfig } from '../src/server/core/config/index.ts'
import { Execution, productionTurnTimeouts } from '../src/server/execution.ts'
import {
  LLM_TURN_TIMEOUT_BOUNDS,
  resolveLlmTurnTimeoutBudgets,
} from '../src/server/run-safety-budgets.ts'
import { withEnv } from './helpers/with-env.ts'

type ComposeDepsFn = (
  this: unknown,
  run: unknown,
  profiles: readonly unknown[],
  signal: AbortSignal,
) => Record<string, unknown>
const runComposeDeps = (Execution.prototype as unknown as { runComposeDeps: ComposeDepsFn })
  .runComposeDeps

function composeDepsWith(turnTimeouts: unknown): Record<string, unknown> {
  const host = { turnTimeouts, runMaxDurationMs: () => 60_000, permitted: () => true }
  return runComposeDeps.call(
    host,
    { id: 'run_turn_timeouts_seam' },
    [],
    new AbortController().signal,
  )
}

test('Execution turnTimeouts option threads into composeRun deps (and is absent when unset)', () => {
  const overrides = { firstEventTimeoutMs: 1_234, idleTimeoutMs: 2_345, totalTimeoutMs: 9_876 }
  assert.deepEqual(composeDepsWith(overrides).turnTimeouts, overrides)
  assert.equal('turnTimeouts' in composeDepsWith(undefined), false)
})

test('production turnTimeouts: KOVO_LLM_TURN_TIMEOUT_MS bounded by LLM_TURN_TIMEOUT_BOUNDS, else policy defaults', () => {
  const { minTotalTimeoutMs, maxTotalTimeoutMs } = LLM_TURN_TIMEOUT_BOUNDS
  assert.deepEqual(resolveLlmTurnTimeoutBudgets({ llmTurnTimeoutMs: undefined }), {})
  assert.deepEqual(resolveLlmTurnTimeoutBudgets({ llmTurnTimeoutMs: 45_000.7 }), {
    totalTimeoutMs: 45_000,
  })
  assert.deepEqual(resolveLlmTurnTimeoutBudgets({ llmTurnTimeoutMs: 5 }), {
    totalTimeoutMs: minTotalTimeoutMs,
  })
  assert.deepEqual(resolveLlmTurnTimeoutBudgets({ llmTurnTimeoutMs: 1e12 }), {
    totalTimeoutMs: maxTotalTimeoutMs,
  })
  assert.equal(readEngineRunConfig({ KOVO_LLM_TURN_TIMEOUT_MS: '90000' }).llmTurnTimeoutMs, 90_000)
  assert.equal(readEngineRunConfig({ KOVO_LLM_TURN_TIMEOUT_MS: 'abc' }).llmTurnTimeoutMs, undefined)
  withEnv({ KOVO_LLM_TURN_TIMEOUT_MS: '120000' }, () => {
    assert.deepEqual(productionTurnTimeouts(), { totalTimeoutMs: 120_000 })
  })
  withEnv({ KOVO_LLM_TURN_TIMEOUT_MS: undefined }, () =>
    assert.deepEqual(productionTurnTimeouts(), {}),
  )
})
