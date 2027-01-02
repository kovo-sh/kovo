/** Live sandbox REPL pool sizing: sized to the resolved asset pool width (operator env pin still wins). */
import assert from 'node:assert/strict'
import test from 'node:test'
import { SANDBOX_REPL_POOL_BOUNDS } from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import { resolveLiveSandboxReplCapacity } from '../src/server/core/budgets/run-safety-budgets-workload.ts'
import { RUN_WORKER_CONCURRENCY_HARD_CEILINGS } from '../src/server/run-safety-budgets.ts'

test('sandbox REPL pool: one lazy slot per agent the Root topology can run; the operator env pin wins', () => {
  assert.equal(
    resolveLiveSandboxReplCapacity({}),
    Math.min(
      SANDBOX_REPL_POOL_BOUNDS.hardMax,
      RUN_WORKER_CONCURRENCY_HARD_CEILINGS.maxWorkerConcurrency + 1,
    ),
  )
  assert.equal(
    resolveLiveSandboxReplCapacity({ KOVO_SANDBOX_REPL_CONCURRENCY: '4' }),
    4,
    'env pin wins',
  )
})
