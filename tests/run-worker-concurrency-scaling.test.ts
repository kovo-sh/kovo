/**
 * Run worker-concurrency scaling (`resolveRunWorkerConcurrency`, persisted by `scaleRunWorkerConcurrency`): the
 * workload-scaled slot ceiling and its operator overrides. The C47-MWPI burn-rate ramp
 * (`createAdaptiveWorkerConcurrency`, initial / max lanes) is deleted; live fan-out is the Root Agent's
 * `concurrencyTopology` (`tests/root-orchestration-and-scoped-board.test.ts`).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  RUN_WORKER_CONCURRENCY_DEFAULTS,
  RUN_WORKER_CONCURRENCY_HARD_CEILINGS,
  resolveRunWorkerConcurrency,
} from '../src/server/run-safety-budgets.ts'

const ENV = {}
const one = { approvedHosts: 1, mountedRepos: 1, env: ENV }

test('small runs keep the historical base ceiling; the result carries no ramp lanes', () => {
  for (const budgetUsd of [0.35, 1, 2, 0]) {
    const r = resolveRunWorkerConcurrency({ ...one, budgetUsd })
    assert.equal(r.concurrency, RUN_WORKER_CONCURRENCY_DEFAULTS.base, `$${budgetUsd}`)
    assert.equal(r.source, 'scaled')
    assert.deepEqual(Object.keys(r).sort(), ['concurrency', 'hardMax', 'scaled', 'source'])
  }
})

test('big org scans scale with hosts / repos / budget but never above the registered ceilings', () => {
  const org = resolveRunWorkerConcurrency({
    approvedHosts: 21,
    mountedRepos: 15,
    budgetUsd: 25,
    env: ENV,
  })
  assert.ok(org.concurrency > RUN_WORKER_CONCURRENCY_DEFAULTS.base)
  const huge = resolveRunWorkerConcurrency({
    approvedHosts: 500,
    mountedRepos: 500,
    budgetUsd: 1e6,
    env: ENV,
  })
  assert.equal(huge.concurrency, RUN_WORKER_CONCURRENCY_HARD_CEILINGS.maxWorkerConcurrency)
  assert.ok(huge.concurrency <= RUN_WORKER_CONCURRENCY_HARD_CEILINGS.maxWorkerConcurrency)
})

test('operator overrides win: explicit > KOVO_WORKER_CONCURRENCY > scaled, clamped to the hard ceiling', () => {
  const explicit = resolveRunWorkerConcurrency({
    ...one,
    explicit: 5,
    env: { KOVO_WORKER_CONCURRENCY: '9' },
  })
  assert.deepEqual([explicit.concurrency, explicit.source], [5, 'explicit'])
  const env = resolveRunWorkerConcurrency({ ...one, env: { KOVO_WORKER_CONCURRENCY: '1' } })
  assert.deepEqual([env.concurrency, env.source], [1, 'env'])
  const hardMax = RUN_WORKER_CONCURRENCY_HARD_CEILINGS.maxWorkerConcurrency
  assert.equal(resolveRunWorkerConcurrency({ ...one, explicit: 999 }).concurrency, hardMax)
})
