/**
 * Budget + duration + live burn-rate adaptive worker concurrency shared by every swarm engine
 * (`resolveRunWorkerConcurrency` initial / max lanes, `shouldSpawnAdditionalWorkerWith`, `createAdaptiveWorkerConcurrency`,
 * `createAdaptiveLaneSet`). The real minimal-engine loopback lives in `coding-swarm-minimal.test.ts`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { shouldSpawnAdditionalWorkerWith } from '../src/server/core/budgets/run-safety-budgets-workload.ts'
import type { AdditionalWorkerInput } from '../src/server/core/budgets/run-safety-budgets-workload.ts'
import * as budgets from '../src/server/run-safety-budgets.ts'
import {
  createAdaptiveLaneSet,
  createAdaptiveWorkerConcurrency,
  RUN_WORKER_CONCURRENCY_DEFAULTS,
  RUN_WORKER_CONCURRENCY_HARD_CEILINGS,
  resolveRunWorkerConcurrency,
} from '../src/server/run-safety-budgets.ts'

/** The registered tables the production controller (`createAdaptiveWorkerConcurrency`) decides with. */
const shouldSpawnAdditionalWorker = (input: AdditionalWorkerInput): boolean =>
  shouldSpawnAdditionalWorkerWith(budgets, input)

const ENV = {}
const one = { approvedHosts: 1, mountedRepos: 1, env: ENV }

test('initial lanes are sized to BOTH budget and run window; max stays the workload ceiling', () => {
  const grid: readonly [number, number, number][] = [
    [0.35, 180, 2],
    [0.15, 90, 1],
    [1, 300, 3],
    [2, 600, 6],
  ]
  for (const [budgetUsd, durationSec, initial] of grid) {
    const r = resolveRunWorkerConcurrency({ ...one, budgetUsd, durationSec })
    assert.equal(r.initialConcurrency, initial, `$${budgetUsd}/${durationSec}s`)
    assert.equal(r.maxConcurrency, 6, 'small runs keep the historical 6-slot ceiling')
    assert.equal(r.concurrency, r.maxConcurrency)
    assert.equal(r.source, 'scaled')
  }
  // A big org scan on a generous budget and window launches wide but never above the registered ceilings.
  const org = resolveRunWorkerConcurrency({
    approvedHosts: 21,
    mountedRepos: 15,
    budgetUsd: 25,
    durationSec: 1800,
    env: ENV,
  })
  assert.ok(org.initialConcurrency >= 12 && org.initialConcurrency <= org.maxConcurrency)
  const huge = resolveRunWorkerConcurrency({
    approvedHosts: 500,
    mountedRepos: 500,
    budgetUsd: 1e6,
    durationSec: 1e6,
    env: ENV,
  })
  assert.ok(huge.maxConcurrency <= RUN_WORKER_CONCURRENCY_HARD_CEILINGS.maxWorkerConcurrency)
  assert.equal(huge.initialConcurrency, huge.maxConcurrency)
})

test('absolute deadlineMs sizes from the remaining window; no window scales by budget alone', () => {
  const nowMs = 1_000_000
  const byDeadline = resolveRunWorkerConcurrency({
    ...one,
    budgetUsd: 0.35,
    deadlineMs: nowMs + 180_000,
    nowMs,
  })
  assert.equal(byDeadline.initialConcurrency, 2)
  const past = resolveRunWorkerConcurrency({ ...one, budgetUsd: 2, deadlineMs: nowMs - 1, nowMs })
  assert.equal(past.initialConcurrency, 1, 'an elapsed window still launches one lane (never zero)')
  const usd = RUN_WORKER_CONCURRENCY_DEFAULTS.usdPerInitialLane
  for (const [budgetUsd, initial] of [
    [0.1, 1],
    [0.35, 2],
    [usd * 4, 4],
    [2, 6],
    [0, 6],
  ] as const) {
    assert.equal(
      resolveRunWorkerConcurrency({ ...one, budgetUsd }).initialConcurrency,
      initial,
      `$${budgetUsd}`,
    )
  }
})

test('operator overrides pin initial = max (no ramp, deterministic tapes)', () => {
  const explicit = resolveRunWorkerConcurrency({
    ...one,
    budgetUsd: 0.35,
    durationSec: 180,
    explicit: 5,
  })
  assert.deepEqual([explicit.initialConcurrency, explicit.maxConcurrency], [5, 5])
  const env = resolveRunWorkerConcurrency({
    ...one,
    budgetUsd: 0.35,
    durationSec: 180,
    env: { KOVO_WORKER_CONCURRENCY: '1' },
  })
  assert.deepEqual([env.initialConcurrency, env.maxConcurrency, env.source], [1, 1, 'env'])
})

const base = {
  activeWorkers: 2,
  maxConcurrency: 6,
  budgetUsd: 2,
  elapsedMs: 30_000,
  durationMs: 600_000,
}

test('shouldSpawnAdditionalWorker: cheap realized burn with spare runway ramps', () => {
  assert.equal(shouldSpawnAdditionalWorker({ ...base, spentUsd: 0.02 }), true)
})

test('shouldSpawnAdditionalWorker: burn on track to consume the budget before the deadline stays put', () => {
  // $0.35 / 180s at 2 lanes burning ~the whole budget by the deadline.
  const tight = { activeWorkers: 2, maxConcurrency: 6, budgetUsd: 0.35, durationMs: 180_000 }
  assert.equal(shouldSpawnAdditionalWorker({ ...tight, elapsedMs: 30_000, spentUsd: 0.06 }), false)
  assert.equal(
    shouldSpawnAdditionalWorker({ ...base, spentUsd: 0.5 }),
    false,
    'expensive model on $2/600s',
  )
})

test('shouldSpawnAdditionalWorker: no signal, no runway, or a saturated pool never ramps', () => {
  const cheap = { ...base, spentUsd: 0.02 }
  assert.equal(shouldSpawnAdditionalWorker({ ...cheap, spentUsd: 0 }), false, 'nothing spent yet')
  assert.equal(shouldSpawnAdditionalWorker({ ...cheap, elapsedMs: 5_000 }), false, 'too early')
  assert.equal(
    shouldSpawnAdditionalWorker({ ...cheap, minElapsedMs: 60_000 }),
    false,
    'custom signal window',
  )
  assert.equal(shouldSpawnAdditionalWorker({ ...cheap, activeWorkers: 6 }), false, 'at max')
  assert.equal(
    shouldSpawnAdditionalWorker({ ...cheap, activeWorkers: 0 }),
    false,
    'no lanes to measure',
  )
  assert.equal(
    shouldSpawnAdditionalWorker({ ...cheap, elapsedMs: 550_000 }),
    false,
    'window too short for a lane',
  )
  assert.equal(
    shouldSpawnAdditionalWorker({ ...cheap, durationMs: Number.NaN }),
    false,
    'no window',
  )
  assert.equal(
    shouldSpawnAdditionalWorker({ ...cheap, budgetUsd: 0.1 }),
    false,
    'budget left < one lane',
  )
  assert.equal(
    shouldSpawnAdditionalWorker({ ...cheap, budgetUsd: Number.POSITIVE_INFINITY }),
    true,
    'unbounded budget',
  )
})

/** Simulate a run: each 5s tick every active lane burns `usdPerSecPerWorker`; lanes ramp through the controller. */
function simulate(
  budgetUsd: number,
  durationSec: number,
  usdPerSecPerWorker: number,
  approvedHosts = 1,
) {
  let nowMs = 0
  let spent = 0
  const counters = new Map<string, number>()
  const pool = createAdaptiveWorkerConcurrency({
    budgetUsd,
    durationSec,
    approvedHosts,
    mountedRepos: 1,
    env: ENV,
    spendUsd: () => spent,
    now: () => nowMs,
    counter: (name, delta) => counters.set(name, (counters.get(name) ?? 0) + delta),
  })
  let active = pool.initialConcurrency
  pool.noteActive(active)
  while (nowMs < durationSec * 1000 && spent < budgetUsd) {
    nowMs += 5_000
    spent += active * usdPerSecPerWorker * 5
    if (pool.tryRamp(active)) active += 1
  }
  return { pool, counters, active }
}

test('controller: cheap burn on a $2 budget ramps from initial toward max with telemetry', () => {
  // $2 / 600s already launches the full 6-slot ceiling; a 300s window leaves headroom to ramp into.
  assert.equal(simulate(2, 600, 0.0001).pool.initialConcurrency, 6)
  const { pool, counters, active } = simulate(2, 300, 0.0001)
  assert.equal(pool.initialConcurrency, 3)
  assert.equal(pool.maxConcurrency, 6)
  assert.equal(active, pool.maxConcurrency, 'ramped all the way to the workload ceiling')
  assert.equal(pool.target, pool.maxConcurrency)
  assert.equal(counters.get('concurrency.initial'), 3)
  assert.equal(counters.get('concurrency.max'), 6)
  assert.equal(counters.get('concurrency.ramped'), 3)
  assert.equal(counters.get('concurrency.peak'), 6)
  // A generous multi-host budget ramps past the small-run ceiling, still bounded by the workload.
  const wide = simulate(10, 600, 0.0001, 12)
  assert.deepEqual([wide.pool.initialConcurrency, wide.pool.maxConcurrency, wide.active], [7, 9, 9])
})

test('controller: tight $0.35 / 180s burn stays at 2 deep lanes', () => {
  // ~$0.35 consumed by the deadline at 2 lanes.
  const { pool, counters, active } = simulate(0.35, 180, 0.35 / 180 / 2)
  assert.equal(pool.initialConcurrency, 2)
  assert.equal(active, 2)
  assert.equal(counters.get('concurrency.ramped'), undefined)
  assert.equal(counters.get('concurrency.peak'), 2)
})

test('controller: ramps wait a fresh signal window, and idle capacity never ramps', () => {
  let nowMs = 0
  let spent = 0
  const pool = createAdaptiveWorkerConcurrency({
    budgetUsd: 100,
    durationSec: 300,
    approvedHosts: 12,
    mountedRepos: 0,
    env: ENV,
    spendUsd: () => spent,
    now: () => nowMs,
    counter: () => {},
  })
  assert.equal(pool.initialConcurrency, 3)
  nowMs = 20_000
  spent = 0.01
  assert.equal(pool.tryRamp(2), false, 'a lane already ended: idle capacity')
  assert.equal(pool.tryRamp(3), true)
  assert.equal(pool.tryRamp(4), false, 'next ramp waits rampMinElapsedMs after the last')
  nowMs += RUN_WORKER_CONCURRENCY_DEFAULTS.rampMinElapsedMs
  assert.equal(pool.tryRamp(4), true)
  assert.equal(pool.target, 5)
})

test('controller: no window means no live ramp (budget sizing only)', () => {
  const pool = createAdaptiveWorkerConcurrency({
    budgetUsd: 100,
    approvedHosts: 30,
    mountedRepos: 0,
    env: ENV,
    spendUsd: () => 0.01,
    now: () => 60_000,
    counter: () => {},
  })
  assert.equal(pool.initialConcurrency, pool.maxConcurrency)
  assert.equal(pool.tryRamp(pool.initialConcurrency), false)
})

test('lane set: ramped lanes spawn mid-run and drain deterministically with every outcome settled', async () => {
  let nowMs = 0
  let spent = 0
  const pool = createAdaptiveWorkerConcurrency({
    budgetUsd: 10,
    durationSec: 600,
    approvedHosts: 12,
    mountedRepos: 0,
    env: ENV,
    spendUsd: () => spent,
    now: () => nowMs,
    counter: () => {},
  })
  let launched = 0
  let running = 0
  let maxRunning = 0
  const lanes = createAdaptiveLaneSet(pool, async (): Promise<number> => {
    const id = ++launched
    running += 1
    maxRunning = Math.max(maxRunning, running)
    try {
      for (let turn = 0; turn < 3; turn += 1) {
        await new Promise(r => setTimeout(r, 2))
        nowMs += 4_000
        spent += 0.001
        lanes.ramp()
      }
      if (id === 2) throw new Error('lane 2 failed')
      return id
    } finally {
      running -= 1
    }
  })
  lanes.start(pool.initialConcurrency)
  const settled = await lanes.drain()
  assert.equal(lanes.active, 0, 'no orphaned lane')
  assert.equal(running, 0)
  assert.ok(launched > pool.initialConcurrency, 'at least one lane ramped mid-run')
  assert.equal(settled.length, launched)
  assert.equal(settled.filter(s => s.status === 'rejected').length, 1)
  assert.equal(maxRunning, pool.target)
})
