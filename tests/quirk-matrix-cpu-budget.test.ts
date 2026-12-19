import assert from 'node:assert/strict'
import { setTimeout as delay } from 'node:timers/promises'
import { describe, it } from 'node:test'
import {
  checkShardBudget,
  measureShardCost,
  REFERENCE_CALIBRATION_MS,
} from './helpers/shard-cpu-budget.ts'

describe('quirk-matrix shard budget gates CPU time, not wall time', () => {
  it('a slow-but-idle run (high wall, low CPU) passes the budget', async () => {
    const { result, cost } = await measureShardCost(async () => {
      await delay(300)
      return 'done'
    })
    assert.equal(result, 'done')
    assert.ok(cost.wallMs >= 250, `wall ${cost.wallMs}`)
    assert.ok(cost.cpuMs < cost.wallMs, `cpu ${cost.cpuMs} should stay under wall ${cost.wallMs}`)
    const budget = checkShardBudget(cost, 200)
    assert.equal(budget.ok, true, budget.message)
  })

  it('a CPU-bound run is measured as CPU time', async () => {
    // Spin until this thread has burned SPIN_CPU_MS of its own CPU. A wall-clock bound flaked under gate concurrency:
    // a descheduled thread burned only ~71ms CPU in a 150ms wall window, so the work itself was load-dependent.
    const SPIN_CPU_MS = 150
    const threadCpuMs = (u: NodeJS.CpuUsage) => (u.user + u.system) / 1000
    const { cost } = await measureShardCost(async () => {
      const start = process.threadCpuUsage()
      let spin = 0
      while (threadCpuMs(process.threadCpuUsage(start)) < SPIN_CPU_MS) spin++
      return spin
    })
    assert.ok(cost.cpuMs >= SPIN_CPU_MS, `cpu ${cost.cpuMs}`)
  })

  it('CPU above budget fails with a message naming CPU, budget, calibration and wall', () => {
    const budget = checkShardBudget(
      { cpuMs: 15_400.4, wallMs: 22_100.6, calibrationMs: 30, calibrationSlices: 20 },
      15_000,
    )
    assert.equal(budget.ok, false)
    assert.match(budget.message, /cpu 15400ms > 15000ms budget/)
    assert.match(budget.message, /calibration 30\.00ms \/ \d+ms ref over 20 slices/)
    assert.match(budget.message, /wall 22101ms/)
  })

  it('CPU at the budget passes regardless of wall time', () => {
    const budget = checkShardBudget(
      { cpuMs: 15_000, wallMs: 60_000, calibrationMs: 30, calibrationSlices: 20 },
      15_000,
    )
    assert.equal(budget.ok, true, budget.message)
  })

  it('a contended core (slower calibration) scales the budget by the same factor', () => {
    const slowed = REFERENCE_CALIBRATION_MS * 2.5
    const contended = checkShardBudget(
      { cpuMs: 24_700, wallMs: 40_000, calibrationMs: slowed, calibrationSlices: 20 },
      15_000,
    )
    assert.equal(contended.ok, true, contended.message)
    assert.match(contended.message, /<= 37500ms budget \(15000ms x2\.50/)
  })

  it('work that grew beyond the budget fails even under contention (the ratio holds)', () => {
    const slowed = REFERENCE_CALIBRATION_MS * 2.5
    const grown = checkShardBudget(
      { cpuMs: 37_600, wallMs: 40_000, calibrationMs: slowed, calibrationSlices: 20 },
      15_000,
    )
    assert.equal(grown.ok, false, grown.message)
  })

  it('a faster-than-reference host never tightens the budget below budgetMs', () => {
    const fast = checkShardBudget(
      {
        cpuMs: 15_000,
        wallMs: 9_000,
        calibrationMs: REFERENCE_CALIBRATION_MS / 2,
        calibrationSlices: 20,
      },
      15_000,
    )
    assert.equal(fast.ok, true, fast.message)
    assert.match(fast.message, /x1\.00/)
  })

  it('reports a positive calibration speed and excludes the calibration slices from the shard CPU', async () => {
    const { cost } = await measureShardCost(async () => {
      await delay(1_200)
      return null
    })
    assert.ok(cost.calibrationMs > 0, `calibration ${cost.calibrationMs}`)
    assert.ok(
      cost.cpuMs < cost.calibrationMs,
      `idle work ${cost.cpuMs}ms must not be billed for its slices`,
    )
  })

  it('wall time alone buys no calibration slices (no load -> harness-CPU feedback loop)', async () => {
    // Wall-spaced slices made a descheduled shard pay more harness CPU the slower it ran, stretching its wall time past
    // the runner's per-file kill. Idle wall time (a stand-in for a descheduled thread) must take only the 2 brackets.
    const { cost } = await measureShardCost(async () => {
      await delay(1_300)
      return null
    })
    assert.ok(cost.wallMs >= 1_250, `wall ${cost.wallMs}`)
    assert.equal(cost.calibrationSlices, 2, `idle wall time took ${cost.calibrationSlices} slices`)
  })

  it('CPU-bound work is still calibrated in-run, once per second of its own thread CPU', async () => {
    // The spin's thread CPU also counts the in-run slices it yields to (they run on this thread), so spin well past
    // one interval: the first in-run slice is due at 1000ms of work CPU, polled every 250ms of wall time.
    const SPIN_CPU_MS = 1_600
    const threadCpuMs = (u: NodeJS.CpuUsage) => (u.user + u.system) / 1000
    const { cost } = await measureShardCost(async () => {
      // Spin in short bursts that yield to timers, as a shard's cells do between awaits.
      const start = process.threadCpuUsage()
      while (threadCpuMs(process.threadCpuUsage(start)) < SPIN_CPU_MS) {
        const burst = process.threadCpuUsage()
        while (threadCpuMs(process.threadCpuUsage(burst)) < 20);
        await new Promise(resolve => setImmediate(resolve))
      }
      return null
    })
    assert.ok(
      cost.calibrationSlices >= 3,
      `${cost.calibrationSlices} slices over ${cost.cpuMs}ms of work CPU`,
    )
  })
})
