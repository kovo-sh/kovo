import assert from 'node:assert/strict'
import { setTimeout as delay } from 'node:timers/promises'
import { describe, it } from 'node:test'
import { checkShardBudget, measureShardCost } from './helpers/quirk-kit/matrix-runner.ts'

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
    const { cost } = await measureShardCost(async () => {
      const until = performance.now() + 150
      let spin = 0
      while (performance.now() < until) spin++
      return spin
    })
    assert.ok(cost.cpuMs >= 75, `cpu ${cost.cpuMs}`)
  })

  it('CPU above budget fails with a message naming CPU, budget and wall', () => {
    const budget = checkShardBudget({ cpuMs: 15_400.4, wallMs: 22_100.6 }, 15_000)
    assert.equal(budget.ok, false)
    assert.match(budget.message, /cpu 15400ms > 15000ms budget/)
    assert.match(budget.message, /wall 22101ms/)
  })

  it('CPU at the budget passes regardless of wall time', () => {
    const budget = checkShardBudget({ cpuMs: 15_000, wallMs: 60_000 }, 15_000)
    assert.equal(budget.ok, true, budget.message)
  })
})
