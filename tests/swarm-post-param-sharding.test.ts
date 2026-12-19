/**
 * Swarm-start turn window: pre-swarm elapsed wall clock never crushes the global turn budget, and the live turn driver
 * sizes its ceiling from the swarm window. Hermetic (no network, no LLM).
 */
import { testRunHorizon } from './helpers/synth-turn-driver.ts'
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { createV9TurnDriver } from '../src/server/engine/live-turn-driver.ts'
import {
  resolveSwarmTurnWindow,
  resolveV9GlobalTurnBudget,
  V9_GLOBAL_TURN_BUDGET_DEFAULTS,
} from '../src/server/run-safety-budgets.ts'

describe('swarm-start turn window', () => {
  it('pre-swarm elapsed wall clock does not crush maxGlobalTurns', () => {
    const now = 1_000_000
    const almostSpent = { deadlineMs: now + 5_000, nowMs: now }
    // Unbudgeted (duration-scaled) curve: budgeted runs no longer carry a per-second turn clause.
    const legacy = resolveV9GlobalTurnBudget({
      maxDurationMs: almostSpent.deadlineMs - almostSpent.nowMs,
    }).maxTurns
    const window = resolveSwarmTurnWindow(almostSpent)
    assert.equal(window.source, 'default_window')
    assert.equal(window.windowMs, V9_GLOBAL_TURN_BUDGET_DEFAULTS.defaultDurationMs)
    assert.equal(window.preSwarmShrinkAbsorbed, true)
    assert.ok(resolveV9GlobalTurnBudget({ maxDurationMs: window.windowMs }).maxTurns > legacy)
    const configured = resolveSwarmTurnWindow({ ...almostSpent, maxDurationMs: 3_600_000 })
    assert.deepEqual([configured.source, configured.windowMs], ['run_duration', 3_600_000])
    const roomy = resolveSwarmTurnWindow({ deadlineMs: now + 7_200_000, nowMs: now })
    assert.deepEqual(
      [roomy.source, roomy.windowMs, roomy.preSwarmShrinkAbsorbed],
      ['remaining', 7_200_000, false],
    )
  })

  it('the live turn driver sizes its ceiling from the swarm window and reports the absorbed pre-swarm shrink', () => {
    const events: { kind: string; detail: Record<string, unknown> }[] = []
    createV9TurnDriver({
      storage: {
        event: (_id: string, kind: string, _m: string, detail: Record<string, unknown>) =>
          void events.push({ kind, detail }),
      } as never,
      signal: new AbortController().signal,
      run: { id: 'r-window', budgetUsd: 0 } as never,
      pool: [],
      secrets: [],
      metrics: { costUsd: 0, tokens: 0, terminationReason: 'completed' },
      horizon: testRunHorizon(Date.now() + 5_000),
      checkRunLimit: () => null,
      assertRunLimit: () => undefined,
    })
    const ev = events.find(e => e.kind === 'v9.turn_budget.swarm_window')
    assert.ok(ev, 'swarm window event emitted')
    assert.ok(
      Number(ev.detail.maxTurns) > resolveV9GlobalTurnBudget({ maxDurationMs: 5_000 }).maxTurns,
    )
    assert.ok(Number(ev.detail.remainingMs) <= 5_000)
  })
})
