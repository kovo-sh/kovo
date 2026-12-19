/**
 * scripts/lib/merge-batch-solo-fanout.mts `runRollingFanout`: after a red batch, solo passers land while the remaining
 * solo gates still run (a freed slot gates current main + the waiting passers), instead of waiting for the slowest
 * solo gate and one combined gate. Hermetic: injected gate / roll callbacks and a virtual clock that advances gate
 * time deterministically.
 */
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'
import {
  formatRollingLandLine,
  runRollingFanout,
  soloFanoutSlots,
} from '../scripts/lib/merge-batch-solo-fanout.mts'

/** Deterministic virtual clock: gates sleep on it; the driver advances to the next timer once the run is idle. */
function virtualClock() {
  let t = 0
  let seq = 0
  const timers: { at: number; seq: number; fire: () => void }[] = []
  const idle = () => new Promise(r => setImmediate(r))
  return {
    now: () => t,
    sleep: (ms: number) =>
      new Promise<void>(fire => {
        timers.push({ at: t + ms, seq: seq++, fire })
      }),
    async drive<T>(run: Promise<T>): Promise<T> {
      let done = false
      run.then(
        () => (done = true),
        () => (done = true),
      )
      for (let spins = 0; ;) {
        for (let i = 0; i < 4; i++) await idle()
        if (done) return run
        if (!timers.length) {
          assert.ok(++spins < 200, 'virtual clock: run is stuck with no pending gate')
          await new Promise(r => setTimeout(r, 1))
          continue
        }
        timers.sort((a, b) => a.at - b.at || a.seq - b.seq)
        const next = timers.shift()!
        t = next.at
        next.fire()
      }
    },
  }
}

describe('merge-batch rolling landing', () => {
  test('primitive: rolling groups take free slots first, one group in flight', async () => {
    const clock = virtualClock()
    const events: string[] = []
    const lines: string[] = []
    let inFlight = 0
    let maxInFlight = 0
    let rollsInFlight = 0
    const landed = new Set<number>()
    const fanout = runRollingFanout([1, 2, 3, 4, 5, 6], soloFanoutSlots(['w1', 'w2']), {
      now: clock.now,
      say: l => lines.push(l),
      landed: () => {},
      gateOne: async (m, slot) => {
        inFlight += 1
        maxInFlight = Math.max(maxInFlight, inFlight)
        await clock.sleep(m * 10)
        inFlight -= 1
        events.push(`solo${m}@${slot.host}`)
        return { m, pass: m !== 4 }
      },
      isPass: r => r.pass,
      roll: async (passers, slot) => {
        rollsInFlight += 1
        assert.equal(rollsInFlight, 1, 'one rolling group in flight')
        inFlight += 1
        maxInFlight = Math.max(maxInFlight, inFlight)
        await clock.sleep(5)
        inFlight -= 1
        rollsInFlight -= 1
        events.push(`roll[${passers.map(p => p.m)}]@${slot.host}`)
        for (const p of passers) landed.add(p.m)
      },
      isLanded: r => landed.has(r.m),
    })
    const out = await clock.drive(fanout)
    assert.deepEqual(
      out.map(r => r.m),
      [1, 2, 3, 4, 5, 6],
    )
    assert.equal(maxInFlight, 2, 'rolling gates share the slot budget')
    assert.deepEqual([...landed].sort(), [1, 2, 3, 5, 6])
    // solo1 passes at t=10 on w1: w1 rolls it before pulling solo3.
    assert.equal(events[0], 'solo1@w1')
    assert.equal(events[1], 'roll[1]@w1')
    assert.ok(lines.every(l => /^ROLLING_LAND group=\d+ passers=\d+ wait_ms=\d+$/.test(l)))
    assert.equal(lines[0], formatRollingLandLine({ group: 1, passers: 1, waitMs: 5 }))
    await assert.rejects(
      runRollingFanout([1], [], {
        now: clock.now,
        say: () => {},
        landed: () => {},
        gateOne: async () => 1,
        isPass: () => true,
        roll: async () => {},
        isLanded: () => true,
      }),
      /no placement slots/,
    )
  })

  test('a gate rejection surfaces only after the in-flight sibling roll settles (no orphaned landing)', async () => {
    let releaseRoll = () => {}
    const rollGate = new Promise<void>(r => (releaseRoll = r))
    let rollStarted = () => {}
    const rollStartedP = new Promise<void>(r => (rollStarted = r))
    const order: string[] = []
    const gated: number[] = []
    const fanout = runRollingFanout([1, 2, 3, 4], soloFanoutSlots(['w1', 'w2']), {
      now: () => 0,
      say: () => {},
      landed: () => {},
      gateOne: async m => {
        gated.push(m)
        if (m === 2) {
          await rollStartedP
          order.push('gate2-throws')
          throw new Error('gate crashed')
        }
        return m
      },
      isPass: m => m === 1,
      roll: async () => {
        rollStarted()
        await rollGate
        order.push('roll-settled')
      },
      isLanded: () => true,
    })
    const settled = fanout.then(
      () => order.push('fanout-resolved'),
      () => order.push('fanout-rejected'),
    )
    await new Promise(r => setImmediate(r))
    assert.deepEqual(order, ['gate2-throws'], 'rejection held while the sibling roll is in flight')
    releaseRoll()
    await settled
    assert.deepEqual(order, ['gate2-throws', 'roll-settled', 'fanout-rejected'])
    assert.deepEqual(gated, [1, 2], 'no new solo gate starts after the rejection')
    await assert.rejects(fanout, /gate crashed/)
  })
})
