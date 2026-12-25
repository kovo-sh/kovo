/** `pollUntil`: every wait ends for a named reason and always returns the last read. */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  abortableDelay,
  pollUntil,
  type PollClock,
  SYSTEM_POLL_CLOCK,
} from '../src/server/core/async/poll-until.ts'

function fakeClock() {
  let now = 0
  const sleeps: number[] = []
  const clock: PollClock = {
    now: () => now,
    sleep: async ms => {
      sleeps.push(ms)
      now += ms
    },
  }
  return { clock, sleeps }
}

describe('pollUntil', () => {
  it('stops at the first satisfying read', async () => {
    const { clock, sleeps } = fakeClock()
    let n = 0
    const out = await pollUntil({
      ...{ read: () => ++n, done: v => v === 3, intervalMs: 10, deadlineMs: 100 },
      ...{ signal: new AbortController().signal, clock },
    })
    assert.deepEqual(out, { kind: 'satisfied', value: 3 })
    assert.deepEqual(sleeps, [10, 10])
  })

  it('never sleeps past the deadline, and reads once more at it', async () => {
    const { clock, sleeps } = fakeClock()
    let n = 0
    const out = await pollUntil({
      ...{ read: () => ++n, done: () => false, intervalMs: 10, deadlineMs: 25 },
      ...{ signal: new AbortController().signal, clock },
    })
    assert.deepEqual(out, { kind: 'expired', value: 4 })
    assert.deepEqual(sleeps, [10, 10, 5])
  })

  it('an already-aborted signal still reads once and never sleeps', async () => {
    const { clock, sleeps } = fakeClock()
    const out = await pollUntil({
      ...{ read: () => 'seen', done: () => false, intervalMs: 10, deadlineMs: 100 },
      ...{ signal: AbortSignal.abort(), clock },
    })
    assert.deepEqual(out, { kind: 'aborted', value: 'seen' })
    assert.deepEqual(sleeps, [])
  })

  it('an abort mid-sleep ends a real wait without throwing', async () => {
    const round = new AbortController()
    const waited = pollUntil({
      ...{ read: () => 1, done: () => false, intervalMs: 60_000 },
      ...{ deadlineMs: Date.now() + 60_000, signal: round.signal, clock: SYSTEM_POLL_CLOCK },
    })
    round.abort(new Error('round cancelled'))
    assert.equal((await waited).kind, 'aborted')
    await abortableDelay(60_000, round.signal)
  })
})
