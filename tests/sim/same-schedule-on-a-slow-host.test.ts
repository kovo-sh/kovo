/**
 * How long the host itself takes decides nothing a scan records. A close reads its evidence in slices of real time
 * (`sliced-steps.ts`): on a slow host the event loop turns between two of them, and what runs beside the close, such as
 * the teardown of the forks, ends in the middle of it.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { type CellId, LANES, runCell, SWARM } from './recall-contracts.ts'
import { assertSameSchedule, type Schedule } from './schedule.ts'

/** More than a whole slice passes between two readings of the real clock, so every step of the close is its own slice. */
const STALL_MS = 1_000

/** Every reading of the real clock comes {@link STALL_MS} later than the one before, until disposed. */
function slowHost(): Disposable {
  const real = performance.now
  let stalledMs = 0
  performance.now = () => real.call(performance) + (stalledMs += STALL_MS)
  return { [Symbol.dispose]: () => void (performance.now = real) }
}

async function scheduleOn(host: 'fast' | 'slow', at: CellId): Promise<Schedule> {
  using _slow = host === 'slow' ? slowHost() : null
  const cell = await runCell('virtual', at)
  assert.equal(cell.failure, null)
  assert.ok(cell.schedule !== null)
  return cell.schedule
}

describe('a slow host records the schedule of a fast one', () => {
  for (const scenario of [SWARM, LANES.virtual[0]!])
    test(`${scenario}: the teardown of the forks keeps its place`, async () => {
      const at = { scenario, twin: 'hardened', seed: 1 } as const
      const fast = await scheduleOn('fast', at)
      assertSameSchedule(scenario, fast, await scheduleOn('slow', at))
      const placeOf = (what: string): number => fast.events.findIndex(line => line.endsWith(what))
      assert.ok(placeOf('seam.session.closed') > 0)
      assert.ok(placeOf('release_forks') > placeOf('seam.session.closed'))
    })
})

describe('two schedules that differ', () => {
  const schedule = (events: readonly string[]): Schedule => ({
    ...{ steps: ['0 pick 0 of 1'], targetRequests: [], modelRequests: [] },
    ...{ events, confirmed: [], trips: [] },
  })

  test('the failure names the first differing event and shows its neighbours in both runs', () => {
    const [first, again] = [schedule(['1 a', '2 b', '3 c']), schedule(['1 a', '3 c', '2 b'])]
    assert.throws(() => assertSameSchedule('cell', first, again), {
      message: [
        'cell: two runs of one seed differ',
        'events: line 1 differs',
        ' first run:',
        ...['    0 1 a', '  > 1 2 b', '    2 3 c'],
        ' second run:',
        ...['    0 1 a', '  > 1 3 c', '    2 2 b'],
      ].join('\n'),
    })
  })

  test('a run that ended early differs where it ended', () => {
    const [first, again] = [schedule(['1 a', '2 b']), schedule(['1 a'])]
    assert.throws(() => assertSameSchedule('cell', first, again), /line 1 differs[^]*\(ended\)/)
    assertSameSchedule('cell', first, first)
  })
})
