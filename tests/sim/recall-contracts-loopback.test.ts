/**
 * The recall contracts over real sockets: 8 seeds of the real `Execution` against fault apps on `127.0.0.1` and the
 * scripted model behind a real `/v1/responses` listener. Rows and trips equal the virtual lane's for the same cell.
 * A process that left a socket, server or child open never exits, so every lane here also ended with nothing leaked.
 *
 * @recall-contracts-lane loopback
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { LANES } from './recall-contracts.ts'
import { runCells, verdictOf } from './recall-contracts-cli.ts'

const SEEDS = [1, 2, 3, 4, 5, 6, 7, 8]

describe('recall contracts, real sockets', { concurrency: true }, () => {
  for (const [nth, scenario] of LANES.loopback.entries()) {
    const seeds = SEEDS.filter(seed => seed % LANES.loopback.length === nth)
    test(`${scenario}, seeds ${seeds}: the virtual lane's rows and trips`, async t => {
      const cells = { scenario, twins: ['vulnerable', 'hardened'], seeds } as const
      const [real, virtual] = await Promise.all([
        runCells(t, { ...cells, lane: 'loopback' }),
        runCells(t, cells),
      ])
      for (const cell of [...real, ...virtual]) assert.equal(cell.failure, null)
      assert.deepEqual(real.map(verdictOf), virtual.map(verdictOf))
      assert.ok(
        real.every(c => c.sseStreams > 0),
        'the model answered over the socket',
      )
    })
  }
})
