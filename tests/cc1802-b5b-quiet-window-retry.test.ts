/**
 * A proof round whose origin window another worker wrote into is run once more, under a fresh exclusive lease (Rung 1,
 * < 5s, $0: a loopback app, the real broker, barrier, prove host and kernel).
 *
 * The race is a real one. A sibling worker's WebSocket gives up its place at the origin barrier when it opens, so the
 * round gets its lease while that conversation is still going, and the conversation lands inside the window.
 * A race the round made itself (a request the app never answered) is refused and not replayed.
 */
import assert from 'node:assert/strict'
import { after, before, describe, it, type TestContext } from 'node:test'
import {
  proveRacedRound,
  RACED,
  REPLAYED,
  type RacedRoundCase,
} from './helpers/raced-proof-round.ts'
import { createSeamScanSharedHost, type SeamScanSharedHost } from './helpers/seam-scan-runtime.ts'

let host: SeamScanSharedHost
before(async () => {
  host = await createSeamScanSharedHost()
})
after(async () => await host.dispose())

const prove = (t: TestContext, c: RacedRoundCase) => proveRacedRound(t, host, c)

describe('a proof round another worker wrote into', () => {
  it('the real fault without a race: confirmed, and nothing is replayed', async t => {
    const r = await prove(t, { app: 'deletes_anyway', siblings: 0 })
    assert.equal(r.out.confirmed, true, r.dump)
    assert.equal(r.count(REPLAYED), 0, r.dump)
  })

  it('TP twin: the real fault, raced once, is confirmed by the one replay', async t => {
    const r = await prove(t, { app: 'deletes_anyway', siblings: 1 })
    assert.ok(r.count(RACED) > 0, r.dump)
    assert.equal(r.count(REPLAYED), 1, r.dump)
    assert.equal(r.out.confirmed, true, r.dump)
  })

  it('the real fault, raced again in the replay: refused, with no second replay', async t => {
    const r = await prove(t, { app: 'deletes_anyway', siblings: 2 })
    assert.equal(r.count(REPLAYED), 1, r.dump)
    assert.equal(r.out.confirmed, false, r.dump)
    assert.match(r.out.hint ?? '', /all of them have finished, so the same script can run again/)
  })

  for (const siblings of [1, 2])
    it(`clean twin: the sibling removes the note, in ${siblings} round(s): never confirmed`, async t => {
      const r = await prove(t, { app: 'correct', siblings })
      assert.ok(r.count(RACED) > 0, r.dump)
      assert.equal(r.count(REPLAYED), 1, r.dump)
      assert.equal(r.out.confirmed, false, r.dump)
    })

  it('a race the round made itself is refused and never replayed', async t => {
    const r = await prove(t, { app: 'deletes_anyway', siblings: 0, hangsUp: true })
    assert.ok(r.count(RACED) > 0, r.dump)
    assert.equal(r.count(REPLAYED), 0, r.dump)
    assert.equal(r.out.confirmed, false, r.dump)
    assert.match(
      r.out.hint ?? '',
      /1 ended without an answer: .*until the script drops it \(POST\)/,
    )
  })

  it('a sibling race beside one of its own is not replayed either', async t => {
    const r = await prove(t, { app: 'deletes_anyway', siblings: 1, hangsUp: true })
    assert.ok(r.count(RACED) > 0, r.dump)
    assert.equal(r.count(REPLAYED), 0, r.dump)
    assert.equal(r.out.confirmed, false, r.dump)
  })
})
