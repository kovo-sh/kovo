/**
 * `mixed_op_race` per-run fresh-state custody (@kernel). Each run names its own `freshSetup` (setup exchange plus the
 * token it minted). The kernel folds a run's own attested token out of twin request identity, so honest fresh-token
 * controls confirm. It rejects a control replaying the parallel run's spent token, an unattested / weak / late /
 * refused setup, a shared token, and an unrelated field beside the attested token.
 * Pins are auto-discovered: every corpus case's `mixed_op_race` `c13Pins` entry runs against the real oracle.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'

import {
  evaluateMixedOpRace,
  evaluateProtocolStateOracle,
  type MixedOpRaceInput,
} from '../src/server/kernel/oracles/protocol-state.ts'

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly oracle: string
  readonly expectedRejectedBy?: string
  readonly input: MixedOpRaceInput
}

const CORPUS_DIR = join(import.meta.dirname, 'parity', 'corpus')
const mixedPins = (): { readonly file: string; readonly pin: Pin }[] =>
  readdirSync(CORPUS_DIR)
    .filter(f => f.endsWith('.json'))
    .sort()
    .flatMap(file => {
      const c = JSON.parse(readFileSync(join(CORPUS_DIR, file), 'utf8')) as { c13Pins?: Pin[] }
      return (c.c13Pins ?? []).filter(p => p.oracle === 'mixed_op_race').map(pin => ({ file, pin }))
    })
const SPENT_REUSE = 'race-fresh-state-spent-token-reuse-fp.json'

describe('mixed_op_race per-run fresh-state custody (@kernel)', () => {
  it('every discovered mixed_op_race corpus pin rejects at its pinned gate; every twin confirms', () => {
    const pins = mixedPins()
    assert.ok(pins.filter(p => p.file === SPENT_REUSE).length >= 9, 'fresh-state pins discovered')
    for (const { file, pin } of pins) {
      const v = evaluateProtocolStateOracle({ oracle: 'mixed_op_race', input: pin.input })
      const label = `${file} ${pin.id}: ${v.rejectedBy} ${v.reason}`
      assert.equal(v.confirmed, pin.side === 'tp', label)
      if (pin.side === 'fp') assert.equal(v.rejectedBy, pin.expectedRejectedBy, label)
    }
  })

  it('a spent-token serial replay rejects; its own-token twin confirms with distinct tokens in the arms', () => {
    const pins = new Map(
      mixedPins()
        .filter(p => p.file === SPENT_REUSE)
        .map(p => [p.pin.id, p.pin.input]),
    )
    const twin = pins.get('race-fresh-state-own-token-per-run-twin')!
    const reuse = pins.get('race-fresh-state-serial-replays-spent-parallel-token')!
    const carried = (i: MixedOpRaceInput, side: 'parallel' | 'serial') =>
      (i.invariant === 'count_exceeds_serial' ? i[side] : i.parallel).arms.map(
        a => (a.exchange.requestJson as { invite: string }).invite,
      )
    assert.notDeepEqual(carried(twin, 'parallel'), carried(twin, 'serial'))
    assert.equal(evaluateMixedOpRace(twin).confirmed, true)
    assert.deepEqual(carried(reuse, 'parallel'), carried(reuse, 'serial'))
    const v = evaluateMixedOpRace(reuse)
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'mixed_op_race_fresh_state_reused', v.reason)
  })
})
