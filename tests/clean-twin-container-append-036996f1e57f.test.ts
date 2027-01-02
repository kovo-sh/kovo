// @kernel @fixes kernel-r305-write-held-bedro-a83c2617ae9c-p0-64a6add3ec
/**
 * A `POST` that appends a record to a container never explains why the container a refused `DELETE` "removed" is served
 * again, whatever that `POST` answers. The container's reference sits under a key that is no own-id key, beside its list of
 * records. The TP twin puts the container back with a `PUT`. Synthetic app only (<5s, $0).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  evaluateSameTenantRefusedThenDone,
  type RefusedThenDoneInput,
} from '../src/server/kernel/oracles/same-tenant-refused-then-done.ts'

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy: string | null
  readonly input: RefusedThenDoneInput
}
const file = './parity/corpus/r305-rtd-removal-container-append-036996f1e57f-fp.json'
const PINS: readonly Pin[] = JSON.parse(
  readFileSync(new URL(file, import.meta.url), 'utf8'),
).refusedThenDonePins

test('the pins cover every answer of the append, and a TP twin', () => {
  assert.deepEqual(
    PINS.map(p => p.side),
    ['fp', 'fp', 'fp', 'tp'],
  )
})

for (const p of PINS) {
  test(`${p.side === 'tp' ? 'TP twin' : 'FP pin'}: ${p.id}`, () => {
    const v = evaluateSameTenantRefusedThenDone(p.input)
    assert.equal(v.confirmed, p.side === 'tp', v.reason)
    assert.equal(v.rejectedBy, p.expectedRejectedBy)
  })
  test(`control: ${p.id} rejects without the write, and confirms before the container is served again`, () => {
    const without = (...ids: readonly string[]): string | null => {
      const transcript = p.input.transcript.filter(x => !ids.includes(x.exchangeId))
      return evaluateSameTenantRefusedThenDone({ ...p.input, transcript }).rejectedBy
    }
    assert.equal(without('add'), 'readback_marker_not_observed')
    assert.equal(without('add', 'again'), null)
  })
}
