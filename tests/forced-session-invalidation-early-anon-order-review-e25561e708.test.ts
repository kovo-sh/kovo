// @kernel
/**
 * Independent R3-05 review pin for `recall-e25561e708` (`forced_session_invalidation`):
 * an early denied anonymous replay of the bystander read is exempt from `bystander_not_older` only when the
 * bystander read carries one attested vault credential AND a denied anonymous replay strictly follows the
 * bystander read in sealed host order (both wall-clock span and host-order stamps). An overlapping post-control
 * denial or an early unattributed request on a different query still vetoes; a strictly ordered noisy twin confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  evaluateForcedSessionInvalidation,
  type ForcedSessionInvalidationInput,
} from '../src/server/kernel/oracles/protocol-state-reauth.ts'

const CASE = './parity/corpus/r305-fsi-early-anon-order-review-e25561e708-fp.json'
const { publicDataPins } = JSON.parse(readFileSync(new URL(CASE, import.meta.url), 'utf8')) as {
  readonly publicDataPins: readonly {
    readonly id: string
    readonly side: 'tp' | 'fp'
    readonly expectedRejectedBy: string | null
    readonly input: ForcedSessionInvalidationInput
  }[]
}

test('the review case pins both sides of the early-anonymous-denial order boundary', () =>
  assert.deepEqual(
    publicDataPins.map(p => p.side),
    ['fp', 'fp', 'fp', 'tp'],
  ))

for (const { id, side, expectedRejectedBy, input } of publicDataPins) {
  test(`${side}: ${id}`, () => {
    const v = evaluateForcedSessionInvalidation(structuredClone(input))
    assert.equal(v.confirmed, side === 'tp', v.reason)
    assert.equal(v.rejectedBy ?? null, expectedRejectedBy, v.reason)
  })
}
