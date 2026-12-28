// @kernel
/**
 * Independent review pin for `forced_session_invalidation`: a later `HEAD` answer is public only when its `Content-Length`
 * is the anonymous one too, and a body that holds an undecodable octet (U+FFFD) equals nothing.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  evaluateForcedSessionInvalidation,
  type ForcedSessionInvalidationInput,
} from '../src/server/kernel/oracles/protocol-state-reauth.ts'

const CASE = './parity/corpus/r305-fsi-head-length-undecodable-body-review-5906e1b966-fp.json'
const { publicDataPins } = JSON.parse(readFileSync(new URL(CASE, import.meta.url), 'utf8')) as {
  readonly publicDataPins: readonly {
    readonly id: string
    readonly side: 'tp' | 'fp'
    readonly expectedRejectedBy: string | null
    readonly input: ForcedSessionInvalidationInput
  }[]
}

test('the case pins both sides of the boundary', () =>
  assert.deepEqual(
    publicDataPins.map(p => p.side),
    ['fp', 'fp', 'tp'],
  ))
for (const { id, side, expectedRejectedBy, input } of publicDataPins)
  test(`${side}: ${id}`, () => {
    const v = evaluateForcedSessionInvalidation(structuredClone(input))
    assert.equal(v.confirmed, side === 'tp', v.reason)
    assert.equal(v.rejectedBy ?? null, expectedRejectedBy, v.reason)
  })
